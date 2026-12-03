"""P1 console interactions, with all HTTP fulfilled locally (no services or credentials)."""
import json
import os
import unittest
from pathlib import Path
from urllib.parse import urlsplit, parse_qs

from playwright.sync_api import sync_playwright, expect

STATIC = Path(__file__).resolve().parents[2] / 'web' / 'static'
BASE = 'http://127.0.0.1:8080/'
BOTS = [dict(name=n, display_name=d, id=n, status='running', trust_level=2)
        for n, d in [('order-sre', '订单排障'), ('order-dev', '代码复核')]]


class Console(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pw = sync_playwright().start()
        cls.browser = cls.pw.chromium.launch(executable_path=os.getenv('WARDEN_CHROMIUM') or None)
        cls.addClassCleanup(cls.pw.stop)
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.page = self.browser.new_page(service_workers='block')
        self.addCleanup(self.page.close)
        self.page.set_default_timeout(3500)
        self.calls, self.errors = [], []
        self.page.on('pageerror', lambda err: self.errors.append(str(err)))
        self.answers = {
            '/api/me': dict(id='u1', username='alice', displayName='值班员', roles=['admin'], team='sre'),
            '/api/estop': {'estops': []}, '/api/approvals': {'approvals': []}, '/api/bots': {'bots': BOTS},
            '/api/notifications': {'unread': 0, 'notifications': []}, '/api/missions': {'missions': []},
        }
        self.page.route('**/*', self.respond)

    def respond(self, route):
        req = route.request
        url = urlsplit(req.url)
        p = url.path
        assert url.netloc == '127.0.0.1:8080', req.url
        if p.startswith(('/api/', '/hooks/')):
            data = req.post_data_json if req.post_data else None
            self.calls.append((req.method, p, data, parse_qs(url.query)))
            answer = self.answers.get((req.method, p), self.answers.get(p))
            if answer is None:
                self.errors.append('未模拟：' + req.method + ' ' + p)
                return route.fulfill(status=404, json={'message': '未模拟'})
            return route.fulfill(json=answer(data) if callable(answer) else answer)
        file = STATIC / (p.strip('/') or 'index.html')
        if file.parent == STATIC and file.is_file():
            return route.fulfill(path=file)
        return route.fulfill(status=404)

    def open(self, path):
        self.page.goto(BASE + '#' + path)
        self.page.wait_for_load_state('networkidle')

    def tearDown(self):
        self.assertEqual(self.errors, [])

    def confirm(self, yes=True):
        self.page.once('dialog', lambda d: d.accept() if yes else d.dismiss())

    def posts(self, path):
        return [data for method, p, data, _ in self.calls if (method, p) == ('POST', path)]

    def test_schedule_create_pause_resume_delete(self):
        p, rows = self.page, []
        def create(body):
            rows.append(dict(body, id='r1', enabled=True))
            return {'id': 'r1'}
        def control(body):
            if body['action'] == 'delete':
                rows.clear()
            else:
                rows[0]['enabled'] = body['action'] == 'resume'
            return {'ok': True}
        self.answers.update({'/api/schedules': lambda _: {'schedules': rows}, ('POST', '/api/schedules'): create,
                             '/api/schedules/r1/control': control})
        self.open('/schedules')
        expect(p.locator('#scheduleList')).to_contain_text('还没有周期任务')
        p.fill('#instruction', '检查订单队列')
        p.fill('#interval', '4')
        p.get_by_role('button', name='创建周期任务').click()
        self.assertFalse(self.posts('/api/schedules'))
        p.fill('#interval', '5')
        p.get_by_role('button', name='创建周期任务').click()
        expect(p.locator('#scheduleList')).to_contain_text('检查订单队列')
        self.assertEqual(self.posts('/api/schedules'), [{'instruction': '检查订单队列', 'minutes': 5, 'bot': 'order-sre'}])
        p.get_by_role('button', name='暂停').click()
        p.get_by_role('button', name='恢复').click()
        expect(p.get_by_role('button', name='暂停')).to_be_visible()
        self.confirm(False)
        p.get_by_role('button', name='删除').click()
        expect(p.locator('#scheduleList')).to_contain_text('检查订单队列')
        self.confirm()
        p.get_by_role('button', name='删除').click()
        expect(p.locator('#scheduleList')).to_contain_text('还没有周期任务')

    def test_mission_review_relay_stop(self):
        page = self.page
        mission = dict(id='m1', title='复核订单服务', status='running', requester='alice')
        tasks = [dict(id='t1', title='订单排障', bot='order-sre', status='completed'),
                 dict(id='t2', title='代码复核', bot='order-dev', status='blocked', depends_on=['t1'], trust_cap=0)]
        self.answers.update({'/api/missions/match': {'candidates': [dict(name='order-sre', score=5, reasons=['资源：order'])]},
                             ('POST', '/api/missions'): {'mission': {**mission, 'tasks': tasks}},
                             '/api/missions/m1': {'mission': mission, 'tasks': tasks},
                             '/api/missions/m1/stop': lambda _: mission.update(status='stopped') or {'status': 'stopped'}})
        self.open('/missions')
        expect(page.locator('nav')).to_contain_text('晨报')
        page.fill('#missionInput', '排查 order')
        page.click('#matchBtn')
        expect(page.locator('#candidates')).to_contain_text('资源：order')
        page.fill('#missionInput', '复核 order')
        expect(page.locator('#dispatchBtn')).to_be_disabled()
        page.check('#botChecks input[value=order-dev]')
        page.check('#botChecks input[value=order-sre]')
        page.check('#relay')
        self.confirm(False)
        page.click('#dispatchBtn')
        self.assertFalse(self.posts('/api/missions'))
        self.confirm()
        page.click('#dispatchBtn')
        expect(page.locator('#view')).to_contain_text('等待上游')
        self.assertEqual(self.posts('/api/missions'), [{'input': '复核 order', 'relay': True,
                         'tasks': [{'bot': 'order-dev'}, {'bot': 'order-sre'}]}])
        self.confirm()
        page.click('#stopMission')
        expect(page.locator('#view')).to_contain_text('已终止')
        expect(page.locator('#stopMission')).to_have_count(0)

    def test_late_match_cannot_replace_newer_preview(self):
        p = self.page
        held = []
        p.route('**/api/missions/match', lambda route: held.append(route))
        self.open('/missions')
        for prompt in ['旧描述', '新描述']:
            p.fill('#missionInput', prompt)
            with p.expect_request('**/api/missions/match'):
                p.click('#matchBtn')
        self.assertEqual(len(held), 2)
        held[1].fulfill(json={'candidates': [{'name': 'order-dev', 'score': 5}]})
        expect(p.locator('#order')).to_have_text('order-dev')
        held[0].fulfill(json={'candidates': [{'name': 'order-sre', 'score': 8}]})
        p.wait_for_load_state('networkidle')
        expect(p.locator('#order')).to_have_text('order-dev')
        expect(p.locator('#candidates')).not_to_contain_text('order-sre')

    def test_admin_mission_to_task_relations(self):
        p = self.page
        mission = dict(id='m1', title='交接', status='completed', tasks=1, completed=1)
        task = dict(id='t1', title='复核', status='completed', context=[dict(kind='signal', text='<b>证据</b>')])
        self.answers.update({'/api/missions': {'missions': [mission]}, '/api/missions/m1': {'mission': mission, 'tasks': [task]},
            '/api/tasks/t1': dict(task=task, steps=[], audit=[], events=[], toolCalls=[], sessions=[], sandboxes=[], usage={},
                mission=mission, delegatedBy=dict(id='t0', title='上游', status='completed'),
                children=[dict(id='t2', title='下游', status='completed', trust_cap=0)], signal=dict(title='订单告警', watch='order-alerts'))})
        self.open('/admin/missions')
        p.get_by_role('link', name='交接', exact=True).click()
        p.get_by_role('link', name='复核', exact=True).click()
        expect(p.get_by_role('link', name='上游')).to_have_attribute('href', '#/admin/tasks/t0')
        expect(p.get_by_role('link', name='下游')).to_have_attribute('href', '#/admin/tasks/t2')
        expect(p.locator('#view')).to_contain_text('订单告警')
        expect(p.locator('#view')).to_contain_text('不可信')
        expect(p.locator('#view pre')).to_have_text('<b>证据</b>')

    def test_watch_lifecycle_and_digest(self):
        p = self.page
        rule, signals = {}, []
        def save(body):
            rule.update(body, id='w1')
            return {'watch': rule, 'hookPath': '/hooks/w1', 'token': 'test_create_token'}
        def hook(body):
            signals.append(dict(title=body['alerts'][0]['labels']['alertname'], status='digested', occurrences=1))
            return {'received': 1}
        self.answers.update({'/api/watches': lambda _: {'watches': [rule] if rule else []},
            ('POST', '/api/watches'): save, '/api/watches/w1': lambda _: {'watch': rule, 'signals': signals},
            ('POST', '/api/watches/w1'): save, '/api/watches/w1/rotate': {'token': 'test_rotated_token'},
            '/hooks/w1': hook, '/api/digest': lambda _: {'counts': [{'status': 'digested', 'n': 1}], 'attention': signals}})
        self.open('/admin/watch')
        p.fill('#watchName', 'order-alerts')
        expect(p.locator('#watchAction')).to_have_value('digest')
        self.confirm()
        p.click('#createWatch')
        expect(p.locator('#tokenBox')).to_contain_text('test_create_token')
        expect(p.locator('#tokenBox')).to_contain_text('/hooks/w1')
        self.assertNotIn('test_create_token', p.evaluate('JSON.stringify([localStorage,sessionStorage,location.href])'))
        p.reload()
        expect(p.locator('#tokenBox')).not_to_contain_text('test_create_token')
        p.evaluate("fetch('/hooks/w1',{method:'POST',headers:{'Content-Type':'application/json','X-Warden-Token':'test_create_token'},body:JSON.stringify({alerts:[{labels:{alertname:'OrderApiDown'}}]})})")
        p.get_by_role('link', name='order-alerts', exact=True).click()
        expect(p.locator('#view')).to_contain_text('OrderApiDown')
        p.select_option('#watchLevel', '0')
        self.confirm()
        p.click('#saveWatch')
        expect(p.locator('.toast').last).to_contain_text('已保存')
        self.assertEqual(rule['maxLevel'], 0)
        self.confirm()
        p.click('#toggle')
        expect(p.locator('#toggle')).to_have_text('启用规则')
        self.confirm(False)
        p.click('#rotate')
        self.assertFalse(self.posts('/api/watches/w1/rotate'))
        self.confirm()
        p.click('#rotate')
        expect(p.locator('#tokenBox')).to_contain_text('test_rotated_token')
        self.open('/digest')
        expect(p.locator('#view')).to_contain_text('已入晨报')
        expect(p.locator('#view')).to_contain_text('OrderApiDown')
        expect(p.locator('body')).not_to_contain_text('test_rotated_token')

    def test_metrics_and_inbox(self):
        p = self.page
        notes = [dict(id='n1', title='查看任务', body='<b>引用</b>', link='https://example.invalid', readAt=None)]
        def read(body):
            notes[0]['readAt'] = '2026-01-03T00:00:00Z'
            return {'ok': True}
        self.answers.update({'/api/notifications': lambda _: {'notifications': notes, 'unread': int(not notes[0]['readAt'])},
                             '/api/notifications/read': read, '/api/metrics': {'autoRate': None, 'savedHours': 0, 'byBot': []}})
        self.open('/notifications')
        expect(p.locator('#view')).to_contain_text('<b>引用</b>')
        expect(p.locator('a[href^="https:"]')).to_have_count(0)
        self.confirm()
        p.get_by_role('button', name='标为已读', exact=True).click()
        expect(p.locator('#readAll')).to_be_disabled()
        self.assertEqual(self.posts('/api/notifications/read'), [{'ids': ['n1']}])
        self.open('/admin/metrics')
        expect(p.locator('#view')).to_contain_text('估算')
        p.fill('#mFrom', '2025-01-01')
        p.fill('#mTo', '2025-01-08')
        p.select_option('#mBot', 'order-sre')
        with p.expect_response(lambda res: '/api/metrics?' in res.url):
            p.click('#mApply')
        query = [q for _, path, _, q in self.calls if path == '/api/metrics'][-1]
        self.assertEqual(query, {'from': ['2025-01-01'], 'to': ['2025-01-08'], 'bot': ['order-sre']})

    def test_replay_current_version(self):
        self.answers['/api/bots/b1'] = {'bot': {'id': 'b1', 'name': 'sre', 'status': 'running', 'display_name': '排障', 'current_version': 7, 'owner_id': 'u1'}, 'versions': [], 'tasks': [], 'evals': [{'name': 'default', 'cases': 1, 'last_score': None}]}
        self.answers[('POST', '/api/bots/b1/evals/replay')] = {'version': 7, 'score': 0, 'cases': [{'id': 'oom', 'passed': False, 'reason': '当前 Charter 不允许样本所需的工具'}]}
        self.open('/admin/bots/b1?tab=evals')
        self.page.get_by_role('button', name='运行离线回放').click()
        expect(self.page.locator('#replayResult')).to_contain_text('当前 Charter 不允许样本所需的工具')
        self.assertEqual(self.posts('/api/bots/b1/evals/replay'), [{'version': 7}])

    def test_intake_to_application(self):
        p = self.page
        draft = dict(trustLevel=1, sandbox='S1', evalCases=2, approvers=['admin'], warnings=[], charterYaml='spec: {}')
        form = dict(role='review', name='review-order', repos=['org/order'], level='L1', delegateTo=['order-sre'])
        self.answers.update({'/api/roles': {'roles': [dict(name='ops', capabilities={'readonly': ['k8s.read']}),
                                                      dict(name='review', capabilities={'readonly': ['git.read']})]},
            '/api/applications': {'applications': []}, '/api/applications/parse': {'form': form, 'notes': ['请核对范围'], 'draft': draft},
            ('POST', '/api/applications'): {'draft': draft}})
        self.open('/apply')
        p.fill('#oneLine', '申请代码评审，只看 org/order')
        p.click('#parseBtn')
        expect(p.locator('[name=repos]')).to_have_value('org/order')
        expect(p.locator('[name=delegateTo]')).to_have_value('order-sre')
        self.assertFalse(self.posts('/api/applications'))
        self.confirm()
        p.get_by_role('button', name='提交申请').click()
        expect(p.locator('.toast').last).to_contain_text('等待审批')
        self.assertEqual(self.posts('/api/applications')[0]['delegateTo'], ['order-sre'])


if __name__ == '__main__':
    unittest.main()

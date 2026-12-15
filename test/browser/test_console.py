"""P1 console interactions, with all HTTP fulfilled locally (no services or credentials)."""
import json
import os
import unittest
from pathlib import Path
from urllib.parse import urlsplit, parse_qs

from playwright.sync_api import sync_playwright, expect

STATIC = Path(__file__).resolve().parents[2] / 'web' / 'static'
BASE = 'http://127.0.0.1:8080/'
BOTS = [dict(name=n, display_name=d, id=n, status='running', trust_level=2, current_version=1,
             owner='alice', tasks=2, completed=1, cost_month=0)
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
            '/api/tasks': {'tasks': []}, ('GET', '/api/v3/plans'): {'plans': [], 'truncated': False},
            '/api/memory/candidates': {'candidates': []}, '/api/admin/users': {'users': [], 'roles': []},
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

    def test_legacy_routes_redirect_to_console(self):
        for path in ('/bots', '/bots/old', '/chat', '/chat/c1', '/digest', '/skills?bot=order-sre'):
            with self.subTest(path=path):
                self.open(path)
                expect(self.page).to_have_url(BASE + '#/console')
                expect(self.page.get_by_text('旧入口已迁移至方案审阅。')).to_be_visible()
                expect(self.page.get_by_role('heading', name='方案审阅')).to_be_visible()

    def test_estop_status_and_release_warning(self):
        # 新界面：顶栏急停状态胶囊 + 生效时的横幅；解除在急停页逐条进行，并提示旧授权不恢复。
        self.answers['/api/estop'] = {'estops': [dict(scope='global', target='*', reason='测试原因', active=True, actor='user:alice', updated_at='2026-12-15T01:00:00Z')]}
        self.open('/console')
        banner = self.page.locator('.estop-banner')
        expect(banner).to_contain_text('急停生效中')
        expect(banner).to_contain_text('测试原因')
        expect(banner).to_contain_text('解除后原有执行授权不会恢复，须重新审批签发。')
        pill = self.page.locator('.top-status .estop-pill')
        expect(pill).to_have_text('急停中 1')
        pill.click()
        expect(self.page.get_by_role('heading', name='急停', exact=True)).to_be_visible()
        current = self.page.get_by_role('region', name='当前状态')
        expect(current).to_contain_text('急停生效中')
        expect(current).to_contain_text('解除后原有执行授权不会恢复，须重新审批签发。')
        prompts = []
        def dismiss(dialog):
            prompts.append(dialog.message)
            dialog.dismiss()
        self.page.once('dialog', dismiss)
        current.get_by_role('button', name='解除').click()
        expect(current.get_by_role('button', name='解除')).to_be_visible()
        self.assertIn('原有执行授权不会恢复', prompts[0])
        self.assertFalse(self.posts('/api/estop'))

        self.answers['/api/me']['roles'] = []
        self.page.reload()
        expect(self.page.get_by_role('region', name='当前状态').get_by_role('button', name='解除')).to_have_count(0)
        expect(self.page.get_by_text('仅管理员或安全人员可解除')).to_be_visible()
        self.assertFalse(self.posts('/api/estop'))

    def test_estop_inactive_and_unavailable_states(self):
        self.open('/console')
        pill = self.page.locator('.top-status .estop-pill')
        expect(pill).to_have_text('运行正常')
        expect(self.page.locator('.estop-banner')).to_have_count(0)
        self.page.route('**/api/estop', lambda route: route.fulfill(status=503, json={}))
        self.page.reload()
        expect(pill).to_have_text('急停状态未知')
        expect(pill).to_have_class('estop-pill unknown')
        self.assertFalse(self.posts('/api/estop'))

    def test_notification_opens_exact_plan_revision(self):
        page = self.page
        self.answers['/api/notifications'] = {'unread': 0, 'notifications': [
            dict(id='n1', title='审阅修订', body='', link='/api/v3/plans/plan-1?revision=1', readAt='read')
        ]}
        requests = []
        def plan(route):
            query = parse_qs(urlsplit(route.request.url).query)
            requests.append(query)
            revision = 1 if query == {'revision': ['1']} else 2
            route.fulfill(json=dict(planId='plan-1', revision=revision, status='pending_review',
                digest='revision-' + str(revision), requestedBy='someone-else',
                draft={'reviewerId': 'u1', 'input': '第一版' if revision == 1 else '第二版'}))
        page.route('**/api/v3/plans/plan-1*', plan)
        self.open('/notifications')
        page.get_by_role('link', name='打开').click()
        expect(page).to_have_url(BASE + '#/plans/plan-1?revision=1')
        expect(page.locator('#view')).to_contain_text('第一版')
        expect(page.locator('#view')).not_to_contain_text('第二版')
        self.assertEqual(requests[:2], [{'revision': ['1']}, {}])
        expect(page.get_by_text('历史修订仅供查看，请切到当前版本后处理。')).to_be_visible()
        expect(page.locator('#planDecision')).to_have_count(0)
        self.assertFalse(self.posts('/api/v3/plans/plan-1/decisions'))
        page.get_by_role('button', name='与当前版本比较').click()
        expect(page.locator('#planDiff')).to_contain_text('当前修订 2')
        page.get_by_role('link', name='查看当前版本').click()
        expect(page.locator('#view')).to_contain_text('第二版')
        expect(page.locator('#view')).not_to_contain_text('第一版')
        self.assertEqual(requests[-1], {})

    def test_mobile_menu_and_keyboard_navigation(self):
        page = self.page
        page.set_viewport_size({'width': 390, 'height': 844})
        self.open('/console')
        menu = page.get_by_role('button', name='菜单', exact=True)
        nav = page.get_by_role('navigation', name='主导航')
        expect(menu).to_have_attribute('aria-expanded', 'false')
        expect(nav).to_be_hidden()
        menu.focus()
        page.keyboard.press('Enter')
        expect(nav.get_by_role('link', name='方案审阅')).to_have_attribute('aria-current', 'page')
        nav.get_by_role('link', name='周期任务').focus()
        page.keyboard.press('Escape')
        expect(nav).to_be_hidden()
        expect(menu).to_be_focused()
        page.keyboard.press('Enter')
        nav.get_by_role('link', name='Bot', exact=True).focus()
        page.keyboard.press('Enter')
        expect(page.get_by_role('heading', name='Bot', exact=True)).to_be_focused()
        expect(nav).to_be_hidden()
        expect(page.get_by_role('link', name='订单排障')).to_be_visible()
        assert page.evaluate('document.documentElement.scrollWidth === window.innerWidth')
        assert page.locator('.table-scroll').evaluate('(element) => element.scrollWidth > element.clientWidth')
        expect(page.get_by_role('link', name='订单排障')).to_have_attribute('href', '#/admin/bots/order-sre')

    def test_sign_in_form_error_and_retry(self):
        page = self.page
        page.set_viewport_size({'width': 320, 'height': 700})
        page.route('**/api/me', lambda route: route.fulfill(status=401, json={}))
        page.route('**/api/login', lambda route: route.fulfill(status=401, json={'error': {'message': '用户名或密码错误'}}))
        self.open('/console')
        expect(page.get_by_role('heading', name='登录 Warden')).to_be_visible()
        page.get_by_label('用户名', exact=True).fill('alice')
        password = page.get_by_label('密码', exact=True)
        password.fill('invalid-for-test')
        toggle = page.get_by_role('button', name='显示密码')
        toggle.click()
        expect(password).to_have_attribute('type', 'text')
        page.get_by_role('button', name='隐藏密码').click()
        expect(password).to_have_attribute('type', 'password')
        page.get_by_role('button', name='登录', exact=True).click()
        expect(page.get_by_role('alert')).to_have_text('用户名或密码错误')
        expect(page.get_by_role('button', name='登录', exact=True)).to_be_enabled()
        assert page.evaluate('document.documentElement.scrollWidth === window.innerWidth')

        page.unroute('**/api/me')
        page.unroute('**/api/login')
        self.answers[('POST', '/api/login')] = {'ok': True}
        page.get_by_role('button', name='登录', exact=True).click()
        expect(page.get_by_role('heading', name='方案审阅')).to_be_focused()

    def test_filtered_board_survives_refresh(self):
        page = self.page
        page.set_viewport_size({'width': 390, 'height': 844})
        tasks = [
            dict(id='running', title='执行巡检', status='running', bot='order-sre'),
            dict(id='waiting', title='等待审核', status='waiting_approval', bot='order-sre'),
            dict(id='stopped', title='已终止的任务', status='stopped', bot='order-dev'),
            dict(id='other', title='其他任务', status='new_status', bot='order-dev'),
        ]
        self.answers['/api/tasks'] = {'tasks': tasks}
        self.open('/board')
        expect(page.get_by_role('heading', name='任务看板')).to_be_visible()
        expect(page.locator('.side-nav a[aria-current="page"]')).to_have_text('任务')
        page.get_by_label('处理状态').select_option('attention')
        lane = page.get_by_label('处理状态')
        expect(lane).to_have_value('attention')
        search = page.get_by_label('搜索任务')
        search.fill('order-sre')
        expect(page.get_by_role('link', name='等待审核')).to_have_count(1)
        expect(page.get_by_role('link', name='执行巡检')).to_have_count(0)
        page.route('**/api/tasks?*', lambda route: route.fulfill(status=503, json={}))
        page.get_by_role('button', name='刷新').click()
        expect(page.get_by_text('刷新失败，仍显示上次结果。', exact=False)).to_be_visible()
        expect(search).to_have_value('order-sre')
        expect(page.get_by_role('link', name='等待审核')).to_be_visible()
        page.unroute('**/api/tasks?*')
        target = page.get_by_role('link', name='等待审核')
        target.focus()
        tasks[1]['title'] = '等待审核的订单'
        page.locator('#boardRefresh').evaluate('(button) => button.click()')
        expect(page.get_by_role('link', name='等待审核的订单')).to_be_focused()
        expect(page.get_by_text('刷新失败，仍显示上次结果。', exact=False)).to_have_count(0)
        page.reload()
        expect(search).to_have_value('order-sre')
        expect(lane).to_have_value('attention')
        search.fill('')
        lane.select_option('')
        expect(page.get_by_role('link', name='其他任务')).to_be_visible()
        expect(page.get_by_role('link', name='已终止的任务')).to_be_visible()
        assert page.evaluate('document.documentElement.scrollWidth === window.innerWidth')

    def test_quick_jump_works_with_keyboard_and_mobile_menu(self):
        page = self.page
        self.answers['/api/me']['roles'] = []
        self.open('/console')
        trigger = page.get_by_role('button', name='快速跳转')
        dialog = page.get_by_role('dialog', name='快速跳转')
        query = dialog.get_by_label('搜索页面或 Bot')
        page.keyboard.press('Control+k')
        expect(query).to_be_focused()
        query.fill('审计')
        expect(dialog.get_by_text('没有匹配的页面或 Bot。')).to_be_visible()
        query.fill('order-dev')
        target = dialog.get_by_role('link', name='代码复核', exact=False)
        expect(target).to_have_attribute('href', '#/admin/bots/order-dev')
        page.keyboard.press('ArrowDown')
        expect(target).to_be_focused()
        page.keyboard.press('Escape')
        expect(dialog).to_be_hidden()
        expect(trigger).to_be_focused()
        page.set_viewport_size({'width': 320, 'height': 660})
        menu = page.get_by_role('button', name='菜单', exact=True)
        menu.click()
        expect(menu).to_have_attribute('aria-expanded', 'true')
        page.keyboard.press('Control+k')
        expect(dialog).to_be_visible()
        page.keyboard.press('Escape')
        expect(dialog).to_be_hidden()
        expect(menu).to_have_attribute('aria-expanded', 'true')
        page.keyboard.press('Escape')
        expect(menu).to_have_attribute('aria-expanded', 'false')
        trigger.click()
        query.fill('通知')
        query.press('Enter')
        expect(page.get_by_role('heading', name='通知', exact=True)).to_be_focused()
        assert page.evaluate('document.documentElement.scrollWidth === window.innerWidth')

    def test_console_responsive_alignment_and_skip_link(self):
        page = self.page
        page.emulate_media(reduced_motion='reduce')
        stats = dict(bots=2, running=1, active=1, tasks24h=1, pendingapprovals=0, modelcostmonth=0)
        self.answers.update({'/api/overview': {'stats': stats, 'recentTasks': []}, '/api/models/budgets': {'budgets': []}, '/api/audit': {'entries': []}})
        self.open('/admin')
        page.keyboard.press('Tab')
        skip = page.get_by_role('link', name='跳到主内容')
        expect(skip).to_be_focused()
        expect(skip).to_be_in_viewport()
        page.keyboard.press('Enter')
        expect(page.get_by_role('heading', name='总览', exact=True)).to_be_focused()
        self.assertEqual(urlsplit(page.url).fragment, '/admin')

        screenshots = os.getenv('WARDEN_CONSOLE_SCREENSHOTS')
        for width in (1440, 1024, 768, 390, 320):
            with self.subTest(width=width):
                page.set_viewport_size({'width': width, 'height': 900 if width > 768 else 844})
                panels = page.locator('#view .split > .panel')
                self.assertGreaterEqual(panels.count(), 2)
                first, second = panels.nth(0).bounding_box(), panels.nth(1).bounding_box()
                if width > 1180:
                    self.assertGreaterEqual(second['x'], first['x'] + first['width'])
                    self.assertAlmostEqual(first['y'], second['y'], delta=1)
                else:
                    self.assertAlmostEqual(first['x'], second['x'], delta=1)
                    self.assertAlmostEqual(first['width'], second['width'], delta=1)
                    self.assertGreaterEqual(second['y'], first['y'] + first['height'])
                self.assertEqual(page.evaluate('document.documentElement.scrollWidth'), width)
                if width <= 768:
                    for target in (page.get_by_role('button', name='菜单', exact=True),
                                   page.get_by_role('button', name='快速跳转')):
                        self.assertGreaterEqual(target.bounding_box()['height'], 44, target.inner_text())
                if screenshots:
                    page.screenshot(path=Path(screenshots) / f'console-{width}.png', full_page=True)

    def test_skip_link_keeps_first_tab_on_a_scrolled_sidebar(self):
        page = self.page
        page.set_viewport_size({'width': 1024, 'height': 420})
        self.answers['/api/sandboxes'] = {'sandboxes': [], 'live': {}}
        self.open('/admin/sandboxes')
        nav = page.get_by_role('navigation', name='主导航')
        expect(nav.get_by_role('link', name='沙箱', exact=True)).to_be_in_viewport(ratio=0.99)
        self.assertGreater(nav.evaluate('(navigation) => navigation.scrollTop'), 0)
        page.keyboard.press('Tab')
        expect(page.get_by_role('link', name='跳到主内容')).to_be_focused()
        page.keyboard.press('Enter')
        expect(page.get_by_role('heading', name='沙箱', exact=True)).to_be_focused()

    def test_admin_overview_attention_and_recent_tasks(self):
        page = self.page
        task = dict(id='t1', title='核对订单服务', status='completed', bot='order-sre')
        stats = dict(bots=4, running=3, active=2, tasks24h=5, completed7d=3, escalated7d=1,
                     pendingapprovals=2, sandboxes=0, modelcostmonth=1.25, estops=1)
        self.answers['/api/overview'] = {'stats': stats, 'recentTasks': [task], 'offlineModel': True}
        self.answers['/api/estop'] = {'estops': [dict(scope='team', target='order', reason='演练', active=True)]}
        self.answers['/api/models/budgets'] = {'budgets': [dict(botId='order-sre', limitCNY=5)]}
        self.answers['/api/admin/users'] = {'users': [dict(id='9f1c2d3e-0000-4000-8000-000000000001', username='bob', displayName='鲍勃')], 'roles': []}
        self.answers['/api/audit'] = {'entries': [
            dict(seq=2, action='estop.release', actor='user:9f1c2d3e-0000-4000-8000-000000000001', target='bot:order-sre', at='2026-12-15T01:00:00Z'),
            dict(seq=1, action='user.login', actor='user:7a7b7c7d-1111-4111-8111-111111111111', at='2026-12-15T00:59:00Z')]}
        self.open('/admin')
        expect(page.locator('.stat[href="#/inbox"]')).to_contain_text('2')
        expect(page.locator('.stat[href="#/admin/estop"]')).to_contain_text('生效 1 项')
        expect(page.locator('.stat[href="#/admin/models"]')).to_contain_text('已用 25%')
        activity = page.get_by_role('region', name='最近活动')
        expect(activity).to_contain_text('解除急停')
        expect(activity).to_contain_text('鲍勃 → Bot 订单排障')
        expect(activity).to_contain_text('登录')
        expect(activity).to_contain_text('用户 7a7b7c7d…')
        expect(activity).not_to_contain_text('estop.release')
        expect(activity).not_to_contain_text('7a7b7c7d-1111')
        expect(page.get_by_role('link', name='核对订单服务')).to_have_attribute('href', '#/admin/tasks/t1')

    @unittest.skip('Legacy workbench/chat entry redirects to the plan console; replacement workflow not yet available')
    def test_chat_composer_remains_usable_at_narrow_width(self):
        page = self.page
        page.set_viewport_size({'width': 320, 'height': 660})
        conversation = dict(id='c1', bot_display='订单排障', title='订单巡检')
        messages = [dict(id='m1', role='assistant', content='请选择需要查看的服务。')]

        def send(body):
            messages.append(dict(id='m2', role='user', content=body['content']))
            return {'taskId': 't1'}

        self.answers.update({
            '/api/conversations': {'conversations': [conversation]},
            ('POST', '/api/conversations'): conversation,
            '/api/conversations/c1': {'conversation': conversation, 'messages': messages},
            ('POST', '/api/conversations/c1/messages'): send,
        })
        self.open('/console')
        page.locator('.bot-card').filter(has_text='订单排障').get_by_role('button', name='对话').click()
        expect(page.get_by_text('请选择需要查看的服务。')).to_be_visible()
        page.get_by_label('消息内容').fill('查看订单服务的运行状态')
        button = page.get_by_role('button', name='发送')
        expect(button).to_be_in_viewport()
        button.click()
        expect(page.get_by_text('查看订单服务的运行状态', exact=True)).to_be_visible()
        self.assertEqual(self.posts('/api/conversations/c1/messages'), [{'content': '查看订单服务的运行状态'}])
        assert page.evaluate('document.documentElement.scrollWidth === window.innerWidth')

    @unittest.skip('Legacy workbench/chat entry redirects to the plan console; replacement workflow not yet available')
    def test_chat_failed_send_keeps_the_draft_for_retry(self):
        page = self.page
        path = '/api/conversations/c1/messages'
        text = '查看订单服务的运行状态'
        conversation = dict(id='c1', bot_display='订单排障', title='订单巡检')
        messages = []

        def send(body):
            messages.append(dict(id='m1', role='user', content=body['content'], task_id='t1', task_status='queued'))
            return {'taskId': 't1'}

        self.answers.update({
            '/api/conversations': {'conversations': [conversation]},
            '/api/conversations/c1': {'conversation': conversation, 'messages': messages},
            ('POST', path): send,
        })
        page.route('**' + path, lambda route: route.fulfill(status=409, json={'error': {'message': 'Bot 当前不可接单'}}))
        self.open('/chat/c1')
        composer = page.get_by_label('消息内容')
        composer.fill(text)
        composer.press('Control+Enter')
        expect(page.get_by_text('Bot 当前不可接单', exact=True)).to_be_visible()
        expect(composer).to_have_value(text)
        page.unroute('**' + path)
        intercepted = []
        page.route('**' + path, lambda route: intercepted.append(route))
        page.get_by_role('button', name='发送').click()
        expect(page.get_by_role('button', name='发送中…')).to_be_disabled()
        composer.press('Control+Enter')
        self.assertEqual(len(intercepted), 1)
        request = intercepted[0]
        body = request.request.post_data_json
        self.assertEqual(body, {'content': text})
        request.fulfill(status=201, json=send(body))
        expect(page.get_by_text(text, exact=True)).to_be_visible()
        expect(composer).to_have_value('')
        self.assertEqual(len(intercepted), 1)

    def test_waiting_task_opens_the_associated_approval(self):
        page = self.page
        approval = dict(id='a1', title='核对变更计划', status='pending', kind='tool', required=['admin'], can_open=True)
        self.answers.update({
            '/api/tasks/t1': dict(task=dict(id='t1', title='订单排查', status='waiting_approval'),
                                  steps=[], events=[], toolCalls=[], sessions=[], sandboxes=[], usage={},
                                  actions=['stop'], approvals=[approval]),
            '/api/approvals': {'approvals': [approval]},
        })
        self.open('/admin/tasks/t1')
        expect(page.get_by_role('heading', name='订单排查')).to_be_visible()
        expect(page.get_by_role('button', name='暂停')).to_have_count(0)
        expect(page.get_by_role('button', name='终止')).to_be_visible()
        page.get_by_role('link', name=approval['title']).click()
        expect(page.get_by_role('heading', name=approval['title'])).to_be_visible()
        self.assertIn(('GET', '/api/approvals', None, {'id': ['a1']}), self.calls)

    def shadow_fixture(self, gate='waiting_for_expiry'):
        path = '/api/bots/shadow-bot'
        start, end = '2026-01-01T08:00:00Z', '2026-01-08T08:00:00Z'
        bot = dict(id='shadow-bot', name='shadow-bot', display_name='值班 Bot', owner_id='owner',
                   status='running', current_version=2, trust_level=2)
        period = dict(id='window-2', version=2, startedAt=start, endsAt=end,
                      gate=gate, proposals=1, observations=0, matches=0, score=None)
        proposal = dict(toolCallId='call-2', taskId='task-2', tool='k8s.restart',
                        args={'namespace': 'order'}, proposedAt=start, canObserve=True,
                        plan={'summary': '重启订单服务', 'impact': '滚动替换一个副本', 'rollback': '撤回滚动更新'})
        shadow = dict(period=period, proposals=[proposal], requiredScore=0.8)
        self.answers[path] = dict(bot=bot, versions=[], tasks=[], stats={}, trust=[], evals=[])
        self.answers[path + '/shadow'] = shadow
        return path + '/shadow', period, proposal, shadow

    def test_shadow_observe_and_promote(self):
        page = self.page
        path, period, proposal, _ = self.shadow_fixture()

        def observe(body):
            proposal.update(observer='alice', observedAt=period['endsAt'], canObserve=False,
                            evidence=body['evidence'], actualTool=body['actualTool'],
                            actualArgs=body['actualArgs'], matched=True)
            period.update(observations=1, matches=1, score=1)
            return {'matched': True}

        def promote(body):
            period.update(gate='promoted', promotedAt=period['endsAt'])
            return {'ok': True}

        self.answers.update({('POST', path + '/observations'): observe, ('POST', path + '/promote'): promote})
        self.open('/admin/bots/shadow-bot?tab=shadow')
        expect(page.get_by_text('等待观察期结束')).to_be_visible()
        expect(page.get_by_role('button', name='放行本期')).to_be_disabled()
        page.get_by_text('记录人工处置', exact=True).click()
        page.get_by_label('实际工具').fill('k8s.restart')
        page.get_by_label('实际参数').fill('[]')
        page.get_by_label('处置依据').fill('值班记录 <a>样本</a>')
        page.get_by_role('button', name='保存观察').click()
        expect(page.get_by_role('alert').filter(has_text='JSON 对象')).to_be_visible()
        self.assertFalse(self.posts(path + '/observations'))
        page.get_by_label('实际参数').fill('{"namespace":"order"}')
        page.get_by_role('button', name='保存观察').click()
        expect(page.get_by_text('值班记录 <a>样本</a>', exact=True)).to_be_visible()
        expect(page.get_by_text('记录人工处置', exact=True)).to_have_count(0)
        self.assertEqual(self.posts(path + '/observations'), [
            {'periodId': 'window-2', 'toolCallId': 'call-2', 'actualTool': 'k8s.restart',
             'actualArgs': {'namespace': 'order'}, 'evidence': '值班记录 <a>样本</a>'}])
        expect(page.get_by_role('button', name='放行本期')).to_be_disabled()
        period.update(gate='eligible')
        page.get_by_role('button', name='刷新影子期').click()
        expect(page.get_by_text('满足放行条件')).to_be_visible()
        self.confirm(False)
        page.get_by_role('button', name='放行本期').click()
        self.assertFalse(self.posts(path + '/promote'))
        self.confirm()
        page.get_by_role('button', name='放行本期').click()
        expect(page.get_by_text('已放行', exact=True)).to_be_visible()
        self.assertEqual(self.posts(path + '/promote'), [{'periodId': 'window-2'}])

    def test_shadow_visibility_and_paging(self):
        page = self.page
        path, period, proposal, shadow = self.shadow_fixture('score_below_threshold')
        period.update(proposals=21, observations=21, matches=16, score=16 / 21)
        proposal.update(canObserve=False, observedAt=period['endsAt'], matched=False, observer='reviewer',
                        actualTool='none', actualArgs={}, evidence='人工未操作')

        def paged(route):
            offset = parse_qs(urlsplit(route.request.url).query).get('offset')
            route.fulfill(json={**shadow, 'proposals': [{**proposal, 'tool': '第二页提案'}]
                                if offset == ['20'] else [proposal]})

        self.answers['/api/me'].update(id='owner', roles=[])
        self.open('/admin/bots/shadow-bot?tab=shadow')
        expect(page.get_by_text('未达到匹配率要求')).to_be_visible()
        expect(page.get_by_text('人工未操作', exact=True)).to_be_visible()
        expect(page.get_by_role('button', name='放行本期')).to_have_count(0)
        expect(page.get_by_text('记录人工处置', exact=True)).to_have_count(0)
        page.route('**/api/bots/shadow-bot/shadow?*', paged)
        page.get_by_role('link', name='下一页').click()
        expect(page.get_by_text('第二页提案', exact=True)).to_be_visible()
        expect(page.get_by_role('link', name='上一页')).to_be_visible()
        shadow['period'] = None
        page.get_by_role('button', name='刷新影子期').click()
        expect(page.get_by_text('没有影子期记录')).to_be_visible()

    def test_critic_approval_decision_and_policy_are_distinct(self):
        page = self.page
        def approval(title, decision, reasons, status='pending'):
            summary = {'tool': 'k8s.restart', 'risk': 'change', 'reasons': ['策略理由'],
                       'plan': {'impact': '一个副本', 'rollback': '回退'}}
            if decision:
                summary['critic'] = {'decision': decision, 'reasons': reasons}
            return dict(id=title, title=title, kind='tool', status=status, summary=summary,
                        required=[] if status == 'rejected' else ['admin'], decisions=[])
        self.answers['/api/approvals'] = {'approvals': [
            approval('标注单', 'annotate', ['no critic objection; policy approval still required']),
            approval('升级单', 'escalate', ['high-risk change requires owner and security review']),
            approval('拦截单', 'deny', ['invalid rollback', '<b>网关依据</b>'], 'rejected'),
            approval('历史单', None, []),
        ]}
        self.open('/admin/approvals?status=')
        blocked = page.locator('.panel').filter(has_text='拦截单')
        expect(blocked.get_by_text('已拦截', exact=True)).to_be_visible()
        expect(blocked.get_by_text('缺少有效的回滚措施', exact=True)).to_be_visible()
        expect(blocked.get_by_text('<b>网关依据</b>', exact=True)).to_be_visible()
        expect(blocked.get_by_role('button', name='同意')).to_have_count(0)
        expect(page.locator('.panel').filter(has_text='标注单')).to_contain_text('仍需人工审批')
        expect(page.locator('.panel').filter(has_text='升级单')).to_contain_text('需要额外审批')
        expect(page.locator('.panel').filter(has_text='历史单')).to_contain_text('此审批单没有 Critic 记录')
        expect(blocked).to_contain_text('策略判定依据：策略理由')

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
        expect(page.get_by_role('navigation', name='主导航')).to_contain_text('方案审阅')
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
        expect(p).to_have_url(BASE + '#/console')
        expect(p.get_by_text('旧入口已迁移至方案审阅。')).to_be_visible()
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
        self.answers['/api/me']['roles'] = []
        self.open('/console')
        p.get_by_role('navigation', name='主导航').get_by_role('link', name='申请 Bot').click()
        expect(p).to_have_url(BASE + '#/apply')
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

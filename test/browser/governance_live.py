"""Playwright acceptance for the isolated server created by TestLocalGovernanceConsole."""
import json
import re
import os
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


def verify(browser):
    base = os.environ['WARDEN_CONSOLE_URL']
    assert urlsplit(base).hostname == '127.0.0.1'
    bot_id = os.environ['WARDEN_CONSOLE_BOT']
    shadow_api = f'{base}/api/bots/{bot_id}/shadow'
    errors = []
    screenshots = os.getenv('WARDEN_CONSOLE_SCREENSHOTS')

    def capture(page, name):
        if screenshots:
            page.screenshot(path=Path(screenshots) / (name + '.png'), full_page=True)

    def login(user, viewport=None):
        # API 写请求需同源 Origin（CSRF 防护），page.request 默认不带。
        page = browser.new_context(viewport=viewport, extra_http_headers={'Origin': base}).new_page()
        page.on('pageerror', lambda error: errors.append(str(error)))
        page.goto(base)
        if user == 'qa-admin':
            expect(page.get_by_role('heading', name='登录 Warden')).to_be_visible()
            capture(page, 'warden-sign-in')
        page.locator('input[name=u]').fill(user)
        page.locator('input[name=p]').fill(os.environ['WARDEN_CONSOLE_PASSWORD'])
        page.get_by_role('button', name='登录').click()
        expect(page.get_by_role('heading', name='我的待办')).to_be_visible()
        page.wait_for_load_state('networkidle')
        return page

    def open_shadow(page):
        page.goto(base + '/#/admin/bots/' + bot_id + '?tab=shadow')
        expect(page.get_by_role('heading', name='提案与人工处置')).to_be_visible()

    def observe(page, deployment):
        proposal = page.locator('.shadow-proposal').filter(has_text='模拟处置 ' + deployment)
        proposal.get_by_text('记录人工处置', exact=True).click()
        proposal.get_by_label('实际工具').fill('preview.change')
        proposal.get_by_label('实际参数').fill(json.dumps({'cluster': 'lab', 'namespace': 'order', 'deployment': deployment}))
        proposal.get_by_label('处置依据').fill('QA 人工处置记录')
        proposal.get_by_role('button', name='保存观察').click()
        expect(proposal.get_by_text('匹配', exact=True)).to_be_visible()

    owner = login('qa-owner', viewport={'width': 390, 'height': 844})
    expect(owner.get_by_role('heading', name='我的待办')).to_be_visible()
    for old in ('/bots', '/chat/c1', '/digest', '/skills?bot=shadow-qa'):
        owner.goto(base + '/#' + old)
        expect(owner).to_have_url(base + '/#/console')
        expect(owner.get_by_text('旧入口已迁移至方案审阅。')).to_be_visible()
    capture(owner, 'warden-workbench-mobile')
    if screenshots:
        owner.set_viewport_size({'width': 1366, 'height': 900})
        capture(owner, 'warden-workbench')
        owner.keyboard.press('Control+k')
        expect(owner.get_by_role('dialog', name='快速跳转')).to_be_visible()
        capture(owner, 'warden-quick-jump')
        owner.keyboard.press('Escape')
        owner.set_viewport_size({'width': 390, 'height': 844})
    requester = login('qa-security')
    submitted = requester.request.post(base + '/api/v3/requests', data={
        'bot': bot_id, 'input': '历史版本原始需求', 'target': '第一版目标',
        'environment': '隔离测试', 'steps': ['preview.change'], 'idempotencyKey': 'live-revision-regression',
    })
    assert submitted.status == 201, submitted.text()
    first = submitted.json()
    assert first['revision'] == 1 and first['status'] == 'pending_review'
    plan_path = '/api/v3/plans/' + first['planId']
    revised = requester.request.post(base + plan_path + '/revisions', data={
        'expectedRevision': 1, 'digest': first['digest'], 'input': '当前版本更新需求',
        'target': '第二版目标', 'environment': '隔离测试', 'steps': ['preview.change'],
    })
    assert revised.status == 201, revised.text()
    second = revised.json()
    assert second['revision'] == 2 and second['digest'] != first['digest']
    requester.context.close()

    notifications = owner.request.get(base + '/api/notifications?limit=100').json()['notifications']
    old_link = plan_path + '?revision=1'
    assert any(note['link'] == old_link for note in notifications), notifications
    owner.goto(base + '/#/notifications')
    old_notice = owner.locator('a[href="#/plans/' + first['planId'] + '?revision=1"]')
    expect(old_notice).to_have_count(1)
    old_notice.click()
    expect(owner).to_have_url(base + '/#/plans/' + first['planId'] + '?revision=1')
    expect(owner.get_by_text('需求：历史版本原始需求', exact=True)).to_be_visible()
    expect(owner.locator('#view p').filter(has_text='第一版目标')).to_be_visible()
    expect(owner.locator('.plan-detail').get_by_text('当前版本更新需求', exact=False)).to_have_count(0)
    expect(owner.locator('#planQueue').get_by_text('当前版本更新需求', exact=False)).to_be_visible()
    if screenshots:
        owner.set_viewport_size({'width': 1440, 'height': 980})
        capture(owner, 'warden-historical-plan')
        owner.set_viewport_size({'width': 390, 'height': 844})
    expect(owner.get_by_text('历史修订仅供查看，请切到当前版本后处理。')).to_be_visible()
    expect(owner.locator('#planDecision')).to_have_count(0)
    stale_response = owner.request.post(base + plan_path + '/decisions', data={
        'expectedRevision': 1, 'digest': first['digest'], 'decision': 'reject',
        'reason': '过期版本不应被处理', 'idempotencyKey': 'stale-live-revision',
    })
    assert stale_response.status == 409
    assert stale_response.json()['error']['code'] == 'stale_plan'
    current = owner.request.get(base + plan_path).json()
    assert current['revision'] == 2 and current['digest'] == second['digest']
    assert current['status'] == 'pending_review' and not current.get('review')
    print('Assigned reviewer opened the real revision 1 notification; stale decision was rejected and revision 2 remained pending.')

    tasks = owner.request.get(base + '/api/tasks?mine=1&limit=200').json()['tasks']
    task_id = next(task['id'] for task in tasks if task['title'] == 'critic-annotated')
    owner.goto(base + '/#/admin/tasks/' + task_id)
    expect(owner.get_by_role('heading', name='critic-annotated')).to_be_visible()
    expect(owner.get_by_role('button', name='暂停')).to_have_count(0)
    expect(owner.get_by_role('button', name='终止')).to_be_visible()
    task_url = owner.url
    task_endpoint = base + '/api/tasks/' + urlsplit(task_url).fragment.rsplit('/', 1)[1]
    assert owner.request.post(task_endpoint + '/control', data={'action': 'pause'}).status == 409
    attempts = owner.get_by_role('region', name='授权步骤执行记录')
    expect(attempts).to_contain_text(re.compile(r'步骤 1：preview\.change\s*第 2 次 / 最多 \d+ 次'))
    expect(attempts.locator('.grant-attempts li')).to_have_count(2)
    expect(attempts.locator('.grant-attempts li').first).to_contain_text('失败')
    related = owner.get_by_role('region', name='关联审批').get_by_role('link')
    expect(related).to_have_count(1)
    approval_url = base + '/' + related.get_attribute('href')
    related.click()
    expect(owner.locator('.approval-record')).to_have_count(1)
    expect(owner.locator('.approval-record')).to_contain_text('critic-annotated')
    owner.get_by_role('link', name='查看任务').click()
    expect(owner.get_by_role('heading', name='critic-annotated')).to_be_visible()
    expect(owner.get_by_role('region', name='关联审批')).to_be_visible()
    assert owner.url == task_url
    capture(owner, 'warden-task-review')
    owner.get_by_role('button', name='菜单', exact=True).click()
    owner.get_by_role('navigation', name='主导航').get_by_role('link', name='方案审阅').click()
    expect(owner.get_by_role('heading', name='方案审阅')).to_be_visible()

    viewer = login('qa-viewer')
    viewer.goto(task_url)
    expect(viewer.get_by_role('region', name='关联审批')).to_be_visible()
    expect(viewer.get_by_role('region', name='关联审批').get_by_role('link')).to_have_count(0)
    expect(viewer.get_by_role('button', name='终止')).to_have_count(0)
    assert viewer.request.post(task_endpoint + '/control', data={'action': 'stop'}).status == 403
    viewer.goto(approval_url)
    expect(viewer.get_by_text('找不到此审批，或你没有查看权限。')).to_be_visible()
    viewer.context.close()
    print('Task and approval link round trip passed; invalid and unauthorized controls were rejected.')

    menu = owner.get_by_role('button', name='菜单', exact=True)
    menu.click()
    expect(owner.get_by_role('navigation', name='主导航').get_by_role('link', name='方案审阅')).to_be_visible()
    capture(owner, 'warden-mobile-menu')
    owner.keyboard.press('Escape')
    expect(menu).to_be_focused()
    open_shadow(owner)
    expect(owner.get_by_text('缺少人工观察')).to_be_visible()
    expect(owner.get_by_text('记录人工处置', exact=True)).to_have_count(0)
    expect(owner.get_by_role('button', name='放行本期')).to_have_count(0)
    assert owner.evaluate('document.documentElement.scrollWidth <= window.innerWidth')

    security = login('qa-security')
    open_shadow(security)
    own_task = security.locator('.shadow-proposal').filter(has_text='模拟处置 security-task')
    expect(own_task).to_contain_text('请由不是负责人、版本作者或任务发起人')
    expect(security.get_by_text('记录人工处置', exact=True)).to_have_count(1)
    observe(security, 'owner-task')
    expect(security.get_by_text('还有提案未观察')).to_be_visible()
    expect(security.get_by_role('button', name='放行本期')).to_have_count(0)
    state = security.request.get(shadow_api).json()
    own_call = next(proposal for proposal in state['proposals'] if proposal['args']['deployment'] == 'security-task')
    period = {'periodId': state['period']['id']}
    receipt = security.request.post(shadow_api + '/observations', data={
        **period, 'toolCallId': own_call['toolCallId'], 'actualTool': 'preview.change',
        'actualArgs': own_call['args'], 'evidence': 'QA 人工处置记录',
    })
    assert receipt.status == 403
    assert security.request.post(shadow_api + '/promote', data=period).status == 403
    print('Owner can view; security can observe only independent proposals and cannot promote.')

    admin = login('qa-admin')
    memory = admin.request.post(base + '/api/memory/candidates', data={
        'scope': {'type': 'bot', 'id': bot_id}, 'key': 'qa.order-runbook', 'content': 'QA 记忆候选', 'sourceBotId': bot_id})
    assert memory.status in (200, 201), memory.text()
    admin.get_by_role('navigation', name='主导航').get_by_role('link', name='总览', exact=True).click()
    expect(admin.get_by_role('heading', name='总览', exact=True)).to_be_visible()
    expect(admin.get_by_role('heading', name='最近活动')).to_be_visible()
    expect(admin.get_by_role('region', name='最近活动')).to_contain_text('记忆 qa.order-runbook')
    admin.get_by_role('navigation', name='主导航').get_by_role('link', name='沙箱').click()
    warm = admin.locator('.quarantine-list li[data-sandbox="c-warm-qa"]')
    expect(warm).to_contain_text('预热容器')
    expect(warm).to_contain_text('预热容器卷标签不匹配')
    expect(warm.get_by_role('button', name='清除')).to_be_visible()
    admin.get_by_role('navigation', name='主导航').get_by_role('link', name='方案审阅').click()
    entry = admin.get_by_role('region', name='方案入口')
    expect(entry.get_by_label('方案 ID')).to_be_visible()
    expect(entry.get_by_label('修订号')).to_be_visible()
    expect(entry.get_by_role('button', name='打开方案')).to_be_visible()
    admin.get_by_role('navigation', name='主导航').get_by_role('link', name='总览', exact=True).click()
    expect(admin.get_by_role('heading', name='最近活动')).to_be_visible()
    capture(admin, 'warden-overview')
    admin.get_by_role('navigation', name='主导航').get_by_role('link', name='治理中心').click()
    admin.get_by_label('选择 Bot').select_option(bot_id)
    expect(admin.get_by_role('heading', name='当前版本与 Charter')).to_be_visible()
    admin.get_by_role('button', name='校验哈希链').click()
    expect(admin.locator('#governanceVerifyResult')).to_contain_text('哈希链完整')
    capture(admin, 'warden-governance-center')
    open_shadow(admin)
    observe(admin, 'security-task')
    expect(admin.get_by_text('满足放行条件')).to_be_visible()
    expect(admin.get_by_text('100%（2 条匹配）', exact=True)).to_be_visible()
    capture(admin, 'warden-shadow-desktop')
    capture(owner, 'warden-shadow-mobile')
    stale = admin.context.new_page()
    stale.on('pageerror', lambda error: errors.append(str(error)))
    stale.goto(admin.url)
    expect(stale.get_by_role('button', name='放行本期')).to_be_enabled()
    admin.once('dialog', lambda dialog: dialog.accept())
    admin.get_by_role('button', name='放行本期').click()
    expect(admin.get_by_text('已放行', exact=True)).to_be_visible()
    stale.once('dialog', lambda dialog: dialog.accept())
    stale.get_by_role('button', name='放行本期').click()
    expect(stale.get_by_role('alert')).to_contain_text('影子期已变更或已放行')
    expect(stale.get_by_role('button', name='放行本期')).to_have_count(0)
    bot = admin.request.get(f'{base}/api/bots/{bot_id}').json()['bot']
    assert bot['trust_level'] == 2 and bot['current_version'] == 1
    print('Admin promoted after 2/2 matches; stale confirmation was rejected; Bot version and trust did not change.')

    admin.get_by_role('navigation', name='主导航').get_by_role('link', name='审批记录').click()
    expect(admin.locator('.panel').filter(has_text='critic-annotated')).to_contain_text('仍需人工审批')
    admin.get_by_role('link', name='已驳回').click()
    rejected = admin.locator('.panel').filter(has_text='critic-blocked')
    expect(rejected).to_contain_text('缺少有效的回滚措施')
    expect(rejected.get_by_role('button', name='同意')).to_have_count(0)
    capture(admin, 'warden-approvals')
    owner.goto(task_url)
    owner.once('dialog', lambda dialog: dialog.accept())
    owner.get_by_role('button', name='终止').click()
    expect(owner.get_by_role('region', name='任务状态')).to_contain_text('已终止')
    expect(owner.get_by_role('button', name='终止')).to_have_count(0)
    assert owner.request.post(task_endpoint + '/control', data={'action': 'stop'}).status == 409
    owner.get_by_role('region', name='关联审批').get_by_role('link').click()
    expect(owner.locator('.approval-record')).to_contain_text('已取消')
    expect(owner.get_by_role('button', name='同意')).to_have_count(0)
    print('Stopping a waiting task cancelled its linked pending approval and refused a repeated stop.')
    verified = admin.request.get(f'{base}/api/audit/verify').json()
    assert verified['ok'] and verified['count'] > 0
    assert not errors, errors
    print(f"Gateway Critic rejection and pending record rendered; verified audit chain: {verified['count']} entries.")


if __name__ == '__main__':
    with sync_playwright() as playwright:
        chromium = playwright.chromium.launch(executable_path=os.getenv('WARDEN_CHROMIUM') or None, headless=True)
        try:
            verify(chromium)
        finally:
            chromium.close()

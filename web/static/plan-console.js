// Plan intake and review use the authenticated session and the server's authorization rules.
import { executionPlanPanel, bindExecutionPlan } from './execution-plan.js';
import { reviewStatePanel } from './reviewers.js';

export function registerPlanConsole({route, api, esc, fmt, toast, current, user}) {
  const planLink = (id, revision) => '#/plans/' + encodeURIComponent(id) + (revision == null ? '' : '?revision=' + encodeURIComponent(revision));
  const noteLink = link => {
    const match = /^\/api\/v3\/plans\/([\w-]+)\?revision=([1-9][0-9]*)(?![\s\S])/.exec(link || '');
    return match ? planLink(match[1], match[2]) : '';
  };
  const json = value => esc(JSON.stringify(value, null, 2));
  const panel = (title, body) => `<section class="panel"><h2>` + title + `</h2>` + body + `</section>`;

  async function showPlan(v, id, params) {
    const revision = Object.hasOwn(params, 'revision') ? params.revision : null;
    const path = '/api/v3/plans/' + encodeURIComponent(id) + (revision === null ? '' : '?revision=' + encodeURIComponent(revision));
    const plan = await api(path);
    if (!current(v)) return;
    let latest = plan, latestError = null;
    if (revision !== null) {
      try { latest = await api('/api/v3/plans/' + encodeURIComponent(id)); }
      catch (error) { latestError = error; }
      if (!current(v)) return;
    }
    const historical = !latestError && latest.revision !== plan.revision;
    const draft = plan.draft || {};
    const reviewer = plan.reviewState ? Boolean(plan.reviewState.canDecide) : user()?.id === draft.reviewerId && user()?.id !== plan.requestedBy;
    v.innerHTML = `<div class="plan-layout"><aside id="planQueue" aria-label="待处理事项"><p>正在加载…</p></aside><article class="plan-detail" aria-label="方案审阅详情"><p><a href="#/console">返回方案列表</a> · <a href="` + esc(planLink(id)) + `">查看当前版本</a></p>` +
      panel('方案与版本', `<p>方案 ID：<code>` + esc(plan.planId) + `</code> · 修订 ` + esc(plan.revision) + ` · 状态：` + esc(plan.status) + `</p>
      <p>摘要：<code>` + esc(plan.digest) + `</code></p><p>到期：` + esc(fmt.time(plan.expiresAt)) + `</p>
      <p>需求：` + esc(draft.input || '—') + `</p><p>目标：` + esc(draft.target || '—') + ` · 环境：` + esc(draft.environment || '—') + `</p>
      <p>Bot：` + esc(draft.bot || draft.botId || '—') + ` · 版本：` + esc(draft.botVersion ?? '—') + `</p>
      <p>待澄清：` + esc((draft.questions || []).join('；') || '无') + `</p>
      <details><summary>目标范围与完整方案</summary><pre>` + json(draft) + `</pre></details>`) +
      panel('已审查步骤与版本差异', '<ol>' + (draft.steps || []).map(s => '<li>' + esc(s) + '</li>').join('') + '</ol><button type="button" id="comparePlan">与当前版本比较</button><div id="planDiff" aria-live="polite"></div>') +
      executionPlanPanel(plan, {esc, fmt, userId: user()?.id, historical}) + reviewStatePanel(plan, {esc, fmt}) +
      panel('ExecutionGrant 授权边界', '<p>高风险操作须由受派评审人通过 Web 人工会话签发；硬红线不因批准而放开。授权范围以已审查步骤与目标及服务端校验为准。</p><p>凭据通过短租约访问，沙箱隔离以实际执行配置为准。IM 审批需实名绑定及一次性防重放，当前接入尚待后续切片。</p>' + (plan.grant ? `<pre>` + json(plan.grant) + `</pre>` : '<p>此版本没有可用的授权记录。</p>')) +
      (reviewer && !historical && !latestError && plan.status === 'pending_review' && !plan.review ? panel('审阅决策', `<p>批准将尝试签发执行授权并创建任务；服务端仍会检查负责人、版本、策略和急停。</p>
        <form id="planDecision"><label for="planReason">处理原因（退回或拒绝时必填）</label><textarea id="planReason" maxlength="1000"></textarea>
        <div class="row"><button type="submit" name="decision" value="approve" class="primary">批准并签发</button><button type="submit" name="decision" value="return">退回</button><button type="submit" name="decision" value="reject">拒绝</button></div><p class="err" role="alert" hidden></p></form>`) : panel('审阅决策', (latestError ? '<p>无法确认当前版本，决策已停用。请重试。</p>' : historical ? '<p>历史修订仅供查看，请切到当前版本后处理。</p>' : '<p>当前账户或版本不可提交决策。</p>') + (plan.review ? '<h3>处理记录</h3><pre>' + json(plan.review) + '</pre>' : '<p>此版本尚无处理记录。</p>'))) +
      panel('沙箱、回放与审计', plan.taskId ? '<div id="planTaskSummary" aria-live="polite">正在加载关联任务摘要…</div><p><a href="#/admin/tasks/' + encodeURIComponent(plan.taskId) + '">查看关联任务、沙箱和任务审计</a></p>' : '<p>此版本没有关联任务，无法提供沙箱、回放或任务审计摘要。</p>') + '</article></div>';
    loadReviewContext(v, plan);
    bindExecutionPlan(v, plan, {api, toast: toast || (() => {}), current, reload: () => showPlan(v, id, params)});
    v.querySelector('#comparePlan').onclick = async () => {
      const out = v.querySelector('#planDiff');
      out.textContent = '正在加载当前版本…';
      try {
        const latest = await api('/api/v3/plans/' + encodeURIComponent(id));
        if (!current(v) || !out.isConnected) return;
        const oldSteps = draft.steps || [], newSteps = latest.draft?.steps || [], changes = [];
        for (let i = 0; i < Math.max(oldSteps.length, newSteps.length); i++) {
          if (oldSteps[i] !== newSteps[i]) changes.push('<li>步骤 ' + (i + 1) + '：<del>' + esc(oldSteps[i] ?? '（无）') + '</del> → <ins>' + esc(newSteps[i] ?? '（无）') + '</ins></li>');
        }
        out.innerHTML = '<p>所选修订 ' + esc(plan.revision) + ' 与当前修订 ' + esc(latest.revision) + ' 的步骤比较（按位置）：</p>' + (changes.length ? '<ol>' + changes.join('') + '</ol>' : '<p>步骤没有差异。</p>');
      } catch (error) { if (current(v) && out.isConnected) out.textContent = '比较加载失败：' + error.message; }
    };
    const form = v.querySelector('#planDecision');
    if (!form) return;
    let attempt = null, sending = false;
    form.onsubmit = async event => {
      event.preventDefault();
      if (sending || !event.submitter) return;
      const decision = event.submitter.value, reason = form.querySelector('#planReason').value.trim();
      const feedback = form.querySelector('[role="alert"]');
      if (decision !== 'approve' && !reason) { feedback.textContent = '请填写处理原因。'; feedback.hidden = false; return; }
      if (!confirm(decision === 'approve' ? '确认批准并尝试签发执行授权？' : '确认提交此决策？')) return;
      const signature = JSON.stringify([decision, reason]);
      if (!attempt || attempt.signature !== signature) attempt = {signature, key: crypto.randomUUID()};
      sending = true; form.querySelectorAll('button').forEach(b => { b.disabled = true; }); feedback.hidden = true;
      try {
        const result = await api('/api/v3/plans/' + encodeURIComponent(id) + '/decisions', {body: {expectedRevision: plan.revision, digest: plan.digest, decision, reason, idempotencyKey: attempt.key}});
        if (!current(v)) return;
        const next = planLink(id, result.revision);
        if (location.hash === next) await showPlan(v, id, {revision: String(result.revision)});
        else location.hash = next;
      } catch (error) {
        if (current(v)) { feedback.textContent = error.message + (error.status === 409 ? '；请重新读取当前版本。' : ''); feedback.hidden = false; }
      } finally { sending = false; if (current(v)) form.querySelectorAll('button').forEach(b => { b.disabled = false; }); }
    };
  }

  async function loadReviewContext(v, plan) {
    const queue = v.querySelector('#planQueue');
    const requests = [api('/api/v3/plans?limit=100'), api('/api/approvals?status=pending'), api('/api/notifications?limit=200')];
    if (plan.taskId) requests.push(api('/api/tasks/' + encodeURIComponent(plan.taskId)));
    const [plans, approvals, notes, task] = await Promise.allSettled(requests);
    if (!current(v) || v.querySelector('#planQueue') !== queue) return;
    const fail = result => '<p role="alert">加载失败：' + esc(result.reason.message) + '</p>';
    const pending = plans.status === 'fulfilled' ? plans.value.plans || [] : [];
    const approvalList = approvals.status === 'fulfilled' ? approvals.value.approvals || [] : [];
    const notifications = notes.status === 'fulfilled' ? (notes.value.notifications || []).filter(n => noteLink(n.link)) : [];
    queue.innerHTML = panel('待审方案', plans.status !== 'fulfilled' ? fail(plans) : (pending.length ? '<ul class="activity-list">' + pending.map(p => '<li><div class="what"><a href="' + esc(planLink(p.planId, p.revision)) + '">' + esc(p.draft?.input || p.draft?.target || '未命名方案') + '</a><span class="hint">修订 ' + esc(p.revision) + ' · 方案 <code title="' + esc(p.planId) + '">' + esc(String(p.planId).slice(0, 8)) + '</code></span></div></li>').join('') + '</ul>' : '<p>没有可见的待审方案。</p>') + (plans.value.truncated ? '<p>仅显示最近 100 条。</p>' : '')) +
      panel('其他待处理审批', approvals.status !== 'fulfilled' ? fail(approvals) : (approvalList.length ? '<ul>' + approvalList.map(a => '<li><a href="#/admin/approvals?id=' + encodeURIComponent(a.id) + '">' + esc(a.title) + '</a></li>').join('') + '</ul>' : '<p>没有返回待处理审批。</p>')) +
      panel('方案通知', notes.status !== 'fulfilled' ? fail(notes) : (notifications.length ? '<ul class="activity-list">' + notifications.map(n => '<li><div class="what"><a href="' + esc(noteLink(n.link)) + '">' + esc(n.title) + '</a><span class="hint">' + esc(String(n.body || '').replace(/[0-9a-f]{8}-[0-9a-f-]{27,}/gi, (m) => m.slice(0, 8))) + ' · ' + esc(fmt.time(n.createdAt)) + '</span></div></li>').join('') + '</ul>' : '<p>最近 200 条通知中没有方案链接。</p>'));
    if (task) {
      const summary = v.querySelector('#planTaskSummary');
      if (!summary) return;
      if (task.status !== 'fulfilled') { summary.textContent = '关联任务摘要不可用：' + task.reason.message; return; }
      const d = task.value;
      const count = (label, value) => '<li>' + label + '：' + (Array.isArray(value) ? value.length + ' 条' : '数据不可用') + '</li>';
      const RESULT = {pending: '待回报', succeeded: '成功', failed: '失败', unknown: '结果未知'};
      const last = new Map();
      for (const use of d.grantSteps || []) last.set(use.tool, use);
      const steps = [...last.values()].map((use, i) => '<li>步骤 ' + (i + 1) + '（<code>' + esc(use.tool) + '</code>）：第 ' + esc(use.attempt) + ' 次 / 最多 ' + esc(use.max_attempts) + ' 次，结果' + esc(RESULT[use.result] || use.result) + '</li>').join('');
      summary.innerHTML = '<p>任务状态：' + esc(d.task?.status ?? '不可用') + '</p><ul>' + count('沙箱', d.sandboxes) + count('可回放会话', d.sessions) + count('审计记录', d.audit) + '</ul>' +
        (steps ? '<h3>授权步骤执行</h3><ul class="grant-summary">' + steps + '</ul>' : '');
    }
  }

  route('/plans/:id', '方案审阅', showPlan);
  route('/console', '方案审阅', async (v, _, params) => {
    const id = params.planId || params.id;
    if (id) return showPlan(v, id, params);
    const [notes, approvals, plans] = await Promise.allSettled([api('/api/notifications?limit=200'), api('/api/approvals?status=pending'), api('/api/v3/plans?limit=100')]);
    if (!current(v)) return;
    const items = notes.status === 'fulfilled' ? (notes.value.notifications || []).filter(n => noteLink(n.link)) : [];
    const list = items.length ? `<ul class="activity-list">` + items.map(n => `<li><div class="what"><a href="` + esc(noteLink(n.link)) + `">` + esc(n.title) + `</a><span class="hint">` + esc(String(n.body || '').replace(/[0-9a-f]{8}-[0-9a-f-]{27,}/gi, (m) => m.slice(0, 8))) + `</span></div><time>` + esc(fmt.time(n.createdAt)) + `</time></li>`).join('') + `</ul>` : '<p>最近通知中没有方案链接。</p>';
    const queue = approvals.status === 'fulfilled' ? (approvals.value.approvals || []) : [];
    const pending = plans.status === 'fulfilled' ? (plans.value.plans || []) : [];
    const pendingList = plans.status !== 'fulfilled' ? '<p role="alert">方案队列加载失败：' + esc(plans.reason.message) + '</p>' :
      (pending.length ? '<ul class="activity-list plan-queue">' + pending.map(p => '<li><div class="what"><a href="' + esc(planLink(p.planId, p.revision)) + '">' + esc(p.draft?.input || p.draft?.target || '未命名方案') + '</a><span class="hint">修订 ' + esc(p.revision) + (p.draft?.target ? ' · 目标 ' + esc(p.draft.target) : '') + (p.draft?.environment ? ' · ' + esc(p.draft.environment) : '') + ' · 方案 <code title="' + esc(p.planId) + '">' + esc(String(p.planId).slice(0, 8)) + '</code></span></div><time datetime="' + esc(p.expiresAt) + '">到期 ' + esc(fmt.time(p.expiresAt)) + '</time></li>').join('') + '</ul>' : '<p>没有可见的待审方案。</p>') + (plans.value.truncated ? '<p>仅显示最近 100 条可见待审方案。</p>' : '');
    const entry = `<section class="panel plan-entry" aria-labelledby="planEntryTitle"><div class="panel-head"><h2 id="planEntryTitle">方案入口</h2><span class="hint">按 ID 打开，或从通知进入</span></div>
      <form id="openPlan" class="plan-open"><div><label for="planId">方案 ID</label><input id="planId" required pattern="[A-Za-z0-9_-]+" placeholder="例如 3f2a9c1e-…" autocomplete="off"></div>
        <div><label for="planRevision">修订号</label><input id="planRevision" inputmode="numeric" pattern="[1-9][0-9]*" placeholder="留空为当前版本"></div>
        <div class="form-actions"><button class="primary">打开方案</button></div></form>
      <h3>通知中的方案链接</h3><p class="hint">最近 200 条通知中的方案链接，可能指向历史版本。</p>` +
      (notes.status === 'fulfilled' ? list.replace('<p>最近通知中没有方案链接。</p>', '<p class="muted">最近通知中没有方案链接。</p>') : '<p role="alert" class="err">通知加载失败：' + esc(notes.reason.message) + '</p>') + `</section>`;
    v.innerHTML = panel('待审方案', '<p>显示当前账户可访问、尚未到期的待审方案；实际操作仍需服务端授权。</p>' + pendingList) + entry +
      panel('其他待处理审批', approvals.status === 'fulfilled' ? (queue.length ? '<ul>' + queue.map(a => `<li><a href="#/admin/approvals?id=` + encodeURIComponent(a.id) + `">` + esc(a.title) + `</a></li>`).join('') + '</ul>' : '<p>没有返回待处理审批。</p>') : '<p role="alert">审批加载失败：' + esc(approvals.reason.message) + '</p>');
    v.querySelector('#openPlan').onsubmit = event => { event.preventDefault(); const id = v.querySelector('#planId').value.trim(), revision = v.querySelector('#planRevision').value.trim(); if (id) location.hash = planLink(id, revision || null); };
  });
}

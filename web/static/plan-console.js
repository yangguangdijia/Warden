// Plan intake and review use the authenticated session and the server's authorization rules.
export function registerPlanConsole({route, api, esc, fmt, current, user}) {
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
    const draft = plan.draft || {};
    const reviewer = user()?.id === draft.reviewerId && user()?.id !== plan.requestedBy;
    v.innerHTML = `<p><a href="#/console">返回指挥台</a> · <a href="` + esc(planLink(id)) + `">查看当前版本</a></p>` +
      panel('方案与版本', `<p>方案 ID：<code>` + esc(plan.planId) + `</code> · 修订 ` + esc(plan.revision) + ` · 状态：` + esc(plan.status) + `</p>
      <p>摘要：<code>` + esc(plan.digest) + `</code></p><p>到期：` + esc(fmt.time(plan.expiresAt)) + `</p>
      <p>需求：` + esc(draft.input || '—') + `</p><p>目标：` + esc(draft.target || '—') + ` · 环境：` + esc(draft.environment || '—') + `</p>
      <p>Bot：` + esc(draft.bot || draft.botId || '—') + ` · 版本：` + esc(draft.botVersion ?? '—') + `</p>
      <p>待澄清：` + esc((draft.questions || []).join('；') || '无') + `</p><h3>已审查步骤</h3><ol>` + (draft.steps || []).map(s => `<li>` + esc(s) + `</li>`).join('') + `</ol>
      <details><summary>目标范围与完整方案</summary><pre>` + json(draft) + `</pre></details>`) +
      panel('处理记录', plan.review ? `<pre>` + json(plan.review) + `</pre>` : '<p>此版本尚无处理记录。</p>') +
      panel('ExecutionGrant 授权边界', '<p>高风险操作须由受派评审人通过 Web 人工会话签发；硬红线不因批准而放开。授权范围以已审查步骤与目标及服务端校验为准。</p><p>凭据通过短租约访问，沙箱隔离以实际执行配置为准。IM 审批需实名绑定及一次性防重放，当前接入尚待后续切片。</p>' + (plan.grant ? `<pre>` + json(plan.grant) + `</pre>` : '<p>此版本没有可用的授权记录。</p>')) +
      panel('执行与审计', plan.taskId ? `<p><a href="#/admin/tasks/` + encodeURIComponent(plan.taskId) + `">查看关联任务、沙箱和任务审计</a></p>` : '<p>此版本没有关联任务。沙箱及任务审计仅在任务详情中提供。</p>') +
      (reviewer && plan.status === 'pending_review' && !plan.review ? panel('审阅决策', `<p>批准将尝试签发执行授权并创建任务；服务端仍会检查负责人、版本、策略和急停。</p>
        <form id="planDecision"><label for="planReason">处理原因（退回或拒绝时必填）</label><textarea id="planReason" maxlength="1000"></textarea>
        <div class="row"><button type="submit" name="decision" value="approve" class="primary">批准并签发</button><button type="submit" name="decision" value="return">退回</button><button type="submit" name="decision" value="reject">拒绝</button></div><p class="err" role="alert" hidden></p></form>`) : '');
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

  route('/plans/:id', '方案审阅', showPlan);
  route('/console', '整案指挥台', async (v, _, params) => {
    const id = params.planId || params.id;
    if (id) return showPlan(v, id, params);
    const [notes, approvals, plans] = await Promise.allSettled([api('/api/notifications?limit=200'), api('/api/approvals?status=pending'), api('/api/v3/plans?limit=100')]);
    if (!current(v)) return;
    const items = notes.status === 'fulfilled' ? (notes.value.notifications || []).filter(n => noteLink(n.link)) : [];
    const list = items.length ? `<ul>` + items.map(n => `<li><a href="` + esc(noteLink(n.link)) + `">` + esc(n.title) + `</a> · ` + esc(n.body || '') + ` · ` + esc(fmt.time(n.createdAt)) + `</li>`).join('') + `</ul>` : '<p>最近通知中没有方案链接。</p>';
    const queue = approvals.status === 'fulfilled' ? (approvals.value.approvals || []) : [];
    const pending = plans.status === 'fulfilled' ? (plans.value.plans || []) : [];
    const pendingList = plans.status !== 'fulfilled' ? '<p role="alert">方案队列加载失败：' + esc(plans.reason.message) + '</p>' :
      (pending.length ? '<ul>' + pending.map(p => '<li><a href="' + esc(planLink(p.planId, p.revision)) + '">' + esc(p.planId) + ' · 修订 ' + esc(p.revision) + '</a> · ' + esc(p.draft?.input || '') + ' · 到期 ' + esc(fmt.time(p.expiresAt)) + '</li>').join('') + '</ul>' : '<p>没有可见的待审方案。</p>') + (plans.value.truncated ? '<p>仅显示最近 100 条可见待审方案。</p>' : '');
    v.innerHTML = panel('待审方案', '<p>显示当前账户可访问、尚未到期的待审方案；实际操作仍需服务端授权。</p>' + pendingList) + panel('方案入口', '<p>以下显示最近 200 条通知中的方案链接；链接可能指向历史版本。</p>' +
      (notes.status === 'fulfilled' ? list : '<p role="alert">通知加载失败：' + esc(notes.reason.message) + '</p>') +
      '<form id="openPlan"><label for="planId">方案 ID</label><input id="planId" required pattern="[A-Za-z0-9_-]+"><label for="planRevision">修订号（留空查看当前版本）</label><input id="planRevision" inputmode="numeric" pattern="[1-9][0-9]*"><button>打开方案</button></form>') +
      panel('其他待处理审批', approvals.status === 'fulfilled' ? (queue.length ? '<ul>' + queue.map(a => `<li><a href="#/admin/approvals?id=` + encodeURIComponent(a.id) + `">` + esc(a.title) + `</a></li>`).join('') + '</ul>' : '<p>没有返回待处理审批。</p>') : '<p role="alert">审批加载失败：' + esc(approvals.reason.message) + '</p>');
    v.querySelector('#openPlan').onsubmit = event => { event.preventDefault(); const id = v.querySelector('#planId').value.trim(), revision = v.querySelector('#planRevision').value.trim(); if (id) location.hash = planLink(id, revision || null); };
  });
}

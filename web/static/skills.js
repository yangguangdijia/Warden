// Learned skills are scoped to a Bot: evidence, versions and operations stay together.
export function registerSkills({route, api, esc, tag, act, current, render, user}) {
  route('/skills', '技能版本与派工', async (v, _, query) => {
    const {bots} = await api('/api/bots');
    if (!current(v)) return;
    if (!bots.length) { v.innerHTML = '<p class="panel">没有可见的 Bot。先<a href="#/apply">申请 Bot</a>，完成重复的只读任务后再提出技能。</p>'; return; }
    const bot = bots.find(b => b.id === query.bot) || bots[0];
    const base = `/api/bots/${encodeURIComponent(bot.id)}/skills`;
    const {versions, candidates, botVersion} = await api(base);
    if (!current(v)) return;
    const me = user(), admin = me.roles.includes('admin'), review = admin || me.roles.includes('security');
    const own = admin || bot.owner === me.username;
    const taskLink = id => `<a href="#/admin/tasks/${esc(id)}">${esc(id.slice(0,8))}</a>`;
    const sequence = tools => tools.map(t => esc(t.replace('k8s.read.', ''))).join(' → ');
    const eligible = candidates.filter(c => c.tasks.length >= 3);
    const selector = bots.map(b => `<option value="${esc(b.id)}" ${b.id === bot.id ? 'selected' : ''}>${esc(b.display_name)} (${esc(b.name)})</option>`).join('');
    v.innerHTML = `<section class="panel"><label>选择 Bot<select id="skillBot">${selector}</select></label></section>
      <section class="panel"><h2>可复用的只读步骤</h2><p>比较当前 Bot v${esc(botVersion)} 最近 60 个成功任务，从相同的起始步骤中编译技能。至少需要 3 个独立任务。</p>
      ${candidates.map(c => `<p><b>${sequence(c.tools)}</b> · ${c.tasks.length} 个样本　${c.tasks.map(taskLink).join('、')}</p>`).join('') || '<p class="muted">尚未找到由验证器确认的命名空间只读步骤。</p>'}
      ${own && eligible.length ? `<form id="skillPropose"><label>轨迹<select name="group">${eligible.map((c,i) => `<option value="${i}">${sequence(c.tools)} (${c.tasks.length})</option>`).join('')}</select></label><label>技能标识（沿用名称即提出新版本）<input name="slug" required maxlength="40" pattern="[a-z][a-z0-9\\-]{1,39}" placeholder="namespace-health"></label><button class="primary">评测并提交审批</button></form>` : ''}</section>
      <h2>版本记录</h2>${versions.length ? versions.map((x,i) => {
        const live = x.botVersion === botVersion;
        const rollbackTargets = versions.filter(y => y.skillId === x.skillId && y.version < x.version && y.botVersion === botVersion && y.status === 'approved');
        return `<section class="panel" data-version="${i}"><h2><span>${esc(x.name)} v${x.version}</span>${tag(x.active ? 'active' : x.status)}</h2>
        <p>${sequence(x.workflow.tools)} · Bot v${x.botVersion}${live ? '' : '（Bot 版本已变更，不可派工）'}</p><p>提案：${esc(x.proposer)}${x.reviewer ? `；审核：${esc(x.reviewer)} — ${esc(x.reason)}` : ''}</p>
        <details><summary>评测证据（1 个编译样本，${x.evaluation.cases.length-1} 个独立复核样本）</summary><ol>${x.evaluation.cases.map(c => `<li>${c.sample === 'training' ? '编译' : '复核'}：${taskLink(c.taskId)}，${c.calls.length} 个网关调用</li>`).join('')}</ol><p class="hint">复核比较工具、顺序和绑定参数，不预测新任务的诊断结果。</p><code>${esc(x.digest)}</code></details>
        ${x.status === 'pending' && review && me.username !== x.proposer ? `<form data-action="review"><label>审核原因<input name="reason" required maxlength="500"></label><button class="primary" value="approve" ${live ? '' : 'disabled'}>批准并启用</button> <button value="reject">驳回</button></form>` : ''}
        ${x.active && live && bot.status === 'running' ? `<form data-action="dispatch"><div class="grid2"><label>集群<input name="cluster" required maxlength="63"></label><label>命名空间<input name="namespace" required maxlength="63"></label></div><button class="primary">按此版本派工</button></form>` : ''}
        ${admin && x.active ? `<form data-action="rollback"><label>回滚目标<select name="to"><option value="0">停用技能</option>${rollbackTargets.map(y => `<option value="${y.version}">v${y.version}</option>`).join('')}</select></label><label>原因<input name="reason" required maxlength="500"></label><button>确认回滚或停用</button></form>` : ''}</section>`;
      }).join('') : '<p class="panel muted">暂无提案。满足样本数量后，负责人或管理员可在上方提交首个版本。</p>'}`;
    v.querySelector('#skillBot').onchange = e => {location.hash = '#/skills?bot=' + encodeURIComponent(e.target.value);};
    for (const form of v.querySelectorAll('form')) {
      let last = '', key = '';
      form.onsubmit = act(async e => {
        e.preventDefault(); if (form.dataset.sending) return;
        const f = new FormData(form), action = form.dataset.action;
        const x = versions[Number(form.closest('[data-version]')?.dataset.version)];
        let body, path = base;
        if (!action) body = {name:f.get('slug'), taskIds:eligible[Number(f.get('group'))].tasks};
        else {
          path += `/${x.skillId}/${action}`;
          if (action === 'review') body = {version:x.version, digest:x.digest, decision:e.submitter.value, reason:f.get('reason')};
          if (action === 'rollback') body = {from:x.version, to:Number(f.get('to')), reason:f.get('reason')};
          if (action === 'dispatch') {
            const params = {cluster:f.get('cluster'), namespace:f.get('namespace')};
            if (JSON.stringify(params) !== last) {key = Array.from(crypto.getRandomValues(new Uint32Array(4)), x => x.toString(16).padStart(8,'0')).join(''); last = JSON.stringify(params);}
            body = {version:x.version, requestKey:key, params};
          }
        }
        form.dataset.sending = '1';
        try {const receipt = await api(path,{body}); if (current(v)) {if (receipt.taskId) location.hash = '#/admin/tasks/' + receipt.taskId; else await render();}}
        finally {delete form.dataset.sending;}
      });
    }
  });
}

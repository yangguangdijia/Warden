// 我的待办：把需要当前用户处理的事汇成一张列表，点击在右侧详情面板展开并可直接处理。
export function registerInbox({route, api, esc, fmt, tag, toast, current, user, approvalBody, render}) {
  const KIND = {
    plan: ['方案审阅', 'info'], approval: ['审批', 'warn'], memory: ['记忆候选', ''], receipt: ['执行回执', 'bad'],
  };
  const PRIORITY_RANK = { urgent: 0, high: 1, normal: 2, low: 3 };
  const PRIORITY_TAG = { urgent: ['紧急', 'bad'], high: ['高', 'warn'] };
  const APPROVAL_KIND = { bot_application: 'Bot 申请', charter_change: 'Charter 变更', tool: '工具调用' };
  const RISK = { read: ['只读', ''], change: ['变更', 'warn'], high: ['高危', 'bad'] };
  const riskTag = (r) => r && RISK[r] ? `<span class="tag ${RISK[r][1]}">${RISK[r][0]}</span>` : '<span class="muted">—</span>';
  const planLink = (id, revision) => '#/plans/' + encodeURIComponent(id) + (revision == null ? '' : '?revision=' + encodeURIComponent(revision));
  const waited = (v) => { if (!v) return '—'; const s = Math.max(0, (Date.now() - new Date(v)) / 1000);
    return s < 3600 ? Math.max(1, Math.floor(s / 60)) + ' 分钟' : s < 86400 ? Math.floor(s / 3600) + ' 小时' : Math.floor(s / 86400) + ' 天'; };

  const left = (v) => { const s = Math.max(0, (new Date(v) - Date.now()) / 1000);
    return s < 3600 ? Math.max(1, Math.floor(s / 60)) + ' 分钟' : s < 86400 ? Math.floor(s / 3600) + ' 小时' : Math.floor(s / 86400) + ' 天'; };

  async function collect() {
    const me = user();
    const [plans, approvals, memory, failed, human, bots] = await Promise.allSettled([
      api('/api/v3/plans?limit=100'), api('/api/approvals?status=pending'), api('/api/memory/candidates?limit=100'),
      api('/api/tasks?limit=30&status=failed'), api('/api/tasks?limit=30&status=needs_human'), api('/api/bots')]);
    const value = (r, key) => r.status === 'fulfilled' ? r.value?.[key] || [] : [];
    const botList = value(bots, 'bots');
    const botName = new Map(botList.map(b => [b.id, b.display_name || b.name]));
    const byName = (n) => botList.find(b => b.name === n)?.display_name || n;
    const items = [];
    for (const p of value(plans, 'plans')) {
      const d = p.draft || {};
      if (d.reviewerId && d.reviewerId !== me.id) continue;
      if (p.requestedBy === me.id) continue;
      items.push({ key: 'plan:' + p.planId, type: 'plan', title: d.input || d.target || '未命名方案', sub: `修订 ${p.revision}${d.target ? ' · 目标 ' + d.target : ''}${d.environment ? ' · ' + d.environment : ''}`,
        bot: botName.get(d.botId) || byName(d.bot) || '—', since: null, expires: p.expiresAt, priority: d.priority, due: d.dueAt, risk: /prod|生产/i.test(d.environment || '') ? 'high' : 'change', data: p });
    }
    for (const a of value(approvals, 'approvals')) {
      const s = a.summary || {};
      items.push({ key: 'approval:' + a.id, type: 'approval', title: a.title, sub: APPROVAL_KIND[a.kind] || '审批', bot: byName(s.bot || s.form?.name || botName.get(a.bot_id) || '') || '—', since: a.created_at,
        risk: a.kind === 'tool' ? s.risk : a.kind === 'charter_change' ? 'change' : null, data: a });
    }
    for (const c of value(memory, 'candidates')) {
      if (c.status !== 'pending' || c.submitted_by === me.id) continue;
      items.push({ key: 'memory:' + c.id, type: 'memory', title: c.key || '记忆条目', sub: c.content, bot: botName.get(c.source_bot_id) || (c.scope_type === 'bot' ? botName.get(c.scope_id) : '') || '—',
        since: c.created_at, risk: null, data: c });
    }
    for (const t of [...value(failed, 'tasks'), ...value(human, 'tasks')]) {
      items.push({ key: 'receipt:' + t.id, type: 'receipt', title: t.title, sub: t.status === 'failed' ? '执行失败' : '结果不确定，需要人工确认', bot: byName(t.bot) || '—', since: t.updated_at || t.created_at,
        risk: null, status: t.status, priority: t.priority, due: t.due_at, data: t });
    }
    // 优先级（紧急→低）→ 截止时间（早→晚，无截止排后）→ 等待时长（久→新）。
    const due = (x) => x.due ? new Date(x.due).getTime() : Infinity;
    items.sort((x, y) => (PRIORITY_RANK[x.priority] ?? 2) - (PRIORITY_RANK[y.priority] ?? 2) || (due(x) - due(y) || 0) ||
      (new Date(x.since || 0)) - (new Date(y.since || 0)));
    const errors = [plans, approvals, memory, failed].filter(r => r.status === 'rejected' && r.reason?.status !== 403).length;
    return { items, errors };
  }

  const count = async () => (await collect()).items.length;

  route('/inbox', '我的待办', async (v, _, params) => {
    let filter = params.type || '';
    let selected = params.item || '';
    let state = await collect();
    if (!current(v)) return;
    const draw = () => {
      const list = state.items.filter(x => !filter || x.type === filter);
      const counts = Object.fromEntries(Object.keys(KIND).map(k => [k, state.items.filter(x => x.type === k).length]));
      const chosen = state.items.find(x => x.key === selected);
      v.innerHTML = `${state.errors ? '<div class="notice warn" role="status">部分来源暂时无法加载，列表可能不完整。</div>' : ''}
        <div class="inbox ${chosen ? '' : 'closed'}">
        <section class="inbox-list" aria-label="待办列表">
          <div class="inbox-filter" role="group" aria-label="按类型筛选">
            <button type="button" class="chip" data-filter="" aria-pressed="${!filter}">全部 ${state.items.length}</button>
            ${Object.entries(KIND).map(([k, [label]]) => `<button type="button" class="chip" data-filter="${k}" aria-pressed="${filter === k}">${label} ${counts[k]}</button>`).join('')}
            <span class="grow"></span><button type="button" id="refreshInbox">刷新</button>
          </div>
          ${list.length ? `<div class="inbox-head" aria-hidden="true"><span>类型</span><span>事项</span><span>来源 Bot</span><span>等待 / 时限</span><span>风险</span></div>
          <ul class="inbox-items" role="listbox" aria-label="待办事项">${list.map(x => `<li class="inbox-item" role="option" tabindex="0" data-key="${esc(x.key)}" aria-selected="${x.key === selected}">
            <span class="c-kind"><span class="tag ${KIND[x.type][1]}">${KIND[x.type][0]}</span></span>
            <span class="c-main"><span class="title" title="${esc(x.title)}">${PRIORITY_TAG[x.priority] ? `<span class="tag ${PRIORITY_TAG[x.priority][1]}">${PRIORITY_TAG[x.priority][0]}</span> ` : ''}${esc(x.title)}</span><span class="sub">${esc(x.sub || '')}${x.due ? ' · 截止 ' + esc(fmt.time(x.due)) : ''}</span></span>
            <span class="cell c-bot" title="${esc(x.bot)}">${esc(x.bot)}</span>
            <span class="cell c-wait${x.since ? '' : ' soon'}" title="${x.expires ? '到期 ' + esc(fmt.time(x.expires)) : ''}">${x.since ? esc(waited(x.since)) : x.expires ? '剩 ' + esc(left(x.expires)) : '—'}</span>
            <span class="c-risk">${x.type === 'receipt' ? tag(x.status) : riskTag(x.risk)}</span></li>`).join('')}</ul>`
          : `<div class="inbox-empty">${filter ? '这一类暂无待办。' : '暂无需要你处理的事项。'}</div>`}
        </section>
        ${chosen ? `<aside class="detail" id="detail" aria-label="待办详情" tabindex="-1">
          <div class="detail-head"><span class="tag ${KIND[chosen.type][1]}">${KIND[chosen.type][0]}</span><h2>${esc(chosen.title)}</h2>
            <button type="button" id="closeDetail" aria-label="关闭详情">关闭</button></div>
          <div class="detail-body" id="detailBody"><p class="muted">正在加载…</p></div><div id="detailFoot"></div></aside>` : ''}
        </div>`;
      v.querySelectorAll('[data-filter]').forEach(b => b.onclick = () => { filter = b.dataset.filter; draw(); });
      v.querySelector('#refreshInbox').onclick = async () => { state = await collect(); if (current(v)) draw(); };
      const options = Array.from(v.querySelectorAll('.inbox-item'));
      options.forEach((li, i) => {
        li.onclick = () => select(li.dataset.key);
        li.onkeydown = (event) => {
          if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); select(li.dataset.key); }
          else if (event.key === 'ArrowDown') { event.preventDefault(); options[i + 1]?.focus(); }
          else if (event.key === 'ArrowUp') { event.preventDefault(); options[i - 1]?.focus(); }
        };
      });
      if (chosen) {
        v.querySelector('#closeDetail').onclick = () => { const k = selected; select(''); v.querySelector(`[data-key="${CSS.escape(k)}"]`)?.focus(); };
        v.querySelector('#detail').onkeydown = (event) => { if (event.key === 'Escape') v.querySelector('#closeDetail').click(); };
        showDetail(v, chosen);
      }
    };
    const select = (key) => {
      selected = key;
      history.replaceState(null, '', '#/inbox' + (key ? '?item=' + encodeURIComponent(key) : ''));
      draw();
      if (key && matchMedia('(max-width: 1180px)').matches) v.querySelector('#detail')?.scrollIntoView({ block: 'start' });
    };
    const done = async (message) => {
      toast(message);
      state = await collect();
      if (!current(v)) return;
      selected = '';
      history.replaceState(null, '', '#/inbox');
      draw();
      render();
    };

    async function showDetail(v, item) {
      const body = v.querySelector('#detailBody'), foot = v.querySelector('#detailFoot');
      const facts = (rows) => `<dl class="facts">${rows.filter(Boolean).map(([k, val]) => `<div><dt>${k}</dt><dd>${val}</dd></div>`).join('')}</dl>`;
      const form = (buttons, required) => `<form class="detail-foot" id="decide"><label for="decideReason">处理意见${required ? '（退回或拒绝时必填）' : '（可选）'}</label>
        <textarea id="decideReason" maxlength="1000"></textarea><div class="row">${buttons}</div><p class="err" role="alert" hidden></p></form>`;
      const bind = (handler) => {
        const f = foot.querySelector('#decide');
        f.onsubmit = async (event) => {
          event.preventDefault();
          const decision = event.submitter?.value, reason = f.querySelector('textarea').value.trim(), err = f.querySelector('.err');
          const buttons = f.querySelectorAll('button');
          buttons.forEach(b => { b.disabled = true; }); err.hidden = true;
          try { await handler(decision, reason); }
          catch (error) { if (f.isConnected) { err.textContent = error.message; err.hidden = false; buttons.forEach(b => { b.disabled = false; }); } }
        };
      };
      try {
        if (item.type === 'plan') {
          const p = await api('/api/v3/plans/' + encodeURIComponent(item.data.planId));
          if (!body.isConnected) return;
          const d = p.draft || {};
          body.innerHTML = facts([['来源 Bot', esc(d.bot || item.bot)], ['修订', esc(p.revision)], ['目标', esc(d.target || '—')], ['环境', esc(d.environment || '—')],
            ['到期', esc(fmt.time(p.expiresAt))], ['摘要', `<code title="${esc(p.digest)}">${esc(String(p.digest || '').slice(0, 16))}</code>`]]) +
            `<h3>需求</h3><p>${esc(d.input || '—')}</p><h3>执行步骤</h3>${(d.steps || []).length ? '<ol>' + d.steps.map(s => `<li>${esc(s)}</li>`).join('') + '</ol>' : '<p class="muted">无</p>'}
            ${(d.questions || []).length ? '<h3>待澄清</h3><ul>' + d.questions.map(q => `<li>${esc(q)}</li>`).join('') + '</ul>' : ''}
            <p><a href="${esc(planLink(p.planId, p.revision))}">打开完整方案</a></p>`;
          if (p.status !== 'pending_review' || p.review) { foot.innerHTML = '<p class="detail-foot muted">此修订已处理。</p>'; return; }
          foot.innerHTML = form('<button class="primary" name="decision" value="approve">批准并签发</button><button name="decision" value="return">退回修改</button><button class="danger" name="decision" value="reject">拒绝</button>', true);
          const key = crypto.randomUUID();
          bind(async (decision, reason) => {
            if (decision !== 'approve' && !reason) throw new Error('请填写处理意见。');
            if (!confirm(decision === 'approve' ? '确认批准并签发执行授权？' : '确认提交此决定？')) throw new Error('已取消');
            await api('/api/v3/plans/' + encodeURIComponent(p.planId) + '/decisions', { body: { expectedRevision: p.revision, digest: p.digest, decision, reason, idempotencyKey: key + decision } });
            await done({ approve: '已批准并签发', return: '已退回修改', reject: '已拒绝' }[decision]);
          });
        } else if (item.type === 'approval') {
          const a = item.data;
          body.innerHTML = facts([['类型', esc(APPROVAL_KIND[a.kind] || a.kind)], ['提交时间', esc(fmt.time(a.created_at))],
            ['需要', esc((a.required || []).map(r => ({ owner: '负责人', admin: '管理员', security: '安全' }[r] || r)).join(' + ') || '无')],
            ['已处理', esc((a.decisions || []).map(x => x.user + (x.decision === 'approve' ? ' 同意' : ' 驳回')).join('，') || '无')]]) +
            `<div style="margin-top:12px">${approvalBody(a)}</div>${a.task_id ? `<p><a href="#/admin/tasks/${encodeURIComponent(a.task_id)}">查看关联任务</a></p>` : ''}`;
          foot.innerHTML = form('<button class="primary" name="decision" value="approve">同意</button><button class="danger" name="decision" value="reject">驳回</button>', false);
          bind(async (decision, comment) => {
            const r = await api(`/api/approvals/${encodeURIComponent(a.id)}/decide`, { body: { decision, comment } });
            await done(r.status === 'pending' ? '已记录，等待其他审批人' : decision === 'approve' ? '已同意' : '已驳回');
          });
        } else if (item.type === 'memory') {
          const c = item.data;
          body.innerHTML = facts([['来源 Bot', esc(item.bot)], ['范围', esc(({ bot: 'Bot', team: '团队', user: '个人', global: '全局' }[c.scope_type] || c.scope_type))],
            ['提交时间', esc(fmt.time(c.created_at))], ['到期', esc(c.expires_at ? fmt.time(c.expires_at) : '不过期')]]) +
            `<h3>键</h3><p><code>${esc(c.key)}</code></p><h3>内容</h3><pre>${esc(c.content)}</pre>${c.source_task_id ? `<p><a href="#/admin/tasks/${encodeURIComponent(c.source_task_id)}">查看来源任务</a></p>` : ''}`;
          foot.innerHTML = form('<button class="primary" name="decision" value="approve">收录</button><button class="danger" name="decision" value="reject">拒绝</button>', false);
          bind(async (decision, note) => {
            await api(`/api/memory/candidates/${encodeURIComponent(c.id)}/${decision}`, { body: decision === 'approve' ? {} : { note } });
            await done(decision === 'approve' ? '已收录到记忆' : '已拒绝');
          });
        } else {
          const d = await api('/api/tasks/' + encodeURIComponent(item.data.id));
          if (!body.isConnected) return;
          const t = d.task, res = t.result || {};
          body.innerHTML = facts([['状态', tag(t.status)], ['来源 Bot', esc(t.bot || '—')], ['发起人', esc(t.requester || '—')], ['创建', esc(fmt.time(t.created_at))]]) +
            (t.error ? `<h3>错误</h3><p class="err">${esc(t.error)}</p>` : '') + (res.conclusion ? `<h3>结论</h3><p>${esc(res.conclusion)}</p>` : '') +
            `<h3>任务输入</h3><p>${esc(t.input || '—')}</p>`;
          foot.innerHTML = `<div class="detail-foot row"><a class="btn" href="#/admin/tasks/${encodeURIComponent(t.id)}">查看任务详情</a></div>`;
        }
      } catch (error) {
        if (body.isConnected) body.innerHTML = `<p class="err" role="alert">${esc(error.message)}</p>`;
      }
    }

    draw();
    if (selected && !state.items.some(x => x.key === selected)) toast('该事项已处理或你无权查看');
  }, { description: '需要你处理的方案、审批、记忆候选和执行回执。' });

  return { count };
}

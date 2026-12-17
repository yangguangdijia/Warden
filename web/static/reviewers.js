// 评审与通知：审批组、Bot 评审策略、个人代理与通知偏好、管理员通知渠道；方案详情里的评审进度。
const SOURCE = { owner: 'Bot 负责人', lead: '团队负责人', group: '审批组', admin: '管理员', security: '安全复核', escalated: '超时升级', reassigned: '改派' };
const KIND = { webhook: '通用 Webhook', wecom: '企业微信群机器人', email: '邮件（SMTP）' };
const CONFIG_FIELDS = {
  webhook: [['url', '接收地址', 'https://']],
  wecom: [['endpoint', '接口地址（留空用官方地址）', 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send']],
  email: [['host', '邮件服务器', 'smtp.example.com'], ['port', '端口', '465'], ['from', '发件人', 'warden@example.com'], ['username', '登录账号', ''], ['tls', '加密方式（tls / starttls / none）', 'tls']],
};
const SECRET_LABEL = { webhook: '签名密钥', wecom: '机器人 key', email: '登录密码' };

/** 方案详情中的「评审进度」面板：评审人、已批准人数、代理与升级情况。 */
export function reviewStatePanel(plan, { esc, fmt }) {
  const st = plan.reviewState;
  if (!st) return '';
  const approvals = st.approvals || [];
  const reviewers = (st.reviewers || []).map((r) => `<li>${esc(r.username || '负责人')} <span class="tag">${esc(SOURCE[r.source] || r.source)}</span>${approvals.some((a) => a.reviewerId === r.id || a.onBehalfOf === r.id) ? ' <span class="tag ok">已批准</span>' : ''}</li>`).join('');
  const votes = approvals.map((a) => `<li>${esc(a.username)}${a.onBehalfName ? `（代 ${esc(a.onBehalfName)} 审批）` : ''}${a.asSecurity ? ' <span class="tag warn">安全复核</span>' : ''}</li>`).join('');
  const notes = [
    st.highRisk ? '<span class="tag bad">高风险</span>' : '',
    st.securityRequired ? '需要安全角色复核' : '',
    st.fallback === 'admin' ? '团队内没有可用评审人，已转给管理员' : '',
    st.note ? esc(st.note) : '',
    st.remindedAt ? '已提醒于 ' + esc(fmt.time(st.remindedAt)) : '',
    st.escalatedAt ? '已升级于 ' + esc(fmt.time(st.escalatedAt)) : '',
  ].filter(Boolean);
  return `<section class="panel review-state" aria-labelledby="reviewStateTitle"><div class="panel-head"><h2 id="reviewStateTitle">评审进度</h2>
      <span class="tag ${approvals.length >= st.requiredApprovals ? 'ok' : 'warn'}">已批准 ${esc(approvals.length)} / 需要 ${esc(st.requiredApprovals)}</span></div>
    ${notes.length ? `<p class="hint">${notes.join(' · ')}</p>` : ''}
    <div class="grid2"><div><h3>评审人（${esc(SOURCE[st.reviewerSource] || st.reviewerSource)}）</h3><ul>${reviewers || '<li class="hint">暂无可用评审人</li>'}</ul></div>
    <div><h3>已批准</h3><ul>${votes || '<li class="hint">尚无</li>'}</ul></div></div>
    ${st.canDecide ? `<p class="hint">${st.onBehalfOf ? `你可以代 ${esc(st.onBehalfOf)} 审批。` : '你可以处理此方案。'}${st.requiredApprovals > 1 ? '本方案需要两位不同的评审人批准（四眼原则），发起人不能批准自己的需求。' : ''}</p>` : ''}
  </section>`;
}

export function registerReviewers({ route, api, esc, fmt, toast, current, user }) {
  const isAdmin = () => (user()?.roles || []).includes('admin');
  const panel = (id, title, hint, body) => `<section class="panel" aria-labelledby="${id}"><div class="panel-head"><h2 id="${id}">${title}</h2>${hint ? `<span class="hint">${hint}</span>` : ''}</div>${body}</section>`;
  const fail = (e) => `<p role="alert" class="bad-text">加载失败：${esc(e.message)}</p>`;
  const localInput = (d) => { const t = new Date(d); t.setMinutes(t.getMinutes() - t.getTimezoneOffset()); return t.toISOString().slice(0, 16); };
  const guard = (form, fn) => async (event) => {
    event.preventDefault();
    const buttons = form.querySelectorAll('button'), alert = form.querySelector('[role="alert"]');
    buttons.forEach((b) => { b.disabled = true; });
    if (alert) alert.hidden = true;
    try { await fn(event); } catch (e) { if (alert) { alert.textContent = e.message; alert.hidden = false; } else toast(e.message); } finally { buttons.forEach((b) => { b.disabled = false; }); }
  };

  async function delegationsSection(el, v) {
    let d;
    try { d = await api('/api/me/delegations'); } catch (e) { el.innerHTML = panel('rvDeleg', '我的审批代理', '', fail(e)); return; }
    if (!current(v)) return;
    const now = new Date(), week = new Date(now.getTime() + 7 * 86400000);
    const mine = d.delegations.filter((x) => !x.incoming), incoming = d.delegations.filter((x) => x.incoming);
    const row = (x) => `<li><b>${esc(x.delegateName)}</b> <span class="hint">${esc(fmt.time(x.startsAt))} – ${esc(fmt.time(x.endsAt))}${x.reason ? ' · ' + esc(x.reason) : ''}</span> ${x.active ? '<span class="tag ok">生效中</span>' : '<span class="tag">未生效</span>'}${x.incoming ? '' : ` <button type="button" class="link" data-revoke="${esc(x.id)}">撤销</button>`}</li>`;
    el.innerHTML = panel('rvDeleg', '我的审批代理', '休假或出差时，指定同团队有审批资格的同事代你审批；代理期间由你和代理人共同收到提醒', `
      ${mine.length ? `<ul class="rv-list">${mine.map(row).join('')}</ul>` : '<p class="hint">没有设置代理。</p>'}
      ${incoming.length ? `<h3>我在代理的同事</h3><ul class="rv-list">${incoming.map(row).join('')}</ul>` : ''}
      ${d.candidates.length ? `<form id="rvDelegForm" class="rv-form"><label>代理人<select name="delegate" required>${d.candidates.map((c) => `<option value="${esc(c.id)}">${esc(c.username)}</option>`).join('')}</select></label>
        <label>开始<input type="datetime-local" name="starts" required value="${localInput(now)}"></label><label>结束<input type="datetime-local" name="ends" required value="${localInput(week)}"></label>
        <label class="rv-wide">原因（可选）<input name="reason" maxlength="200" placeholder="例如：年假"></label>
        <div class="row"><button type="submit" class="primary">添加代理</button></div><p class="err" role="alert" hidden></p></form>`
        : '<p class="hint">团队内暂无有审批资格的同事可作为代理人。</p>'}`);
    const form = el.querySelector('#rvDelegForm');
    if (form) form.onsubmit = guard(form, async () => {
      const f = new FormData(form);
      await api('/api/me/delegations', { body: { delegateId: f.get('delegate'), startsAt: new Date(f.get('starts')).toISOString(), endsAt: new Date(f.get('ends')).toISOString(), reason: f.get('reason') } });
      toast('已添加代理'); if (current(v)) await delegationsSection(el, v);
    });
    el.querySelectorAll('[data-revoke]').forEach((b) => { b.onclick = async () => {
      if (!confirm('确认撤销此代理？')) return;
      try { await api('/api/me/delegations/' + encodeURIComponent(b.dataset.revoke), { method: 'DELETE' }); toast('已撤销'); if (current(v)) await delegationsSection(el, v); } catch (e) { toast(e.message); }
    }; });
  }

  async function preferencesSection(el, v) {
    let d;
    try { d = await api('/api/me/notify-preferences'); } catch (e) { el.innerHTML = panel('rvPrefs', '我的通知偏好', '', fail(e)); return; }
    if (!current(v)) return;
    const p = d.preferences;
    el.innerHTML = panel('rvPrefs', '我的通知偏好', '站内通知始终保留；这里选择额外推送到哪些渠道', `<form id="rvPrefForm" class="rv-form">
      <fieldset class="rv-wide"><legend>推送渠道</legend>${d.channels.length ? d.channels.map((c) => `<label class="check"><input type="checkbox" name="channel" value="${esc(c.id)}"${p.channels.includes(c.id) ? ' checked' : ''}> ${esc(c.name)} <span class="hint">${esc(KIND[c.kind] || c.kind)}</span></label>`).join('') : '<p class="hint">管理员尚未启用外部通知渠道。</p>'}</fieldset>
      <fieldset class="rv-wide"><legend>通知哪些事</legend>${d.types.map((t) => `<label class="check"><input type="checkbox" name="type" value="${esc(t.ID)}"${p.types.includes(t.ID) ? ' checked' : ''}> ${esc(t.Label)}</label>`).join('')}</fieldset>
      <label class="rv-wide">接收邮箱（使用邮件渠道时）<input type="email" name="email" value="${esc(p.email || '')}" maxlength="254"></label>
      <div class="row"><button type="submit" class="primary">保存</button></div><p class="err" role="alert" hidden></p></form>`);
    const form = el.querySelector('#rvPrefForm');
    form.onsubmit = guard(form, async () => {
      const f = new FormData(form);
      await api('/api/me/notify-preferences', { method: 'PUT', body: { channels: f.getAll('channel'), types: f.getAll('type'), email: f.get('email') } });
      toast('通知偏好已保存');
    });
  }

  async function groupsSection(el, v) {
    let d;
    try { d = await api('/api/approval-groups'); } catch (e) { el.innerHTML = panel('rvGroups', '审批组', '', fail(e)); return; }
    if (!current(v)) return;
    let members = [];
    if (d.canManage) { try { members = (await api('/api/approval-groups/candidates')).members; } catch { members = []; } }
    if (!current(v)) return;
    const editor = (g) => `<form class="rv-form" data-group="${esc(g?.id || '')}"><label>名称<input name="name" required maxlength="64" value="${esc(g?.name || '')}"></label>
      <fieldset class="rv-wide"><legend>成员</legend>${members.map((m) => `<label class="check"><input type="checkbox" name="member" value="${esc(m.id)}"${(g?.members || []).some((x) => x.id === m.id) ? ' checked' : ''}> ${esc(m.username)}${m.source === 'lead' ? ' <span class="tag">负责人</span>' : ''}</label>`).join('') || '<span class="hint">本团队暂无成员</span>'}</fieldset>
      <div class="row"><button type="submit" class="primary">${g ? '保存' : '新建审批组'}</button>${g ? `<button type="button" class="danger" data-delete="${esc(g.id)}"${g.usedBy ? ' disabled title="仍有 Bot 使用此审批组"' : ''}>删除</button>` : ''}</div><p class="err" role="alert" hidden></p></form>`;
    const list = d.groups.map((g) => `<li><div><b>${esc(g.name)}</b> <span class="hint">团队 ${esc(g.team)} · ${esc(g.members.length)} 人 · ${esc(g.usedBy)} 个 Bot 使用</span></div>
      <div class="hint">${g.members.map((m) => esc(m.username) + (m.source === 'disabled' ? '（已停用）' : '')).join('、') || '暂无成员'}</div>
      ${d.canManage ? `<details><summary>编辑</summary>${editor(g)}</details>` : ''}</li>`).join('');
    el.innerHTML = panel('rvGroups', '审批组', 'Bot 评审策略选择「审批组」时，方案会派给组内成员；成员必须属于同一团队', `
      ${list ? `<ul class="rv-list">${list}</ul>` : '<p class="hint">还没有审批组。</p>'}
      ${d.canManage ? `<details><summary>新建审批组</summary>${editor(null)}</details>` : '<p class="hint">审批组由管理员或团队负责人维护。</p>'}`);
    el.querySelectorAll('form[data-group]').forEach((form) => { form.onsubmit = guard(form, async () => {
      const f = new FormData(form), id = form.dataset.group;
      await api('/api/approval-groups' + (id ? '/' + encodeURIComponent(id) : ''), { method: id ? 'PUT' : 'POST', body: { name: f.get('name'), members: f.getAll('member') } });
      toast('审批组已保存'); if (current(v)) await groupsSection(el, v);
    }); });
    el.querySelectorAll('[data-delete]').forEach((b) => { b.onclick = async () => {
      if (!confirm('确认删除此审批组？')) return;
      try { await api('/api/approval-groups/' + encodeURIComponent(b.dataset.delete), { method: 'DELETE' }); toast('已删除'); if (current(v)) await groupsSection(el, v); } catch (e) { toast(e.message); }
    }; });
  }

  async function policySection(el, v, botId) {
    let bots, groups;
    try { [{ bots }, { groups }] = await Promise.all([api('/api/bots'), api('/api/approval-groups')]); } catch (e) { el.innerHTML = panel('rvPolicy', 'Bot 评审策略', '', fail(e)); return; }
    if (!current(v)) return;
    if (!bots.length) { el.innerHTML = panel('rvPolicy', 'Bot 评审策略', '', '<p class="hint">没有可查看的 Bot。</p>'); return; }
    const selected = bots.find((b) => b.id === botId) || bots[0];
    let d;
    try { d = await api('/api/bots/' + encodeURIComponent(selected.id) + '/review-policy'); } catch (e) { el.innerHTML = panel('rvPolicy', 'Bot 评审策略', '', fail(e)); return; }
    if (!current(v)) return;
    const p = d.policy, dis = d.canEdit ? '' : ' disabled';
    const teamGroups = groups.filter((g) => !selected.team || g.team === selected.team);
    el.innerHTML = panel('rvPolicy', 'Bot 评审策略', '决定谁来审批这个 Bot 的需求方案；改动只影响之后提交的方案', `
      <label>Bot<select id="rvBot">${bots.map((b) => `<option value="${esc(b.id)}"${b.id === selected.id ? ' selected' : ''}>${esc(b.name)}</option>`).join('')}</select></label>
      <form id="rvPolicyForm" class="rv-form">
      <label>评审人<select name="source"${dis}>${['owner', 'lead', 'group'].map((s) => `<option value="${s}"${p.reviewerSource === s ? ' selected' : ''}>${SOURCE[s]}</option>`).join('')}</select></label>
      <label>审批组<select name="group"${dis}><option value="">（不使用）</option>${teamGroups.map((g) => `<option value="${esc(g.id)}"${p.groupId === g.id ? ' selected' : ''}>${esc(g.name)}</option>`).join('')}</select></label>
      <label>需要批准人数<select name="required"${dis}><option value="1"${p.requiredApprovals === 1 ? ' selected' : ''}>1 人</option><option value="2"${p.requiredApprovals === 2 ? ' selected' : ''}>2 人（四眼原则）</option></select></label>
      <label class="check rv-wide"><input type="checkbox" name="security"${p.highRiskSecurity ? ' checked' : ''}${dis}> 高风险方案另需安全角色复核</label>
      <label>多久未处理提醒（小时）<input type="number" name="remind" min="1" max="168" value="${esc(p.remindAfterHours)}"${dis}></label>
      <label>多久未处理升级（小时）<input type="number" name="escalate" min="1" max="168" value="${esc(p.escalateAfterHours)}"${dis}></label>
      ${d.canEdit ? '<div class="row"><button type="submit" class="primary">保存策略</button></div>' : '<p class="hint rv-wide">只有 Bot 负责人、团队负责人或管理员能修改。</p>'}<p class="err" role="alert" hidden></p></form>
      <p class="hint">发起人永远不能批准自己的需求；团队内没有其他可用评审人时，方案会转给管理员。</p>`);
    el.querySelector('#rvBot').onchange = (e) => policySection(el, v, e.target.value);
    const form = el.querySelector('#rvPolicyForm');
    if (d.canEdit) form.onsubmit = guard(form, async () => {
      const f = new FormData(form), source = f.get('source');
      await api('/api/bots/' + encodeURIComponent(selected.id) + '/review-policy', { method: 'PUT', body: { reviewerSource: source, groupId: source === 'group' ? f.get('group') : '',
        requiredApprovals: Number(f.get('required')), highRiskSecurity: f.get('security') === 'on', remindAfterHours: Number(f.get('remind')), escalateAfterHours: Number(f.get('escalate')) } });
      toast('评审策略已保存');
    });
  }

  async function channelsSection(el, v) {
    let d;
    try { d = await api('/api/notify/channels'); } catch (e) { el.innerHTML = panel('rvChannels', '通知渠道（管理员）', '', fail(e)); return; }
    if (!current(v)) return;
    const editor = (c, kind) => {
      const k = c?.kind || kind;
      return `<form class="rv-form" data-channel="${esc(c?.id || '')}" data-kind="${esc(k)}"><label>名称<input name="name" required maxlength="64" value="${esc(c?.name || '')}"></label>
        ${CONFIG_FIELDS[k].map(([key, text, ph]) => `<label>${text}<input name="cfg_${key}" value="${esc(c?.config?.[key] || '')}" placeholder="${esc(ph)}"></label>`).join('')}
        <label>${SECRET_LABEL[k]}<input type="password" name="secret" autocomplete="new-password" placeholder="${c?.hasSecret ? '已保存，留空不修改' : ''}"></label>
        ${c?.hasSecret ? '<label class="check"><input type="checkbox" name="clear"> 清除已保存的密钥</label>' : ''}
        <label class="check"><input type="checkbox" name="enabled"${!c || c.enabled ? ' checked' : ''}> 启用</label>
        <div class="row"><button type="submit" class="primary">${c ? '保存' : '添加渠道'}</button>${c ? `<button type="button" class="danger" data-delete="${esc(c.id)}">删除</button>` : ''}</div><p class="err" role="alert" hidden></p></form>`;
    };
    const list = d.channels.map((c) => `<li><div><b>${esc(c.name)}</b> <span class="tag">${esc(KIND[c.kind] || c.kind)}</span> ${c.enabled ? '<span class="tag ok">已启用</span>' : '<span class="tag">已停用</span>'}${c.hasSecret ? ' <span class="hint">已配置密钥</span>' : ''}</div><details><summary>编辑</summary>${editor(c)}</details></li>`).join('');
    el.innerHTML = panel('rvChannels', '通知渠道（管理员）', '通知只包含方案编号、标题和链接，不含需求正文、执行结果或凭据', `
      ${d.failedLast7d ? `<p class="bad-text">最近 7 天有 ${esc(d.failedLast7d)} 条通知发送失败，请检查渠道配置。</p>` : ''}
      ${list ? `<ul class="rv-list">${list}</ul>` : '<p class="hint">还没有外部通知渠道，目前只有站内通知。</p>'}
      <details><summary>添加渠道</summary><label>类型<select id="rvKind">${Object.entries(KIND).map(([k, t]) => `<option value="${k}">${t}</option>`).join('')}</select></label><div id="rvNewChannel">${editor(null, 'webhook')}</div></details>
      <form id="rvHosts" class="rv-form"><label class="rv-wide">允许发送到的主机（每行一个；Webhook 与邮件服务器必须在列表中）<textarea name="hosts" rows="3">${esc((d.settings.allowedHosts || []).join('\n'))}</textarea></label>
        <div class="row"><button type="submit">保存主机白名单</button></div><p class="err" role="alert" hidden></p></form>`);
    const bindForms = () => el.querySelectorAll('form[data-channel]').forEach((form) => { form.onsubmit = guard(form, async () => {
      const f = new FormData(form), id = form.dataset.channel, kind = form.dataset.kind, config = {};
      for (const [key] of CONFIG_FIELDS[kind]) { const val = String(f.get('cfg_' + key) || '').trim(); if (val) config[key] = val; }
      await api('/api/notify/channels' + (id ? '/' + encodeURIComponent(id) : ''), { method: id ? 'PUT' : 'POST',
        body: { kind, name: f.get('name'), enabled: f.get('enabled') === 'on', config, secret: f.get('secret') || '', clearSecret: f.get('clear') === 'on' } });
      toast('通知渠道已保存'); if (current(v)) await channelsSection(el, v);
    }); });
    bindForms();
    el.querySelector('#rvKind').onchange = (e) => { el.querySelector('#rvNewChannel').innerHTML = editor(null, e.target.value); bindForms(); };
    el.querySelectorAll('[data-delete]').forEach((b) => { b.onclick = async () => {
      if (!confirm('确认删除此通知渠道？')) return;
      try { await api('/api/notify/channels/' + encodeURIComponent(b.dataset.delete), { method: 'DELETE' }); toast('已删除'); if (current(v)) await channelsSection(el, v); } catch (e) { toast(e.message); }
    }; });
    const hosts = el.querySelector('#rvHosts');
    hosts.onsubmit = guard(hosts, async () => {
      const list2 = String(new FormData(hosts).get('hosts') || '').split(/\s+/).map((s) => s.trim()).filter(Boolean);
      await api('/api/notify/settings', { method: 'PUT', body: { allowedHosts: list2 } });
      toast('主机白名单已保存');
    });
  }

  route('/reviewers', '评审与通知', async (v, _, params) => {
    v.innerHTML = `<div class="rv-page"><div id="rvDelegEl"></div><div id="rvPrefsEl"></div><div id="rvPolicyEl"></div><div id="rvGroupsEl"></div>${isAdmin() ? '<div id="rvChannelsEl"></div>' : ''}</div>`;
    await Promise.all([
      delegationsSection(v.querySelector('#rvDelegEl'), v),
      preferencesSection(v.querySelector('#rvPrefsEl'), v),
      policySection(v.querySelector('#rvPolicyEl'), v, params?.bot),
      groupsSection(v.querySelector('#rvGroupsEl'), v),
      isAdmin() ? channelsSection(v.querySelector('#rvChannelsEl'), v) : null,
    ]);
  });
}

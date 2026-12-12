// P1 routes share the workbench's API client, router and rendering helpers.
import { registerWatch } from './watch.js';
import { registerSchedules } from './schedules.js';

const validId = (id) => typeof id === 'string' && /^[A-Za-z0-9_-]+$/.test(id);
const detail = (esc, base, id, title) => validId(id) ? `<a href="#/${base}/${esc(id)}">${esc(title)}</a>` : esc(title);
const section = (title, html) => `<section class="panel console-panel"><h2>${title}</h2>${html}</section>`;

export function taskRelations(d, {esc, table, tag}) {
  const parts = [];
  for (const [title, base, item] of [['任务网络', 'missions', d.mission], ['委派方', 'admin/tasks', d.delegatedBy]]) {
    if (item) parts.push(section(title, `${detail(esc, base, item.id, item.title)} ${tag(item.status)}`));
  }
  if (d.children?.length) parts.push(section('协作任务', table([
    ['Bot', c => esc(c.bot)], ['标题', c => detail(esc, 'admin/tasks', c.id, c.title)], ['状态', c => tag(c.status)],
    ['信任上限', c => c.trust_cap == null ? '—' : 'L' + esc(c.trust_cap)]], d.children)));
  if (d.signal) parts.push(section('来源信号', `${tag(d.signal.status)} ${esc(d.signal.title)} · ${esc(d.signal.watch)}`));
  if (d.task.context?.length) parts.push(section('参考资料 <span class="tag warn">不可信</span>', d.task.context.map(r =>
    `<p>${[r.kind, r.source, r.bot].filter(Boolean).map(esc).join(' · ')}</p><pre>${esc(r.text)}</pre>`).join('')));
  return parts.join('');
}

export function registerConsole(shared) {
  registerSchedules(shared);
  const {route, api, esc, fmt, tag, table, toast, act, current, poll, user} = shared;
  const link = (base, id, title) => detail(esc, base, id, title);
  const task = t => link('admin/tasks', t.id, t.title);
  const missionTable = rows => table([['标题', m => link('missions', m.id, m.title)], ['状态', m => tag(m.status)],
    ['完成 / 总数', m => `${esc(m.completed)} / ${esc(m.tasks)}`], ['发起人', m => esc(m.requester)], ['来源', m => esc(m.source)],
    ['创建时间', m => fmt.time(m.created_at)]], rows);

  route('/missions', '任务网络', async v => {
    const [{missions}, {bots}] = await Promise.all([api('/api/missions'), api('/api/bots')]);
    if (!current(v)) return;
    const $ = s => v.querySelector(s);
    v.innerHTML = section('派发任务', `<label for="missionInput">任务说明</label><textarea id="missionInput" placeholder="描述要排查的问题或需要协作的任务"></textarea>
      <div class="query"><button id="matchBtn" disabled>自动匹配</button><div id="candidates" aria-live="polite">描述任务后匹配，或按执行顺序指定 Bot。</div></div>
      <fieldset><legend>指定 Bot</legend><div id="botChecks" class="checks">${bots.filter(b => b.status === 'running').map(b =>
        `<label><input type="checkbox" value="${esc(b.name)}"> ${esc(b.display_name || b.name)}（${esc(b.name)}）</label>`).join('') || '没有运行中的 Bot'}</div></fieldset>
      <div class="checks"><label><input type="checkbox" id="relay"> 接力执行（后一项等待前一项完成）</label></div>
      <div class="query"><button class="primary" id="dispatchBtn" disabled>派发</button><output id="order"></output></div>`) + section('我的任务网络', missionTable(missions));
    const selected = new Set();
    let revision = 0, matched = [], sending = false;
    const recipients = () => selected.size ? [...selected] : matched.map(c => c.name);
    const sync = () => {
      const names = recipients(), input = $('#missionInput').value.trim();
      $('#matchBtn').disabled = sending || !input;
      $('#dispatchBtn').disabled = sending || !input || !names.length || names.length > 8;
      $('#order').textContent = names.length > 8 ? '一次最多派发 8 项任务' : names.join($('#relay').checked ? ' → ' : '、');
    };
    $('#missionInput').oninput = () => { revision++; matched = []; $('#candidates').textContent = '请重新匹配或指定 Bot。'; sync(); };
    $('#relay').onchange = sync;
    $('#botChecks').onchange = ({target}) => { if (target.checked) selected.add(target.value); else selected.delete(target.value); sync(); };
    $('#matchBtn').onclick = act(async () => {
      const rev = ++revision, input = $('#missionInput').value.trim();
      matched = []; sync(); $('#candidates').textContent = '正在匹配…';
      try {
        const {candidates} = await api('/api/missions/match', {body: {input}});
        if (!current(v) || rev !== revision) return;
        matched = candidates || [];
        $('#candidates').innerHTML = matched.map(c => `<div><b>${esc(c.displayName || c.name)}</b> ${esc(c.name)} · ${esc(c.score)} 分　${(c.reasons || []).map(esc).join('；')}</div>`).join('') || '没有匹配的 Bot，请手动指定。';
        sync();
      } catch (e) { if (current(v) && rev === revision) $('#candidates').textContent = e.message; }
    });
    $('#dispatchBtn').onclick = act(async () => {
      const input = $('#missionInput').value.trim(), names = recipients(), relay = $('#relay').checked;
      if (sending || !input || !names.length || !confirm('确认派发给 ' + names.join(relay ? ' → ' : '、') + '？')) return;
      sending = true; sync();
      try {
        const {mission} = await api('/api/missions', {body: {input, relay, tasks: names.map(bot => ({bot}))}});
        if (current(v) && validId(mission.id)) location.hash = '#/missions/' + mission.id;
      } finally { sending = false; if (current(v)) sync(); }
    });
  });
  route('/admin/missions', '任务网络', async v => {
    const {missions} = await api('/api/missions'); v.innerHTML = section('可见任务网络', missionTable(missions));
  });
  route('/missions/:id', '任务网络详情', async (v, id) => {
    const path = '/api/missions/' + id;
    let revision = 0;
    const draw = async () => {
      const rev = ++revision, {mission: m, tasks} = await api(path);
      if (!current(v) || rev !== revision) return false;
      const live = m.status === 'running', me = user();
      const canStop = live && (m.requester === me.username || (me.roles || []).some(r => ['admin', 'security'].includes(r)));
      v.innerHTML = section(esc(m.title), `${tag(m.status)} ${esc(m.requester)} · ${esc(m.source)} · ${fmt.time(m.created_at)}<p>${esc(m.input)}</p>
        ${canStop ? '<button class="danger" id="stopMission">终止任务网络</button>' : ''}`) + section('任务', table([
        ['标题', task], ['Bot', t => esc(t.bot)], ['状态', t => tag(t.status)], ['依赖', t => (t.depends_on || []).map(id => link('admin/tasks', id, tasks.find(x => x.id === id)?.title || id)).join('、') || '—'],
        ['委派层级', t => esc(t.depth ?? 0)], ['信任上限', t => t.trust_cap == null ? '—' : 'L' + esc(t.trust_cap)], ['结论', t => esc(t.conclusion || t.error)]], tasks)) +
        (m.summary?.length ? section('摘要', table([['Bot', s => esc(s.bot)], ['状态', s => tag(s.status)], ['结论', s => esc(s.conclusion)]], m.summary)) : '');
      if (canStop) v.querySelector('#stopMission').onclick = act(async ({currentTarget: button}) => {
        if (!confirm('终止任务网络及其中未完成的任务？')) return;
        button.disabled = true;
        try { await api(path + '/stop', {body: {}}); if (current(v)) { toast('已终止'); await draw(); } }
        finally { button.disabled = false; }
      });
      return live;
    };
    if (await draw()) poll(v, draw, 3000);
  });

  const signals = rows => table([['信号', s => esc(s.title)], ['级别', s => esc(s.severity)], ['状态', s => tag(s.status)],
    ['原因', s => esc(s.reason)], ['次数', s => esc(s.occurrences)], ['任务', s => s.taskId ? link('admin/tasks', s.taskId, '查看') : '—'],
    ['接收时间', s => fmt.time(s.receivedAt)]], rows || []);
  route('/digest', '晨报', async v => {
    v.innerHTML = `<div class="query"><label for="hours">时间范围</label><select id="hours"><option value="24">最近 24 小时</option><option value="72">最近 3 天</option><option value="168">最近 7 天</option></select><button id="refresh">刷新</button></div><div id="digestBody"></div>`;
    let revision = 0;
    const draw = async () => {
      const rev = ++revision, d = await api('/api/digest?hours=' + v.querySelector('#hours').value);
      if (!current(v) || revision !== rev) return;
      v.querySelector('#digestBody').innerHTML = section('信号', (d.counts || []).map(c => `${tag(c.status)} × ${esc(c.n)}`).join('　') || '范围内没有信号') +
        section('需要关注', signals(d.attention)) + section('主动任务', table([['标题', task], ['Bot', t => esc(t.bot)], ['状态', t => tag(t.status)], ['时间', t => fmt.time(t.created_at)]], d.tasks || [])) +
        section('待我审批', table([['标题', a => esc(a.title)], ['需要', a => (a.required || []).map(esc).join(' + ')]], d.approvals || [])) +
        section('需要人工', table([['标题', task], ['Bot', t => esc(t.bot)], ['原因', t => esc(t.error)]], d.needsHuman || [])) + `<a href="#/notifications">未读通知：${esc(d.unread ?? 0)}</a>`;
    };
    v.querySelector('#hours').onchange = v.querySelector('#refresh').onclick = act(draw); await draw();
  });
  route('/notifications', '通知', async v => {
    const draw = async () => {
      const {notifications, unread} = await api('/api/notifications?limit=100');
      if (!current(v)) return;
      const badge = document.querySelector('#unreadBadge'); badge.hidden = !unread; badge.textContent = unread;
      v.innerHTML = section('收件箱', `<button id="readAll" ${unread ? '' : 'disabled'}>全部已读</button>` + (notifications.length ? notifications.map(n => {
        // Accept only console destinations emitted by the server; normalize its plural watch link.
        const dest = /^#\/(missions|admin\/(?:tasks|watch|watches))\/([\w-]+)$/.exec(n.link || '');
        const plan = /^\/api\/v3\/plans\/([\w-]+)\?revision=([1-9][0-9]*)(?![\s\S])/.exec(n.link || '');
        const open = dest ? link(dest[1].replace('watches', 'watch'), dest[2], '打开') :
          plan ? `<a href="#/plans/${plan[1]}?revision=${plan[2]}">打开</a>` : '';
        return `<article class="note"><b>${n.readAt ? '' : '● '}${esc(n.title)}</b> <time>${fmt.time(n.createdAt)}</time><p>${esc(n.body)}</p><div class="row">${open}
          ${!n.readAt ? `<button data-read="${esc(n.id)}">标为已读</button>` : ''}</div></article>`;
      }).join('') : '<p class="muted">暂无通知</p>'));
      v.querySelectorAll('#readAll,[data-read]').forEach(b => b.onclick = act(async () => {
        if (!confirm('确认' + b.textContent + '？')) return;
        b.disabled = true;
        try { await api('/api/notifications/read', {body: b.id ? {all: true} : {ids: [b.dataset.read]}}); if (current(v)) await draw(); }
        finally { b.disabled = false; }
      }));
    }; await draw();
  });
  registerWatch({...shared, link, signals, section});

  route('/admin/metrics', '效率度量', async v => {
    const {bots} = await api('/api/bots'); if (!current(v)) return;
    v.innerHTML = `<form class="panel query"><label>从<input id="mFrom" type="date"></label><label>到（不含）<input id="mTo" type="date"></label>
      <label>Bot<select id="mBot"><option value="">全部</option>${bots.map(b => `<option value="${esc(b.name)}">${esc(b.display_name || b.name)}</option>`).join('')}</select></label>
      <button id="mApply">查询</button><span class="hint">最长 90 天；节省工时按角色基准估算。</span></form><div id="report"></div>`;
    const $ = s => v.querySelector(s);
    const pct = x => x == null ? '—' : (100 * x).toFixed(1) + '%';
    const measure = (x, unit) => x == null ? '—' : Number(x).toFixed(1) + unit;
    let revision = 0;
    const draw = async () => {
      const q = new URLSearchParams();
      for (const [key, field] of [['from', '#mFrom'], ['to', '#mTo'], ['bot', '#mBot']]) if ($(field).value) q.set(key, $(field).value);
      const rev = ++revision, r = await api('/api/metrics' + (q.size ? '?' + q : ''));
      if (!current(v) || rev !== revision) return;
      if (!q.size) { $('#mFrom').value = (r.from || '').slice(0, 10); $('#mTo').value = (r.to || '').slice(0, 10); }
      const stats = [['完成任务', r.completed], ['需人工', r.needsHuman], ['自动完成率', pct(r.autoRate)], ['平均耗时', measure(r.avgMinutes, ' 分钟')],
        ['人工干预', r.interventions], ['变更成功率', pct(r.changeSuccessRate)], ['回滚率', pct(r.rollbackRate)], ['策略拒绝', r.blocked],
        ['节省工时（估算）', measure(r.savedHours, ' h')], ['模型费用', fmt.cny(r.modelCostCNY)], ['沙箱时长', measure(r.sandboxHours, ' h')]];
      $('#report').innerHTML = `<div class="cards">${stats.map(([label, x]) => `<div class="card"><div class="k">${label}</div><div class="v">${esc(x ?? '—')}</div></div>`).join('')}</div>` +
        section('按 Bot', table([['Bot', b => esc(b.displayName || b.bot)], ['完成', b => esc(b.completed)], ['自动完成率', b => pct(b.autoRate)],
          ['平均耗时', b => measure(b.avgMinutes, ' 分钟')], ['变更成功', b => esc(b.changeOK)], ['回滚', b => esc(b.changeCompensated)], ['拒绝', b => esc(b.blocked)]], r.byBot || []));
    };
    $('form').onsubmit = act(async e => { e.preventDefault(); await draw(); }); await draw();
  });
}

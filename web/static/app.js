// Warden console: user workbench + admin console. No build step, no external deps.
import { registerConsole, taskRelations } from './console.js';
import { renderShadow } from './shadow.js';
import { registerSkills } from './skills.js';
import { registerWorkbench } from './workbench.js';
import { bindQuickJump, jumpTrigger } from './jump.js';
import { registerPlanConsole } from './plan-console.js';
import { registerGovernanceCenter } from './governance-center.js';
import { registerUsers, renderPasswordChange } from './users.js';
const $ = (s, el = document) => el.querySelector(s);
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const app = $('#app');
let me = null;
let timer = null;
let generation = 0;
const current = (v) => v.isConnected && v.generation === generation;

async function api(path, opts = {}) {
  const r = await fetch(path, { method: opts.method || (opts.body ? 'POST' : 'GET'), headers: { 'content-type': 'application/json' },
    body: opts.body ? JSON.stringify(opts.body) : undefined, credentials: 'same-origin' });
  const ct = r.headers.get('content-type') || '';
  const data = ct.includes('json') ? await r.json() : await r.text();
  if (r.status === 401 && me && path !== '/api/login' && path !== '/api/me/password') { me = null; render(); throw new Error('请先登录'); }
  if (r.status === 403 && data?.error?.code === 'password_change_required') {
    if (me && !me.mustChangePassword) { me.mustChangePassword = true; render(true); }
    throw Object.assign(new Error('请先设置新密码'), {status: r.status, code: 'password_change_required'});
  }
  if (!r.ok) throw Object.assign(new Error(data?.error?.message || data?.message || ('HTTP ' + r.status)), {status: r.status});
  return data;
}

function toast(msg) {
  const t = document.createElement('div'); t.className = 'toast'; t.textContent = msg;
  t.setAttribute('role', 'status');
  document.body.appendChild(t); setTimeout(() => t.remove(), 3500);
}
const act = (fn) => async (...a) => { try { await fn(...a); } catch (e) { toast(e.message); } };

const fmt = {
  time: (v) => v ? new Date(v).toLocaleString('zh-CN', { hour12: false }) : '—',
  ago: (v) => { if (!v) return '—'; const s = (Date.now() - new Date(v)) / 1000; return s < 60 ? '刚刚' : s < 3600 ? Math.floor(s / 60) + ' 分钟前' : s < 86400 ? Math.floor(s / 3600) + ' 小时前' : Math.floor(s / 86400) + ' 天前'; },
  cny: (v) => '¥' + Number(v || 0).toFixed(2),
  num: (v) => Number(v || 0).toLocaleString(),
};
const STATUS = {
  running: ['运行中', 'ok'], paused: ['已暂停', 'warn'], degraded: ['已降级', 'warn'], retired: ['已退役', ''], archived: ['已归档', ''],
  queued: ['排队中', 'info'], planning: ['规划中', 'info'], waiting_approval: ['待审批', 'warn'], completed: ['已完成', 'ok'],
  needs_human: ['需人工', 'warn'], failed: ['失败', 'bad'], stopped: ['已终止', 'bad'], pending: ['待处理', 'warn'], approved: ['已通过', 'ok'],
  rejected: ['已驳回', 'bad'], consumed: ['已执行', 'ok'], expired: ['已过期', ''], cancelled: ['已取消', ''], ok: ['成功', 'ok'], error: ['出错', 'bad'],
  denied: ['已拒绝', 'bad'], proposed: ['仅建议', 'info'], approval_required: ['待审批', 'warn'], compensated: ['已回滚', 'warn'], done: ['完成', 'ok'],
  active: ['生效中', 'ok'], superseded: ['历史版本', ''], allow: ['放行', 'ok'], deny: ['拒绝', 'bad'], require_approval: ['需审批', 'warn'], propose: ['仅建议', 'info'],
  waiting: ['等待', 'warn'], skipped: ['跳过', ''],
  blocked: ['等待上游', 'warn'], busy: ['资源占用', 'warn'], ignored: ['已忽略', ''], deduplicated: ['已去重', ''],
  rate_limited: ['已限流', 'warn'], digested: ['已入晨报', 'info'], notified: ['已通知', 'info'], dispatched: ['已派工', 'ok'],
  resolved: ['已恢复', 'ok'], dedup: ['已去重', ''],
};
const tag = (s) => { const [t, c] = Object.hasOwn(STATUS, s) ? STATUS[s] : [s, '']; return `<span class="tag ${c}">${esc(t)}</span>`; };
const risk = (r) => `<span class="tag ${{ read: '', change: 'warn', high: 'bad' }[r] || ''}">${esc({ read: '只读', change: '变更', high: '高危' }[r] || r)}</span>`;
const level = (n) => `<span class="tag info">L${esc(n)}</span>`;
const isAdmin = () => me && (me.roles || []).includes('admin');
const isSec = () => me && ((me.roles || []).includes('security') || (me.roles || []).includes('auditor'));

function md(s) {
  return esc(s).replace(/\*\*(.+?)\*\*/g, '<b>$1</b>').replace(/`#([0-9a-f]{8})`/g, '<span class="tag">#$1</span>').replace(/^&gt; (.*)$/gm, '<span class="tag warn">$1</span>');
}

// ---------- routing ----------
const routes = {};
const route = (p, title, fn, opts = {}) => (routes[p] = { title, fn, ...opts });
function go(h) { location.hash = h; }
window.addEventListener('hashchange', () => render(true));
window.addEventListener('keydown', (event) => {
  if (event.isComposing || event.repeat || event.altKey || event.shiftKey ||
      !(event.ctrlKey || event.metaKey) || event.key.toLowerCase() !== 'k' || document.querySelector('dialog[open]')) return;
  const trigger = Array.from(app.querySelectorAll('[data-jump]')).find(button => button.offsetWidth);
  if (!trigger) return;
  event.preventDefault();
  trigger.click();
});

const NAV = [
  ['治理', [['#/console', '整案指挥台'], ['#/governance', '治理中心'], ['#/admin/audit', '审计与预算', 'sec'], ['#/notifications', '通知', 'inbox'], ['#/apply', '申请 Bot']]],
  ['运行', [['#/board', '任务看板'], ['#/missions', '任务网络'], ['#/schedules', '周期任务'], ['#/admin/watch', '值守规则'], ['#/admin/metrics', '效率度量']]],
  ['管理端', [['#/admin', '总览'], ['#/admin/approvals', '审批中心', 'approvals'], ['#/admin/estop', '急停'], ['#/admin/bots', 'Bot 管理'], ['#/admin/tasks', '任务中心'],
    ['#/admin/missions', '任务网络'], ['#/admin/audit', '审计', 'sec'], ['#/admin/sandboxes', '沙箱'], ['#/admin/models', '模型网关'], ['#/admin/users', '用户管理', 'admin']]],
];

const wordmark = '<span class="wordmark"><span class="brand-mark" aria-hidden="true"><i></i><i></i><i></i></span>Warden</span>';
const visibleNav = () => NAV.map(([group, items]) => [group, items.filter(([, , badge]) => badge === 'admin' ? isAdmin() : badge !== 'sec' || isAdmin() || isSec())]);

function renderNavigation(active, pending, unread) {
  return visibleNav().map(([group, items]) => `<div class="nav-group"><p>${group}</p><ul>${items
    .map(([href, title, badge]) => `<li><a href="${href}"${href === active ? ' class="active" aria-current="page"' : ''}>
      <span>${title}</span>${badge === 'approvals' && pending ? `<span class="badge">${esc(pending)}</span>` : ''}
      ${badge === 'inbox' ? `<span id="unreadBadge" class="badge"${unread ? '' : ' hidden'}>${esc(unread)}</span>` : ''}</a></li>`).join('')}</ul></div>`).join('');
}

function bindMenu() {
  const menu = $('#menu');
  const shell = $('.layout');
  function setOpen(open) {
    shell.classList.toggle('nav-open', open);
    menu.setAttribute('aria-expanded', String(open));
  }
  menu.onclick = () => setOpen(!shell.classList.contains('nav-open'));
  shell.onkeydown = (event) => {
    if (event.key !== 'Escape' || event.target.closest('dialog') || !shell.classList.contains('nav-open') || !menu.offsetWidth) return;
    event.preventDefault();
    setOpen(false);
    menu.focus();
  };
  $('#sidebar').onclick = (event) => {
    if (event.target.closest('a')?.hash !== location.hash || !menu.offsetWidth) return;
    setOpen(false);
    $('#title').focus();
  };
}

async function render(moveFocus = false) {
  const version = ++generation;
  clearTimeout(timer); timer = null;
  if (!me) {
    try {
      const user = await api('/api/me');
      if (version !== generation) return;
      me = user;
    } catch {
      if (version === generation) renderLogin(moveFocus);
      return;
    }
  }
  if (me.mustChangePassword) {
    renderPasswordChange({app, api, esc, wordmark, user: me, moveFocus,
      onDone: () => { me = null; toast('新密码已生效'); render(true); },
      onLogout: () => { me = null; render(true); }});
    return;
  }
  const hash = location.hash || '#/console';
  const [path, query] = hash.slice(1).split('?');
  if (/^\/(chat|bots|digest|skills)(?:\/|$)/.test(path)) {
    sessionStorage.setItem('wardenRouteNotice', '旧入口已迁移至治理指挥台。');
    location.replace('#/console');
    return;
  }
  const params = Object.fromEntries(new URLSearchParams(query || ''));
  let r = routes[path], arg = null;
  if (!r) { for (const k of Object.keys(routes)) { if (k.endsWith('/:id') && path.startsWith(k.slice(0, -3)) && /^[\w-]+$/.test(path.slice(k.length - 3))) { r = routes[k]; arg = path.slice(k.length - 3); break; } } }
  if (!r) r = routes['/console'];
  const [a, e, n] = await Promise.all([api('/api/approvals?status=pending').catch(() => null), api('/api/estop').catch(() => null),
    api('/api/notifications?unread=1&limit=1').catch(() => null)]);
  if (version !== generation) return;
  const pending = a?.approvals?.length, estops = (e?.estops || []).filter((x) => x.active);
  const active = '#' + (arg ? path.slice(0, -(arg.length + 1)) : routes[path] ? path : '/console');
  const area = active.startsWith('#/admin') ? '管理端' : '工作台';
  const role = isAdmin() ? '管理员' : me.roles?.includes('security') ? '安全人员' : isSec() ? '审计员' : '成员';
  const displayName = me.displayName || me.username;
  const navScroll = $('.side-nav')?.scrollTop || 0;
  const globalStop = estops.some(stop => stop.scope === 'global');
  const canStop = (me.roles || []).some(role => ['admin', 'security'].includes(role));
  const notice = sessionStorage.getItem('wardenRouteNotice');
  sessionStorage.removeItem('wardenRouteNotice');
  app.innerHTML = `<div class="layout">
    <a class="skip-link" href="#mainContent">跳到主内容</a>
    <header class="mobile-bar"><a href="#/console" aria-label="Warden 治理指挥台">${wordmark}</a>
      <div class="mobile-actions">${jumpTrigger()}<button id="menu" type="button" aria-controls="sidebar" aria-expanded="false">菜单<span class="menu-glyph" aria-hidden="true"></span></button></div>
    </header>
    <aside class="side" id="sidebar">
      <a class="side-brand" href="#/console" aria-label="Warden 治理指挥台">${wordmark}</a>
      <div class="side-jump">${jumpTrigger()}</div>
      <nav class="side-nav" aria-label="主导航">${renderNavigation(active, pending, n?.unread)}</nav>
      <div class="side-account"><div class="account-avatar" aria-hidden="true">${esc(Array.from(displayName || 'W')[0].toUpperCase())}</div>
        <div class="account-name"><b>${esc(displayName)}</b><span>${role} / ${esc(me.username)}</span></div>
        <button id="logout" type="button">退出登录</button>
      </div>
    </aside>
    <main class="main" id="mainContent">
      <div class="estop-banner ${estops.length ? 'engaged' : 'normal'}" role="status"><b>${e ? (estops.length ? '急停生效中' : '急停未生效') : '急停状态不可用'}</b> ${estops.map((stop) => esc(stop.scope + ':' + stop.target) + '（' + esc(stop.reason) + '）').join('，')} 解除急停不恢复旧 ExecutionGrant，须重新审批签发。</div>
      ${notice ? `<div class="route-notice" role="status">${esc(notice)}</div>` : ''}
      <header class="top"><div class="page-heading"><p>${area}</p><h1 id="title" tabindex="-1">${esc(r.title)}</h1>
        ${r.description ? `<div class="page-description">${r.description}</div>` : ''}</div><div class="row page-actions"><div id="actions" class="row"></div><button id="globalEstop" class="danger" type="button" aria-pressed="${globalStop}" ${!canStop || !e ? 'disabled' : ''}>${globalStop ? '解除全局急停' : '全局急停 E-Stop'}</button></div></header>
      <div id="view" class="${r.full ? 'full-view' : 'content'}"></div>
    </main></div>`;
  const nav = $('.side-nav');
  nav.scrollTop = navScroll;
  const activeLink = nav.querySelector('a.active');
  if (activeLink && nav.clientHeight) {
    const linkBounds = activeLink.getBoundingClientRect();
    const navTop = nav.getBoundingClientRect().top;
    const above = linkBounds.top - navTop;
    const below = linkBounds.bottom - navTop - nav.clientHeight;
    if (above < 0) nav.scrollTop += above;
    else if (below > 0) nav.scrollTop += below;
  }
  $('.skip-link').onclick = (event) => { event.preventDefault(); $('#title').focus(); };
  bindMenu();
  bindQuickJump($('.layout'), {api, esc, botHref,
    pages: visibleNav().flatMap(([area, entries]) => entries.map(([href, title]) => ({href, title, area})))});
  $('#logout').onclick = act(async () => { await api('/api/logout', { method: 'POST' }); me = null; render(true); });
  $('#globalEstop').onclick = act(async () => {
    const reason = prompt(globalStop ? '解除全局急停的原因。旧授权不会恢复，须重新审批签发。' : '全局急停原因（必填）');
    if (!reason?.trim()) return;
    if (!confirm(globalStop ? '确认解除全局急停？旧 ExecutionGrant 不会恢复。' : '确认全局急停并吊销现有授权？')) return;
    await api('/api/estop', {body: {scope: 'global', target: '*', active: !globalStop, reason: reason.trim()}});
    await render();
  });
  const v = $('#view'); v.generation = version;
  if (moveFocus) {
    window.scrollTo(0, 0);
    $('#title').focus({ preventScroll: true });
  }
  try { await r.fn(v, arg, params); } catch (e) { if (current(v)) v.innerHTML = `<div class="panel err" role="alert">${esc(e.message)}</div>`; }
}

// Schedule only after a completed refresh: slow responses cannot overlap or revive an old route.
function poll(v, draw, delay) {
  if (!current(v)) return;
  timer = setTimeout(async () => {
    if (!current(v)) return;
    let again = true;
    try { again = await draw(); } catch (e) { if (current(v)) toast(e.message); }
    if (again !== false) poll(v, draw, delay);
  }, delay);
}

function renderLogin(moveFocus) {
  app.innerHTML = `<main class="sign-in">
    <div class="sign-in-story">
      ${wordmark}
      <div class="sign-in-flow">
        <h2>从申请到审计</h2>
        <ol>
          <li><b>申请 Bot</b><span>按角色划定权限与负责人</span></li>
          <li><b>运行任务</b><span>查看只读结果，审核变更提案</span></li>
          <li><b>追溯操作</b><span>核对审批记录与执行证据</span></li>
        </ol>
      </div>
    </div>
    <div class="sign-in-entry">
      <form class="login" aria-labelledby="signInTitle">
        <div class="login-brand">${wordmark}</div>
        <h1 id="signInTitle">登录 Warden</h1>
        <p>使用平台分配的账号进入工作台。</p>
        <label for="signInUser">用户名</label>
        <input id="signInUser" name="u" autocomplete="username" required>
        <label for="signInPassword">密码</label>
        <div class="password-field">
          <input id="signInPassword" name="p" type="password" autocomplete="current-password" required>
          <button id="passwordToggle" type="button" aria-controls="signInPassword">显示密码</button>
        </div>
        <div class="err" id="err" role="alert"></div>
        <button class="primary sign-in-submit">登录</button>
      </form>
    </div></main>`;
  const form = $('.login'), submit = $('.sign-in-submit', form), error = $('#err', form);
  const password = form.elements.p, toggle = $('#passwordToggle', form);
  if (moveFocus) form.elements.u.focus();
  toggle.onclick = () => {
    const reveal = password.type === 'password';
    password.type = reveal ? 'text' : 'password';
    toggle.textContent = reveal ? '隐藏密码' : '显示密码';
  };
  form.onsubmit = async (event) => {
    event.preventDefault();
    if (submit.disabled) return;
    error.textContent = '';
    submit.disabled = true;
    submit.textContent = '正在登录…';
    try {
      await api('/api/login', { body: { username: form.elements.u.value, password: password.value } });
      render(true);
    } catch (err) {
      error.textContent = err.message;
      submit.disabled = false;
      submit.textContent = '登录';
    }
  };
}

const table = (cols, rows, clickable) => rows.length ? `<div class="table-scroll" role="region" aria-label="数据表格" tabindex="0">
  <table><thead><tr>${cols.map(([name]) => `<th scope="col">${name}</th>`).join('')}</tr></thead>
  <tbody>${rows.map((row, i) => `<tr class="${clickable ? 'click' : ''}" data-i="${i}">${cols.map(([, cell]) =>
    `<td>${cell(row)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>` : '<p class="muted">暂无数据</p>';
function bindRows(el, rows, fn) {
  el.querySelectorAll('tr.click').forEach((tr) => {
    tr.onclick = (event) => { if (!event.target.closest('a,button,input,summary')) fn(rows[tr.dataset.i]); };
  });
}
function actions(html) { $('#actions').innerHTML = html; }

const taskHref = (t) => '#/admin/tasks/' + encodeURIComponent(t.id);
const botHref = (b) => '#/admin/bots/' + encodeURIComponent(b.id);
const approvalHref = (approval) => '#/admin/approvals?id=' + encodeURIComponent(approval.id);
const taskLink = (t) => `<a href="${taskHref(t)}">${esc(t.title)}</a>`;

function renderRecentTasks(tasks, more, empty) {
  return `<section class="panel activity" aria-labelledby="recentTasks">
    <div class="section-heading"><h2 id="recentTasks">近期任务</h2><a href="${more}">全部任务</a></div>
    ${tasks?.length ? `<ul>${tasks.map(t => `<li>
      <div>${taskLink(t)}<p>${esc(t.bot)}${t.created_at ? ` / <time datetime="${esc(t.created_at)}">${fmt.ago(t.created_at)}</time>` : ''}</p></div>
      ${tag(t.status)}</li>`).join('')}</ul>` : `<p class="activity-empty">${tasks ? empty : '暂时无法加载近期任务。'}</p>`}
  </section>`;
}

// ---------- user workbench ----------
route('/apply', '申请 Bot', async (v) => {
  const [{ roles }, { applications }] = await Promise.all([api('/api/roles'), api('/api/applications')]);
  if (!current(v)) return;
  v.innerHTML = `<div class="grid2"><form class="panel" id="f"><h2>申请表</h2>
    <label for="oneLine">一句话申请</label><div class="query"><input id="oneLine" maxlength="4000" placeholder="例如：申请代码评审 Bot，只看 org/order"><button type="button" id="parseBtn">解析</button></div><div class="hint" id="parseNotes"></div>
    <label>角色模板</label><select name="role">${roles.map((r) => `<option value="${esc(r.name)}">${esc(r.title)}（${esc(r.name)}）</option>`).join('')}</select><div class="hint" id="roleDesc"></div>
    <div class="grid2"><div><label>名称（英文标识）</label><input name="name" placeholder="order-sre" required></div><div><label>显示名</label><input name="displayName" placeholder="订单排障员"></div></div>
    <label>用途说明</label><input name="description" placeholder="负责订单服务的值班排障">
    <div id="scopeFields"></div>
    <label>协作 Bot（可选）</label><input name="delegateTo" placeholder="多个名称用逗号分隔">
    <label>沙箱预算（小时）</label><input name="sandboxHours" type="number" min="0" step="any" placeholder="按模板默认">
    <div class="grid2"><div><label>申请自主等级</label><select name="level"><option value="L0">L0 只观察</option><option value="L1" selected>L1 只建议</option><option value="L2">L2 审批后执行</option><option value="L3">L3 白名单自动执行</option></select></div>
    <div><label>生产变更窗口（可选）</label><input name="prodChangeWindow" placeholder="Mon-Fri 10:00-17:00"></div></div>
    <div class="grid2"><div><label>月度模型预算（元）</label><input name="monthlyTokensCNY" type="number" min="0" placeholder="按模板默认"></div><div><label>有效期（天）</label><input name="expiresDays" type="number" min="1" max="365" placeholder="180"></div></div>
    <label>申请理由</label><input name="justification">
    <div class="row" style="margin-top:14px"><button type="button" id="preview">预览草案</button><button class="primary">提交申请</button></div><div class="err" id="err"></div></form>
    <div><div class="panel" id="draft"><h2>系统生成的草案</h2><p class="muted">填写后点「预览草案」，平台会按模板生成 Charter、收窄权限、选择沙箱级别。</p></div></div></div>
    <div class="panel"><h2>我的申请</h2>${table([['名称', (a) => esc(a.form.name)], ['角色', (a) => esc(a.form.role)], ['等级', (a) => esc(a.form.level || 'L1')], ['状态', (a) => tag(a.status)], ['提交时间', (a) => fmt.time(a.created_at)],
      ['Bot', (a) => a.bot_id ? `<a href="#/admin/bots/${a.bot_id}">查看</a>` : '—']], applications)}</div>`;
  const f = $('#f');
  const list = (s) => (s || '').split(/[,，\s]+/).filter(Boolean);
  const syncRole = () => {
    const r = roles.find((x) => x.name === f.role.value) || {};
    const tools = [...(r.capabilities?.readonly || []), ...(r.capabilities?.change || [])];
    const k8s = tools.some((t) => t.startsWith('k8s') || t.startsWith('metrics')), git = tools.some((t) => t.startsWith('git'));
    $('#roleDesc').textContent = (r.description || '') + ' 工具：' + tools.join('、');
    $('#scopeFields').innerHTML = (k8s ? `<div class="grid2"><div><label>集群</label><input name="clusters" placeholder="lab"></div><div><label>命名空间</label><input name="namespaces" placeholder="order, payment"></div></div>` : '') +
      (git ? `<label>仓库</label><input name="repos" placeholder="org/repo">` : '') +
      `<label>禁用的变更工具（可选）</label><input name="disableTools" placeholder="${esc((r.capabilities?.change || []).join(', '))}">`;
  };
  f.role.onchange = syncRole; syncRole();
  const form = () => ({ role: f.role.value, name: f.name.value.trim(), displayName: f.displayName.value, description: f.description.value, level: f.level.value,
    clusters: list(f.clusters?.value), namespaces: list(f.namespaces?.value), repos: list(f.repos?.value), disableTools: list(f.disableTools?.value),
    delegateTo: list(f.delegateTo.value), sandboxHours: Number(f.sandboxHours.value), prodChangeWindow: f.prodChangeWindow.value, monthlyTokensCNY: Number(f.monthlyTokensCNY.value) || 0, expiresDays: Number(f.expiresDays.value) || 0, justification: f.justification.value, team: me.team });
  const showDraft = (d) => {
    if (!current(v)) return;
    if (!d) { $('#draft').innerHTML = '<h2>系统生成的草案</h2><p>请补充字段后预览。</p>'; return; }
    $('#draft').innerHTML = `<h2>系统生成的草案</h2><div class="row">${level(d.trustLevel)}<span class="tag">沙箱 ${esc(d.sandbox)}</span><span class="tag">评测用例 ${esc(d.evalCases)}</span><span class="tag">审批：${(d.approvers || []).map((a) => esc({ admin: '管理员', security: '安全' }[a] || a)).join(' + ')}</span></div>
      ${d.warnings?.length ? `<div class="panel" style="margin-top:10px;background:#fffaeb">${d.warnings.map((w) => '⚠ ' + esc(w)).join('<br>')}</div>` : ''}
      <label>Charter</label><pre>${esc(d.charterYaml)}</pre><details><summary>系统提示词</summary><pre>${esc(d.prompt)}</pre></details>`;
  };
  $('#parseBtn').onclick = act(async () => {
    const text = $('#oneLine').value.trim();
    if (!text) return toast('请先输入申请说明');
    const r = await api('/api/applications/parse', { body: { text } });
    if (!current(v) || $('#oneLine').value.trim() !== text) return;
    f.role.value = r.form.role; syncRole();
    for (const key of Object.keys(form())) {
      const field = f.elements.namedItem(key), val = r.form[key];
      if (field) field.value = Array.isArray(val) ? val.join(', ') : val ?? '';
    }
    $('#parseNotes').textContent = (r.notes || []).join('；');
    $('#err').textContent = r.previewError?.message || ''; showDraft(r.draft);
  });
  $('#preview').onclick = async () => { $('#err').textContent = ''; try { showDraft(await api('/api/applications/preview', { body: form() })); } catch (e) { $('#err').textContent = e.message; } };
  f.onsubmit = async (e) => {
    e.preventDefault(); $('#err').textContent = '';
    if (!confirm('确认提交申请并送审？')) return;
    try { const r = await api('/api/applications', { body: form() }); if (current(v)) { showDraft(r.draft); toast('已提交，等待审批'); render(); } } catch (err) { if (current(v)) $('#err').textContent = err.message; }
  };
});

route('/chat', '对话', async (v, id) => chatView(v, null), { full: true });
route('/chat/:id', '对话', async (v, id) => chatView(v, id), { full: true });

async function chatView(v, id) {
  const [{ conversations }, { bots }] = await Promise.all([api('/api/conversations'), api('/api/bots')]);
  if (!current(v)) return;
  if (!id && conversations.length) { go('#/chat/' + conversations[0].id); return; }
  v.innerHTML = `<div class="chat"><div class="list"><div style="padding:10px"><select id="newBot"><option value="">+ 新对话…</option>${bots.filter((b) => b.status === 'running').map((b) => `<option value="${esc(b.name)}">${esc(b.display_name)}</option>`).join('')}</select></div>
    ${conversations.map((c) => `<a href="#/chat/${c.id}" class="${c.id === id ? 'active' : ''}"><b>${esc(c.bot_display)}</b><div class="hint">${esc(c.title)} · ${fmt.ago(c.updated_at)}</div></a>`).join('')}</div>
    <div class="pane"><div class="msgs" id="msgs">${id ? '' : '<p class="muted">选择或新建一个对话。</p>'}</div>
    ${id ? `<p class="composer-feedback err" role="alert" hidden></p><form class="composer" id="composer">
      <textarea name="t" aria-label="消息内容" placeholder="描述要处理的问题（Ctrl+Enter 发送）"></textarea><button class="primary" disabled>发送</button></form>` : ''}</div></div>`;
  $('#newBot').onchange = act(async (e) => { if (!e.target.value) return; const c = await api('/api/conversations', { body: { bot: e.target.value } }); go('#/chat/' + c.id); });
  if (!id) return;
  let last = '', revision = 0;
  const load = async () => {
    const request = ++revision;
    const { conversation, messages } = await api('/api/conversations/' + id);
    if (!current(v)) return false;
    if (request !== revision) return;
    $('#title').textContent = conversation.bot_display + ' · ' + conversation.title;
    const live = messages.filter((m) => m.task_id && ['queued', 'planning', 'running', 'waiting_approval'].includes(m.task_status));
    const sig = JSON.stringify(messages.map((m) => [m.id, m.task_status]));
    if (sig === last) return; last = sig;
    const seen = new Set();
    $('#msgs').innerHTML = messages.map((m) => {
      let extra = '';
      if (m.role === 'user' && m.task_id && !seen.has(m.task_id)) { seen.add(m.task_id); extra = `<div class="hint" style="margin-top:6px">任务 ${tag(m.task_status)} <a href="#/admin/tasks/${m.task_id}">查看执行过程</a></div>`; }
      return `<div class="msg ${m.role}"><div class="meta">${m.role === 'user' ? esc(me.displayName) : esc(conversation.bot_display)} · ${fmt.time(m.created_at)}</div><div class="md">${md(m.content)}</div>${extra}</div>`;
    }).join('') + (live.length ? `<div class="msg"><div class="meta">${esc(conversation.bot_display)}</div><span class="muted">正在处理…（${tag(live[0].task_status)}）</span></div>` : '');
    $('#msgs').scrollTop = 1e9;
  };
  await load();
  if (!current(v)) return;
  poll(v, load, 2000);
  const composer = $('#composer', v);
  const draft = composer.elements.namedItem('t');
  const send = $('button', composer);
  const feedback = $('.composer-feedback', v);
  let sending = false;
  draft.oninput = () => { send.disabled = sending || !draft.value.trim(); };
  composer.onsubmit = async (event) => {
    event.preventDefault();
    const content = draft.value.trim();
    if (!content || sending) return;
    sending = true;
    send.disabled = true;
    send.textContent = '发送中…';
    draft.readOnly = true;
    feedback.hidden = true;
    try {
      await api(`/api/conversations/${id}/messages`, { body: { content } });
      draft.value = '';
    } catch (error) {
      feedback.textContent = error.message;
      feedback.hidden = false;
      return;
    } finally {
      sending = false;
      draft.readOnly = false;
      send.disabled = !draft.value.trim();
      send.textContent = '发送';
    }
    if (current(v)) await act(load)();
  };
  draft.onkeydown = (event) => {
    if (!event.isComposing && event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
      event.preventDefault();
      if (!sending) composer.requestSubmit();
    }
  };
}

// ---------- admin console ----------
route('/admin', '总览', async (v) => {
  let last;
  const draw = async () => {
    const { stats: s, recentTasks, offlineModel } = await api('/api/overview');
    if (!current(v)) return;
    const next = JSON.stringify([s, recentTasks, offlineModel]);
    if (next === last) return;
    last = next;
    const settled = Number(s.completed7d) + Number(s.escalated7d);
    const rate = settled ? Math.round(100 * s.completed7d / settled) + '%' : '—';
    v.innerHTML = `<section class="ops-attention" aria-labelledby="attentionTitle">
      <h2 id="attentionTitle">需要关注</h2>
      <a href="#/admin/approvals"><span>待处理审批</span><strong>${fmt.num(s.pendingapprovals)}</strong></a>
      <a href="#/admin/estop"${Number(s.estops) ? ' class="active-estop"' : ''}><span>生效急停</span><strong>${fmt.num(s.estops)}</strong></a>
    </section>
    <div class="ops-grid">
      <section class="panel ops-metrics" aria-labelledby="metricsTitle">
        <div class="section-heading"><h2 id="metricsTitle">运行概况</h2><a href="#/admin/metrics">效率度量</a></div>
        <dl>${[['Bot 总数', fmt.num(s.bots)], ['运行中 Bot', fmt.num(s.running)], ['最近 24 小时任务', fmt.num(s.tasks24h)],
          ['进行中任务', fmt.num(s.active)], ['7 日完成率', rate], ['活动沙箱', fmt.num(s.sandboxes)]].map(([label, value]) =>
          `<div><dt>${label}</dt><dd>${value}</dd></div>`).join('')}</dl>
        <div class="model-line"><span>本月模型成本 <b>${fmt.cny(s.modelcostmonth)}</b></span>
          <a href="#/admin/models">${offlineModel ? '内置离线模型' : '模型网关'}</a></div>
      </section>
      ${renderRecentTasks(recentTasks, '#/admin/tasks', '还没有任务记录。')}
    </div>`;
  };
  await draw(); poll(v, draw, 5000);
}, { description: '查看运行概况、待审批事项和急停状态。' });

route('/admin/bots', 'Bot 管理', async (v) => {
  const { bots } = await api('/api/bots');
  if (!current(v)) return;
  v.innerHTML = `<div class="panel">${table([['Bot', (b) => `<a class="table-title" href="${botHref(b)}">${esc(b.display_name || b.name)}</a><div class="hint">${esc(b.name)}</div>`],
    ['角色', (b) => esc(b.role || '—')], ['负责人', (b) => esc(b.owner) + (b.team ? ' / ' + esc(b.team) : '')],
    ['状态', (b) => tag(b.status)], ['信任', (b) => level(b.trust_level)], ['版本', (b) => 'v' + esc(b.current_version)],
    ['完成 / 任务', (b) => `${fmt.num(b.completed)} / ${fmt.num(b.tasks)}`], ['本月成本', (b) => fmt.cny(b.cost_month)], ['到期', (b) => fmt.time(b.expires_at).split(' ')[0]]], bots, true)}</div>`;
  bindRows(v, bots, (b) => go('#/admin/bots/' + b.id));
}, { description: '查看 Bot 的负责人、运行状态和版本。' });

function lineDiff(a, b) {
  const x = (a || '').split('\n'), y = (b || '').split('\n'), n = x.length, m = y.length;
  const dp = Array.from({ length: n + 1 }, () => new Array(m + 1).fill(0));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) dp[i][j] = x[i] === y[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
  const out = []; let i = 0, j = 0;
  while (i < n || j < m) {
    if (i < n && j < m && x[i] === y[j]) { out.push(`<div>  ${esc(x[i])}</div>`); i++; j++; }
    else if (j < m && (i >= n || dp[i][j + 1] >= dp[i + 1][j])) { out.push(`<div class="add">+ ${esc(y[j])}</div>`); j++; }
    else { out.push(`<div class="del">- ${esc(x[i])}</div>`); i++; }
  }
  return `<div class="diff">${out.join('')}</div>`;
}

route('/admin/bots/:id', 'Bot 详情', async (v, id, params) => {
  const d = await api('/api/bots/' + id);
  if (!current(v)) return;
  const b = d.bot, tab = params.tab || 'overview', owner = b.owner_id === me.id;
  $('#title').textContent = `${b.display_name}（${b.name}）`;
  const botPath = '/api/bots/' + encodeURIComponent(b.id), detailLink = '#/admin/bots/' + encodeURIComponent(b.id);
  const tabs = [['overview', '概览'], ['versions', 'Charter 与版本'], ['tasks', '任务'], ['evals', '评测'], ['shadow', '影子期'], ['trust', '信任等级']];
  const tabBar = `<nav class="tabs bot-tabs" aria-label="Bot 详情">${tabs.map(([key, label]) =>
    `<a href="${detailLink}?tab=${key}" ${key === tab ? 'class="active" aria-current="page"' : ''}>${label}</a>`).join('')}</nav>`;
  if (tab === 'shadow') {
    v.innerHTML = tabBar + '<div id="shadowView"></div>';
    return renderShadow(v.querySelector('#shadowView'), {
      path: botPath + '/shadow', link: detailLink + '?tab=shadow', page: params.page,
      api, esc, fmt, current: () => current(v), admin: isAdmin(), reviewer: isAdmin() || me.roles?.includes('security'),
    });
  }
  actions([
    b.status === 'running' ? `<button data-l="pause">暂停</button>` : '', ['paused', 'degraded'].includes(b.status) ? `<button data-l="resume">恢复</button>` : '',
    b.status !== 'retired' ? `<button data-l="retire">退役</button>` : '', `<button class="danger" id="estopBot">急停</button>`,
  ].join(''));
  document.querySelectorAll('[data-l]').forEach((x) => (x.onclick = act(async () => {
    if (x.dataset.l === 'retire' && !confirm('退役后 Bot 不再接收任务，确定？')) return;
    await api(`/api/bots/${b.id}/lifecycle`, { body: { action: x.dataset.l } }); toast('已更新'); render();
  })));
  $('#estopBot').onclick = act(async () => { const reason = prompt('急停原因'); if (!reason) return; await api('/api/estop', { body: { scope: 'bot', target: b.id, active: true, reason } }); toast('已急停'); render(); });
  const active = d.versions.find((x) => x.version === b.current_version) || d.versions[0] || {};
  let body = '';
  if (tab === 'overview') {
    body = `<div class="cards">${[['状态', tag(b.status)], ['信任等级', level(b.trust_level)], ['当前版本', 'v' + b.current_version], ['工具调用', d.stats.tool_calls], ['被拒绝调用', d.stats.denied],
      ['本月模型成本', fmt.cny(d.stats.cost_month)], ['本月沙箱时长', Number(d.stats.sandbox_hours).toFixed(2) + ' h'], ['到期', fmt.time(b.expires_at).split(' ')[0]]].map(([k, val]) => `<div class="card"><div class="k">${k}</div><div class="v" style="font-size:18px">${val}</div></div>`).join('')}</div>
      <div class="grid2"><div class="panel"><h2>生效 Charter（v${active.version}）</h2><pre>${esc(active.yaml)}</pre></div><div class="panel"><h2>系统提示词</h2><pre>${esc(active.prompt)}</pre></div></div>`;
  } else if (tab === 'versions') {
    body = `<div class="panel"><h2>版本历史</h2>${table([['版本', (x) => 'v' + x.version], ['状态', (x) => tag(x.status)], ['说明', (x) => esc(x.change_note)], ['摘要', (x) => `<span class="hint">${esc(String(x.digest).slice(0, 12))}</span>`],
      ['创建', (x) => fmt.time(x.created_at)], ['', (x) => `<a data-diff="${x.version}">与生效版对比</a>${isAdmin() && x.version !== b.current_version && ['superseded', 'active'].includes(x.status) ? ` · <a data-rb="${x.version}">回滚到此版本</a>` : ''}`]], d.versions)}
      <div id="diff"></div></div>
      ${owner || isAdmin() ? `<div class="panel"><h2>提交新版本（需管理员审批）</h2><textarea id="yaml" style="min-height:320px">${esc(active.yaml)}</textarea><label>变更说明</label><input id="note"><div class="row" style="margin-top:10px"><button class="primary" id="propose">提交审批</button></div></div>` : ''}`;
  } else if (tab === 'tasks') {
    body = `<div class="panel">${table([['任务', taskLink], ['状态', (t) => tag(t.status)], ['置信度', (t) => t.confidence ?? '—'], ['创建', (t) => fmt.time(t.created_at)]], d.tasks, true)}</div>`;
  } else if (tab === 'evals') {
    body = `<div class="panel"><h2>评测集</h2>${table([['评测集', (e) => esc(e.name)], ['用例数', (e) => e.cases], ['最近得分', (e) => e.last_score ?? '未运行']], d.evals)}
      <p class="hint">使用当前版本的 Charter 和固定样本回放诊断代码，不调用真实工具，不作为自动提权依据。</p>${owner || isAdmin() ? `<button id="replayEval">运行离线回放</button>` : ''}<div id="replayResult" aria-live="polite"></div></div>`;
  } else {
    body = `<div class="panel"><h2>信任等级变化</h2>${table([['时间', (t) => fmt.time(t.created_at)], ['变化', (t) => `L${t.from_level} → L${t.to_level}`], ['原因', (t) => esc(t.reason)], ['操作人', (t) => esc(t.actor)]], d.trust)}</div>
      ${isAdmin() ? `<div class="panel"><h2>调整信任等级</h2><div class="row"><select id="lv" style="width:160px">${[0, 1, 2, 3, 4].map((n) => `<option value="${n}" ${n === b.trust_level ? 'selected' : ''}>L${n}</option>`).join('')}</select><input id="reason" placeholder="原因" style="flex:1"><button class="primary" id="setTrust">保存</button></div></div>` : ''}`;
  }
  v.innerHTML = tabBar + body;
  bindRows(v, d.tasks, (t) => go('#/admin/tasks/' + t.id));
  v.querySelectorAll('[data-diff]').forEach((a) => (a.onclick = () => { const x = d.versions.find((y) => y.version === Number(a.dataset.diff)); $('#diff').innerHTML = `<h2 style="margin-top:14px">v${active.version} → v${x.version}</h2>` + lineDiff(active.yaml, x.yaml); }));
  v.querySelectorAll('[data-rb]').forEach((a) => (a.onclick = act(async () => { if (!confirm(`回滚到 v${a.dataset.rb}？`)) return; await api(`/api/bots/${b.id}/rollback`, { body: { version: Number(a.dataset.rb) } }); toast('已回滚'); render(); })));
  if ($('#propose')) $('#propose').onclick = act(async () => { const r = await api(`/api/bots/${b.id}/charter`, { body: { yaml: $('#yaml').value, note: $('#note').value } }); toast(`已提交 v${r.version}，等待审批`); render(); });
  if ($('#replayEval')) $('#replayEval').onclick = act(async () => {
    const button = v.querySelector('#replayEval'); button.disabled = true;
    try { const run = await api('/api/bots/' + encodeURIComponent(b.id) + '/evals/replay', {body:{version:b.current_version}});
      if (!current(v)) return; v.querySelector('#replayResult').innerHTML = '<p>v' + esc(run.version) + ' 得分：' + esc(Math.round(run.score*100)) + '%</p>' + table([['用例', c => esc(c.id)], ['结果', c => c.passed ? '通过' : '未通过'], ['说明', c => esc(c.reason)]], run.cases);
    } finally { button.disabled = false; }
  });
  if ($('#setTrust')) $('#setTrust').onclick = act(async () => { await api(`/api/bots/${b.id}/trust`, { body: { level: Number($('#lv').value), reason: $('#reason').value } }); toast('已调整'); render(); });
});

const CRITIC_DECISIONS = new Map([
  ['annotate', ['未发现阻断项，仍需人工审批', 'info']],
  ['escalate', ['需要额外审批', 'warn']],
  ['deny', ['已拦截', 'bad']],
]);
const CRITIC_REASONS = new Map([
  ['invalid plan summary', '缺少有效的变更说明'],
  ['invalid impact', '缺少有效的影响说明'],
  ['invalid rollback', '缺少有效的回滚措施'],
  ['red-line tool', '工具触及红线'],
  ['red-line arguments', '参数触及红线'],
  ['scope widening', '参数扩大了目标范围'],
  ['argument review limit exceeded', '参数超出检查上限'],
  ['unsupported argument type', '参数类型不受支持'],
  ['high-risk change requires owner and security review', '高风险变更需负责人和安全人员复核'],
  ['no critic objection; policy approval still required', '未发现需要拦截的问题，仍按下方角色要求审批。'],
]);

function criticEvidence(review) {
  if (!review?.decision) return '<p class="hint">此审批单没有 Critic 记录。</p>';
  const [label, tone] = CRITIC_DECISIONS.get(review.decision) || [`未识别的判定：${review.decision}`, ''];
  const reasons = Array.isArray(review.reasons) ? review.reasons : [];
  return `<section class="critic-result"><h3>Critic 审批前检查 <span class="tag ${tone}">${esc(label)}</span></h3>
    ${reasons.length ? `<ul>${reasons.map(reason => `<li>${esc(CRITIC_REASONS.get(reason) || reason)}</li>`).join('')}</ul>` : '<p class="hint">未记录检查理由。</p>'}</section>`;
}

function approvalBody(a) {
  const s = a.summary || {};
  if (a.kind === 'bot_application') {
    return `<div class="row">${(s.draft?.warnings || []).map((w) => `<span class="tag warn">${esc(w)}</span>`).join('')}</div><div class="hint">申请人 ${esc(s.applicant)}，理由：${esc(s.form?.justification || '—')}</div>
      <details><summary>Charter 草案</summary><pre>${esc(s.draft?.charterYaml)}</pre></details>`;
  }
  if (a.kind === 'charter_change') return `<div class="hint">${esc(s.note || '')}</div><details open><summary>变更对比</summary>${lineDiff(s.before, s.after)}</details>`;
  return `<div class="row">${risk(s.risk)}<span class="tag">${esc(s.tool)}</span><span class="tag">Bot ${esc(s.bot)} v${esc(s.botVersion)}</span><span class="tag">代 ${esc(s.requester)} 执行</span></div>
    <div style="margin-top:6px"><b>影响：</b>${esc(s.plan?.impact || '—')}<br><b>回滚：</b>${esc(s.plan?.rollback || '—')}<br><b>策略判定依据：</b>${esc((s.reasons || []).join('；') || '—')}</div>
    ${criticEvidence(s.critic)}
    <details><summary>参数与前置条件（执行时按版本号校验，目标变化则审批失效）</summary><pre>${esc(JSON.stringify({ args: s.args, precondition: s.plan?.precondition }, null, 2))}</pre></details>`;
}

route('/admin/approvals', '审批中心', async (v, _, params) => {
  const approvalId = params.id;
  const st = params.status ?? 'pending';
  const query = new URLSearchParams(approvalId ? {id: approvalId} : {status: st});
  const { approvals } = await api('/api/approvals?' + query);
  if (!current(v)) return;
  const kinds = { bot_application: 'Bot 申请', charter_change: 'Charter 变更', tool: '工具调用' };
  const title = approvalId ? '<div class="approval-back"><a href="#/admin/approvals">返回审批中心</a></div>' :
    `<nav class="tabs" aria-label="审批状态">${[['pending', '待处理'], ['approved', '已通过'], ['consumed', '已执行'], ['rejected', '已驳回'], ['', '全部']].map(([k, t]) => `<a href="#/admin/approvals?status=${k}"${k === st ? ' class="active" aria-current="page"' : ''}>${t}</a>`).join('')}</nav>`;
  v.innerHTML = `${title}
    ${approvals.length ? approvals.map((a) => `<article class="panel approval-record"><div class="approval-meta">${tag(a.status)} <span class="tag info">${esc(kinds[a.kind] || a.kind)}</span>
      <time class="hint" datetime="${esc(a.created_at)}">${fmt.time(a.created_at)}</time></div><h2>${esc(a.title)}</h2>
      ${approvalBody(a)}
      <div class="hint" style="margin-top:8px">需要：${a.required.map((r) => ({ owner: '负责人', admin: '管理员', security: '安全' }[r] || r)).join(' + ') || '无'} · 已处理：${(a.decisions || []).map((x) => `${esc(x.user)}（${esc(x.role)}）${x.decision === 'approve' ? '同意' : '驳回'}${x.comment ? '：' + esc(x.comment) : ''}`).join('，') || '无'}
      ${a.task_id ? ` · <a href="${taskHref({id: a.task_id})}">查看任务</a>` : ''}</div>
      ${a.status === 'pending' ? `<div class="row approval-actions"><input aria-label="审批意见（可选）" placeholder="意见（可选）"><button class="primary" data-ok="${esc(a.id)}">同意</button><button data-no="${esc(a.id)}">驳回</button></div><p class="err" role="alert" hidden></p>` : ''}</article>`).join('') :
    `<div class="panel muted">${approvalId ? '找不到此审批，或你没有查看权限。' : '这一状态下暂无审批。'}</div>`}`;
  const decide = (id, decision) => async (event) => {
    const row = event.currentTarget.closest('.approval-actions');
    const controls = Array.from(row.querySelectorAll('button'));
    if (controls.some(button => button.disabled)) return;
    const feedback = row.nextElementSibling;
    controls.forEach(button => { button.disabled = true; });
    feedback.hidden = true;
    try {
      const result = await api(`/api/approvals/${encodeURIComponent(id)}/decide`, {
        body: {decision, comment: row.querySelector('input').value},
      });
      if (!current(v)) return;
      toast(result.status === 'pending' ? '已记录，等待其他审批人' : '审批' + (STATUS[result.status]?.[0] || result.status));
      render();
    } catch (error) {
      controls.forEach(button => { button.disabled = false; });
      feedback.textContent = error.message;
      feedback.hidden = false;
    }
  };
  v.querySelectorAll('[data-ok]').forEach((b) => (b.onclick = decide(b.dataset.ok, 'approve')));
  v.querySelectorAll('[data-no]').forEach((b) => (b.onclick = decide(b.dataset.no, 'reject')));
}, { description: '审阅 Bot 申请、版本变更和工具调用。' });

route('/admin/tasks', '任务中心', async (v, _, params) => {
  const st = params.status || '';
  const draw = async () => {
    const { tasks } = await api('/api/tasks?limit=200&status=' + st);
    if (!current(v)) return;
    v.innerHTML = `<nav class="tabs" aria-label="任务状态">${[['', '全部'], ['running', '执行中'], ['waiting_approval', '待审批'], ['needs_human', '需人工'], ['completed', '已完成'], ['failed', '失败'], ['stopped', '已终止']].map(([k, t]) => `<a href="#/admin/tasks?status=${k}"${k === st ? ' class="active" aria-current="page"' : ''}>${t}</a>`).join('')}</nav>
      <div class="panel">${table([['任务', taskLink], ['Bot', (t) => esc(t.bot)], ['发起人', (t) => esc(t.requester)], ['来源', (t) => esc(t.source)], ['状态', (t) => tag(t.status)], ['置信度', (t) => t.confidence ?? '—'], ['创建', (t) => fmt.time(t.created_at)]], tasks, true)}</div>`;
    bindRows(v, tasks, (t) => go('#/admin/tasks/' + t.id));
  };
  await draw(); poll(v, draw, 4000);
});

function replay(el, cast) {
  const lines = cast.trim().split('\n'); const events = lines.slice(1).map((l) => JSON.parse(l));
  el.textContent = ''; let i = 0; const t0 = performance.now();
  const step = () => { const now = (performance.now() - t0) / 1000; while (i < events.length && events[i][0] <= now) { el.textContent += events[i][2]; i++; } el.scrollTop = 1e9; if (i < events.length) requestAnimationFrame(step); };
  step();
}

route('/admin/tasks/:id', '任务详情', async (v, id) => {
  let sig = '', revision = 0, controlling = false;
  const actionLabels = {pause: '暂停', resume: '继续', stop: '终止'};
  const draw = async () => {
    const request = ++revision;
    const d = await api('/api/tasks/' + id);
    if (!current(v)) return false;
    if (request !== revision) return;
    const t = d.task, live = ['blocked', 'queued', 'planning', 'running', 'waiting_approval', 'paused'].includes(t.status);
    const s2 = JSON.stringify(d);
    if (s2 === sig) return live; sig = s2;
    $('#title').textContent = t.title;
    actions((d.actions || []).filter(action => Object.hasOwn(actionLabels, action)).map(action =>
      `<button type="button" data-task-action="${action}"${action === 'stop' ? ' class="danger"' : ''}${controlling ? ' disabled' : ''}>${actionLabels[action]}</button>`).join(''));
    $('#actions').querySelectorAll('[data-task-action]').forEach(button => button.onclick = act(async () => {
      const action = button.dataset.taskAction;
      if (controlling || !confirm(`确认${actionLabels[action]}任务？`)) return;
      controlling = true;
      const disable = (value) => $('#actions').querySelectorAll('[data-task-action]').forEach(item => { item.disabled = value; });
      disable(true);
      try {
        await api(`/api/tasks/${id}/control`, {body: {action}});
        if (current(v)) toast(`已请求${actionLabels[action]}`);
      } catch (error) {
        if (current(v)) toast(error.message);
      } finally {
        controlling = false;
        if (current(v)) {
          disable(false);
          await draw();
        }
      }
    }));
    const res = t.result || {};
    const approvalList = d.approvals || [];
    const requestStatus = live && t.control === 'stop' ? '已请求终止，等待执行器确认。' :
      live && t.status !== 'paused' && t.control === 'pause' ? '已请求暂停，等待执行器确认。' : '';
    v.innerHTML = `<section class="task-brief" aria-label="任务状态">
      <div>${tag(t.status)}${requestStatus ? `<p role="status">${requestStatus}</p>` : ''}</div>
      <dl><div><dt>执行 Bot</dt><dd>${esc(t.bot || '—')}${t.bot_version ? ` / v${esc(t.bot_version)}` : ''}</dd></div>
      <div><dt>发起人</dt><dd>${esc(t.requester || '—')}</dd></div><div><dt>来源</dt><dd>${esc(t.source || '—')}</dd></div>
      <div><dt>模型用量</dt><dd>${fmt.num(d.usage.model_calls)} 次 / ${fmt.num(Number(d.usage.tokens_in || 0) + Number(d.usage.tokens_out || 0))} tokens / ${fmt.cny(d.usage.cost)}</dd></div>
      ${t.confidence != null ? `<div><dt>置信度</dt><dd>${esc(t.confidence)}</dd></div>` : ''}</dl>
      ${t.error ? `<p class="task-error">${esc(t.error)}</p>` : ''}</section>
      ${approvalList.length ? `<section class="panel task-approvals" aria-labelledby="taskApprovals"><h2 id="taskApprovals">关联审批</h2><ul>
        ${approvalList.map(approval => `<li><span>${approval.can_open ? `<a href="${approvalHref(approval)}">${esc(approval.title)}</a>` : esc(approval.title)}</span>${tag(approval.status)}</li>`).join('')}</ul></section>` : ''}
      ${res.conclusion ? `<div class="panel"><h2>结论</h2><p><b>${esc(res.conclusion)}</b></p><ul>${(res.evidence || []).map((e) => `<li>${esc(e.text)} ${e.toolCall ? `<span class="tag">#${esc(e.toolCall.slice(0, 8))}</span>` : ''}</li>`).join('')}</ul>
        ${(res.findings || []).length ? `<h3>评审意见</h3><ul>${res.findings.map((f) => `<li>${esc(f.text)}</li>`).join('')}</ul>` : ''}<h3>方案</h3><ul>${(res.plan || []).map((p) => `<li>${esc(p)}</li>`).join('')}${(res.proposals || []).map((p) => `<li>${tag(p.status)} ${esc(p.summary)}</li>`).join('')}</ul><div class="hint">${esc(res.verified || '')}</div></div>` : ''}
      <div class="panel"><h2>任务输入</h2><div>${esc(t.input)}</div></div>
      ${taskRelations(d, {esc, tag, table})}
      <div class="grid2"><div class="panel"><h2>步骤</h2><ul class="steps">${d.steps.map((s) => `<li class="${s.status}"><b>${s.idx + 1}. ${esc(s.title)}</b> ${tag(s.status)} ${s.verified ? '<span class="tag ok">验证器确认</span>' : ''}
        <div class="hint">${esc(s.objective)} · 工具：${(s.tools || []).map(esc).join('、')} · 判据：${esc(s.criteria?.type)}${s.attempts > 1 ? ' · 尝试 ' + s.attempts + ' 次' : ''}</div></li>`).join('') || '<li>规划中…</li>'}</ul></div>
      <div class="panel"><h2>事件流</h2><div style="max-height:420px;overflow:auto">${table([['#', (e) => e.seq], ['时间', (e) => fmt.time(e.at).split(' ')[1]], ['事件', (e) => esc(e.kind)], ['详情', (e) => `<span class="hint">${esc(JSON.stringify(e.data)).slice(0, 160)}</span>`]], d.events)}</div></div></div>
      <div class="panel"><h2>工具调用（全部经工具网关）</h2>${table([['时间', (c) => fmt.time(c.created_at).split(' ')[1]], ['工具', (c) => `<b>${esc(c.tool)}</b> <span class="hint">#${c.id.slice(0, 8)}</span>`], ['风险', (c) => risk(c.risk)], ['策略', (c) => tag(c.decision)], ['结果', (c) => tag(c.status)],
        ['耗时', (c) => c.duration_ms + 'ms'], ['参数 / 预演 / 错误', (c) => `<details><summary class="hint">${esc(JSON.stringify(c.args)).slice(0, 90)}</summary><pre>${esc(JSON.stringify({ args: c.args, dryRun: c.dry_run, result: c.result, error: c.error || undefined }, null, 2))}</pre></details>`]], d.toolCalls)}</div>
      ${d.sessions.length ? `<div class="panel"><h2>沙箱会话录像</h2>${table([['时间', (s) => fmt.time(s.created_at).split(' ')[1]], ['命令', (s) => `<code>${esc(s.command).slice(0, 120)}</code>`], ['退出码', (s) => s.exit_code], ['耗时', (s) => s.duration_ms + 'ms'], ['', (s) => `<a data-cast="${s.id}">回放</a>`]], d.sessions)}<div class="term" id="term">选择一条会话回放（输出已脱敏）</div></div>` : ''}
      ${d.sandboxes.length ? `<div class="panel"><h2>沙箱</h2>${table([['ID', (s) => `<span class="hint">${s.id.slice(0, 12)}</span>`], ['级别', (s) => 'S' + s.level], ['镜像', (s) => esc(s.image)], ['状态', (s) => esc(s.status)], ['限制', (s) => `<span class="hint">${esc(JSON.stringify(s.limits))}</span>`], ['销毁', (s) => fmt.time(s.destroyed_at)]], d.sandboxes)}</div>` : ''}
      <div class="panel"><h2>审计记录</h2>${table([['#', (e) => e.seq], ['时间', (e) => fmt.time(e.at)], ['操作者', (e) => esc(e.actor)], ['代表', (e) => esc(e.onBehalfOf || '')], ['批准人', (e) => esc(e.approvedBy || '')], ['动作', (e) => esc(e.action)]], d.audit || [])}</div>`;
    v.querySelectorAll('[data-cast]').forEach((a) => (a.onclick = act(async () => { replay($('#term'), await api(`/api/sandbox-sessions/${a.dataset.cast}/cast`)); })));
    return live;
  };
  if (await draw()) poll(v, draw, 2000);
});

route('/admin/sandboxes', '沙箱', async (v) => {
  const { sandboxes, live } = await api('/api/sandboxes');
  v.innerHTML = `<div class="cards"><div class="card"><div class="k">活动沙箱</div><div class="v">${sandboxes.filter((s) => !s.destroyed_at).length}</div></div>
    <div class="card"><div class="k">预热池</div><div class="v">${esc(JSON.stringify(live?.pool || {}))}</div></div><div class="card"><div class="k">隔离级别</div><div class="v" style="font-size:16px">S1 加固容器</div><div class="hint">只读根、无网络、drop ALL、非 root、配额</div></div></div>
    <div class="panel">${table([['ID', (s) => `<span class="hint">${s.id.slice(0, 12)}</span>`], ['Bot', (s) => esc(s.bot)], ['级别', (s) => 'S' + s.level], ['镜像', (s) => esc(s.image)], ['会话', (s) => s.sessions], ['状态', (s) => esc(s.status)],
      ['创建', (s) => fmt.time(s.created_at)], ['销毁', (s) => s.destroyed_at ? fmt.time(s.destroyed_at) + ' · ' + esc(s.destroy_reason || '') : '—'], ['', (s) => `<a href="#/admin/tasks/${s.task_id}">任务</a>`]], sandboxes)}</div>`;
});

route('/admin/models', '模型网关', async (v) => {
  const d = await api('/api/models');
  v.innerHTML = `${d.offline ? '<div class="panel" style="background:#fffaeb">未配置模型供应商，使用内置离线确定性模型（演示/测试用）。在 WARDEN_MODELS 中配置 OpenAI 兼容端点（DeepSeek、通义、vLLM 等）。</div>' : ''}
    <div class="panel"><h2>供应商</h2>${table([['名称', (p) => esc(p.name)], ['模型', (p) => esc(p.model)], ['档位', (p) => esc(p.tier)], ['端点', (p) => esc(p.baseURL || p.baseUrl)], ['RPM', (p) => p.rpm || '—'], ['单价 (¥/百万 tokens)', (p) => `${p.priceIn ?? p.inputPrice ?? 0} / ${p.priceOut ?? p.outputPrice ?? 0}`]], d.providers || [])}</div>
    <div class="panel"><h2>本月按模型</h2>${table([['供应商', (r) => esc(r.provider)], ['模型', (r) => esc(r.model)], ['档位', (r) => esc(r.tier)], ['调用', (r) => r.calls], ['缓存命中', (r) => r.cached], ['失败', (r) => r.failed], ['输入/输出 tokens', (r) => `${fmt.num(r.tokens_in)} / ${fmt.num(r.tokens_out)}`], ['成本', (r) => fmt.cny(r.cost)], ['平均延迟', (r) => Math.round(r.avg_latency) + 'ms']], d.byModel)}</div>
    <div class="panel"><h2>本月按 Bot（预算）</h2>${table([['Bot', (r) => esc(r.bot)], ['成本', (r) => fmt.cny(r.cost)], ['预算', (r) => r.budget ? fmt.cny(r.budget) : '—'], ['使用率', (r) => r.budget ? Math.round(100 * r.cost / r.budget) + '%' : '—'], ['tokens', (r) => fmt.num(r.tokens)], ['沙箱时长', (r) => Number(r.sandbox_hours).toFixed(2) + ' h']], d.byBot)}</div>`;
});

route('/admin/audit', '审计', async (v, _, params) => {
  const target = params.target || '';
  const { entries } = await api('/api/audit?limit=300&target=' + encodeURIComponent(target));
  actions(`<input id="target" placeholder="按目标过滤，如 task:<id>" value="${esc(target)}" style="width:280px"><button id="verify" class="primary">校验哈希链</button>`);
  $('#target').onchange = (e) => go('#/admin/audit?target=' + encodeURIComponent(e.target.value));
  $('#verify').onclick = act(async () => { const r = await api('/api/audit/verify'); toast(r.ok ? `哈希链完整：${r.count} 条，链头 ${r.head.slice(0, 16)}…` : `哈希链断裂于第 ${r.brokenAt} 条！`); });
  v.innerHTML = `<div class="panel"><p class="hint">审计日志只追加、不可修改（数据库触发器拒绝 UPDATE/DELETE），每条记录包含上一条的哈希。</p>${table([['#', (e) => e.seq], ['时间', (e) => fmt.time(e.at)], ['操作者', (e) => esc(e.actor)], ['代表', (e) => esc(e.onBehalfOf || '')], ['批准人', (e) => esc(e.approvedBy || '')],
    ['动作', (e) => `<b>${esc(e.action)}</b>`], ['目标', (e) => `<a href="#/admin/audit?target=${encodeURIComponent(e.target)}">${esc(e.target)}</a>`], ['详情', (e) => `<details><summary class="hint">${esc(JSON.stringify(e.detail || {})).slice(0, 60)}</summary><pre>${esc(JSON.stringify(e.detail, null, 2))}</pre></details>`],
    ['哈希', (e) => `<span class="hint">${esc(e.hash).slice(0, 10)}</span>`]], entries)}</div>`;
});

route('/admin/estop', '急停', async (v) => {
  const [{ estops }, { bots }] = await Promise.all([api('/api/estop'), api('/api/bots')]);
  v.innerHTML = `<div class="panel"><h2>触发急停</h2><p class="hint">急停立即生效：工具网关拒绝新的调用、冻结相关沙箱、终止进行中的任务并吊销凭据。</p>
    <div class="row"><select id="scope" style="width:140px"><option value="bot">单个 Bot</option><option value="team">团队</option><option value="global">全局</option></select>
    <select id="tbot" style="width:220px">${bots.map((b) => `<option value="${b.id}">${esc(b.display_name)}</option>`).join('')}</select><input id="tteam" placeholder="团队" style="width:160px;display:none" value="${esc(me.team)}">
    <input id="reason" placeholder="原因（必填）" style="flex:1"><button class="danger" id="stop">急停</button></div></div>
    <div class="panel"><h2>急停记录</h2>${table([['范围', (e) => esc(e.scope)], ['目标', (e) => esc(e.target)], ['状态', (e) => e.active ? '<span class="tag bad">生效中</span>' : '<span class="tag">已解除</span>'], ['原因', (e) => esc(e.reason)], ['操作人', (e) => esc(e.actor)], ['时间', (e) => fmt.time(e.updated_at)],
      ['', (e) => e.active ? `<a data-release='${esc(JSON.stringify({ scope: e.scope, target: e.target }))}'>解除</a>` : '']], estops)}</div>`;
  $('#scope').onchange = (e) => { $('#tbot').style.display = e.target.value === 'bot' ? '' : 'none'; $('#tteam').style.display = e.target.value === 'team' ? '' : 'none'; };
  $('#stop').onclick = act(async () => {
    const scope = $('#scope').value, reason = $('#reason').value.trim(); if (!reason) throw new Error('请填写原因');
    if (scope === 'global' && !confirm('全局急停会停止所有 Bot，确定？')) return;
    const r = await api('/api/estop', { body: { scope, target: scope === 'bot' ? $('#tbot').value : $('#tteam').value, active: true, reason } }); toast(`已急停，终止 ${r.stoppedTasks} 个任务`); render();
  });
  v.querySelectorAll('[data-release]').forEach((a) => (a.onclick = act(async () => { await api('/api/estop', { body: { ...JSON.parse(a.dataset.release), active: false, reason: '解除急停' } }); toast('已解除'); render(); })));
});

registerConsole({route, api, esc, tag, table, fmt, toast, act, current, poll, user: () => me});
registerPlanConsole({route, api, esc, tag, table, fmt, toast, act, current, poll, user: () => me});
registerGovernanceCenter({route, api, esc, tag, table, fmt, toast, act, current, poll, user: () => me});
registerUsers({route, api, esc, tag, table, fmt, toast, act, current, poll, actions, user: () => me});
registerSkills({route, api, esc, tag, act, current, render, user: () => me});
registerWorkbench({route, api, esc, fmt, tag, actions, current, taskHref, botHref, poll, toast, go});
render();

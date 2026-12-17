// Warden console: user workbench + admin console. No build step, no external deps.
import { registerConsole, taskRelations } from './console.js';
import { renderShadow } from './shadow.js';
import { registerSkills } from './skills.js';
import { registerWorkbench } from './workbench.js';
import { bindQuickJump, jumpTrigger } from './jump.js';
import { registerPlanConsole } from './plan-console.js';
import { registerGovernanceCenter } from './governance-center.js';
import { registerUsers, renderPasswordChange } from './users.js';
import { registerInbox } from './inbox.js';
import { registerModels } from './models.js';
import { registerReviewers } from './reviewers.js';
import { renderPlanVsActual } from './execution-plan.js';
import { registerIntake } from './intake.js';
import { mountLive } from './live.js';
import { registerSso } from './sso.js';
import { registerEnvMap } from './envmap.js';
import { registerOnboard } from './onboard.js';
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
  if (!r.ok) throw Object.assign(new Error(data?.error?.message || data?.message || ('HTTP ' + r.status)), {status: r.status, code: data?.error?.code});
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
  rate_limited: ['已限流', 'warn'], digested: ['已入晨报', 'info'], notified: ['已通知', 'info'], dispatched: ['已派工', 'ok'], requested: ['已生成需求', 'info'],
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

let countTodo = async () => 0;
const hasRole = (...names) => (me?.roles || []).some(role => names.includes(role));
// 侧栏分组：[分组, [[链接, 名称, 可见性]]]。可见性：admin 仅管理员；sec 管理员/安全/审计；inbox 显示未读数；todo 显示待办数。
const NAV = [
  ['工作台', [['#/inbox', '我的待办', 'todo'], ['#/admin', '总览'], ['#/notifications', '通知', 'inbox'], ['#/requests/new', '下发任务'], ['#/requests', '我的需求'], ['#/apply', '申请 Bot']]],
  ['执行', [['#/console', '方案审阅'], ['#/admin/tasks', '任务'], ['#/missions', '任务网络'], ['#/schedules', '周期任务'], ['#/admin/sandboxes', '沙箱']]],
  ['治理', [['#/admin/bots', 'Bot'], ['#/admin/approvals', '审批记录'], ['#/memory', '记忆'], ['#/admin/audit', '审计', 'sec'], ['#/admin/estop', '急停'],
    ['#/governance', '治理中心'], ['#/admin/watch', '值守规则'], ['#/reviewers', '评审与通知']]],
  ['环境', [['#/envmap', '环境地图'], ['#/envmap/onboard', '接入环境', 'sec']]],
  ['系统', [['#/admin/models', '模型', 'sec'], ['#/admin/users', '用户', 'admin'], ['#/admin/sso', '身份接入', 'admin'], ['#/admin/metrics', '效率度量']]],
];
// 不在侧栏中的页面归属到哪个入口（面包屑与高亮）。
const PARENT = { '/plans/:id': '#/console', '/admin/tasks/:id': '#/admin/tasks', '/board': '#/admin/tasks', '/admin/bots/:id': '#/admin/bots',
  '/missions/:id': '#/missions', '/admin/missions': '#/missions', '/admin/watch/:id': '#/admin/watch', '/chat': '#/inbox', '/chat/:id': '#/inbox', '/digest': '#/notifications', '/skills': '#/console' };

const wordmark = '<span class="wordmark"><span class="brand-mark" aria-hidden="true">W</span>Warden</span>';
const visibleNav = () => NAV.map(([group, items]) => [group, items.filter(([, , badge]) => badge === 'admin' ? isAdmin() : badge !== 'sec' || isAdmin() || isSec())])
  .filter(([, items]) => items.length);

function renderNavigation(active, todo, unread) {
  return visibleNav().map(([group, items]) => `<div class="nav-group"><p>${group}</p><ul>${items
    .map(([href, title, badge]) => `<li><a href="${href}"${href === active ? ' class="active" aria-current="page"' : ''}>
      <span>${title}</span>${badge === 'todo' && todo ? `<span class="badge" aria-label="${esc(todo)} 项待办">${esc(todo)}</span>` : ''}
      ${badge === 'inbox' ? `<span id="unreadBadge" class="badge"${unread ? '' : ' hidden'}>${esc(unread)}</span>` : ''}</a></li>`).join('')}</ul></div>`).join('');
}

function bindMenu() {
  const menu = $('#menu');
  const shell = $('.layout');
  function setOpen(open) {
    shell.classList.toggle('nav-open', open);
    menu.setAttribute('aria-expanded', String(open));
    if (open) $('.side-nav a.active, .side-nav a')?.focus();
  }
  menu.onclick = () => setOpen(!shell.classList.contains('nav-open'));
  $('.scrim').onclick = () => { setOpen(false); menu.focus(); };
  shell.onkeydown = (event) => {
    if (event.key !== 'Escape' || event.target.closest('dialog') || !shell.classList.contains('nav-open') || !menu.offsetWidth) return;
    event.preventDefault();
    setOpen(false);
    menu.focus();
  };
  $('#sidebar').onclick = (event) => {
    if (!event.target.closest('a') || !menu.offsetWidth) return;
    setOpen(false);
  };
}

const SCOPE = { global: '全局', team: '团队', bot: 'Bot' };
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
  const hash = location.hash || '#/inbox';
  const [path, query] = hash.slice(1).split('?');
  if (/^\/(chat|bots|digest|skills)(?:\/|$)/.test(path)) {
    sessionStorage.setItem('wardenRouteNotice', '旧入口已迁移至方案审阅。');
    location.replace('#/console');
    return;
  }
  const params = Object.fromEntries(new URLSearchParams(query || ''));
  let r = routes[path], arg = null, key = path;
  if (!r) { for (const k of Object.keys(routes)) { if (k.endsWith('/:id') && path.startsWith(k.slice(0, -3)) && /^[\w-]+$/.test(path.slice(k.length - 3))) { r = routes[k]; key = k; arg = path.slice(k.length - 3); break; } } }
  if (!r) { r = routes['/inbox']; key = '/inbox'; }
  const [e, n, todo] = await Promise.all([api('/api/estop').catch(() => null),
    api('/api/notifications?unread=1&limit=1').catch(() => null), countTodo().catch(() => 0)]);
  if (version !== generation) return;
  const estops = (e?.estops || []).filter((x) => x.active);
  const active = PARENT[key] || '#' + key;
  const navEntry = visibleNav().flatMap(([group, items]) => items.map(([href, title]) => ({ group, href, title }))).find(x => x.href === active);
  const role = isAdmin() ? '管理员' : me.roles?.includes('security') ? '安全人员' : isSec() ? '审计员' : '成员';
  const displayName = me.displayName || me.username;
  const navScroll = $('.side-nav')?.scrollTop || 0;
  const notice = sessionStorage.getItem('wardenRouteNotice');
  sessionStorage.removeItem('wardenRouteNotice');
  const crumbs = [navEntry?.group || '工作台', navEntry && navEntry.href !== '#' + key ? `<a href="${navEntry.href}">${esc(navEntry.title)}</a>` : '', `<b id="crumbTitle">${esc(r.title)}</b>`].filter(Boolean);
  app.innerHTML = `<div class="layout">
    <a class="skip-link" href="#mainContent">跳到主内容</a>
    <aside class="side" id="sidebar" aria-label="侧边栏">
      <a class="side-brand" href="#/inbox" aria-label="Warden 我的待办">${wordmark}</a>
      <nav class="side-nav" aria-label="主导航">${renderNavigation(active, todo, n?.unread)}</nav>
      <div class="side-account"><div class="account-avatar" aria-hidden="true">${esc(Array.from(displayName || 'W')[0].toUpperCase())}</div>
        <div class="account-name"><b>${esc(displayName)}</b><span>${role}${me.team ? ' · ' + esc(me.team) : ''}</span></div>
        <button id="logout" type="button">退出</button>
      </div>
    </aside>
    <div class="scrim" aria-hidden="true"></div>
    <div class="main">
      <header class="topbar">
        <button id="menu" type="button" aria-controls="sidebar" aria-expanded="false" aria-label="菜单">☰ 菜单</button>
        <nav class="crumbs" aria-label="面包屑">${crumbs.map((c, i) => i === 0 ? `<span class="crumb-area">${esc(c)}</span>` : c).join('<span aria-hidden="true">/</span>')}</nav>
        <div class="top-status">${jumpTrigger()}
          <a class="estop-pill ${!e ? 'unknown' : estops.length ? 'on' : ''}" href="#/admin/estop">${!e ? '急停状态未知' : estops.length ? `急停中 ${estops.length}` : '运行正常'}</a>
          <span class="top-user">${esc(displayName)}</span></div>
      </header>
      ${estops.length ? `<div class="estop-banner" role="alert"><b>急停生效中</b><span>${estops.map((stop) => esc((SCOPE[stop.scope] || stop.scope) + (stop.scope === 'global' ? '' : '「' + stop.target + '」')) + '：' + esc(stop.reason)).join('；')}</span>
        <span>解除后原有执行授权不会恢复，须重新审批签发。</span><a href="#/admin/estop">查看急停</a></div>` : ''}
      ${notice ? `<div class="route-notice" role="status">${esc(notice)}</div>` : ''}
      <main class="page" id="mainContent">
        <div class="page-head"><div><h1 id="title" tabindex="-1">${esc(r.title)}</h1>${r.description ? `<p class="desc">${r.description}</p>` : ''}</div><div id="actions"></div></div>
        <div id="view"></div>
      </main>
    </div></div>`;
  const nav = $('.side-nav');
  nav.scrollTop = navScroll;
  $('.side-nav a.active')?.scrollIntoView({ block: 'nearest' });
  $('.skip-link').onclick = (event) => { event.preventDefault(); $('#title').focus(); };
  bindMenu();
  bindQuickJump($('.layout'), {api, esc, botHref,
    pages: visibleNav().flatMap(([area, entries]) => entries.map(([href, title]) => ({href, title, area})))});
  $('#logout').onclick = act(async () => { await api('/api/logout', { method: 'POST' }); me = null; render(true); });
  const v = $('#view'); v.generation = version;
  // 让模块改写标题时面包屑同步。
  new MutationObserver(() => { const c = $('#crumbTitle'); if (c) c.textContent = $('#title').textContent; }).observe($('#title'), { childList: true, characterData: true, subtree: true });
  if (moveFocus) {
    window.scrollTo(0, 0);
    $('#title').focus({ preventScroll: true });
  }
  try { await r.fn(v, arg, params); } catch (err) { if (current(v)) v.innerHTML = `<div class="panel err" role="alert">${esc(err.message)}</div>`; }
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

const SSO_ERRORS = {
  bad_state: '登录请求已失效或已使用，请重新点击企业账号登录。', idp_error: '企业身份服务没有完成登录（可能已取消），请重试。',
  no_code: '企业身份服务没有完成登录，请重试。', idp_unavailable: '暂时无法连接企业身份服务，请稍后重试或联系管理员。',
  sso_disabled: '企业账号登录未启用。', sso_misconfigured: '企业账号登录配置有误，请联系管理员。',
  token_failed: '企业身份服务拒绝了这次登录，请重试。', bad_token: '登录凭证校验失败，请重试。', userinfo_failed: '读取企业账号信息失败，请重试。',
  domain_not_allowed: '该企业账号的邮箱不在允许范围内，请联系管理员。', not_in_required_group: '你的企业账号未被授权使用本系统，请联系管理员。',
  no_account: '尚未为你开通账号，请联系管理员。', account_disabled: '账号已停用，请联系管理员。', server_error: '登录失败，请稍后重试。',
};
function renderLogin(moveFocus) {
  app.innerHTML = `<main class="sign-in">
    <div class="sign-in-entry">
      <form class="login" aria-labelledby="signInTitle">
        <div class="login-brand">${wordmark}</div>
        <h1 id="signInTitle">登录 Warden</h1>
        <p>使用平台分配的账号进入管理端。</p>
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
  // 企业账号登录：回调失败时带 ?sso_error= 回到首页，显示原因后从地址栏去掉。
  const ssoError = new URLSearchParams(location.search).get('sso_error');
  if (ssoError) {
    error.textContent = SSO_ERRORS[ssoError] || SSO_ERRORS.server_error;
    history.replaceState(null, '', location.pathname + location.hash);
  }
  fetch('/api/sso/status', { credentials: 'same-origin' }).then(r => r.ok ? r.json() : null).catch(() => null).then((st) => {
    if (!st?.enabled || !form.isConnected) return;
    const next = '/' + (location.hash || '');
    const box = document.createElement('div');
    box.className = 'sso-entry';
    box.innerHTML = `<a class="primary sso-button" href="/auth/sso/login?next=${encodeURIComponent(next)}">使用${esc(st.displayName || '企业账号')}登录</a>
      ${st.ssoOnly ? '<p class="hint">本系统已启用仅企业账号登录，密码登录仅供管理员应急使用。</p>' : '<div class="sso-or" aria-hidden="true"><span>或使用平台账号</span></div>'}`;
    $('h1', form).nextElementSibling.after(box);
    if (st.ssoOnly) {
      const local = Array.from(form.children).filter(el => !el.matches('.login-brand, h1, p, .sso-entry, .err'));
      const fold = document.createElement('details');
      fold.className = 'sso-local';
      fold.innerHTML = '<summary>管理员应急登录</summary>';
      local.forEach(el => fold.append(el));
      form.append(fold);
    }
  });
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
    ${(me.teams || []).length > 1 ? `<label for="applyTeam">归属团队</label><select id="applyTeam" name="team">${me.teams.map((t) => `<option value="${esc(t)}"${t === me.team ? ' selected' : ''}>${esc(t)}</option>`).join('')}</select><div class="hint">只能选择自己所属的团队。</div>` : ''}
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
    delegateTo: list(f.delegateTo.value), sandboxHours: Number(f.sandboxHours.value), prodChangeWindow: f.prodChangeWindow.value, monthlyTokensCNY: Number(f.monthlyTokensCNY.value) || 0, expiresDays: Number(f.expiresDays.value) || 0, justification: f.justification.value, team: f.team?.value || me.team });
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

route('/admin/approvals', '审批记录', async (v, _, params) => {
  const approvalId = params.id;
  const st = params.status ?? 'pending';
  const query = new URLSearchParams(approvalId ? {id: approvalId} : {status: st});
  const { approvals } = await api('/api/approvals?' + query);
  if (!current(v)) return;
  const kinds = { bot_application: 'Bot 申请', charter_change: 'Charter 变更', tool: '工具调用' };
  const title = approvalId ? '<div class="approval-back"><a href="#/admin/approvals">返回审批记录</a></div>' :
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

route('/admin/tasks', '任务', async (v, _, params) => {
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

// 执行授权下每个变更步骤的尝试记录：第 N 次 / 最多 M 次（1 次执行 + 授权允许的重试）。
const GRANT_RESULT = { pending: ['待回报', 'warn'], succeeded: ['成功', 'ok'], failed: ['失败', 'bad'], unknown: ['结果未知', 'warn'] };
const grantResult = (r) => { const [label, cls] = GRANT_RESULT[r] || [r, '']; return `<span class="tag ${cls}">${esc(label)}</span>`; };
function grantStepsPanel(list) {
  if (!list?.length) return '';
  const order = [];
  for (const u of list) if (!order.includes(u.tool)) order.push(u.tool);
  return `<section class="panel" aria-labelledby="grantSteps"><div class="panel-head"><h2 id="grantSteps">授权步骤执行记录</h2><span class="hint">变更步骤每次执行都记入执行授权；失败后才可在额度内重试</span></div>
    <ul class="grant-steps">${order.map((tool, i) => {
      const uses = list.filter((u) => u.tool === tool), lastUse = uses[uses.length - 1];
      return `<li><div class="grant-step-head"><b>步骤 ${i + 1}：<code>${esc(tool)}</code></b><span>第 ${esc(lastUse.attempt)} 次 / 最多 ${esc(lastUse.max_attempts)} 次</span>${grantResult(lastUse.result)}</div>
        <ol class="grant-attempts">${uses.map((u) => `<li><span>第 ${esc(u.attempt)} 次</span>${grantResult(u.result)}<time datetime="${esc(u.used_at)}">${esc(fmt.time(u.used_at))}</time>${u.result_at ? `<span class="hint">回报于 ${esc(fmt.time(u.result_at))}</span>` : ''}</li>`).join('')}</ol></li>`;
    }).join('')}</ul></section>`;
}

route('/admin/tasks/:id', '任务详情', async (v, id) => {
  await loadAuditNames();
  let sig = '', revision = 0, controlling = false;
  const actionLabels = {pause: '暂停', resume: '继续', stop: '终止'};
  // 实时进展面板常驻，详情重绘后放回顶部；任务状态变化时刷新详情。
  const live = mountLive({id, api, esc, fmt, toast, alive: () => current(v), onStatus: () => { sig = ''; draw().catch(() => {}); }});
  const draw = async () => {
    const request = ++revision;
    const d = await api('/api/tasks/' + id);
    if (!current(v)) return false;
    if (request !== revision) return;
    const t = d.task, running = ['blocked', 'queued', 'planning', 'running', 'waiting_approval', 'paused'].includes(t.status);
    live.update(d);
    const s2 = JSON.stringify(d);
    if (s2 === sig) return running; sig = s2;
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
    const requestStatus = running && t.control === 'stop' ? '已请求终止，等待执行器确认。' :
      running && t.status !== 'paused' && t.control === 'pause' ? '已请求暂停，等待执行器确认。' : '';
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
      ${grantStepsPanel(d.grantSteps)}
      <div id="plan-vs-actual"></div>
      ${d.sessions.length ? `<div class="panel"><h2>沙箱会话录像</h2>${table([['时间', (s) => fmt.time(s.created_at).split(' ')[1]], ['命令', (s) => `<code>${esc(s.command).slice(0, 120)}</code>`], ['退出码', (s) => s.exit_code], ['耗时', (s) => s.duration_ms + 'ms'], ['', (s) => `<a data-cast="${s.id}">回放</a>`]], d.sessions)}<div class="term" id="term">选择一条会话回放（输出已脱敏）</div></div>` : ''}
      ${d.sandboxes.length ? `<div class="panel"><h2>沙箱</h2>${table([['ID', (s) => `<span class="hint">${s.id.slice(0, 12)}</span>`], ['级别', (s) => 'S' + s.level], ['镜像', (s) => esc(s.image)], ['状态', (s) => esc(s.status)], ['限制', (s) => `<span class="hint">${esc(JSON.stringify(s.limits))}</span>`], ['销毁', (s) => fmt.time(s.destroyed_at)]], d.sandboxes)}</div>` : ''}
      <div class="panel"><h2>审计记录</h2>${table([['#', (e) => e.seq], ['时间', (e) => fmt.time(e.at)], ['操作者', (e) => `<span title="${esc(e.actor)}">${auditWho(e.actor)}</span>`], ['代表', (e) => e.onBehalfOf ? auditWho(e.onBehalfOf) : '—'], ['批准人', (e) => e.approvedBy ? auditWho(e.approvedBy) : '—'], ['动作', (e) => `<span title="${esc(e.action)}">${AUDIT_ACTION(e.action)}</span>`]], d.audit || [])}</div>`;
    renderPlanVsActual(v.querySelector('#plan-vs-actual'), d.planVsActual, {esc, fmt, tag});
    v.querySelector('.task-brief')?.after(live.el);
    v.querySelectorAll('[data-cast]').forEach((a) => (a.onclick = act(async () => { replay($('#term'), await api(`/api/sandbox-sessions/${a.dataset.cast}/cast`)); })));
    return running;
  };
  const again = await draw();
  live.start();
  // 有实时推送时详情只需低频刷新；推送断开时实时面板自行轮询。
  if (again) poll(v, draw, 10000);
});

route('/admin/sandboxes', '沙箱', async (v) => {
  const canPurge = me && (me.roles || []).some((r) => r === 'admin' || r === 'security');
  const { sandboxes, live, warmQuarantined } = await api('/api/sandboxes');
  if (!current(v)) return;
  // 隔离列表：已绑定沙箱的按沙箱 ID 清除；预热池里尚未分配的容器没有沙箱 ID，按容器 UID 清除。
  const quarantined = sandboxes.filter((s) => s.quarantined).map((s) => ({ key: s.id, label: s.id, kind: '沙箱', who: s.bot, image: s.image, at: s.quarantined_at || s.destroyed_at, reason: s.quarantine_reason, task: s.task_id }))
    .concat((warmQuarantined || []).map((c) => ({ key: c.container_uid, label: c.container_uid, kind: '预热容器', who: c.bot || '预热池', image: c.image, at: c.quarantined_at || c.created_at, reason: c.quarantine_reason, task: c.task_id })));
  const state = (s) => s.quarantined ? '<span class="tag bad">已隔离</span>' : s.destroy_reason === 'quarantined' ? '<span class="tag">隔离已清除</span>' : s.destroyed_at ? '<span class="tag">已销毁</span>' : tag(s.status);
  const REASON = { task_finished: '任务结束', idle: '空闲回收', quarantined: '隔离', ttl: '超时回收' };
  v.innerHTML = `<div class="cards"><div class="card"><div class="k">活动沙箱</div><div class="v">${sandboxes.filter((s) => !s.destroyed_at).length}</div></div>
    <div class="card"><div class="k">预热池</div><div class="v">${esc(Object.values(live?.pool || {}).reduce((a, b) => a + Number(b || 0), 0))}</div><div class="hint">${esc(Object.entries(live?.pool || {}).map(([k, n]) => k + '：' + n).join('，') || '无')}</div></div>
    <div class="card${quarantined.length ? ' alert' : ''}"><div class="k">隔离中</div><div class="v">${quarantined.length}</div><div class="hint">${quarantined.length ? '保留容器与工作卷供取证，需人工清除' : '没有被隔离的沙箱'}</div></div>
    <div class="card"><div class="k">隔离级别</div><div class="v" style="font-size:16px">S1 加固容器</div><div class="hint">只读根、无网络、drop ALL、非 root、配额</div></div></div>
    ${quarantined.length ? `<section class="panel" aria-labelledby="quarantineTitle"><div class="panel-head"><h2 id="quarantineTitle">隔离的沙箱</h2><span class="tag bad">${quarantined.length} 个待处理</span></div>
      <p class="hint">工作卷身份无法确认时，沙箱（或预热池中尚未分配的容器）会被隔离：容器和工作卷保留供取证，不再分配给任何任务。确认无需取证后再清除。</p>
      <ul class="quarantine-list">${quarantined.map((s) => `<li data-sandbox="${esc(s.key)}"><div class="meta"><b><span class="tag">${esc(s.kind)}</span> <code>${esc(s.label)}</code></b><span>${esc(s.who)} · ${esc(s.image)} · 隔离于 ${esc(fmt.time(s.at))}</span>
        <span class="bad-text">${esc(s.reason || '原因未记录')}</span></div>
        ${s.task ? `<a href="#/admin/tasks/${esc(s.task)}">任务</a>` : '<span class="hint">未分配任务</span>'}${canPurge ? `<button type="button" class="danger" data-purge="${esc(s.key)}">清除</button>` : ''}
        <div class="purge-confirm" hidden><p><b>清除后容器与工作卷将被删除，取证数据无法恢复。</b></p><input aria-label="清除原因" placeholder="原因（写入审计）" maxlength="200">
          <div class="row"><button type="button" class="danger" data-purge-ok>确认清除</button><button type="button" data-purge-cancel>取消</button></div><p class="err" role="alert" hidden></p></div></li>`).join('')}</ul></section>` : ''}
    <section class="panel flush" aria-labelledby="sandboxAll"><div class="panel-head"><h2 id="sandboxAll">全部沙箱</h2></div><div style="padding-top:12px">${table([['ID', (s) => `<code class="hint">${esc(s.id.slice(0, 16))}</code>`], ['Bot', (s) => esc(s.bot)], ['级别', (s) => 'S' + esc(s.level)], ['镜像', (s) => esc(s.image)], ['会话', (s) => s.sessions], ['状态', state],
      ['创建', (s) => fmt.time(s.created_at)], ['销毁', (s) => s.destroyed_at ? fmt.time(s.destroyed_at) + (s.destroy_reason ? ' · ' + esc(REASON[s.destroy_reason] || s.destroy_reason) : '') : '—'], ['', (s) => `<a href="#/admin/tasks/${esc(s.task_id)}">任务</a>`]], sandboxes)}</div></section>`;
  v.querySelectorAll('[data-purge]').forEach((b) => {
    const li = b.closest('li'), box = li.querySelector('.purge-confirm'), err = box.querySelector('.err');
    b.onclick = () => { box.hidden = false; b.hidden = true; box.querySelector('input').focus(); };
    box.querySelector('[data-purge-cancel]').onclick = () => { box.hidden = true; b.hidden = false; b.focus(); };
    const ok = box.querySelector('[data-purge-ok]');
    ok.onclick = async () => {
      ok.disabled = true; err.hidden = true;
      try {
        await api(`/api/sandboxes/${encodeURIComponent(b.dataset.purge)}/purge`, { body: { confirm: true, reason: box.querySelector('input').value.trim() } });
        toast('隔离资源已清除'); render();
      } catch (e) { err.textContent = '清除失败：' + e.message; err.hidden = false; ok.disabled = false; }
    };
  });
});

// ---------- 管理端 ----------
const stat = (label, value, sub = '', href = '', cls = '') => `<${href ? `a href="${href}"` : 'div'} class="stat ${cls}"><div class="k">${label}</div><div class="v">${value}</div>${sub ? `<div class="sub">${sub}</div>` : ''}</${href ? 'a' : 'div'}>`;
const meter = (ratio) => `<div class="meter ${ratio >= 1 ? 'bad' : ratio >= .8 ? 'warn' : ''}" aria-hidden="true"><i style="width:${Math.min(100, Math.round(ratio * 100))}%"></i></div>`;
const AUDIT_ACTIONS = {
  'user.login': '登录', 'user.logout': '退出登录', 'user.create': '创建用户', 'user.update': '修改用户', 'user.disable': '停用用户', 'user.password_reset': '重置密码',
  'user.password_change': '修改密码', 'user.bootstrap_admin': '初始化管理员', 'estop.activate': '触发急停', 'estop.release': '解除急停', 'estop.partial': '急停部分生效',
  'run.delivery': '派发执行', 'task.create': '创建任务', 'tool.execute': '执行工具', 'approval.request': '发起审批', 'approval.decide': '审批决定',
  'memory.submit': '提交记忆候选', 'memory.approve': '收录记忆', 'memory.reject': '拒绝记忆候选', 'memory.forget': '遗忘记忆',
  'plan.submit': '提交方案', 'plan.revision.create': '提交方案修订', 'plan.approve': '批准方案', 'plan.reject': '拒绝方案', 'plan.return': '退回方案', 'plan.revise': '修订方案',
  'grant.issue': '签发执行授权', 'grant.consume': '使用执行授权', 'grant.revoke': '撤销执行授权', 'lease.issue': '发放凭据租约', 'lease.revoke': '收回凭据租约',
  'bot.apply': '申请 Bot', 'bot.create': '创建 Bot', 'bot.rollback': '回滚 Bot 版本', 'bot.trust': '调整自主等级', 'bot.lifecycle': '变更 Bot 状态',
  'charter.propose': '提交 Charter 变更', 'charter.activate': '启用 Charter', 'eval.replay': '离线评测回放', 'sandbox.create': '创建沙箱', 'sandbox.destroy': '销毁沙箱', 'sandbox.quarantine': '隔离沙箱', 'sandbox.quarantine.purge_requested': '请求清除隔离沙箱', 'sandbox.quarantine.purged': '清除隔离沙箱',
  'model.config.update': '修改模型配置', 'model.config.reencrypt': '重新加密模型密钥', 'model.budget.update': '调整模型预算',
  'schedule.create': '创建周期任务', 'schedule.suspend': '暂停周期任务', 'watch.create': '创建值守规则', 'watch.update': '修改值守规则', 'watch.rotate': '轮换值守令牌',
  'shadow.start': '开始影子期', 'shadow.observe': '记录影子观察', 'shadow.propose': '提出转正建议', 'shadow.promote': '影子期转正', 'mission.stop': '终止任务网络', 'mission.finish': '任务网络完成',
  'connection.put': '更新外部连接', 'signal.notified': '告警已通知', 'backup.drill': '备份演练',
  'sso.login': '企业账号登录', 'sso.login_denied': '企业账号登录被拒', 'sso.user_provision': '企业账号开通', 'sso.user_link': '关联企业账号',
  'sso.groups_sync': '按组同步团队与角色', 'sso.config_update': '修改身份接入配置', 'sso.test': '测试身份服务连接', 'sso.mapping_save': '保存组映射',
  'sso.mapping_delete': '删除组映射', 'sso.sync': '停用离职与长期未登录账号', 'user.departed': '标记离职', 'user.departed_clear': '取消离职标记',
};
const AUDIT_ACTION = (a) => esc(AUDIT_ACTIONS[a] || a);
const AUDIT_TARGET = { task: '任务', bot: 'Bot', user: '用户', memory: '记忆', plan: '方案', team: '团队', approval: '审批', grant: '执行授权', sandbox: '沙箱', container: '容器', mission: '任务网络', watch: '值守规则', schedule: '周期任务', model: '模型', system: '系统', sso: '身份接入', sso_mapping: '组映射' };
// 审计主体的显示名：优先用户名 / Bot 名，取不到就显示类型加截短的 ID。
const auditNames = new Map();
async function loadAuditNames() {
  const [bots, users] = await Promise.all([api('/api/bots').catch(() => null), isAdmin() ? api('/api/admin/users').catch(() => null) : null]);
  for (const b of bots?.bots || []) { auditNames.set('bot:' + b.id, b.display_name || b.name); auditNames.set('bot:' + b.name, b.display_name || b.name); }
  for (const u of users?.users || []) { const n = u.display_name || u.displayName || u.username; auditNames.set('user:' + u.id, n); auditNames.set('user:' + u.username, n); }
}
const auditWho = (v) => {
  const raw = String(v || ''), m = /^(\w+):(.+)$/.exec(raw);
  if (!m) return esc(raw || '—');
  if (auditNames.has(raw)) return esc(({ bot: 'Bot ', memory: '记忆 ' }[m[1]] || '') + auditNames.get(raw));
  const id = /^[0-9a-f-]{32,36}$/i.test(m[2]) ? m[2].slice(0, 8) + '…' : m[2].length > 24 ? m[2].slice(0, 20) + '…' : m[2];
  return esc(m[1] === 'user' && !/^[0-9a-f-]{32,36}$/i.test(m[2]) ? id : (AUDIT_TARGET[m[1]] || m[1]) + ' ' + id);
};

route('/admin', '总览', async (v) => {
  let last;
  const draw = async () => {
    const [o, budgets, audit, estop] = await Promise.all([api('/api/overview'), api('/api/models/budgets').catch(() => null),
      isAdmin() || isSec() ? api('/api/audit?limit=8').catch(() => null) : null, api('/api/estop').catch(() => null), last ? null : loadAuditNames()]);
    if (!current(v)) return;
    // 记忆目标显示键名（服务端按记忆 / 候选 ID 解析），取不到时 auditWho 回退为截短 ID。
    for (const [k, n] of Object.entries(audit?.targetNames || {})) auditNames.set(k, n);
    const next = JSON.stringify([o, budgets, audit, estop]);
    if (next === last) return;
    last = next;
    const s = o.stats || {};
    const active = (estop?.estops || []).filter(x => x.active);
    const limit = (budgets?.budgets || []).reduce((sum, b) => sum + Number(b.limitCNY || 0), 0);
    const spent = Number(s.modelcostmonth || 0);
    v.innerHTML = `<div class="stats">
        ${stat('运行中任务', fmt.num(s.active), `最近 24 小时新建 ${fmt.num(s.tasks24h)}`, '#/admin/tasks?status=running')}
        ${stat('待审', fmt.num(s.pendingapprovals), '审批与方案', '#/inbox')}
        ${stat('今日执行', fmt.num(s.tasks24h), `运行中 Bot ${fmt.num(s.running)} / ${fmt.num(s.bots)}`, '#/admin/tasks')}
        ${stat('本月预算使用', fmt.cny(spent), limit ? `预算 ${fmt.cny(limit)}，已用 ${Math.round(100 * spent / limit)}%${meter(spent / limit)}` : '未设置月度预算', '#/admin/models')}
        ${stat('急停状态', active.length ? `生效 ${active.length} 项` : '未触发', active.length ? esc(active.map(x => SCOPE[x.scope] || x.scope).join('、')) : '所有 Bot 正常接收任务', '#/admin/estop', active.length ? 'alert' : '')}
      </div>
      <div class="split">
        <section class="panel" aria-labelledby="recentTasks"><div class="panel-head"><h2 id="recentTasks">最近任务</h2><a href="#/admin/tasks">全部任务</a></div>
          ${o.recentTasks?.length ? `<ul class="activity-list">${o.recentTasks.slice(0, 8).map(t => `<li><div class="what">${taskLink(t)}<span class="hint">${esc(t.bot)}</span></div>${tag(t.status)}<time datetime="${esc(t.created_at)}">${fmt.ago(t.created_at)}</time></li>`).join('')}</ul>` : '<p class="muted">还没有任务记录。</p>'}
        </section>
        <section class="panel" aria-labelledby="recentAudit"><div class="panel-head"><h2 id="recentAudit">最近活动</h2>${audit ? '<a href="#/admin/audit">审计</a>' : ''}</div>
          ${audit?.entries?.length ? `<ul class="activity-list">${audit.entries.map(e => `<li><div class="what"><b>${AUDIT_ACTION(e.action)}</b><span class="hint">${auditWho(e.actor)}${e.target ? ' → ' + auditWho(e.target) : ''}</span></div><time datetime="${esc(e.at)}">${fmt.ago(e.at)}</time></li>`).join('')}</ul>`
            : `<dl class="facts"><div><dt>7 日完成</dt><dd>${fmt.num(s.completed7d)}</dd></div><div><dt>7 日转人工</dt><dd>${fmt.num(s.escalated7d)}</dd></div><div><dt>活动沙箱</dt><dd>${fmt.num(s.sandboxes)}</dd></div></dl>`}
        </section>
      </div>`;
  };
  await draw(); poll(v, draw, 5000);
}, { description: '运行概况、待审事项与急停状态。' });

route('/admin/bots', 'Bot', async (v) => {
  const { bots } = await api('/api/bots');
  if (!current(v)) return;
  actions('<a class="btn primary" href="#/apply">申请 Bot</a>');
  v.innerHTML = `<div class="panel flush">${table([['Bot', (b) => `<a class="table-title" href="${botHref(b)}">${esc(b.display_name || b.name)}</a><div class="hint">${esc(b.name)}</div>`],
    ['角色', (b) => esc(b.role || '—')], ['负责人 / 团队', (b) => esc(b.owner) + (b.team ? ' / ' + esc(b.team) : '')],
    ['状态', (b) => tag(b.status)], ['自主等级', (b) => level(b.trust_level)], ['版本', (b) => 'v' + esc(b.current_version)],
    ['完成 / 任务', (b) => `${fmt.num(b.completed)} / ${fmt.num(b.tasks)}`], ['本月成本', (b) => fmt.cny(b.cost_month)], ['到期', (b) => fmt.time(b.expires_at).split(' ')[0]]], bots, true)}</div>`;
  bindRows(v, bots, (b) => go('#/admin/bots/' + b.id));
}, { description: 'Bot 的负责人、运行状态和版本。' });

// 从 Charter YAML 中取出某个键的列表值（支持 [a, b] 与逐行 - a 两种写法）。
function yamlList(yaml, key) {
  const text = String(yaml || '');
  const inline = new RegExp('^\\s*' + key + ':\\s*\\[([^\\]]*)\\]', 'm').exec(text);
  if (inline) return inline[1].split(',').map(x => x.trim().replace(/^["']|["']$/g, '')).filter(Boolean);
  const block = new RegExp('^(\\s*)' + key + ':\\s*\\n((?:\\1\\s*- .*\\n?)+)', 'm').exec(text);
  return block ? block[2].split('\n').map(x => x.replace(/^\s*-\s*/, '').trim().replace(/^["']|["']$/g, '')).filter(Boolean) : [];
}
function yamlValue(yaml, key) { const m = new RegExp('^\\s*' + key + ':\\s*([^\\n\\[{]+)$', 'm').exec(String(yaml || '')); return m ? m[1].trim().replace(/^["']|["']$/g, '') : ''; }
const chips = (list, tone = '') => list.length ? `<div class="row">${list.map(x => `<span class="tag ${tone}"><code>${esc(x)}</code></span>`).join('')}</div>` : '<p class="muted">无</p>';

route('/admin/bots/:id', 'Bot 详情', async (v, id, params) => {
  const d = await api('/api/bots/' + id);
  if (!current(v)) return;
  const b = d.bot, tab = params.tab || 'overview', owner = b.owner_id === me.id;
  $('#title').textContent = `${b.display_name}（${b.name}）`;
  const botPath = '/api/bots/' + encodeURIComponent(b.id), detailLink = '#/admin/bots/' + encodeURIComponent(b.id);
  const tabs = [['overview', '基本信息'], ['charter', 'Charter 与版本'], ['tools', '工具边界'], ['tasks', '最近任务'], ['memory', '记忆'], ['evals', '评测'], ['shadow', '影子期'], ['trust', '自主等级']];
  const tabBar = `<nav class="tabs" aria-label="Bot 详情">${tabs.map(([key, label]) =>
    `<a href="${detailLink}?tab=${key}" ${key === tab ? 'class="active" aria-current="page"' : ''}>${label}</a>`).join('')}</nav>`;
  actions([
    b.status === 'running' ? `<a class="button primary" href="#/requests/new?bot=${encodeURIComponent(b.name)}">给它下任务</a>` : '',
    b.status === 'running' ? `<button data-l="pause">暂停</button>` : '', ['paused', 'degraded'].includes(b.status) ? `<button data-l="resume">恢复</button>` : '',
    b.status !== 'retired' ? `<button data-l="retire">退役</button>` : '', `<button class="danger" id="estopBot">急停此 Bot</button>`,
  ].join(''));
  document.querySelectorAll('[data-l]').forEach((x) => (x.onclick = act(async () => {
    if (x.dataset.l === 'retire' && !confirm('退役后 Bot 不再接收任务，确定？')) return;
    await api(`/api/bots/${b.id}/lifecycle`, { body: { action: x.dataset.l } }); toast('已更新'); render();
  })));
  $('#estopBot').onclick = act(async () => { const reason = prompt('急停原因（必填）'); if (!reason?.trim()) return; await api('/api/estop', { body: { scope: 'bot', target: b.id, active: true, reason: reason.trim() } }); toast('已急停'); render(); });
  if (tab === 'shadow') {
    v.innerHTML = tabBar + '<div id="shadowView"></div>';
    return renderShadow(v.querySelector('#shadowView'), {
      path: botPath + '/shadow', link: detailLink + '?tab=shadow', page: params.page,
      api, esc, fmt, current: () => current(v), admin: isAdmin(), reviewer: isAdmin() || me.roles?.includes('security'),
    });
  }
  const activeVersion = d.versions.find((x) => x.version === b.current_version) || d.versions[0] || {};
  const yaml = activeVersion.yaml || '';
  let body = '';
  if (tab === 'overview') {
    const budgets = await api('/api/models/budgets').catch(() => null);
    if (!current(v)) return;
    const budget = (budgets?.budgets || []).find(x => x.botId === b.id);
    const spent = Number(budget?.spentCNY ?? d.stats.cost_month ?? 0);
    body = `<section class="panel"><h2>基本信息</h2><dl class="facts">${[['状态', tag(b.status)], ['角色', esc(b.role || '—')], ['负责人', esc(b.owner || '—')], ['团队', esc(b.team || '—')],
      ['自主等级', level(b.trust_level)], ['当前版本', 'v' + esc(b.current_version)], ['创建', esc(fmt.time(b.created_at))], ['到期', esc(fmt.time(b.expires_at).split(' ')[0])]]
      .map(([k, val]) => `<div><dt>${k}</dt><dd>${val}</dd></div>`).join('')}</dl></section>
      <div class="stats">${stat('本月模型成本', fmt.cny(spent), budget?.limitCNY ? `预算 ${fmt.cny(budget.limitCNY)}${meter(spent / budget.limitCNY)}` : '未设置月度预算')}
        ${stat('本月沙箱时长', Number(d.stats.sandbox_hours || 0).toFixed(2) + ' 小时')}${stat('工具调用', fmt.num(d.stats.tool_calls), `被拒绝 ${fmt.num(d.stats.denied)} 次`)}</div>
      <section class="panel flush"><div class="panel-head"><h2>最近任务</h2><a href="${detailLink}?tab=tasks">全部</a></div><div style="padding-top:12px">${table([['任务', taskLink], ['状态', (t) => tag(t.status)], ['创建', (t) => fmt.time(t.created_at)]], d.tasks.slice(0, 5), true)}</div></section>`;
  } else if (tab === 'charter') {
    body = `<section class="panel"><h2>生效 Charter（v${esc(activeVersion.version)}）</h2><pre>${esc(yaml)}</pre><details><summary>系统提示词</summary><pre>${esc(activeVersion.prompt)}</pre></details></section>
      <section class="panel"><h2>版本历史</h2>${table([['版本', (x) => 'v' + x.version], ['状态', (x) => tag(x.status)], ['说明', (x) => esc(x.change_note)], ['摘要', (x) => `<code>${esc(String(x.digest).slice(0, 12))}</code>`],
      ['创建', (x) => fmt.time(x.created_at)], ['', (x) => `<a data-diff="${x.version}">与生效版对比</a>${isAdmin() && x.version !== b.current_version && ['superseded', 'active'].includes(x.status) ? ` · <a data-rb="${x.version}">回滚到此版本</a>` : ''}`]], d.versions)}
      <div id="diff"></div></section>
      ${owner || isAdmin() ? `<section class="panel"><h2>提交新版本（需管理员审批）</h2><label for="yaml">Charter</label><textarea id="yaml" style="min-height:320px" class="mono">${esc(yaml)}</textarea><label for="note">变更说明</label><input id="note"><div class="form-actions"><button class="primary" id="propose">提交审批</button></div></section>` : ''}`;
  } else if (tab === 'tools') {
    body = `<section class="panel"><h2>工具边界</h2><p class="hint">取自生效 Charter（v${esc(activeVersion.version)}）。所有工具调用都经过工具网关按此边界与策略判定。</p>
      <h3>允许的工具</h3>${chips(yamlList(yaml, 'allow'), 'ok')}<h3>禁止的工具</h3>${chips(yamlList(yaml, 'deny'), 'bad')}
      <h3>目标范围</h3><dl class="facts">${[['集群', 'clusters'], ['命名空间', 'namespaces'], ['仓库', 'repos']].map(([k, key]) => `<div><dt>${k}</dt><dd>${esc(yamlList(yaml, key).join('、') || '—')}</dd></div>`).join('')}</dl>
      <h3>风险策略</h3><dl class="facts"><div><dt>变更操作</dt><dd>${tag(yamlValue(yaml, 'change') || '—')}</dd></div><div><dt>高危操作</dt><dd>${tag(yamlValue(yaml, 'high') || '—')}</dd></div>
        <div><dt>沙箱上限</dt><dd>${esc(yamlValue(yaml, 'maxLevel') || '—')}</dd></div></dl></section>`;
  } else if (tab === 'tasks') {
    body = `<div class="panel flush">${table([['任务', taskLink], ['状态', (t) => tag(t.status)], ['置信度', (t) => t.confidence ?? '—'], ['创建', (t) => fmt.time(t.created_at)]], d.tasks, true)}</div>`;
  } else if (tab === 'memory') {
    const [mem, cand] = await Promise.all([api('/api/memory/recall?scope_type=bot&scope_id=' + encodeURIComponent(b.id)).catch(e => ({ error: e })), api('/api/memory/candidates?limit=100').catch(() => null)]);
    if (!current(v)) return;
    const pending = (cand?.candidates || []).filter(c => c.status === 'pending' && (c.source_bot_id === b.id || (c.scope_type === 'bot' && c.scope_id === b.id)));
    body = `<section class="panel"><div class="panel-head"><h2>已收录记忆</h2></div>${mem.error ? `<p class="muted">${esc(mem.error.message)}</p>` :
      table([['键', (m) => `<code>${esc(m.key)}</code>`], ['内容', (m) => esc(m.content)], ['状态', (m) => tag(m.status)], ['收录时间', (m) => fmt.time(m.createdAt || m.created_at)]], mem.memories || [])}</section>
      <section class="panel"><div class="panel-head"><h2>待审候选</h2><a href="#/inbox?type=memory">去待办处理</a></div>${table([['键', (c) => `<code>${esc(c.key)}</code>`], ['内容', (c) => esc(c.content)], ['提交', (c) => fmt.time(c.created_at)]], pending)}</section>`;
  } else if (tab === 'evals') {
    body = `<div class="panel"><h2>评测集</h2>${table([['评测集', (e) => esc(e.name)], ['用例数', (e) => e.cases], ['最近得分', (e) => e.last_score ?? '未运行']], d.evals)}
      <p class="hint">使用当前版本的 Charter 和固定样本离线回放，不调用真实工具，不作为自动提权依据。</p>${owner || isAdmin() ? `<button id="replayEval">运行离线回放</button>` : ''}<div id="replayResult" aria-live="polite"></div></div>`;
  } else {
    body = `<div class="panel"><h2>自主等级变化</h2>${table([['时间', (t) => fmt.time(t.created_at)], ['变化', (t) => `L${t.from_level} → L${t.to_level}`], ['原因', (t) => esc(t.reason)], ['操作人', (t) => esc(t.actor)]], d.trust)}</div>
      ${isAdmin() ? `<div class="panel"><h2>调整自主等级</h2><div class="row"><select id="lv" style="width:160px" aria-label="自主等级">${[0, 1, 2, 3, 4].map((n) => `<option value="${n}" ${n === b.trust_level ? 'selected' : ''}>L${n}</option>`).join('')}</select><input id="reason" aria-label="原因" placeholder="原因" style="flex:1"><button class="primary" id="setTrust">保存</button></div></div>` : ''}`;
  }
  v.innerHTML = tabBar + body;
  bindRows(v, d.tasks, (t) => go('#/admin/tasks/' + t.id));
  v.querySelectorAll('[data-diff]').forEach((a) => (a.onclick = () => { const x = d.versions.find((y) => y.version === Number(a.dataset.diff)); $('#diff').innerHTML = `<h3>v${activeVersion.version} → v${x.version}</h3>` + lineDiff(activeVersion.yaml, x.yaml); }));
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

route('/memory', '记忆', async (v, _, params) => {
  const st = params.status ?? 'pending';
  const [{ candidates }, { bots }] = await Promise.all([api('/api/memory/candidates?limit=100'), api('/api/bots').catch(() => ({ bots: [] }))]);
  if (!current(v)) return;
  const names = new Map(bots.map(b => [b.id, b.display_name || b.name]));
  const rows = candidates.filter(c => !st || c.status === st);
  v.innerHTML = `<nav class="tabs" aria-label="候选状态">${[['pending', '待审'], ['approved', '已收录'], ['rejected', '已拒绝'], ['', '全部']].map(([k, t]) => `<a href="#/memory?status=${k}"${k === st ? ' class="active" aria-current="page"' : ''}>${t}</a>`).join('')}</nav>
    <div class="panel flush">${table([['键', (c) => `<code>${esc(c.key)}</code>`], ['内容', (c) => esc(String(c.content || '').slice(0, 120))], ['来源 Bot', (c) => esc(names.get(c.source_bot_id) || '—')],
      ['范围', (c) => esc(({ bot: 'Bot', team: '团队', user: '个人', global: '全局' }[c.scope_type] || c.scope_type))], ['状态', (c) => tag(c.status)], ['提交', (c) => fmt.time(c.created_at)],
      ['', (c) => c.status === 'pending' ? `<a href="#/inbox?item=${encodeURIComponent('memory:' + c.id)}">处理</a>` : '']], rows)}</div>`;
}, { description: 'Bot 提交的记忆候选，经审核后才会被收录和召回。' });

route('/admin/audit', '审计', async (v, _, params) => {
  const target = params.target || '', actor = params.actor || '', action = params.action || '';
  const [{ entries, targetNames }, verify] = await Promise.all([api('/api/audit?limit=300&target=' + encodeURIComponent(target)), api('/api/audit/verify').catch(e => ({ error: e })), loadAuditNames()]);
  if (!current(v)) return;
  for (const [k, n] of Object.entries(targetNames || {})) auditNames.set(k, n);
  const rows = entries.filter(e => (!actor || String(e.actor).includes(actor)) && (!action || (e.action + (AUDIT_ACTIONS[e.action] || '')).includes(action)));
  const status = verify.error ? `<div class="notice warn">审计链校验暂不可用：${esc(verify.error.message)}</div>` : verify.ok
    ? `<div class="notice" role="status"><b>审计链完整</b> · 共 ${fmt.num(verify.count)} 条记录，链头 <code>${esc(String(verify.head || '').slice(0, 16))}</code>。记录只追加、不可修改，每条包含上一条的哈希。</div>`
    : `<div class="notice bad" role="alert"><b>审计链断裂</b> · 第 ${esc(verify.brokenAt)} 条记录与前序哈希不一致，请立即排查。</div>`;
  actions('<button id="verify" type="button">重新校验</button>');
  $('#verify').onclick = () => render();
  v.innerHTML = `${status}
    <form class="toolbar" id="auditFilter" role="search"><label class="sr" for="fTarget" hidden>目标</label>
      <input id="fTarget" name="target" placeholder="目标，如 task:… 或 bot:…" value="${esc(target)}" aria-label="按目标筛选">
      <input id="fActor" name="actor" placeholder="操作者" value="${esc(actor)}" aria-label="按操作者筛选">
      <input id="fAction" name="action" placeholder="动作" value="${esc(action)}" aria-label="按动作筛选">
      <button class="primary">筛选</button>${target || actor || action ? '<a href="#/admin/audit">清除</a>' : ''}<span class="grow"></span><span class="hint">显示 ${rows.length} / ${entries.length} 条</span></form>
    <div class="panel flush">${table([['#', (e) => e.seq], ['时间', (e) => fmt.time(e.at)], ['操作者', (e) => `<span title="${esc(e.actor)}">${auditWho(e.actor)}</span>`], ['代表', (e) => e.onBehalfOf ? auditWho(e.onBehalfOf) : '—'], ['批准人', (e) => e.approvedBy ? auditWho(e.approvedBy) : '—'],
    ['动作', (e) => `<b title="${esc(e.action)}">${AUDIT_ACTION(e.action)}</b>`], ['目标', (e) => e.target ? `<a href="#/admin/audit?target=${encodeURIComponent(e.target)}" title="${esc(e.target)}">${auditWho(e.target)}</a>` : '—'],
    ['详情', (e) => `<details><summary>查看</summary><pre>${esc(JSON.stringify(e.detail, null, 2))}</pre></details>`], ['哈希', (e) => `<code>${esc(String(e.hash || '').slice(0, 10))}</code>`]], rows)}</div>`;
  $('#auditFilter').onsubmit = (event) => {
    event.preventDefault();
    const f = event.target, q = new URLSearchParams();
    for (const k of ['target', 'actor', 'action']) if (f.elements[k].value.trim()) q.set(k, f.elements[k].value.trim());
    go('#/admin/audit' + (q.size ? '?' + q : ''));
  };
}, { description: '只追加的操作记录与哈希链校验。' });

route('/admin/estop', '急停', async (v) => {
  const [{ estops }, { bots }] = await Promise.all([api('/api/estop'), api('/api/bots')]);
  if (!current(v)) return;
  const active = estops.filter(e => e.active);
  const canRelease = hasRole('admin', 'security');
  const botName = new Map(bots.map(b => [b.id, b.display_name || b.name]));
  const targetName = (e) => e.scope === 'global' ? '全部 Bot' : e.scope === 'bot' ? botName.get(e.target) || e.target : e.target;
  v.innerHTML = `<section class="panel" aria-labelledby="estopNow"><div class="panel-head"><h2 id="estopNow">当前状态</h2>${active.length ? '<span class="tag bad">急停生效中</span>' : '<span class="tag ok">运行正常</span>'}</div>
      ${active.length ? table([['范围', (e) => esc(SCOPE[e.scope] || e.scope)], ['对象', (e) => esc(targetName(e))], ['原因', (e) => esc(e.reason)], ['触发人', (e) => esc(e.actor)], ['触发时间', (e) => fmt.time(e.updated_at)],
        ['', (e) => canRelease ? `<button type="button" data-release='${esc(JSON.stringify({ scope: e.scope, target: e.target }))}'>解除</button>` : '<span class="hint">仅管理员或安全人员可解除</span>']], active)
        : '<p class="muted">没有生效中的急停，所有 Bot 正常接收任务。</p>'}
      ${active.length ? '<p class="hint">解除后原有执行授权不会恢复，须重新审批签发。</p>' : ''}</section>
    <section class="panel" aria-labelledby="estopTrigger"><h2 id="estopTrigger">触发急停</h2>
      <p class="hint">立即生效：工具网关拒绝新的调用，冻结相关沙箱，终止进行中的任务并吊销凭据。</p>
      <div class="form-grid"><div><label for="scope">范围</label><select id="scope"><option value="bot">单个 Bot</option><option value="team">团队</option><option value="global">全局</option></select></div>
        <div><label for="tbot" id="targetLabel">对象</label><select id="tbot">${bots.map((b) => `<option value="${esc(b.id)}">${esc(b.display_name || b.name)}</option>`).join('')}</select>
        <input id="tteam" aria-labelledby="targetLabel" placeholder="团队名称" hidden value="${esc(me.team || '')}"><input id="tglobal" aria-labelledby="targetLabel" value="全部 Bot" disabled hidden></div></div>
      <label for="reason">原因（必填）</label><input id="reason" maxlength="500">
      <div class="form-actions"><button class="danger" id="stop" type="button">触发急停</button></div></section>
    <section class="panel flush" aria-labelledby="estopHistory"><div class="panel-head"><h2 id="estopHistory">历史记录</h2></div><div style="padding-top:12px">
      ${table([['范围', (e) => esc(SCOPE[e.scope] || e.scope)], ['对象', (e) => esc(targetName(e))], ['状态', (e) => e.active ? '<span class="tag bad">生效中</span>' : '<span class="tag">已解除</span>'],
        ['原因', (e) => esc(e.reason)], ['操作人', (e) => esc(e.actor)], ['时间', (e) => fmt.time(e.updated_at)]], estops)}</div></section>`;
  $('#scope').onchange = (e) => { const s = e.target.value; $('#tbot').hidden = s !== 'bot'; $('#tteam').hidden = s !== 'team'; $('#tglobal').hidden = s !== 'global'; };
  $('#stop').onclick = act(async () => {
    const scope = $('#scope').value, reason = $('#reason').value.trim(); if (!reason) throw new Error('请填写原因');
    if (!confirm(scope === 'global' ? '全局急停会停止所有 Bot，确定？' : '确认触发急停？')) return;
    const r = await api('/api/estop', { body: { scope, target: scope === 'bot' ? $('#tbot').value : scope === 'team' ? $('#tteam').value : '*', active: true, reason } });
    toast(`已急停，终止 ${r.stoppedTasks ?? 0} 个任务`); render();
  });
  v.querySelectorAll('[data-release]').forEach((a) => (a.onclick = act(async () => {
    const reason = prompt('解除原因（必填）。原有执行授权不会恢复。'); if (!reason?.trim()) return;
    await api('/api/estop', { body: { ...JSON.parse(a.dataset.release), active: false, reason: reason.trim() } }); toast('已解除'); render();
  })));
}, { description: '按全局、团队或 Bot 立即停止执行。' });


registerConsole({route, api, esc, tag, table, fmt, toast, act, current, poll, user: () => me});
registerPlanConsole({route, api, esc, tag, table, fmt, toast, act, current, poll, user: () => me});
registerGovernanceCenter({route, api, esc, tag, table, fmt, toast, act, current, poll, user: () => me});
registerUsers({route, api, esc, tag, table, fmt, toast, act, current, poll, actions, user: () => me});
registerSkills({route, api, esc, tag, act, current, render, user: () => me});
registerWorkbench({route, api, esc, fmt, tag, actions, current, taskHref, botHref, poll, toast, go});
registerModels({route, api, esc, fmt, toast, current, table, go, user: () => me});
registerReviewers({route, api, esc, fmt, toast, current, user: () => me});
registerIntake({route, api, esc, fmt, table, toast, act, current, go});
registerSso({route, api, esc, table, fmt, toast, act, current, user: () => me});
registerEnvMap({route, api, esc, table, fmt, toast, act, current, user: () => me});
registerOnboard({route, api, esc, tag, table, fmt, toast, act, current, user: () => me});
const inbox = registerInbox({route, api, esc, fmt, tag, toast, current, approvalBody, render: () => render(), user: () => me});
countTodo = inbox.count;
render();

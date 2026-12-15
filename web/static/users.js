// User administration (admin only) and the forced first-sign-in password change.
const ROLES = [
  ['admin', '管理员', 'info'],
  ['security', '安全', 'warn'],
  ['auditor', '审计', ''],
  ['lead', '团队负责人', 'ok'],
];
const ROLE_LABEL = Object.fromEntries(ROLES.map(([key, label]) => [key, label]));
const ROLE_TONE = Object.fromEntries(ROLES.map(([key, , tone]) => [key, tone]));
const MIN_BYTES = 12, MAX_BYTES = 72;

const byteLength = (text) => new TextEncoder().encode(text).length;
const list = (text) => String(text || '').split(/[,，\s]+/).map(s => s.trim()).filter(Boolean);

// Returns an error message for an unacceptable new password, or '' when it is fine.
export function passwordProblem(password, confirmation, currentPassword) {
  const size = byteLength(password);
  if (!password) return '请输入新密码。';
  if (size < MIN_BYTES) return `新密码太短：至少 ${MIN_BYTES} 个字符（中文等字符按多个计算），当前为 ${size}。`;
  if (size > MAX_BYTES) return `新密码太长：最多 ${MAX_BYTES} 个字符（中文等字符按多个计算），当前为 ${size}。`;
  if (currentPassword !== undefined && password === currentPassword) return '新密码不能与当前密码相同。';
  if (password !== confirmation) return '两次输入的新密码不一致。';
  return '';
}

// Full-screen "set a new password" form shown while the account must change its password.
export function renderPasswordChange({app, api, esc, wordmark, user, moveFocus, onDone, onLogout}) {
  const name = user?.displayName || user?.username || '';
  app.innerHTML = `<main class="sign-in password-change">
    <div class="sign-in-story">
      ${wordmark}
      <div class="sign-in-flow">
        <h2>设置你的密码</h2>
        <ol>
          <li><b>输入当前密码</b><span>即管理员发给你的临时密码</span></li>
          <li><b>设置新密码</b><span>${MIN_BYTES}–${MAX_BYTES} 个字符，只有你自己知道</span></li>
          <li><b>进入工作台</b><span>之后使用新密码登录</span></li>
        </ol>
      </div>
    </div>
    <div class="sign-in-entry">
      <form class="login" aria-labelledby="pwTitle" novalidate>
        <div class="login-brand">${wordmark}</div>
        <h1 id="pwTitle">设置新密码</h1>
        <p>${name ? esc(name) + '，' : ''}为了账号安全，首次登录或密码被重置后需要先设置新密码，才能继续使用。</p>
        <input type="text" name="username" autocomplete="username" value="${esc(user?.username || '')}" hidden>
        <label for="pwCurrent">当前密码</label>
        <input id="pwCurrent" name="current" type="password" autocomplete="current-password" required>
        <label for="pwNew">新密码</label>
        <div class="password-field">
          <input id="pwNew" name="next" type="password" autocomplete="new-password" required aria-describedby="pwRule">
          <button id="pwToggle" type="button" aria-controls="pwNew">显示密码</button>
        </div>
        <div class="hint" id="pwRule">${MIN_BYTES}–${MAX_BYTES} 个字符，中文等字符按多个计算。</div>
        <label for="pwConfirm">确认新密码</label>
        <input id="pwConfirm" name="confirm" type="password" autocomplete="new-password" required>
        <div class="err" id="pwErr" role="alert"></div>
        <button class="primary sign-in-submit" type="submit">保存并进入</button>
        <button class="password-logout" type="button" id="pwLogout">退出登录</button>
      </form>
    </div></main>`;
  const form = app.querySelector('.login'), error = form.querySelector('#pwErr');
  const submit = form.querySelector('.sign-in-submit'), next = form.elements.next, toggle = form.querySelector('#pwToggle');
  if (moveFocus) form.elements.current.focus();
  toggle.onclick = () => {
    const reveal = next.type === 'password';
    next.type = reveal ? 'text' : 'password';
    form.elements.confirm.type = next.type;
    toggle.textContent = reveal ? '隐藏密码' : '显示密码';
  };
  form.querySelector('#pwLogout').onclick = async () => {
    try { await api('/api/logout', {method: 'POST'}); } catch { /* signed out either way */ }
    onLogout();
  };
  form.onsubmit = async (event) => {
    event.preventDefault();
    if (submit.disabled) return;
    const currentPassword = form.elements.current.value, newPassword = next.value;
    error.textContent = !currentPassword ? '请输入当前密码。' : passwordProblem(newPassword, form.elements.confirm.value, currentPassword);
    if (error.textContent) return;
    submit.disabled = true;
    submit.textContent = '正在保存…';
    try {
      await api('/api/me/password', {body: {currentPassword, newPassword}});
      onDone();
    } catch (err) {
      error.textContent = err.message;
      submit.disabled = false;
      submit.textContent = '保存并进入';
    }
  };
}

export function registerUsers({route, api, esc, table, fmt, toast, act, current, actions, user}) {
  const isAdmin = () => (user()?.roles || []).includes('admin');
  const roleTags = (roles) => roles?.length ?
    roles.map(role => `<span class="tag ${ROLE_TONE[role] ?? ''}">${esc(ROLE_LABEL[role] || role)}</span>`).join(' ') :
    '<span class="tag">普通成员</span>';
  const statusTag = (u) => u.disabled ? '<span class="tag bad">已禁用</span>' :
    u.mustChangePassword ? '<span class="tag warn">待改密</span>' : '<span class="tag ok">正常</span>';
  const scopeHint = (scopes) => {
    const parts = [['集群', scopes?.clusters], ['命名空间', scopes?.namespaces]].filter(([, v]) => v?.length)
      .map(([k, v]) => `${k}：${v.map(esc).join('、')}`);
    return parts.length ? `<div class="hint">${parts.join('；')}</div>` : '';
  };

  function openDialog(html, label) {
    const dialog = document.createElement('dialog');
    dialog.className = 'jump-dialog user-dialog';
    dialog.setAttribute('aria-label', label);
    dialog.innerHTML = html;
    document.body.append(dialog);
    dialog.addEventListener('close', () => dialog.remove());
    dialog.querySelectorAll('[data-close]').forEach(button => { button.onclick = () => dialog.close(); });
    dialog.showModal();
    return dialog;
  }

  // Shows a temporary password once; it is removed from the page when the window closes.
  function showTemporaryPassword(username, password) {
    const dialog = openDialog(`<div class="jump-heading"><h2>临时密码</h2></div>
      <p>已为 <b>${esc(username)}</b> 生成临时密码：</p>
      <div class="temp-password-row"><input class="temp-password" readonly aria-label="临时密码" value="${esc(password)}">
        <button type="button" class="primary" data-copy>复制</button></div>
      <p class="temp-password-note" role="note">仅显示一次，关闭后无法再次查看。请通过安全的方式交给对方，用户首次登录需修改密码。</p>
      <p class="hint" data-copied role="status" aria-live="polite"></p>
      <div class="row dialog-actions"><button type="button" data-close>我已保存，关闭</button></div>`, '临时密码');
    const field = dialog.querySelector('.temp-password'), note = dialog.querySelector('[data-copied]');
    field.onfocus = () => field.select();
    dialog.querySelector('[data-copy]').onclick = async () => {
      try {
        await navigator.clipboard.writeText(password);
      } catch {
        field.select();
        if (!document.execCommand('copy')) { note.textContent = '无法自动复制，请手动选中后复制。'; return; }
      }
      note.textContent = '已复制到剪贴板。';
    };
    field.focus();
  }

  function editDialog(existing, self, onSaved) {
    const editing = Boolean(existing);
    const roles = new Set(existing?.roles || []);
    const lockAdmin = editing && self && roles.has('admin');
    const scopes = existing?.scopes || {};
    const dialog = openDialog(`<form method="dialog" novalidate>
      <div class="jump-heading"><h2>${editing ? '编辑用户' : '新建用户'}</h2><button type="button" data-close>取消</button></div>
      <label for="uName">用户名</label>
      ${editing ? `<input id="uName" value="${esc(existing.username)}" disabled><p class="hint">用户名创建后不能修改。</p>` :
        '<input id="uName" name="username" autocomplete="off" required placeholder="例如 zhangsan">'}
      <div class="grid2"><div><label for="uDisplay">显示名</label><input id="uDisplay" name="displayName" value="${esc(existing?.displayName || '')}" placeholder="例如 张三"></div>
        <div><label for="uTeam">团队</label><input id="uTeam" name="team" value="${esc(existing?.team || '')}" placeholder="例如 订单组"></div></div>
      <fieldset class="role-options"><legend>角色（可多选，都不选即为普通成员）</legend>
        ${ROLES.map(([key, label]) => `<label><input type="checkbox" name="role" value="${key}"${roles.has(key) ? ' checked' : ''}${key === 'admin' && lockAdmin ? ' disabled' : ''}> ${label}</label>`).join('')}
      </fieldset>
      <p class="hint" data-lead-hint hidden>团队负责人只对所属团队生效（可审核本团队记忆、查看本团队全部 Bot 与任务），请先填写团队。</p>
      ${lockAdmin ? '<p class="hint">不能去掉自己的管理员角色。</p>' : ''}
      <label for="uClusters">可访问的集群</label>
      <input id="uClusters" name="clusters" value="${esc((scopes.clusters || []).join(', '))}" placeholder="多个用逗号分隔；* 表示全部，留空表示无权限">
      <label for="uNamespaces">可访问的命名空间</label>
      <input id="uNamespaces" name="namespaces" value="${esc((scopes.namespaces || []).join(', '))}" placeholder="多个用逗号分隔；* 表示全部，留空表示无权限">
      <div class="err" role="alert"></div>
      <div class="row dialog-actions"><button class="primary" type="submit">${editing ? '保存' : '创建'}</button></div>
    </form>`, editing ? '编辑用户' : '新建用户');
    const form = dialog.querySelector('form'), error = form.querySelector('.err'), submit = form.querySelector('[type=submit]');
    (form.elements.username || form.elements.displayName).focus();
    const leadBox = form.querySelector('input[name=role][value=lead]'), leadHint = form.querySelector('[data-lead-hint]');
    const syncLeadHint = () => { leadHint.hidden = !(leadBox?.checked && !form.elements.team.value.trim()); };
    leadBox?.addEventListener('change', syncLeadHint);
    form.elements.team.addEventListener('input', syncLeadHint);
    syncLeadHint();
    form.onsubmit = async (event) => {
      event.preventDefault();
      if (submit.disabled) return;
      const chosen = Array.from(form.querySelectorAll('input[name=role]')).filter(box => box.checked).map(box => box.value);
      if (lockAdmin && !chosen.includes('admin')) chosen.unshift('admin');
      const body = {
        displayName: form.elements.displayName.value.trim(),
        team: form.elements.team.value.trim(),
        roles: chosen,
        scopes: {...scopes, clusters: list(form.elements.clusters.value), namespaces: list(form.elements.namespaces.value)},
      };
      if (chosen.includes('lead') && !body.team) {
        error.textContent = '团队负责人必须填写所属团队。';
        form.elements.team.focus();
        return;
      }
      if (!editing) {
        body.username = form.elements.username.value.trim();
        if (!body.username) { error.textContent = '请填写用户名。'; form.elements.username.focus(); return; }
      }
      error.textContent = '';
      submit.disabled = true;
      try {
        const result = editing ?
          await api('/api/admin/users/' + encodeURIComponent(existing.id), {method: 'PATCH', body}) :
          await api('/api/admin/users', {body});
        dialog.close();
        if (editing) toast('已保存');
        else showTemporaryPassword(result.user?.username || body.username, result.temporaryPassword);
        onSaved();
      } catch (err) {
        error.textContent = err.message;
        submit.disabled = false;
      }
    };
  }

  route('/admin/users', '用户管理', async (view) => {
    if (!isAdmin()) { view.innerHTML = '<div class="panel muted">只有管理员可以管理用户。</div>'; return; }
    const draw = async () => {
      const {users} = await api('/api/admin/users');
      if (!current(view)) return;
      const myId = user()?.id, rows = Array.isArray(users) ? users : [];
      const isSelf = (u) => (myId != null && u.id === myId) || u.username === user()?.username;
      view.innerHTML = `<div class="panel"><p class="hint user-table-note">新建用户或重置密码后会生成临时密码，用户首次登录时需要设置自己的新密码。</p>
        ${table([
          ['用户名', u => `<b class="user-name">${esc(u.username)}</b>${isSelf(u) ? ' <span class="tag info">我</span>' : ''}`],
          ['显示名', u => esc(u.displayName || '—')],
          ['团队', u => esc(u.team || '—') + scopeHint(u.scopes)],
          ['角色', u => roleTags(u.roles)],
          ['状态', statusTag],
          ['创建时间', u => `<span class="nowrap">${esc(fmt.time(u.createdAt))}</span>`],
          ['操作', u => `<div class="row user-actions">
            <button type="button" data-edit="${esc(u.id)}">编辑</button>
            <button type="button" data-reset="${esc(u.id)}">重置密码</button>
            ${u.disabled ? `<button type="button" data-enable="${esc(u.id)}">启用</button>` :
              `<button type="button" class="danger" data-disable="${esc(u.id)}"${isSelf(u) ? ' disabled title="不能禁用自己的账号"' : ''}>禁用</button>`}</div>`],
        ], rows)}</div>`;
      const find = (id) => rows.find(u => String(u.id) === id);
      const path = (u, suffix) => '/api/admin/users/' + encodeURIComponent(u.id) + suffix;
      view.querySelectorAll('[data-edit]').forEach(button => {
        const u = find(button.dataset.edit);
        button.onclick = () => editDialog(u, isSelf(u), act(draw));
      });
      view.querySelectorAll('[data-reset]').forEach(button => {
        const u = find(button.dataset.reset);
        button.onclick = act(async () => {
          if (!confirm(`确认重置 ${u.username} 的密码？旧密码将立即失效，对方需用临时密码登录并重新设置密码。`)) return;
          button.disabled = true;
          try {
            const {temporaryPassword} = await api(path(u, '/reset-password'), {method: 'POST'});
            showTemporaryPassword(u.username, temporaryPassword);
          } finally { button.disabled = false; }
          if (current(view)) await draw();
        });
      });
      view.querySelectorAll('[data-disable]').forEach(button => {
        const u = find(button.dataset.disable);
        button.onclick = act(async () => {
          if (isSelf(u)) return;
          if (!confirm(`确认禁用 ${u.username}？禁用后对方将无法登录。`)) return;
          button.disabled = true;
          try { await api(path(u, '/disable'), {method: 'POST'}); toast('已禁用'); } finally { button.disabled = false; }
          if (current(view)) await draw();
        });
      });
      view.querySelectorAll('[data-enable]').forEach(button => {
        const u = find(button.dataset.enable);
        button.onclick = act(async () => {
          button.disabled = true;
          try { await api(path(u, '/enable'), {method: 'POST'}); toast('已启用'); } finally { button.disabled = false; }
          if (current(view)) await draw();
        });
      });
    };
    actions('<button type="button" class="primary" id="newUser">新建用户</button>');
    document.getElementById('newUser').onclick = () => editDialog(null, false, act(async () => { if (current(view)) await draw(); }));
    await draw();
  }, {description: '创建账号、分配角色与可访问范围，重置密码或停用账号。'});
}

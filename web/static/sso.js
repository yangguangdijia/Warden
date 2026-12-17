// 系统 → 身份接入（仅管理员）：企业账号登录配置、测试连接、组映射、离职与长期未登录账号的停用。
const ROLE_LABEL = {admin: '管理员', security: '安全', auditor: '审计'};
const REASON = {departed: '已离职', inactive: '长期未登录'};
const list = (text) => String(text || '').split(/[,，\s]+/).map(s => s.trim()).filter(Boolean);

export function registerSso({route, api, esc, table, fmt, toast, act, current, user}) {
  const isAdmin = () => (user()?.roles || []).includes('admin');
  const check = (name, label, on, hint = '') => `<label class="check"><input type="checkbox" name="${name}"${on ? ' checked' : ''}> ${label}</label>${hint ? `<p class="hint">${hint}</p>` : ''}`;
  const field = (name, label, value, extra = '') => `<div><label for="sso-${name}">${label}</label><input id="sso-${name}" name="${name}" value="${esc(value ?? '')}" ${extra}></div>`;

  function configForm(cfg, callbackUrl) {
    return `<form class="panel sso-form" id="ssoConfig" novalidate aria-labelledby="ssoCfgTitle">
      <div class="section-heading"><h2 id="ssoCfgTitle">企业账号登录</h2>
        <span class="tag ${cfg.enabled ? 'ok' : ''}">${cfg.enabled ? '已启用' : '未启用'}</span></div>
      <p class="hint">支持标准 OpenID Connect 身份服务（如飞书、企业微信、Keycloak、Azure AD）。在身份服务中登记的回调地址：<code>${esc(cfg.redirectUrl || callbackUrl)}</code></p>
      ${check('enabled', '启用企业账号登录', cfg.enabled)}
      <div class="grid2">
        ${field('displayName', '登录按钮名称', cfg.displayName, 'placeholder="例如 飞书"')}
        ${field('issuer', '身份服务地址（Issuer）', cfg.issuer, 'placeholder="https://idp.example.com/realms/corp"')}
        ${field('clientId', '应用 ID（Client ID）', cfg.clientId, 'autocomplete="off"')}
        <div><label for="sso-clientSecret">应用密钥（Client Secret）</label>
          <input id="sso-clientSecret" name="clientSecret" type="password" autocomplete="new-password" placeholder="${cfg.clientSecretSet ? '已保存，留空保持不变' : '尚未保存'}">
          ${cfg.clientSecretSet ? '<label class="check"><input type="checkbox" name="clearClientSecret"> 清除已保存的密钥</label>' : ''}</div>
        ${field('redirectUrl', '回调地址（留空自动）', cfg.redirectUrl, `placeholder="${esc(callbackUrl)}"`)}
        ${field('scopes', '申请的权限范围', (cfg.scopes || []).join(' '), 'placeholder="openid profile email"')}
      </div>
      <details class="sso-claims"><summary>账号字段对应</summary>
        <div class="grid2">
          ${field('claimUsername', '用户名字段', cfg.claimUsername)}
          ${field('claimEmail', '邮箱字段', cfg.claimEmail)}
          ${field('claimName', '姓名字段', cfg.claimName)}
          ${field('claimGroups', '组字段', cfg.claimGroups, 'placeholder="groups"')}
        </div>
        <p class="hint">字段名可用点号表示嵌套，例如 <code>realm_access.roles</code>。</p>
      </details>
      <h3>谁可以登录</h3>
      <div class="grid2">
        ${field('allowedDomains', '允许的邮箱域（留空不限）', (cfg.allowedDomains || []).join(', '), 'placeholder="corp.example.com"')}
        ${field('requiredGroups', '必须属于其中一个组（留空不限）', (cfg.requiredGroups || []).join(', '))}
      </div>
      ${check('autoCreate', '首次登录自动开通账号', cfg.autoCreate, '新账号默认是普通成员，团队与角色由下方组映射决定。')}
      ${check('linkByEmail', '按已验证邮箱关联已有平台账号', cfg.linkByEmail, '应急管理员账号永不关联。')}
      <h3>仅企业账号登录</h3>
      ${check('ssoOnly', '只允许企业账号登录', cfg.ssoOnly, '开启后普通账号的密码登录立即失效并退出，API 令牌同时吊销，只有下列管理员可用密码应急登录。')}
      ${field('breakGlassUsers', '应急管理员（用户名，至少一个）', (cfg.breakGlassUsers || []).join(', '), 'placeholder="admin"')}
      <h3>自动停用</h3>
      <div class="grid2">${field('inactiveDays', '长期未登录天数（0 表示不按天数停用）', cfg.inactiveDays || 0, 'type="number" min="0" max="3650"')}</div>
      ${check('autoDisable', '定时停用已离职和长期未登录的企业账号', cfg.autoDisable)}
      <div class="err" role="alert"></div>
      <div class="row form-actions"><button type="submit" class="primary">保存</button><button type="button" id="ssoTest">测试连接</button>
        <span class="hint" id="ssoTestResult" role="status" aria-live="polite"></span></div>
      ${cfg.updatedBy ? `<p class="hint">上次修改：${esc(cfg.updatedBy.replace(/^user:/, ''))}，${esc(fmt.time(cfg.updatedAt))}</p>` : ''}
    </form>`;
  }

  function mappingPanel(mappings, roles) {
    return `<section class="panel" aria-labelledby="ssoMapTitle">
      <div class="section-heading"><h2 id="ssoMapTitle">组映射</h2></div>
      <p class="hint">每次企业账号登录时按组重新计算团队、团队负责人与角色；管理员在用户页手动加的团队和角色会保留。</p>
      ${table([
        ['身份服务中的组', m => `<b>${esc(m.group)}</b>`],
        ['团队', m => m.team ? esc(m.team) + (m.lead ? ' <span class="tag ok">负责人</span>' : '') : '—'],
        ['角色', m => (m.roles || []).length ? m.roles.map(r => `<span class="tag">${esc(ROLE_LABEL[r] || r)}</span>`).join(' ') : '—'],
        ['', m => `<button type="button" class="danger" data-del="${esc(m.id)}">删除</button>`],
      ], mappings)}
      <form class="sso-map-form" id="ssoMapForm" novalidate>
        <div class="grid2">${field('group', '组名', '', 'required')}${field('team', '加入团队（可空）', '')}</div>
        <label class="check"><input type="checkbox" name="lead"> 作为该团队负责人</label>
        <fieldset class="role-options"><legend>授予角色（可空）</legend>
          ${roles.map(r => `<label><input type="checkbox" name="role" value="${esc(r)}"> ${esc(ROLE_LABEL[r] || r)}</label>`).join('')}
        </fieldset>
        <p class="hint">授予管理员角色等同于让该组成员管理整个平台，请谨慎。</p>
        <div class="err" role="alert"></div>
        <div class="row form-actions"><button type="submit">添加映射</button></div>
      </form>
    </section>`;
  }

  function syncPanel(days) {
    return `<section class="panel" aria-labelledby="ssoSyncTitle">
      <div class="section-heading"><h2 id="ssoSyncTitle">停用离职与长期未登录账号</h2></div>
      <p class="hint">已标记离职的账号，以及超过天数未登录的企业账号会被停用：会话、访问令牌与其申请的执行授权一并收回。应急管理员不受影响。</p>
      <div class="row sso-sync-bar"><label for="ssoDays">长期未登录天数</label>
        <input id="ssoDays" type="number" min="0" max="3650" value="${esc(days)}">
        <button type="button" id="ssoPreview">预览</button><button type="button" class="danger" id="ssoRun" disabled>停用这些账号</button></div>
      <div id="ssoCandidates"></div>
    </section>`;
  }

  route('/admin/sso', '身份接入', async (view) => {
    if (!isAdmin()) { view.innerHTML = '<div class="panel muted">只有管理员可以配置身份接入。</div>'; return; }
    const draw = async () => {
      const {config: cfg, mappings, mappableRoles, callbackUrl} = await api('/api/admin/sso');
      if (!current(view)) return;
      view.innerHTML = configForm(cfg, callbackUrl) + mappingPanel(mappings || [], mappableRoles || []) + syncPanel(cfg.inactiveDays || 30);

      const form = view.querySelector('#ssoConfig'), err = form.querySelector('.err');
      form.onsubmit = async (event) => {
        event.preventDefault();
        const el = form.elements, submit = form.querySelector('[type=submit]');
        const body = {
          enabled: el.enabled.checked, displayName: el.displayName.value.trim(), issuer: el.issuer.value.trim(), clientId: el.clientId.value.trim(),
          redirectUrl: el.redirectUrl.value.trim(), scopes: list(el.scopes.value), claimUsername: el.claimUsername.value.trim(),
          claimEmail: el.claimEmail.value.trim(), claimName: el.claimName.value.trim(), claimGroups: el.claimGroups.value.trim(),
          allowedDomains: list(el.allowedDomains.value), requiredGroups: list(el.requiredGroups.value), autoCreate: el.autoCreate.checked,
          linkByEmail: el.linkByEmail.checked, ssoOnly: el.ssoOnly.checked, breakGlassUsers: list(el.breakGlassUsers.value),
          inactiveDays: Number(el.inactiveDays.value || 0), autoDisable: el.autoDisable.checked,
        };
        if (el.clientSecret.value) body.clientSecret = el.clientSecret.value;
        if (el.clearClientSecret?.checked) body.clearClientSecret = true;
        if (body.ssoOnly && !cfg.ssoOnly && !confirm('开启仅企业账号登录后，除应急管理员外的平台账号会立即退出、不能再用密码登录，其 API 令牌同时吊销。确认开启？')) return;
        err.textContent = '';
        submit.disabled = true;
        try { await api('/api/admin/sso', {method: 'PUT', body}); toast('已保存'); if (current(view)) await draw(); }
        catch (e) { err.textContent = e.message; submit.disabled = false; }
      };
      const testBtn = view.querySelector('#ssoTest'), testOut = view.querySelector('#ssoTestResult');
      testBtn.onclick = async () => {
        testBtn.disabled = true;
        testOut.className = 'hint';
        testOut.textContent = '正在连接…';
        try {
          const r = await api('/api/admin/sso/test', {method: 'POST'});
          testOut.className = r.ok ? 'ok-text' : 'bad-text';
          testOut.textContent = r.ok ? '连接成功，已读取身份服务的登录与令牌地址。（只验证了已保存的地址，修改后请先保存）' : '连接失败：' + r.error;
        } catch (e) { testOut.className = 'bad-text'; testOut.textContent = e.message; }
        testBtn.disabled = false;
      };

      view.querySelectorAll('[data-del]').forEach(b => {
        b.onclick = act(async () => {
          const m = mappings.find(x => x.id === b.dataset.del);
          if (!confirm(`删除组「${m?.group}」的映射？成员下次登录时会失去由它带来的团队或角色。`)) return;
          await api('/api/admin/sso/mappings/' + encodeURIComponent(b.dataset.del), {method: 'DELETE'});
          toast('已删除');
          if (current(view)) await draw();
        });
      });
      const mapForm = view.querySelector('#ssoMapForm'), mapErr = mapForm.querySelector('.err');
      mapForm.onsubmit = async (event) => {
        event.preventDefault();
        const el = mapForm.elements;
        const body = {group: el.group.value.trim(), team: el.team.value.trim(), lead: el.lead.checked,
          roles: Array.from(mapForm.querySelectorAll('input[name=role]:checked')).map(x => x.value)};
        if (!body.group) { mapErr.textContent = '请填写组名。'; el.group.focus(); return; }
        if (body.lead && !body.team) { mapErr.textContent = '团队负责人必须指定团队。'; el.team.focus(); return; }
        if (!body.team && !body.roles.length) { mapErr.textContent = '请至少指定团队或角色。'; return; }
        if (body.roles.includes('admin') && !confirm(`确认让组「${body.group}」的所有成员成为平台管理员？`)) return;
        try { await api('/api/admin/sso/mappings', {body}); toast('已添加'); if (current(view)) await draw(); }
        catch (e) { mapErr.textContent = e.message; }
      };

      const days = view.querySelector('#ssoDays'), out = view.querySelector('#ssoCandidates'), run = view.querySelector('#ssoRun');
      let previewed = null;
      days.oninput = () => { run.disabled = true; previewed = null; };
      view.querySelector('#ssoPreview').onclick = act(async () => {
        const n = Number(days.value || 0);
        const {candidates} = await api('/api/admin/sso/sync?inactiveDays=' + encodeURIComponent(n));
        if (!current(view)) return;
        previewed = n;
        run.disabled = !candidates.length;
        out.innerHTML = candidates.length ? table([
          ['用户名', c => `<b>${esc(c.username)}</b>`], ['显示名', c => esc(c.displayName || '—')],
          ['来源', c => c.authSource === 'sso' ? '企业账号' : '平台账号'], ['原因', c => `<span class="tag warn">${REASON[c.reason] || esc(c.reason)}</span>`],
          ['最近登录', c => esc(c.lastLoginAt ? fmt.time(c.lastLoginAt) : '从未')],
        ], candidates) : '<p class="muted">没有需要停用的账号。</p>';
      });
      run.onclick = act(async () => {
        if (previewed === null || !confirm('确认停用预览中的账号？对方将立即退出，其执行授权会被收回。')) return;
        run.disabled = true;
        const r = await api('/api/admin/sso/sync', {body: {inactiveDays: previewed}});
        toast(`已停用 ${r.disabled.length} 个账号` + (r.skipped.length ? `，${r.skipped.length} 个未能停用` : ''));
        if (!current(view)) return;
        out.innerHTML = r.skipped.length ? `<div class="panel err" role="alert">${r.skipped.map(s => esc(s.username + '：' + s.reason)).join('<br>')}</div>` : '';
        previewed = null;
      });
    };
    await draw();
  }, {description: '接入企业身份服务，用企业账号登录；按组分配团队与角色，停用离职账号。'});
}

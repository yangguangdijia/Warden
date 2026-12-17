// 接入向导：登记只读数据源（星枢优先）、检测连通性与写权限、首次扫描、设置定期重扫。
// 凭据只提交给凭据代理保存，页面与接口都不会回显。
export const ENV_KINDS = {
  xingshu: {label: '星枢', badge: '推荐', desc: '一次接入星枢纳管的集群、主机、堡垒机资产、监控数据源与值班信息，资产树自动带出业务系统与环境。',
    endpoint: '星枢访问地址', endpointHint: '例如 https://xingshu.example.com（不含 /api/v1）', secret: 'API Token', secretHint: '请使用只读角色签发的令牌', name: 'xingshu'},
  k8s: {label: 'Kubernetes', desc: '直连集群 API，读取命名空间、工作负载、服务与入口。直连后的集群可作为数字员工的执行目标。',
    endpoint: '集群 API 地址', endpointHint: '例如 https://10.0.0.1:6443', secret: '只读账号令牌', secretHint: 'ServiceAccount 令牌，建议只授予 get/list/watch', name: 'prod-k8s'},
  prometheus: {label: 'Prometheus', desc: '读取抓取目标与告警规则，把监控关系挂到服务和工作负载上。',
    endpoint: 'Prometheus 地址', endpointHint: '例如 https://prometheus.example.com', secret: '密码或令牌（可选）', secretHint: '填写用户名时按基本认证使用', name: 'prod-prometheus'},
  git: {label: 'Git 仓库', desc: '浅克隆指定仓库，识别部署清单、Helm Chart 与 Compose 文件，建立“仓库部署了什么”的关系。',
    endpoint: '代码托管地址', endpointHint: '例如 https://git.example.com', secret: '只读访问令牌', secretHint: '仅用于克隆所选仓库', name: 'git'},
};
const ORDER = ['xingshu', 'k8s', 'prometheus', 'git'];
const NAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const list = s => String(s || '').split(/[\s,，]+/).map(x => x.trim()).filter(Boolean);

export function registerOnboard({route, api, esc, tag, table, fmt, toast, act, current, user}) {
  const isAdmin = () => (user()?.roles || []).some(r => r === 'admin' || r === 'security');

  function checkView(c) {
    if (!c) return '';
    const mark = (ok, yes, no) => `<li class="${ok ? 'ok-text' : 'bad-text'}">${ok ? '✓' : '✗'} ${ok ? yes : no}</li>`;
    let write;
    if (c.writeCapable === true) write = `<div class="notice warn" role="alert"><b>检测到写权限。</b>Warden 的环境发现只做只读调用，但这个凭据本身可以修改目标系统，建议更换为只读账号后再继续。
      <ul>${(c.warnings || []).map(w => `<li>${esc(w)}</li>`).join('')}</ul></div>`;
    else if (c.writeCapable === false) write = '<div class="notice">凭据为只读权限。</div>';
    else write = '<div class="notice">无法自动判断写权限，请确认使用的是只读账号。</div>';
    return `<ul class="steps check-list">${mark(c.reachable, '可以连通', '无法连通')}${mark(c.readOk, '只读调用成功', '只读调用失败')}</ul>${write}
      ${(c.details || []).length ? `<details><summary>检测明细</summary><ul>${c.details.map(d => `<li>${esc(d)}</li>`).join('')}</ul></details>` : ''}`;
  }

  function statsView(s) {
    if (!s) return '';
    const items = [['发现资源', s.discovered], ['新增待确认', s.added], ['与已有资源合并', s.merged], ['发生变化', s.modified], ['已消失', s.removed], ['关系', s.relations]];
    return `<div class="stats">${items.map(([k, v]) => `<div class="stat"><div class="k">${k}</div><div class="v">${esc(v ?? 0)}</div></div>`).join('')}</div>`;
  }

  function kindFields(kind, c) {
    const k = ENV_KINDS[kind], scope = c.scope || {}, cfg = c.config || {};
    const field = (id, label, input, hint = '') => `<label for="${id}">${label}</label>${input.replace(/^<(input|textarea|select)/, `<$1 id="${id}"`)}${hint ? `<p class="field-hint">${hint}</p>` : ''}`;
    let extra = '';
    if (kind === 'xingshu') {
      extra = field('obClusters', '集群范围（可选）', `<input value="${esc((scope.clusters || []).join(', '))}" placeholder="留空表示令牌可见的全部集群">`, '多个用逗号分隔，填写星枢中的集群名称')
        + field('obNamespaces', '命名空间范围（可选）', `<input value="${esc((scope.namespaces || []).join(', '))}" placeholder="留空表示全部">`);
    } else if (kind === 'k8s') {
      extra = field('obNamespaces', '命名空间范围', `<input required value="${esc((scope.namespaces || []).join(', '))}" placeholder="shop, payment 或 *">`, '* 表示令牌可见的全部命名空间')
        + field('obClusterName', '集群名称', `<input value="${esc(cfg.clusterName || '')}" placeholder="与星枢中的集群名一致，便于合并">`, '留空时使用连接名称')
        + field('obCa', 'CA 证书（可选）', `<textarea rows="3" placeholder="-----BEGIN CERTIFICATE-----"></textarea>`)
        + `<label class="check"><input type="checkbox" id="obInsecure" ${cfg.insecureSkipTLSVerify ? 'checked' : ''}> 跳过证书校验（仅测试环境）</label>`;
    } else if (kind === 'prometheus') {
      extra = field('obUsername', '用户名（可选）', `<input value="${esc(cfg.username || '')}" autocomplete="off">`);
    } else if (kind === 'git') {
      extra = field('obRepos', '仓库', `<textarea rows="3" required placeholder="acme/shop&#10;acme/payment">${esc((scope.repos || []).join('\n'))}</textarea>`, '每行一个，格式为 组织/仓库')
        + field('obApiBase', '代码托管 API 地址（可选）', `<input value="${esc(cfg.apiBase || '')}" placeholder="例如 https://api.github.com">`, '填写后可自动检测令牌是否有写权限');
    }
    return `${field('obName', '连接名称', `<input required pattern="[a-z0-9][a-z0-9\\-]{0,62}" maxlength="63" value="${esc(c.name || k.name)}" ${c.existing ? 'readonly' : ''}>`, '小写字母、数字和连字符')}
      ${field('obEndpoint', k.endpoint, `<input required type="url" value="${esc(c.endpoint || '')}" placeholder="https://">`, k.endpointHint)}
      ${field('obSecret', k.secret, `<input type="password" autocomplete="new-password" ${c.existing ? 'placeholder="已保存，留空则不修改"' : ''}>`, k.secretHint + '。凭据加密保存，之后不会再显示。')}
      ${extra}`;
  }

  function readForm(form, kind) {
    const val = id => form.querySelector('#' + id)?.value?.trim() ?? '';
    const body = {name: val('obName'), kind, endpoint: val('obEndpoint'), secret: form.querySelector('#obSecret').value, scope: {}, config: {}};
    if (kind === 'xingshu') { body.scope.clusters = list(val('obClusters')); body.scope.namespaces = list(val('obNamespaces')); }
    if (kind === 'k8s') {
      body.scope.namespaces = list(val('obNamespaces'));
      if (val('obClusterName')) body.config.clusterName = val('obClusterName');
      if (val('obCa')) body.config.caCert = form.querySelector('#obCa').value;
      if (form.querySelector('#obInsecure').checked) body.config.insecureSkipTLSVerify = true;
    }
    if (kind === 'prometheus' && val('obUsername')) body.config.username = val('obUsername');
    if (kind === 'git') { body.scope.repos = list(val('obRepos')); if (val('obApiBase')) body.config.apiBase = val('obApiBase'); }
    if (!NAME_RE.test(body.name)) throw new Error('连接名称只能包含小写字母、数字和连字符');
    if (!/^https?:\/\//.test(body.endpoint)) throw new Error('地址需以 http:// 或 https:// 开头');
    return body;
  }

  route('/envmap/onboard', '接入环境', async (v, _, params) => {
    const [{sources}, conns] = await Promise.all([api('/api/envmap/sources'), isAdmin() || (user()?.roles || []).includes('auditor') ? api('/api/envmap/connections') : Promise.resolve(null)]);
    if (!current(v)) return;
    const ready = conns?.brokerReady ?? false;
    const known = new Set(sources.map(s => s.kind));
    const kinds = ORDER.filter(k => known.has(k));
    const st = {step: 1, kind: params.kind && known.has(params.kind) ? params.kind : 'xingshu', conn: null, check: null, stats: null};
    const existing = conns?.connections || [];
    if (params.edit) {
      const c = existing.find(x => x.name === params.edit);
      if (c) { st.kind = c.kind; st.conn = {...c, existing: true, scope: c.scope || {}}; st.step = 2; }
    }

    const stepBar = () => `<ol class="ob-steps" aria-label="接入步骤">${['选择数据源', '填写连接', '连接检测', '首次扫描'].map((t, i) =>
      `<li class="${i + 1 === st.step ? 'active' : i + 1 < st.step ? 'done' : ''}"${i + 1 === st.step ? ' aria-current="step"' : ''}><span>${i + 1}</span>${t}</li>`).join('')}</ol>`;

    const connTable = () => existing.length ? table([
      ['连接', c => `<b>${esc(c.name)}</b><div class="muted">${esc(c.label || c.kind)} · ${esc(c.endpoint)}</div>`],
      ['范围', c => esc(Object.entries(c.scope || {}).filter(([, x]) => x?.length).map(([k, x]) => ({namespaces: '命名空间', repos: '仓库', clusters: '集群'}[k] || k) + '：' + x.join('、')).join('；') || '全部')],
      ['最近扫描', c => c.lastRun ? `${tag(c.lastRun.status === 'completed' ? 'completed' : c.lastRun.status === 'failed' ? 'failed' : 'running')} ${fmt.ago(c.lastRun.startedAt)}` : '<span class="muted">尚未扫描</span>'],
      ['定期重扫', c => c.schedule ? `每 ${esc(Math.round(c.schedule.minutes / 60))} 小时${c.schedule.lastReason ? `<div class="bad-text">${esc(c.schedule.lastReason)}</div>` : ''}` : '<span class="muted">未设置</span>'],
      ['操作', c => isAdmin() ? `<div class="row nowrap"><button data-op="check" data-name="${esc(c.name)}">检测</button><button data-op="scan" data-name="${esc(c.name)}">立即扫描</button><a class="btn" href="#/envmap/onboard?edit=${encodeURIComponent(c.name)}">编辑</a></div>` : ''],
    ], existing) : '<p class="muted">还没有接入任何数据源。</p>';

    function draw() {
      const k = ENV_KINDS[st.kind];
      let body = '';
      if (st.step === 1) {
        body = `<div class="ob-sources" role="radiogroup" aria-label="数据源">${kinds.map(kind => {
          const x = ENV_KINDS[kind] || {label: kind, desc: ''};
          return `<button type="button" role="radio" class="ob-source${kind === st.kind ? ' selected' : ''}" aria-checked="${kind === st.kind}" data-kind="${esc(kind)}">
            <span class="ob-source-head"><b>${esc(x.label)}</b>${x.badge ? `<span class="tag info">${x.badge}</span>` : ''}</span><span class="ob-source-desc">${esc(x.desc)}</span></button>`;
        }).join('')}</div>
        <p class="field-hint">已经在用星枢时，建议先接入星枢；需要让数字员工直接执行的集群，再单独直连 Kubernetes。同一集群的资源会自动合并，不会重复。</p>
        <div class="form-actions"><button class="primary" id="obNext">下一步</button></div>`;
      } else if (st.step === 2) {
        body = `<form id="obForm" autocomplete="off"><fieldset><legend class="sr-only">${esc(k.label)} 连接</legend>${kindFields(st.kind, st.conn || {})}</fieldset>
          <div class="form-actions"><button type="button" id="obBack">上一步</button><button class="primary">保存并检测</button></div></form>`;
      } else if (st.step === 3) {
        body = `<h3>${esc(st.conn.name)} · ${esc(k.label)}</h3>${checkView(st.check)}
          <div class="form-actions"><button type="button" id="obBack">修改连接</button><button type="button" id="obRecheck">重新检测</button>
          <button class="primary" id="obScan" ${st.check?.readOk ? '' : 'disabled'}>开始首次扫描</button></div>`;
      } else {
        body = `<h3>${esc(st.conn.name)} 扫描完成</h3>${statsView(st.stats)}
          <p>新发现的资源先以“待确认”状态进入环境地图，确认后才对团队可见、可在任务中选为目标。</p>
          <form id="obSchedule" class="row"><label for="obEvery">定期重扫</label><select id="obEvery"><option value="0">不重扫</option><option value="360">每 6 小时</option><option value="1440" selected>每天</option><option value="10080">每周</option></select>
          <button>保存</button></form>
          <div class="form-actions"><a class="btn primary" href="#/envmap?tab=changes">去确认新发现的资源</a><button type="button" id="obAnother">接入另一个数据源</button></div>`;
      }
      v.innerHTML = `${!ready && conns ? '<div class="notice warn">环境接入服务尚未启用，暂时只能查看已有数据。请联系部署管理员开启。</div>' : ''}
        ${!isAdmin() ? '<div class="notice">接入与扫描需要管理员或安全角色。</div>' : ''}
        ${isAdmin() && ready ? `<section class="panel ob-wizard"><div class="panel-head"><h2>接入新数据源</h2></div>${stepBar()}<div id="obBody">${body}</div></section>` : ''}
        <section class="panel"><div class="panel-head"><h2>已接入的数据源</h2><a href="#/envmap">打开环境地图</a></div><div id="obConns">${connTable()}</div><div id="obConnResult"></div></section>`;
      bind();
    }

    const refreshConns = async () => { const d = await api('/api/envmap/connections'); if (!current(v)) return; existing.splice(0, existing.length, ...d.connections); };

    async function runCheck() {
      st.check = null;
      const box = v.querySelector('#obBody');
      if (box) box.innerHTML = '<p class="muted" role="status">正在检测连通性与权限…</p>';
      try { st.check = await api(`/api/envmap/connections/${encodeURIComponent(st.conn.name)}/check`, {method: 'POST'}); }
      catch (e) { st.check = {reachable: false, readOk: false, writeCapable: null, warnings: [], details: [e.message]}; }
      if (current(v)) draw();
    }

    function bind() {
      v.querySelectorAll('.ob-source').forEach(b => (b.onclick = () => { st.kind = b.dataset.kind; draw(); v.querySelector(`.ob-source[data-kind="${st.kind}"]`)?.focus(); }));
      const on = (id, fn) => { const el = v.querySelector('#' + id); if (el) el.onclick = act(fn); };
      on('obNext', async () => { st.step = 2; st.conn = st.conn?.kind === st.kind ? st.conn : null; draw(); v.querySelector('#obName')?.focus(); });
      on('obBack', async () => { st.step = st.step === 3 ? 2 : 1; draw(); });
      on('obRecheck', runCheck);
      on('obAnother', async () => { st.step = 1; st.conn = st.check = st.stats = null; draw(); });
      on('obScan', async () => {
        if (st.check?.writeCapable && !confirm('该凭据带有写权限。发现过程只做只读调用，但仍建议更换只读账号。仍要继续扫描吗？')) return;
        const btn = v.querySelector('#obScan'); btn.disabled = true; btn.textContent = '扫描中…';
        try {
          const r = await api(`/api/envmap/connections/${encodeURIComponent(st.conn.name)}/scan?from=onboarding`, {method: 'POST'});
          st.stats = r.stats; st.step = 4; await refreshConns(); if (current(v)) draw();
        } finally { if (btn.isConnected) { btn.disabled = false; btn.textContent = '开始首次扫描'; } }
      });
      const form = v.querySelector('#obForm');
      if (form) form.onsubmit = act(async e => {
        e.preventDefault();
        const body = readForm(form, st.kind);
        if (!st.conn?.existing && existing.some(c => c.name === body.name) && !confirm(`已存在名为 ${body.name} 的连接，保存会覆盖它。继续？`)) return;
        form.querySelector('fieldset').disabled = true;
        try {
          await api('/api/envmap/connections', {body});
          st.conn = {...body, secret: undefined, existing: true}; st.step = 3; await refreshConns();
          if (current(v)) await runCheck();
        } finally { if (form.isConnected) form.querySelector('fieldset').disabled = false; }
      });
      const sched = v.querySelector('#obSchedule');
      if (sched) sched.onsubmit = act(async e => {
        e.preventDefault();
        await api(`/api/envmap/connections/${encodeURIComponent(st.conn.name)}/schedule`, {body: {minutes: Number(v.querySelector('#obEvery').value)}});
        await refreshConns(); toast('已保存定期重扫'); if (current(v)) v.querySelector('#obConns').innerHTML = connTable(), bindConns();
      });
      bindConns();
    }

    function bindConns() {
      v.querySelector('#obConns').onclick = act(async e => {
        const b = e.target.closest('button[data-op]'); if (!b || b.disabled) return;
        const name = b.dataset.name, out = v.querySelector('#obConnResult');
        b.disabled = true;
        try {
          if (b.dataset.op === 'check') {
            const c = await api(`/api/envmap/connections/${encodeURIComponent(name)}/check`, {method: 'POST'});
            out.innerHTML = `<h3>${esc(name)} 检测结果</h3>${checkView(c)}`;
          } else {
            const r = await api(`/api/envmap/connections/${encodeURIComponent(name)}/scan`, {method: 'POST'});
            out.innerHTML = `<h3>${esc(name)} 扫描结果</h3>${statsView(r.stats)}<a href="#/envmap?tab=changes">查看待确认变化</a>`;
            await refreshConns(); if (current(v)) { v.querySelector('#obConns').innerHTML = connTable(); }
          }
        } finally { b.disabled = false; }
      });
    }
    draw();
  }, {description: '把星枢、Kubernetes、Prometheus 与 Git 以只读方式接入，自动画出环境地图。'});
}

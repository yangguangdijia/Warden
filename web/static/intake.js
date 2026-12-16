// 下发任务（需求表单）与我的需求。提交只生成需求，经评审人批准、签发授权后才会执行。
const PRIORITY = { urgent: ['紧急', 'bad'], high: ['高', 'warn'], normal: ['普通', ''], low: ['低', ''] };
const REQUEST_STATUS = {
  needs_clarification: ['待补充', 'warn'], pending_review: ['待评审', 'info'], changes_requested: ['退回修改', 'warn'],
  approved: ['已批准', 'ok'], rejected: ['已驳回', 'bad'], expired: ['已过期', ''],
};
const SOURCE = { im: '飞书', schedule: '周期任务', watch: '值守', conversation: '对话', mission: '任务网络' };
const RISK = { read: ['只读', ''], change: ['变更', 'warn'], high: ['高危', 'bad'] };
const SCOPE_KINDS = [['clusters', '集群'], ['namespaces', '命名空间'], ['repos', '代码仓库'], ['metrics', '指标']];
const MAX_LINKS = 5, MAX_FILES = 5, MAX_FILE_BYTES = 1 << 20;
const TEXT_TYPES = /^(text\/|application\/(json|x?yaml|xml|toml)$)/;
const IMAGE_TYPES = ['image/png', 'image/jpeg', 'image/gif', 'image/webp'];

/*
 * pickTargets 是目标范围选择器，可被替换（例如改成按资产/连接树选择）：
 *   setTargetPicker((ctx) => ({ get, onChange }))
 * ctx = { container, scope, connections, esc }：container 为空容器，scope 为 Bot 可用范围（集群/命名空间/仓库/指标），
 * connections 为已登记的连接。返回对象的 get() 给出所选范围（{clusters, namespaces, ...}，未选返回 null），
 * onChange(fn) 在选择变化时回调。默认实现：按 Bot 可用范围逐项勾选。
 */
export let pickTargets = defaultPickTargets;
export function setTargetPicker(fn) { pickTargets = typeof fn === 'function' ? fn : defaultPickTargets; }

function defaultPickTargets({ container, scope, esc }) {
  const groups = SCOPE_KINDS.filter(([k]) => (scope?.[k] || []).length);
  const listeners = [];
  container.innerHTML = groups.length ? groups.map(([k, label]) => `<fieldset class="intake-scope"><legend>${label}</legend><div class="checks">
    ${scope[k].map(val => `<label><input type="checkbox" data-scope="${k}" value="${esc(val)}"> ${esc(val)}</label>`).join('')}</div></fieldset>`).join('')
    : '<p class="muted">该 Bot 未声明可操作的目标范围。</p>';
  container.addEventListener('change', (e) => { if (e.target.matches('[data-scope]')) listeners.forEach(fn => fn()); });
  return {
    get() {
      const out = {};
      container.querySelectorAll('[data-scope]:checked').forEach(i => (out[i.dataset.scope] ||= []).push(i.value));
      return Object.keys(out).length ? out : null;
    },
    onChange(fn) { listeners.push(fn); },
  };
}

const newKey = () => 'web-' + (crypto.randomUUID ? crypto.randomUUID() : Date.now().toString(36) + Math.random().toString(36).slice(2));

function readFile(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result).replace(/^data:[^,]*,/, ''));
    reader.onerror = () => reject(new Error('无法读取附件 ' + file.name));
    reader.readAsDataURL(file);
  });
}

export function registerIntake({ route, api, esc, fmt, table, toast, act, current, go }) {
  const priorityTag = (p) => { const [t, c] = PRIORITY[p] || PRIORITY.normal; return `<span class="tag ${c}">${t}</span>`; };
  const statusTag = (s) => { const [t, c] = REQUEST_STATUS[s] || [s, '']; return `<span class="tag ${c}">${esc(t)}</span>`; };
  const riskTag = (r) => { const [t, c] = RISK[r] || [r, '']; return `<span class="tag ${c}">${esc(t)}</span>`; };

  route('/requests/new', '下发任务', async (v, _, params) => {
    const [options, draft] = await Promise.all([api('/api/v3/requests/options'),
      params.draft ? api('/api/v3/request-drafts/' + encodeURIComponent(params.draft)).catch(e => ({ error: e.message })) : null]);
    if (!current(v)) return;
    const $ = (s) => v.querySelector(s);
    const bots = options.bots || [];
    const initialBot = bots.find(b => b.name === params.bot || b.id === params.bot)?.name || (bots.length === 1 ? bots[0].name : '');
    const initialInput = draft && !draft.error ? draft.input : (params.input || '');
    v.innerHTML = `${draft?.error ? `<div class="notice warn" role="status">${esc(draft.error)}。你仍可以直接填写需求。</div>` : ''}
      ${draft && !draft.error ? `<div class="notice" role="status">已带入来自${esc(SOURCE[draft.source?.kind] || draft.source?.label || '外部')}的需求草稿，请补全后提交（草稿 ${esc(fmt.time(draft.expiresAt))} 前有效）。</div>` : ''}
      <form id="intakeForm" class="intake" novalidate>
      <section class="panel"><h2>要做什么</h2>
        <label for="reqInput">需求描述</label><textarea id="reqInput" required maxlength="4000" rows="5" placeholder="例如：排查订单服务 5xx 升高的原因，给出处理建议">${esc(initialInput)}</textarea>
        <div class="grid2"><label>执行 Bot<select id="reqBot" required><option value="">请选择</option>${bots.map(b =>
          `<option value="${esc(b.name)}" ${b.name === initialBot ? 'selected' : ''}>${esc(b.displayName || b.name)}（${esc(b.name)}）</option>`).join('')}</select></label>
          <label>环境<input id="reqEnv" maxlength="128" placeholder="例如：测试、预发、生产"></label></div>
        <label for="reqTarget">目标说明</label><input id="reqTarget" maxlength="256" placeholder="例如：order-api（可选）">
        <div class="grid2"><label>优先级<select id="reqPriority">${(options.priorities || Object.keys(PRIORITY)).map(p =>
          `<option value="${esc(p)}" ${p === 'normal' ? 'selected' : ''}>${esc(PRIORITY[p]?.[0] || p)}</option>`).join('')}</select></label>
          <label>截止时间<input id="reqDue" type="datetime-local"></label></div>
        ${bots.length ? '' : '<p class="muted">暂无你可以使用的 Bot。可先 <a href="#/apply">申请 Bot</a>。</p>'}
      </section>
      <section class="panel"><h2>参考资料</h2>
        <label for="reqLinks">参考链接（每行一个，最多 ${MAX_LINKS} 个）</label><textarea id="reqLinks" rows="2" placeholder="https://"></textarea>
        <label for="reqFiles">附件（文本或图片，最多 ${MAX_FILES} 个，每个不超过 1MB）</label><input id="reqFiles" type="file" multiple accept="text/*,.log,.md,.csv,.json,.yaml,.yml,.toml,.xml,image/png,image/jpeg,image/gif,image/webp">
        <ul id="fileList" class="intake-files"></ul>
        <p class="hint">附件中的密码、密钥等会在交给 Bot 和展示时自动打码；图片只供评审人查看，不会交给模型。</p>
      </section>
      <section class="panel"><h2>授权范围</h2>
        <div id="toolBox"><p class="muted">选择 Bot 后可勾选需要的工具。</p></div>
        <div id="targetBox"></div>
      </section>
      <section class="panel" aria-live="polite"><h2>授权预览</h2><div id="previewBox"><p class="muted">选择 Bot、工具和目标后显示批准后实际生效的授权。</p></div></section>
      <div class="query"><button class="primary" id="submitReq" type="submit">提交评审</button><a class="button" href="#/requests">我的需求</a><output id="submitNote"></output></div>
      </form>`;

    let files = [], picker = null, botOptions = null, previewRev = 0, previewTimer = null, submitting = false;
    let lastBody = '', lastKey = newKey();
    const steps = () => Array.from(v.querySelectorAll('[data-tool]:checked')).map(i => i.value);
    const drawFiles = () => {
      $('#fileList').innerHTML = files.map((f, i) => `<li>${esc(f.name)} <span class="muted">${esc(Math.ceil(f.size / 1024))} KB</span>
        <button type="button" data-remove="${i}" aria-label="移除 ${esc(f.name)}">移除</button></li>`).join('');
    };
    $('#fileList').onclick = (e) => { const b = e.target.closest('[data-remove]'); if (b) { files.splice(Number(b.dataset.remove), 1); drawFiles(); } };
    $('#reqFiles').onchange = (e) => {
      for (const f of e.target.files) {
        if (files.length >= MAX_FILES) { toast(`附件最多 ${MAX_FILES} 个`); break; }
        if (f.size > MAX_FILE_BYTES) { toast(`${f.name} 超过 1MB`); continue; }
        if (f.type && !TEXT_TYPES.test(f.type) && !IMAGE_TYPES.includes(f.type)) { toast(`${f.name} 不是文本或图片`); continue; }
        if (!files.some(x => x.name === f.name && x.size === f.size)) files.push(f);
      }
      e.target.value = '';
      drawFiles();
    };

    const schedulePreview = () => { clearTimeout(previewTimer); previewTimer = setTimeout(preview, 300); };
    async function preview() {
      const bot = $('#reqBot').value, rev = ++previewRev;
      if (!bot) { $('#previewBox').innerHTML = '<p class="muted">选择 Bot 后显示授权预览。</p>'; return; }
      try {
        const p = await api('/api/v3/requests/preview', { body: { bot, steps: steps(), targetScope: picker?.get() || undefined, environment: $('#reqEnv').value.trim() } });
        if (!current(v) || rev !== previewRev) return;
        const scopeText = (s) => SCOPE_KINDS.filter(([k]) => s?.[k]?.length).map(([k, l]) => `${l}：${s[k].map(esc).join('、')}`).join('；') || '无';
        $('#previewBox').innerHTML = `<dl class="facts">
          <div><dt>评审人</dt><dd>${p.reviewer ? esc(p.reviewer) : `<span class="muted">${esc(p.reviewerNote || '待指派')}</span>`}</dd></div>
          <div><dt>生效范围</dt><dd>${scopeText(p.effectiveScope)}</dd></div>
          ${p.droppedTargets ? `<div><dt>超出权限</dt><dd>${scopeText(p.droppedTargets)}</dd></div>` : ''}</dl>
          ${p.tools?.length ? `<ul class="intake-verdicts">${p.tools.map(t => `<li>${t.allowed ? '<span class="tag ok">可授权</span>' : '<span class="tag bad">不可授权</span>'}
            ${esc(t.name)} ${riskTag(t.risk)}${t.reason ? ` <span class="muted">${esc(t.reason)}</span>` : ''}</li>`).join('')}</ul>` : ''}
          ${(p.warnings || []).map(w => `<div class="notice warn">${esc(w)}</div>`).join('')}
          <p class="hint">预览不会保存任何内容；评审人批准时会按当时的权限重新核对。</p>`;
      } catch (e) { if (current(v) && rev === previewRev) $('#previewBox').innerHTML = `<p class="muted">${esc(e.message)}</p>`; }
    }

    async function loadBot() {
      const bot = $('#reqBot').value;
      botOptions = null; picker = null;
      $('#toolBox').innerHTML = bot ? '<p class="muted">正在加载…</p>' : '<p class="muted">选择 Bot 后可勾选需要的工具。</p>';
      $('#targetBox').innerHTML = '';
      if (!bot) { schedulePreview(); return; }
      const data = await api('/api/v3/requests/options?bot=' + encodeURIComponent(bot));
      if (!current(v) || $('#reqBot').value !== bot) return;
      botOptions = data;
      const tools = data.tools || [];
      $('#toolBox').innerHTML = tools.length ? `<fieldset><legend>需要的工具</legend><div class="checks intake-tools">${tools.map(t =>
        `<label title="${esc(t.description || '')}"><input type="checkbox" data-tool value="${esc(t.name)}"> ${esc(t.name)} ${riskTag(t.risk)}</label>`).join('')}</div></fieldset>`
        : '<p class="muted">该 Bot 没有可选的具体工具。</p>';
      const box = document.createElement('div');
      $('#targetBox').replaceChildren(box);
      picker = pickTargets({ container: box, scope: data.scope || {}, connections: options.connections || [], esc });
      picker?.onChange?.(schedulePreview);
      schedulePreview();
    }
    $('#reqBot').onchange = act(loadBot);
    $('#toolBox').onchange = schedulePreview;
    $('#reqEnv').oninput = schedulePreview;
    if (initialBot) await loadBot();
    if (!current(v)) return;

    $('#intakeForm').onsubmit = act(async (e) => {
      e.preventDefault();
      if (submitting) return;
      const input = $('#reqInput').value.trim(), bot = $('#reqBot').value;
      if (!input) { $('#reqInput').focus(); toast('请填写需求描述'); return; }
      if (!bot) { $('#reqBot').focus(); toast('请选择执行 Bot'); return; }
      const links = $('#reqLinks').value.split('\n').map(s => s.trim()).filter(Boolean);
      if (links.length > MAX_LINKS) { toast(`参考链接最多 ${MAX_LINKS} 个`); return; }
      const due = $('#reqDue').value;
      submitting = true; $('#submitReq').disabled = true; $('#submitNote').textContent = '正在提交…';
      try {
        const attachments = [];
        for (const f of files) attachments.push({ name: f.name, mime: f.type || '', content: await readFile(f) });
        const body = { bot, input, target: $('#reqTarget').value.trim(), environment: $('#reqEnv').value.trim(),
          priority: $('#reqPriority').value, dueAt: due ? new Date(due).toISOString() : undefined,
          links: links.length ? links : undefined, attachments: attachments.length ? attachments : undefined,
          steps: steps(), targetScope: picker?.get() || undefined, draftId: draft && !draft.error ? draft.id : undefined };
        // 同一份内容重试时沿用幂等键，内容改动后换新键。
        const signature = JSON.stringify(body);
        if (signature !== lastBody) { lastBody = signature; lastKey = newKey(); }
        const plan = await api('/api/v3/requests', { body: { ...body, idempotencyKey: lastKey } });
        if (!current(v)) return;
        toast(plan.status === 'needs_clarification' ? '需求已保存，请按提示补充后再提交评审' : '需求已提交评审');
        go('#/plans/' + encodeURIComponent(plan.planId));
      } finally {
        submitting = false;
        if (current(v)) { $('#submitReq').disabled = false; $('#submitNote').textContent = ''; }
      }
    });
  }, { description: '描述要做的事并选择 Bot、工具和目标范围。提交后由评审人批准并签发授权，Bot 才会开始执行。' });

  route('/requests', '我的需求', async (v) => {
    const { requests } = await api('/api/v3/requests?limit=200');
    if (!current(v)) return;
    const rows = requests || [];
    const open = rows.filter(r => !['approved', 'rejected', 'expired'].includes(r.status));
    v.innerHTML = `<div class="query"><a class="button primary" href="#/requests/new">下发任务</a><span class="muted">进行中 ${open.length} 项，共 ${rows.length} 项</span></div>
      <section class="panel flush">${rows.length ? table([
        ['需求', r => `<a href="#/plans/${encodeURIComponent(r.planId)}">${esc(r.input)}</a>`], ['Bot', r => esc(r.bot)], ['优先级', r => priorityTag(r.priority)],
        ['截止', r => r.dueAt ? `<span class="${new Date(r.dueAt) < Date.now() && !['approved', 'rejected', 'expired'].includes(r.status) ? 'tag bad' : ''}">${esc(fmt.time(r.dueAt))}</span>` : '—'],
        ['状态', r => statusTag(r.status)], ['评审人', r => esc(r.reviewer || '—')], ['来源', r => esc(SOURCE[r.source?.kind] || r.source?.label || '网页')],
        ['任务', r => r.taskId ? `<a href="#/admin/tasks/${encodeURIComponent(r.taskId)}">查看任务</a>` : '—'], ['提交时间', r => esc(fmt.time(r.createdAt))]], rows)
        : '<p class="inbox-empty">还没有提交过需求。<a href="#/requests/new">下发第一个任务</a></p>'}</section>`;
  }, { description: '你提交的需求及评审进度。进行中的排在前面，按优先级和截止时间排序。' });
}

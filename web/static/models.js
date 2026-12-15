// 模型：供应商列表、新增/编辑表单（厂商预置、连接测试）与本月用量。
const FALLBACK_PRESETS = [
  { id: 'openai', name: 'OpenAI', protocol: 'openai', baseURL: 'https://api.openai.com/v1', models: ['gpt-4o', 'gpt-4o-mini'], requiresKey: true },
  { id: 'anthropic', name: 'Anthropic', protocol: 'openai', baseURL: 'https://api.anthropic.com/v1', models: ['claude-sonnet-4-5', 'claude-haiku-4-5'], requiresKey: true },
  { id: 'gemini', name: 'Gemini', protocol: 'openai', baseURL: 'https://generativelanguage.googleapis.com/v1beta/openai', models: ['gemini-2.5-pro', 'gemini-2.5-flash'], requiresKey: true },
  { id: 'deepseek', name: 'DeepSeek', protocol: 'openai', baseURL: 'https://api.deepseek.com/v1', models: ['deepseek-chat', 'deepseek-reasoner'], requiresKey: true },
  { id: 'qwen', name: '通义千问', protocol: 'openai', baseURL: 'https://dashscope.aliyuncs.com/compatible-mode/v1', models: ['qwen-plus', 'qwen-max', 'qwen-turbo'], requiresKey: true },
  { id: 'zhipu', name: '智谱', protocol: 'openai', baseURL: 'https://open.bigmodel.cn/api/paas/v4', models: ['glm-4-plus', 'glm-4-flash'], requiresKey: true },
  { id: 'kimi', name: 'Kimi', protocol: 'openai', baseURL: 'https://api.moonshot.cn/v1', models: ['moonshot-v1-32k', 'moonshot-v1-8k'], requiresKey: true },
  { id: 'doubao', name: '豆包', protocol: 'openai', baseURL: 'https://ark.cn-beijing.volces.com/api/v3', models: [], requiresKey: true },
  { id: 'ollama', name: 'Ollama（本地）', protocol: 'openai', baseURL: 'http://localhost:11434/v1', models: ['qwen2.5', 'llama3.1'], requiresKey: true },
];
const PROTOCOL = { openai: 'OpenAI 兼容', anthropic: 'Anthropic', gemini: 'Gemini', azure: 'Azure OpenAI', ollama: 'Ollama' };
const TIER = { small: '小（快速、低成本）', medium: '中', large: '大（复杂推理）' };
const EXTRA = ['protocol', 'apiVersion', 'deployment', 'headers'];

export function registerModels({route, api, esc, fmt, toast, current, table, user, go}) {
  async function loadPresets() {
    try {
      const r = await api('/api/models/presets');
      const list = Array.isArray(r) ? r : r?.presets;
      if (Array.isArray(list) && list.length) return { presets: list, extended: true };
    } catch (error) {
      if (error.status !== 404 && error.status !== 405) throw error;
    }
    return { presets: FALLBACK_PRESETS, extended: false };
  }

  route('/admin/models', '模型', async (v, _, params) => {
    const admin = (user()?.roles || []).includes('admin');
    const [usage, config, presetInfo, budgets, bots] = await Promise.all([api('/api/models'), api('/api/models/config').catch(e => ({ error: e })), loadPresets(),
      api('/api/models/budgets').catch(() => null), api('/api/bots').catch(() => null)]);
    if (!current(v)) return;
    const { presets, extended } = presetInfo;
    const providers = config.providers || [];
    const editing = params.edit === 'new' ? { isNew: true } : params.edit != null ? providers[Number(params.edit)] : null;
    const presetOf = (p) => presets.find(x => x.baseURL && p?.baseURL && x.baseURL.replace(/\/$/, '') === p.baseURL.replace(/\/$/, ''));
    const usageRows = usage.byModel || [];
    // 月度预算以模型预算表为准，Charter 里的预算作为兜底。
    const botNames = new Map((bots?.bots || []).map(b => [b.id, b.name]));
    const limits = new Map((budgets?.budgets || []).map(b => [botNames.get(b.botId), Number(b.limitCNY)]));
    const byBot = (usage.byBot || []).map(r => ({ ...r, budget: limits.get(r.bot) || r.budget }));
    v.innerHTML = `${usage.offline && !providers.length ? '<div class="notice warn">尚未配置模型供应商，当前使用内置离线模型（仅用于演示和测试）。</div>' : ''}
      ${config.error ? `<div class="notice bad" role="alert">模型配置暂不可读取：${esc(config.error.message)}</div>` : ''}
      <div class="split">
        <section class="panel" aria-labelledby="provTitle"><div class="panel-head"><h2 id="provTitle">供应商</h2>
          ${admin && !config.error ? '<a class="btn primary" href="#/admin/models?edit=new">新增供应商</a>' : ''}</div>
          ${providers.length ? `<ul class="provider-list">${providers.map((p, i) => `<li>
            <div class="meta"><b>${esc(p.name)}</b><span>${esc(p.model)} · ${esc(PROTOCOL[p.protocol] || presetOf(p)?.name || 'OpenAI 兼容')}</span><span>${esc(p.baseURL || '')}</span></div>
            <span class="tag">${esc({ small: '小', medium: '中', large: '大' }[p.tier] || p.tier)}</span>
            <span class="tag ${p.hasApiKey ? 'ok' : 'warn'}">${p.hasApiKey ? '密钥已配置' : '未配置密钥'}</span>
            ${admin ? `<a href="#/admin/models?edit=${i}">编辑</a>` : ''}</li>`).join('')}</ul>` : '<p class="muted">暂无供应商。</p>'}
          ${config.history?.[0]?.createdAt ? `<p class="hint">最近修改：${esc(fmt.time(config.history[0].createdAt))}${config.history[0].createdBy ? '，' + esc(config.history[0].createdBy) : ''}</p>` : ''}
        </section>
        ${editing ? `<section class="panel" aria-labelledby="formTitle" id="providerForm"></section>` :
          `<section class="panel"><h2>本月用量</h2>${(() => { const total = usageRows.reduce((s, r) => s + Number(r.cost || 0), 0), calls = usageRows.reduce((s, r) => s + Number(r.calls || 0), 0);
            return `<dl class="facts"><div><dt>调用次数</dt><dd>${fmt.num(calls)}</dd></div><div><dt>模型成本</dt><dd>${fmt.cny(total)}</dd></div></dl>`; })()}</section>`}
      </div>
      <section class="panel flush"><div class="panel-head"><h2>本月按模型</h2></div><div style="padding:12px 0 0">${table([['供应商', (r) => esc(r.provider)], ['模型', (r) => esc(r.model)], ['调用', (r) => fmt.num(r.calls)], ['缓存命中', (r) => fmt.num(r.cached)], ['失败', (r) => fmt.num(r.failed)],
        ['输入 / 输出 tokens', (r) => `${fmt.num(r.tokens_in)} / ${fmt.num(r.tokens_out)}`], ['成本', (r) => fmt.cny(r.cost)], ['平均延迟', (r) => Math.round(r.avg_latency || 0) + ' ms']], usageRows)}</div></section>
      <section class="panel flush"><div class="panel-head"><h2>本月按 Bot（预算）</h2></div><div style="padding:12px 0 0">${table([['Bot', (r) => esc(r.bot)], ['成本', (r) => fmt.cny(r.cost)], ['预算', (r) => r.budget ? fmt.cny(r.budget) : '未设置'],
        ['使用率', (r) => r.budget ? Math.round(100 * r.cost / r.budget) + '%' : '—'], ['tokens', (r) => fmt.num(r.tokens)]], byBot)}</div></section>`;
    if (!editing) { if (params.edit != null) toast('找不到该供应商'); return; }

    const box = v.querySelector('#providerForm');
    const initialPreset = editing.isNew ? (presets.find(x => x.id === params.preset) || null) : presetOf(editing);
    box.innerHTML = `<div class="panel-head"><h2 id="formTitle">${editing.isNew ? '新增供应商' : '编辑「' + esc(editing.name) + '」'}</h2><a href="#/admin/models">取消</a></div>
      <form id="pf" novalidate>
        <label for="pfPreset">厂商</label>
        <select id="pfPreset" name="preset"><option value="">${extended ? '自定义' : '自定义（OpenAI 兼容）'}</option>${presets.map(p => `<option value="${esc(p.id)}"${initialPreset?.id === p.id ? ' selected' : ''}>${esc(p.name)}</option>`).join('')}</select>
        <p class="field-hint" id="pfDocs"></p>
        <div class="form-grid">
          <div><label for="pfName">名称</label><input id="pfName" name="name" required maxlength="64" value="${esc(editing.name || '')}" placeholder="例如：deepseek-main"></div>
          ${extended ? `<div><label for="pfProtocol">协议</label><select id="pfProtocol" name="protocol">${Object.entries(PROTOCOL).map(([k, t]) => `<option value="${k}"${(editing.protocol || 'openai') === k ? ' selected' : ''}>${t}</option>`).join('')}</select></div>` : '<div><label>协议</label><input value="OpenAI 兼容" disabled></div>'}
        </div>
        <label for="pfBase">接口地址</label><input id="pfBase" name="baseURL" required inputmode="url" value="${esc(editing.baseURL || '')}" placeholder="https://…/v1">
        <label for="pfModel">模型</label>${extended ? `<div class="input-action"><input id="pfModel" name="model" required list="pfModels" value="${esc(editing.model || '')}" aria-describedby="pfModelHint"><button type="button" id="pfList">获取模型列表</button></div>` : `<input id="pfModel" name="model" required list="pfModels" value="${esc(editing.model || '')}">`}<datalist id="pfModels"></datalist>${extended ? '<p class="field-hint" id="pfModelHint" role="status"></p>' : ''}
        <div class="form-grid">
          <div><label for="pfTier">档位</label><select id="pfTier" name="tier">${Object.entries(TIER).map(([k, t]) => `<option value="${k}"${(editing.tier || 'medium') === k ? ' selected' : ''}>${t}</option>`).join('')}</select></div>
          <div><label for="pfRpm">每分钟请求上限</label><input id="pfRpm" name="rpm" type="number" min="0" step="1" value="${esc(editing.rpm ?? 0)}" aria-describedby="pfRpmHint"><p class="field-hint" id="pfRpmHint">0 表示不限制</p></div>
        </div>
        <label for="pfKey">API Key</label><input id="pfKey" name="apiKey" type="password" autocomplete="off" placeholder="${editing.hasApiKey ? '已配置，留空不修改' : '请输入 API Key'}" aria-describedby="pfKeyHint">
        <p class="field-hint" id="pfKeyHint">${editing.hasApiKey ? '密钥不会回显；留空则保留现有密钥。' + (extended ? '留空测试连接时，若协议和接口地址与已保存配置一致，将使用已保存的密钥。' : '') : '密钥加密保存，保存后不再显示。'}</p>
        ${editing.hasApiKey ? '<label class="check"><input type="checkbox" id="pfClearKey"> 清除已保存的密钥（仅本地 / 内网免密钥接口可用）</label>' : ''}
        <div class="form-grid">
          <div><label for="pfIn">输入单价（元 / 百万 tokens）</label><input id="pfIn" name="priceIn" type="number" min="0" step="any" value="${esc(editing.priceIn ?? 0)}"></div>
          <div><label for="pfOut">输出单价（元 / 百万 tokens）</label><input id="pfOut" name="priceOut" type="number" min="0" step="any" value="${esc(editing.priceOut ?? 0)}"></div>
        </div>
        ${extended ? `<details id="pfAdvanced"><summary>高级设置</summary>
          <div class="form-grid"><div><label for="pfApiVersion">API 版本</label><input id="pfApiVersion" name="apiVersion" value="${esc(editing.apiVersion || '')}" placeholder="Azure 必填，如 2024-10-21"></div>
          <div><label for="pfDeployment">部署名</label><input id="pfDeployment" name="deployment" value="${esc(editing.deployment || '')}" placeholder="Azure 部署名"></div></div>
          <label for="pfHeaders">附加请求头（每行一个：名称: 值）</label><textarea id="pfHeaders" name="headers">${esc(Object.entries(editing.headers || {}).map(([k, val]) => k + ': ' + val).join('\n'))}</textarea></details>` : ''}
        <div class="form-actions"><button class="primary" type="submit">保存</button>${extended ? '<button type="button" id="pfTest">测试连接</button>' : ''}
          ${!editing.isNew ? '<button type="button" class="danger" id="pfDelete">删除</button>' : ''}<span class="test-result" id="pfResult" role="status"></span></div>
        <p class="err" role="alert" hidden id="pfErr"></p>
      </form>`;
    const f = box.querySelector('#pf');
    const applyPreset = (preset, fill) => {
      box.querySelector('#pfModels').innerHTML = (preset?.models || []).map(m => `<option value="${esc(m)}">`).join('');
      box.querySelector('#pfDocs').innerHTML = preset ? `${esc(preset.name)} · ${esc(PROTOCOL[preset.protocol] || preset.protocol)}${preset.models?.length ? ' · 推荐模型：' + preset.models.map(esc).join('、') : ''}${preset.docsURL ? ` · <a href="${esc(preset.docsURL)}" target="_blank" rel="noopener">接入文档</a>` : ''}` : (extended ? '手动填写接口地址并选择协议。' : '手动填写任意 OpenAI 兼容接口。');
      if (f.elements.protocol) f.elements.protocol.disabled = !!preset;
      if (!fill) return;
      if (preset) {
        f.elements.baseURL.value = preset.baseURL || '';
        if (f.elements.protocol) f.elements.protocol.value = preset.protocol || 'openai';
        if (preset.models?.length) f.elements.model.value = preset.models[0];
        if (!f.elements.name.value || editing.isNew) f.elements.name.value = preset.id;
      }
    };
    applyPreset(initialPreset, editing.isNew && !!initialPreset);
    f.elements.preset.onchange = () => applyPreset(presets.find(x => x.id === f.elements.preset.value), true);
    const headers = () => {
      const out = {};
      for (const line of (f.elements.headers?.value || '').split('\n')) {
        if (!line.trim()) continue;
        const at = line.indexOf(':');
        if (at < 1) throw new Error('请求头格式应为「名称: 值」');
        out[line.slice(0, at).trim()] = line.slice(at + 1).trim();
      }
      return out;
    };
    const entry = () => {
      const p = { name: f.elements.name.value.trim(), baseURL: f.elements.baseURL.value.trim(), model: f.elements.model.value.trim(), tier: f.elements.tier.value,
        priceIn: Number(f.elements.priceIn.value) || 0, priceOut: Number(f.elements.priceOut.value) || 0, rpm: Math.trunc(Number(f.elements.rpm.value) || 0) };
      if (!p.name || !p.baseURL || !p.model) throw new Error('请填写名称、接口地址和模型');
      if (extended) {
        p.protocol = f.elements.protocol.value;
        if (f.elements.apiVersion.value.trim()) p.apiVersion = f.elements.apiVersion.value.trim();
        if (f.elements.deployment.value.trim()) p.deployment = f.elements.deployment.value.trim();
        const h = headers(); if (Object.keys(h).length) p.headers = h;
      }
      return p;
    };
    const existing = (p) => {
      const out = { name: p.name, baseURL: p.baseURL, model: p.model, tier: p.tier, priceIn: p.priceIn || 0, priceOut: p.priceOut || 0, rpm: p.rpm || 0, keepApiKey: true };
      if (extended) for (const k of EXTRA) if (p[k] != null && p[k] !== '') out[k] = p[k];
      return out;
    };
    const err = box.querySelector('#pfErr'), result = box.querySelector('#pfResult');
    const save = async (list) => {
      err.hidden = true;
      await api('/api/models/config', { method: 'PUT', body: { providers: list } });
      toast('模型配置已保存');
      go('#/admin/models');
    };
    f.onsubmit = async (event) => {
      event.preventDefault();
      try {
        const p = entry(), key = f.elements.apiKey.value;
        const clear = f.querySelector('#pfClearKey')?.checked;
        // 不勾选清除且留空 = 明确保留；勾选清除 = 不带密钥保存（服务端只对本地免密钥接口放行）。
        if (key) p.apiKey = key; else if (!editing.isNew && editing.hasApiKey && !clear) p.keepApiKey = true; else if (!clear) throw new Error('请填写 API Key');
        const index = editing.isNew ? -1 : providers.indexOf(editing);
        if (providers.some((x, i) => i !== index && x.name === p.name)) throw new Error('名称已存在');
        const list = providers.map((x, i) => i === index ? p : existing(x));
        if (index < 0) list.push(p);
        await save(list);
      } catch (error) { err.textContent = error.message; err.hidden = false; }
    };
    const del = box.querySelector('#pfDelete');
    if (del) del.onclick = async () => {
      if (!confirm(`确认删除供应商「${editing.name}」？`)) return;
      try { await save(providers.filter(x => x !== editing).map(existing)); } catch (error) { err.textContent = error.message; err.hidden = false; }
    };
    // 测试与获取模型列表共用的请求体；留空 Key 时按已保存的供应商名借用密钥（后端校验协议和地址一致）。
    const probe = (needModel) => {
      const name = f.elements.name.value.trim(), baseURL = f.elements.baseURL.value.trim(), model = f.elements.model.value.trim(), key = f.elements.apiKey.value;
      if (!baseURL) throw new Error('请先填写接口地址');
      if (needModel && !model) throw new Error('请先填写模型');
      const borrow = !key && !editing.isNew && editing.hasApiKey;
      const body = { name: borrow ? editing.name : name, protocol: f.elements.protocol.value, baseURL, apiKey: key, model, apiVersion: f.elements.apiVersion.value.trim(), deployment: f.elements.deployment.value.trim(), headers: headers() };
      return { body, borrow };
    };
    const probeError = (error, borrow) => error.code === 'key_required' ? '协议或接口地址与已保存配置不同，请重新填写 API Key' :
      error.status === 404 ? '服务端暂不支持该操作' : error.message;
    const test = box.querySelector('#pfTest');
    if (test) test.onclick = async () => {
      result.className = 'test-result'; result.textContent = '正在测试…'; test.disabled = true;
      let borrow = false;
      try {
        const req = probe(true); borrow = req.borrow;
        const r = await api('/api/models/test', { body: req.body });
        if (!result.isConnected) return;
        result.className = 'test-result ' + (r.ok ? 'ok' : 'bad');
        result.textContent = r.ok ? `连接成功，耗时 ${r.latencyMs} ms${borrow ? '（使用已保存的密钥）' : ''}` : '连接失败：' + (r.error || '未知错误');
      } catch (error) {
        if (!result.isConnected) return;
        result.className = 'test-result bad';
        result.textContent = '连接失败：' + probeError(error, borrow);
      } finally { test.disabled = false; }
    };
    const listBtn = box.querySelector('#pfList'), listHint = box.querySelector('#pfModelHint');
    if (listBtn) listBtn.onclick = async () => {
      listHint.className = 'field-hint'; listHint.textContent = '正在获取模型列表…'; listBtn.disabled = true;
      let borrow = false;
      try {
        const req = probe(false); borrow = req.borrow;
        const r = await api('/api/models/list', { body: req.body });
        if (!listHint.isConnected) return;
        const models = r.models || [];
        if (!r.ok) throw new Error(r.error || '未知错误');
        box.querySelector('#pfModels').innerHTML = models.map(m => `<option value="${esc(m)}">`).join('');
        if (models.length && !f.elements.model.value.trim()) f.elements.model.value = models[0];
        listHint.className = 'field-hint ok-text';
        listHint.textContent = models.length ? `已获取 ${models.length} 个模型，可在输入框中选择：${models.slice(0, 6).join('、')}${models.length > 6 ? ' 等' : ''}` : '接口未返回模型，请手动填写。';
      } catch (error) {
        if (!listHint.isConnected) return;
        listHint.className = 'field-hint bad-text';
        listHint.textContent = '获取失败：' + probeError(error, borrow);
      } finally { listBtn.disabled = false; }
    };
    if (f.elements.protocol) {
      const syncProtocol = () => { if (f.elements.protocol.value === 'azure') box.querySelector('#pfAdvanced').open = true; };
      f.elements.protocol.addEventListener('change', syncProtocol); syncProtocol();
    }
  }, { description: '管理模型供应商、密钥与用量。' });
}

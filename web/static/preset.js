// 周期任务与值守规则的预设工具和目标范围。有预设时生成的需求直接进入评审；没有时停在「待补充」，由规则创建者补全。
const SCOPE_KINDS = [['clusters', '集群'], ['namespaces', '命名空间'], ['repos', '代码仓库'], ['metrics', '指标']];
const RISK = { read: '只读', change: '变更', high: '高危' };

export function presetFields(prefix, preset) {
  return `<fieldset class="intake-scope"><legend>预设工具和范围</legend>
    <label><input type="checkbox" id="${prefix}PresetOn" ${preset ? 'checked' : ''}> 预设后生成的需求直接进入评审；不预设时需求停在「待补充」，由你补全后提交</label>
    <div id="${prefix}PresetBody" hidden></div></fieldset>`;
}

// bindPreset 绑定预设区域。getBot() 返回当前选中的 Bot 名称；get() 返回预设（未开启为 null），填写不完整时抛出错误。
export function bindPreset({ root, prefix, api, esc, getBot, initial }) {
  const on = root.querySelector(`#${prefix}PresetOn`), body = root.querySelector(`#${prefix}PresetBody`);
  let value = initial || null, loaded = '';
  const checked = (list, v) => (list || []).includes(v) ? 'checked' : '';
  async function load() {
    body.hidden = !on.checked;
    const bot = getBot();
    if (!on.checked || loaded === bot) return;
    loaded = bot;
    if (!bot) { body.innerHTML = '<p class="muted">请先选择 Bot。</p>'; return; }
    body.innerHTML = '<p class="muted">正在读取该 Bot 的工具和范围…</p>';
    let options;
    try { options = await api('/api/v3/requests/options?bot=' + encodeURIComponent(bot)); }
    catch (e) { loaded = ''; body.innerHTML = `<p class="muted">${esc(e.message)}</p>`; return; }
    if (loaded !== bot) return;
    const scope = options.scope || {}, tools = options.tools || [], selScope = value?.targetScope || {};
    const groups = SCOPE_KINDS.filter(([k]) => (scope[k] || []).length);
    body.innerHTML = `<p>工具</p><div class="checks">${tools.map(t => `<label><input type="checkbox" data-preset-tool value="${esc(t.name)}" ${checked(value?.steps, t.name)}>
        ${esc(t.name)}（${esc(RISK[t.risk] || t.risk)}）</label>`).join('') || '<span class="muted">该 Bot 没有可预设的工具。</span>'}</div>
      ${groups.map(([k, label]) => `<p>${label}</p><div class="checks">${scope[k].map(v =>
        `<label><input type="checkbox" data-preset-scope="${k}" value="${esc(v)}" ${checked(selScope[k], v)}> ${esc(v)}</label>`).join('')}</div>`).join('')
        || '<p class="muted">该 Bot 未声明可操作的目标范围，无法预设。</p>'}
      <div class="grid2"><label>环境<input id="${prefix}PresetEnv" maxlength="128" placeholder="例如：测试、预发、生产" value="${esc(value?.environment || '')}"></label>
      <label>目标说明（可选）<input id="${prefix}PresetTarget" maxlength="256" placeholder="不填则用所选范围" value="${esc(value?.target || '')}"></label></div>`;
  }
  on.addEventListener('change', load);
  load();
  return {
    reload() { loaded = ''; value = null; return load(); },
    get() {
      if (!on.checked) return null;
      const steps = [...body.querySelectorAll('[data-preset-tool]:checked')].map(i => i.value);
      const targetScope = {};
      body.querySelectorAll('[data-preset-scope]:checked').forEach(i => (targetScope[i.dataset.presetScope] ||= []).push(i.value));
      const environment = body.querySelector(`#${prefix}PresetEnv`)?.value.trim() || '';
      const target = body.querySelector(`#${prefix}PresetTarget`)?.value.trim() || '';
      if (!steps.length || !Object.keys(targetScope).length || !environment) throw new Error('预设需选择工具和目标范围并填写环境；不需要预设请取消勾选');
      return { steps, targetScope, environment, target };
    },
  };
}

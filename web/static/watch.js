import { presetFields, bindPreset } from './preset.js';

// Tokens are returned only by create/rotate and rendered into the current view, never storage.
export function registerWatch({route, api, esc, tag, table, toast, act, current, user, link, section, signals}) {
  const actions = {digest: '只入晨报', notify: '通知', task: '生成需求', ignore: '忽略'};
  const sources = {alertmanager: 'Alertmanager', webhook: '通用 Webhook'};
  const defaults = {name: '', bot: '', source: 'alertmanager', action: 'digest', template: '', match: {},
    maxLevel: 1, dedupSeconds: 1800, maxPerHour: 6, enabled: true, preset: null};
  const field = (id, label, input) => `<label>${label}${input.replace(/^<(input|select)\b/, `<$1 id="${id}"`)}</label>`;
  const select = (pairs, value) => `<select required>${pairs.map(([k, label]) => `<option value="${esc(k)}" ${String(k) === String(value) ? 'selected' : ''}>${esc(label)}</option>`).join('')}</select>`;
  function editor(w, bots, editing) {
    const available = bots.filter(b => b.status === 'running' || b.name === w.bot).map(b => [b.name, b.display_name || b.name]);
    if (w.bot && !available.some(([k]) => k === w.bot)) available.unshift([w.bot, w.bot]);
    const numbers = (val, min, max) => `<input type="number" required min="${min}" max="${max}" value="${esc(val)}">`;
    return `<form id="watchForm"><fieldset>
      ${field('watchName', '名称', `<input required minlength="3" maxlength="41" placeholder="order-alerts" value="${esc(w.name)}" ${editing ? 'readonly' : ''}>`)}
      <div class="grid2">${field('watchSource', '接收来源', select(Object.entries(sources), w.source))}${field('watchBot', '目标 Bot', select(available, w.bot))}</div>
      ${field('watchAction', '处置', select(Object.entries(actions), w.action))}
      ${field('watchTemplate', '需求模板（生成需求时必填）', `<input maxlength="2000" placeholder="处理告警：{{alertname}}" value="${esc(w.template)}">`)}
      <div class="grid2">${field('watchLevel', '最高信任等级', select([0,1,2,3,4].map(n => [n, 'L' + n]), w.maxLevel))}
      ${field('watchSeverity', '最低级别', select([['','不限'], ...['info','warning','error','critical'].map(s => [s,s])], w.match?.minSeverity || '').replace(' required', ' '))}</div>
      <div id="watchPresetBox">${presetFields('watch', w.preset)}</div>
      <div class="grid2">${field('watchDedup', '去重窗口（秒）', numbers(w.dedupSeconds, 60, 86400))}${field('watchPerHour', '每小时最多生成需求', numbers(w.maxPerHour, 1, 60))}</div>
      <button class="primary" id="${editing ? 'saveWatch' : 'createWatch'}">${editing ? '保存更改' : '创建规则'}</button></fieldset></form>`;
  }
  const ruleInput = w => Object.fromEntries(Object.keys(defaults).map(k => [k, w[k]]));
  function bindEditor(v, w, submit) {
    const $ = id => v.querySelector('#' + id), form = $('watchForm');
    const preset = bindPreset({ root: v, prefix: 'watch', api, esc, getBot: () => $('watchBot').value, initial: w.preset });
    const sync = () => { const task = $('watchAction').value === 'task'; $('watchTemplate').required = task; $('watchPresetBox').hidden = !task; };
    $('watchAction').onchange = sync; sync();
    $('watchBot').addEventListener('change', () => preset.reload());
    form.onsubmit = act(async e => {
      e.preventDefault();
      const chosen = $('watchAction').value === 'task' ? preset.get() : null;
      if (!confirm(w.id ? '确认保存值守规则？' : '确认创建值守规则？')) return;
      const body = {...ruleInput(w), name: $('watchName').value.trim(), bot: $('watchBot').value, action: $('watchAction').value,
        template: $('watchTemplate').value, source: $('watchSource').value, match: {...w.match, minSeverity: $('watchSeverity').value},
        maxLevel: Number($('watchLevel').value), dedupSeconds: Number($('watchDedup').value), maxPerHour: Number($('watchPerHour').value), preset: chosen};
      form.querySelector('fieldset').disabled = true;
      try { await submit(body); } finally { form.querySelector('fieldset').disabled = false; }
    });
  }
  function showToken(v, r, path) {
    v.querySelector('#tokenBox').innerHTML = `<aside class="token-box"><b>令牌只显示一次，请复制后妥善保存。</b>
      <p>接收地址</p><pre>${esc(location.origin + path)}</pre><p>令牌（Authorization: Bearer 或 X-Warden-Token）</p><pre>${esc(r.token)}</pre>
      ${r.alertmanager ? `<details><summary>Alertmanager 配置示例</summary><pre>${esc(JSON.stringify(r.alertmanager, null, 2))}</pre></details>` : ''}</aside>`;
  }
  const list = rows => table([['名称', w => link('admin/watch', w.id, w.name)], ['Bot', w => esc(w.bot)], ['处置', w => esc(actions[w.action])],
    ['状态', w => w.enabled ? tag('active') : '已停用'], ['最高等级', w => 'L' + esc(w.maxLevel)]], rows);
  route('/admin/watch', '值守规则', async v => {
    const [{watches}, {bots}] = await Promise.all([api('/api/watches'), api('/api/bots')]); if (!current(v)) return;
    v.innerHTML = `<div class="grid2">${section('新增规则', editor(defaults, bots, false) + '<div id="tokenBox"></div>')}${section('规则', `<div id="watchList">${list(watches)}</div>`)}</div>`;
    bindEditor(v, defaults, async body => {
      const r = await api('/api/watches', {body}); if (!current(v)) return;
      showToken(v, r, r.hookPath); watches.unshift(r.watch); v.querySelector('#watchList').innerHTML = list(watches); toast('已创建');
    });
  });
  route('/admin/watch/:id', '值守规则详情', async (v, id) => {
    const path = '/api/watches/' + id;
    const [{watch, signals: rows}, {bots}] = await Promise.all([api(path), api('/api/bots')]); if (!current(v)) return;
    const draw = w => {
      const me = user(), editable = me.id === w.ownerId || me.roles.includes('admin');
      const controls = editable ? editor(w, bots, true) + `<div class="query"><button id="toggle">${w.enabled ? '停用规则' : '启用规则'}</button><button id="rotate">轮换令牌</button></div><div id="tokenBox"></div>` : '';
      v.innerHTML = section(esc(w.name), `<p>${w.enabled ? tag('active') : '已停用'} ${esc(w.bot)} · ${esc(sources[w.source])} · ${esc(actions[w.action])}${w.action === 'task' ? (w.preset ? ' · 已预设工具和范围' : ' · 未预设，需求待补充') : ''} · L${esc(w.maxLevel)}</p>${controls}`) + section('最近信号', signals(rows));
      if (!editable) return;
      const save = async body => { const r = await api(path, {body}); if (current(v)) { draw(r.watch); toast('已保存'); } };
      bindEditor(v, w, save);
      v.querySelector('#toggle').onclick = act(async () => {
        if (confirm('确认' + (w.enabled ? '停用' : '启用') + '规则？')) await save({...ruleInput(w), enabled: !w.enabled});
      });
      v.querySelector('#rotate').onclick = act(async ({currentTarget: b}) => {
        if (!confirm('轮换后旧令牌立即失效，确认继续？')) return;
        b.disabled = true;
        try { const r = await api(path + '/rotate', {body: {}}); if (current(v)) showToken(v, r, '/hooks/' + id); }
        finally { b.disabled = false; }
      });
    }; draw(watch);
  });
}

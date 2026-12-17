import { presetFields, bindPreset } from './preset.js';

export function registerSchedules({route, api, current, esc, table, fmt, act}) {
  route('/schedules', '周期任务', async v => {
    const [{bots}, {schedules}] = await Promise.all([api('/api/bots'), api('/api/schedules')]);
    if (!current(v)) return;
    const options = bots.filter(b => b.status === 'running').map(b => `<option value="${esc(b.name)}">${esc(b.display_name || b.name)}（${esc(b.name)}）</option>`);
    v.innerHTML = `<section class="panel"><h2>安排巡检</h2><p>按间隔为你生成一份需求，批准并签发授权后 Bot 才会执行。预设了工具和范围的需求直接进入评审，否则需要你补全后提交。错过的多个周期只生成一次。</p>
      <form><label for="scheduleBot">执行 Bot</label><select id="scheduleBot" required>${options.join('') || '<option value="">没有运行中的 Bot</option>'}</select>
      <label for="interval">间隔（分钟）</label><input id="interval" type="number" required min="5" max="10080" step="1" value="60">
      <label for="instruction">巡检内容</label><textarea id="instruction" required maxlength="4000"></textarea>
      ${presetFields('schedule', null)}
      <button class="primary" ${options.length ? '' : 'disabled'}>创建周期任务</button></form></section>
      <section class="panel"><h2>我的周期任务</h2><div id="scheduleList"></div></section>`;
    const form = v.querySelector('form'), list = v.querySelector('#scheduleList');
    const preset = bindPreset({ root: v, prefix: 'schedule', api, esc, getBot: () => form.querySelector('select').value });
    form.querySelector('select').addEventListener('change', () => preset.reload());
    const draw = rows => {
      list.innerHTML = rows.length ? table([['巡检内容', r => esc(r.instruction)], ['执行 Bot', r => esc(r.bot)],
        ['间隔', r => `${esc(r.minutes)} 分钟`], ['预设', r => r.preset ? `${esc(r.preset.steps.length)} 个工具 · ${esc(r.preset.environment)}` : '无，生成后待补充'], ['下次生成', r => r.enabled ? fmt.time(r.nextAt) : esc(r.reason || '已暂停')],
        ['最近需求', r => r.lastPlan ? `<a href="#/plans/${encodeURIComponent(r.lastPlan)}">查看需求</a>` : r.lastTask ? `<a href="#/admin/tasks/${encodeURIComponent(r.lastTask)}">查看任务</a>` : '尚未生成'],
        ['操作', r => `<button data-id="${esc(r.id)}" data-action="${r.enabled ? 'pause' : 'resume'}">${r.enabled ? '暂停' : '恢复'}</button> <button data-id="${esc(r.id)}" data-action="delete">删除</button>`]], rows) : '还没有周期任务。';
    };
    draw(schedules);
    const refresh = async () => {const data = await api('/api/schedules'); if (current(v)) draw(data.schedules);};
    form.onsubmit = act(async e => {
      e.preventDefault(); const button = form.querySelector('button'); if (button.disabled) return;
      const instruction = form.querySelector('textarea').value.trim(); if (!instruction) {form.querySelector('textarea').focus(); return;}
      const chosen = preset.get();
      button.disabled = true;
      try {await api('/api/schedules', {body: {instruction, minutes: Number(form.querySelector('#interval').value), bot: form.querySelector('select').value, preset: chosen}}); form.reset(); await preset.reload(); await refresh();}
      finally {button.disabled = false;}
    });
    list.onclick = act(async e => {
      const btn = e.target.closest('button[data-action]'); if (!btn || btn.disabled) return;
      const {action, id} = btn.dataset; if (action === 'delete' && !confirm('删除周期任务？已生成的需求和任务不受影响。')) return;
      btn.disabled = true;
      try {await api(`/api/schedules/${encodeURIComponent(id)}/control`, {body: {action}}); await refresh();} finally {btn.disabled = false;}
    });
  });
}

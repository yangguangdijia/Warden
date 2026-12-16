const taskLimit = 200;
const taskPath = `/api/tasks?mine=1&sort=priority&limit=${taskLimit}`;
const lanes = [
  {id: 'attention', label: '需关注', statuses: ['waiting_approval', 'paused', 'needs_human', 'failed'], empty: '近期没有需要关注的任务。'},
  {id: 'active', label: '进行中', statuses: ['blocked', 'queued', 'planning', 'running'], empty: '当前没有进行中的近期任务。'},
  {id: 'closed', label: '已结束', statuses: ['completed', 'stopped', 'cancelled'], empty: '近期没有已结束的任务。'},
  {id: 'other', label: '其他状态', statuses: [], empty: '没有其他状态的任务。'},
];
const laneFor = (status) => lanes.find(lane => lane.statuses.includes(status))?.id || 'other';
const searchValue = (value) => String(value ?? '').normalize('NFKC').trim().toLowerCase();
const matches = (query, ...fields) => query.split(/\s+/).every(term => fields.some(field => searchValue(field).includes(term)));
const taskBoard = (lane) => lane ? `#/board?lane=${lane}` : '#/board';

export function registerWorkbench({route, api, esc, fmt, tag, actions, current, taskHref, botHref, poll, toast, go}) {
  const taskTime = (task) => task.created_at
    ? `<time datetime="${esc(task.created_at)}" title="${esc(fmt.time(task.created_at))}">${fmt.ago(task.created_at)}</time>` : '';
  const taskEntry = (task, className) => `<li><a href="${taskHref(task)}" class="${className}" data-task="${esc(task.id)}">
    <span class="task-entry-main"><b>${esc(task.title)}</b><span>${esc(task.bot)} ${taskTime(task)}</span></span>${tag(task.status)}</a></li>`;

  route('/bots', '我的 Bot', async (view) => {
    const [{bots}, activity] = await Promise.all([
      api('/api/bots'), api(taskPath).catch(() => null),
    ]);
    if (!current(view)) return;
    const running = bots.filter(bot => bot.status === 'running').length;
    actions(`<a class="button workbench-apply" href="#/apply">申请新 Bot</a><a class="button primary" href="#/requests/new">下发任务</a>`);
    const recent = activity?.tasks || [];
    const groups = lanes.map(lane => ({...lane, tasks: recent.filter(task => laneFor(task.status) === lane.id)}))
      .filter(lane => lane.id !== 'other' || lane.tasks.length);
    let selected = groups.find(group => group.tasks.length) || groups[0];
    view.innerHTML = `<div class="workbench-grid">
      <section class="runway" aria-labelledby="recentTasks">
        <div class="runway-index">
          <div class="runway-header"><h2 id="recentTasks">近期任务</h2><p>我发起的最近 ${taskLimit} 项</p></div>
          ${activity ? `<div class="runway-switch" role="group" aria-label="近期任务状态">${groups.map(group =>
            `<button type="button" data-lane="${group.id}" aria-pressed="${group === selected}" aria-controls="runwayRows">
            <span>${group.label}</span><b>${fmt.num(group.tasks.length)}</b></button>`).join('')}</div>` : ''}
        </div>
        <div class="runway-detail">
          <div class="runway-toolbar"><h3 id="runwayLane">${esc(activity ? selected.label : '任务列表')}</h3>
            <a href="#/board">全部任务<span aria-hidden="true" class="link-chevron"></span></a></div>
          <div id="runwayRows" aria-labelledby="runwayLane" aria-live="polite">
            ${activity ? '' : '<p class="runway-unavailable">暂时无法加载近期任务。可打开任务看板重试。</p>'}
          </div>
        </div>
      </section>
      <section class="bot-roster" aria-labelledby="botRoster">
        <div class="roster-toolbar">
          <div class="section-heading"><div><h2 id="botRoster">Bot 列表</h2><p class="hint">${fmt.num(running)} 个运行中，共 ${fmt.num(bots.length)} 个可见</p></div></div>
          ${bots.length ? `<div class="roster-search"><label for="botFilter">筛选 Bot</label>
            <input id="botFilter" type="search" placeholder="名称、角色、负责人" autocomplete="off"></div>` : ''}
        </div>
        <div id="botRows" class="bot-rows"></div>
        <p id="rosterNote" class="hint" role="status"></p>
      </section>
    </div>`;
    const runwayRows = view.querySelector('#runwayRows');
    function drawRunway() {
      view.querySelector('#runwayLane').textContent = selected.label;
      runwayRows.innerHTML = selected.tasks.length ?
        `<ul class="runway-tasks">${selected.tasks.slice(0, 5).map(task => taskEntry(task, 'runway-task')).join('')}</ul>
          <a class="runway-more" href="${taskBoard(selected.id)}">查看${selected.label}任务<span aria-hidden="true" class="link-chevron"></span></a>` :
        `<p class="runway-empty">${recent.length ? selected.empty : '还没有发起任务。'}</p>${!recent.length && running
          ? '<a class="runway-more" href="#/requests/new">下发第一个任务<span aria-hidden="true" class="link-chevron"></span></a>' : ''}`;
    }
    if (activity) drawRunway();
    const switches = view.querySelectorAll('[data-lane]');
    switches.forEach(button => button.onclick = () => {
      selected = groups.find(group => group.id === button.dataset.lane);
      switches.forEach(item => item.setAttribute('aria-pressed', String(item === button)));
      drawRunway();
    });

    const entries = view.querySelector('#botRows');
    const filter = view.querySelector('#botFilter');
    const note = view.querySelector('#rosterNote');
    let starting = false;
    function drawRoster() {
      const query = searchValue(filter?.value);
      const found = bots.filter(bot => matches(query, bot.name, bot.display_name, bot.role, bot.owner));
      entries.innerHTML = !bots.length ? `<div class="empty-roster"><h3>你还没有可用的 Bot。</h3>
        <p>按角色模板申请 Bot，设置它可以访问的资源。</p><a class="button" href="#/apply">申请第一个 Bot</a></div>` :
        found.map(bot => `<article class="card bot-card">
          <div class="bot-card-head"><span class="bot-symbol" aria-hidden="true">${esc(Array.from(bot.display_name || bot.name)[0].toUpperCase())}</span>
            <div class="bot-identity"><h3>${esc(bot.display_name || bot.name)}</h3>
              <p>${[bot.display_name && bot.display_name !== bot.name ? bot.name : '', bot.role].filter(Boolean).map(esc).join(' / ')}</p></div></div>
          <dl class="bot-facts">
            <div><dt>负责人</dt><dd>${esc(bot.owner || '—')}</dd></div>
            <div><dt>信任 / 版本</dt><dd>L${esc(bot.trust_level)} / v${esc(bot.current_version)}</dd></div>
            <div><dt>完成 / 任务</dt><dd>${fmt.num(bot.completed)} / ${fmt.num(bot.tasks)}</dd></div>
            <div><dt>本月成本</dt><dd>${fmt.cny(bot.cost_month)}</dd></div>
          </dl>
          <div class="bot-card-state">${tag(bot.status)}</div>
          <div class="bot-card-actions"><button type="button" data-chat="${esc(bot.name)}"${bot.status !== 'running' || starting ? ' disabled' : ''}>对话</button>
            <a href="${botHref(bot)}">详情</a></div>
        </article>`).join('');
      if (!starting) note.textContent = !found.length && bots.length ? '没有匹配的 Bot，试试其他关键词。' :
        query ? `找到 ${fmt.num(found.length)} 个 Bot。` : '';
    }
    drawRoster();
    if (filter) filter.oninput = drawRoster;
    entries.onclick = async (event) => {
      const button = event.target.closest('[data-chat]');
      if (!button || button.disabled || starting || !current(view)) return;
      starting = true;
      entries.querySelectorAll('button').forEach(item => { item.disabled = true; });
      note.textContent = '正在创建对话…';
      try {
        const conversation = await api('/api/conversations', {body: {bot: button.dataset.chat}});
        if (current(view)) go('#/chat/' + encodeURIComponent(conversation.id));
      } catch (error) {
        if (current(view)) toast(error.message);
      } finally {
        starting = false;
        if (current(view)) {
          const restoreFocus = document.activeElement === button || document.activeElement === document.body;
          drawRoster();
          if (restoreFocus) Array.from(entries.querySelectorAll('[data-chat]'))
            .find(item => item.dataset.chat === button.dataset.chat && !item.disabled)?.focus();
        }
      }
    };
  }, {description: '查看需关注的任务，筛选可用的 Bot。'});

  route('/board', '任务看板', async (view, _, params) => {
    const initialLane = lanes.some(lane => lane.id === params.lane) ? params.lane : '';
    view.innerHTML = `<div class="board-toolbar">
      <div><label for="boardSearch">搜索任务</label><input id="boardSearch" type="search" value="${esc(params.q)}" placeholder="任务标题、Bot、任务 ID" autocomplete="off"></div>
      <div><label for="boardLane">处理状态</label><select id="boardLane"><option value="">全部</option>
        ${lanes.map(lane => `<option value="${lane.id}"${initialLane === lane.id ? ' selected' : ''}>${lane.label}</option>`).join('')}</select></div>
      <button type="button" id="boardRefresh">刷新</button></div>
      <p class="board-summary hint" aria-live="polite">正在加载我发起的任务…</p>
      <div id="boardRows"></div>`;
    const field = view.querySelector('#boardSearch');
    const selector = view.querySelector('#boardLane');
    const refreshButton = view.querySelector('#boardRefresh');
    const summary = view.querySelector('.board-summary');
    const rows = view.querySelector('#boardRows');
    let snapshot, running = false, failed = false, signature;

    function draw() {
      if (!snapshot) {
        summary.textContent = failed ? '任务暂时无法加载，点击刷新重试。' : '正在加载我发起的任务…';
        return;
      }
      const query = searchValue(field.value);
      const filtered = snapshot.filter(task => (!selector.value || laneFor(task.status) === selector.value) &&
        matches(query, task.title, task.bot, task.id));
      const next = JSON.stringify([selector.value, filtered]);
      const count = `我发起的最近 ${taskLimit} 项中，显示 ${fmt.num(filtered.length)} / ${fmt.num(snapshot.length)} 项`;
      const status = failed ? `刷新失败，仍显示上次结果。${count}。` : `${count}。`;
      if (summary.textContent !== status) summary.textContent = status;
      if (signature === next) return;
      signature = next;
      const focused = rows.contains(document.activeElement) ? document.activeElement.dataset.task : null;
      const visibleLanes = lanes.filter(lane => selector.value ? lane.id === selector.value :
        lane.id !== 'other' || filtered.some(task => laneFor(task.status) === lane.id));
      rows.innerHTML = !filtered.length ? `<section class="board-empty"><h2>${snapshot.length ? '没有匹配的任务' : '还没有发起任务'}</h2>
        ${snapshot.length ? '<p>试试其他关键词，或把处理状态切回全部。</p>' : '<a class="button" href="#/requests/new">下发任务</a>'}</section>` :
        `<div class="kanban${selector.value ? ' kanban-filtered' : ''}">${visibleLanes.map(lane => {
          const items = filtered.filter(task => laneFor(task.status) === lane.id);
          return `<section class="col" data-lane="${lane.id}"><h2>${lane.label}<span>${fmt.num(items.length)}</span></h2>
            ${items.length ? `<ul>${items.map(task => taskEntry(task, 'item')).join('')}</ul>` : `<p class="hint">${lane.empty}</p>`}</section>`;
        }).join('')}</div>`;
      if (focused) {
        const link = Array.from(rows.querySelectorAll('[data-task]')).find(item => item.dataset.task === focused);
        (link || field).focus({preventScroll: true});
      }
    }

    function filter() {
      if (!current(view)) return;
      const query = new URLSearchParams();
      if (selector.value) query.set('lane', selector.value);
      if (field.value.trim()) query.set('q', field.value.trim());
      history.replaceState(null, '', '#/board' + (query.size ? '?' + query : ''));
      draw();
    }
    async function refresh() {
      if (running) return;
      running = true;
      refreshButton.disabled = true;
      try {
        const result = await api(taskPath);
        if (!current(view)) return false;
        failed = false;
        snapshot = result.tasks;
      } catch {
        failed = true;
      } finally {
        running = false;
        if (current(view)) {
          refreshButton.disabled = false;
          draw();
        }
      }
    }
    field.oninput = selector.onchange = filter;
    refreshButton.onclick = refresh;
    await refresh();
    poll(view, refresh, 4000);
  }, {description: '按处理状态和关键词找回你发起的任务。'});
}

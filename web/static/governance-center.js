const MCP_TOOLS = [
  ['dispatch_mission', '派发任务网络', '当前直接派发被阻止'],
  ['get_mission', '查看任务网络及任务状态和结论', ''],
  ['match_bots', '预览匹配的 Bot 和理由', ''],
  ['list_bots', '列出可使用的 Bot', ''],
  ['delegate_task', '向 Bot 派发任务', '当前直接派发被阻止'],
  ['get_task', '查看任务状态、结论与证据', ''],
  ['list_approvals', '列出待处理审批', '审批须在管理端完成'],
];

export function registerGovernanceCenter({route, api, esc, fmt, current}) {
  route('/governance', '治理中心', async (view) => {
    view.innerHTML = '<section class="panel" role="status">正在加载治理信息...</section>';
    let bots, loadError;
    try {
      const response = await api('/api/bots');
      bots = response.bots;
      if (!Array.isArray(bots)) throw new Error('Bot 列表格式无效');
    } catch (error) { loadError = error.message; }
    if (!current(view)) return;
    view.innerHTML =       '<section class="panel"><h2>Bot 治理</h2><p class="hint">选择可见的 Bot，查看当前 Charter 或进入影子期处置。</p>' +
      (loadError ? '<p class="err" role="alert">Bot 列表加载失败：' + esc(loadError) + '</p>' :
        bots.length ? '<label for="governanceBot">选择 Bot</label><select id="governanceBot"><option value="">请选择</option>' +
          bots.map(bot => '<option value="' + esc(bot.id) + '">' + esc(bot.display_name || bot.name) + '（' + esc(bot.name) + '）</option>').join('') +
          '</select><div id="governanceBotDetail" aria-live="polite"></div>' : '<p>没有可见的 Bot。</p>') + '</section>' +
      '<div class="grid2"><section class="panel"><h2>MCP 工具</h2><p class="hint">MCP 提供委派与观察接口；审批和命令执行不通过 MCP 暴露。</p><ul>' +
      MCP_TOOLS.map(([name, description, note]) => '<li><code>' + name + '</code>：' + description + (note ? '（' + note + '）' : '') + '</li>').join('') +
      '</ul></section><section class="panel"><h2>审计校验</h2><p>按需校验审计哈希链。结果反映校验时的状态。</p><button type="button" id="governanceVerify">校验哈希链</button><p id="governanceVerifyResult" role="status" aria-live="polite"></p><a href="#/admin/audit">查看审计记录</a></section></div>' +
      '<section class="panel"><h2>租约</h2><span class="tag warn">待支持</span><p class="hint">当前没有可用的租约查询接口，状态和数量待接入后显示。</p></section>';

    const select = view.querySelector('#governanceBot');
    let revision = 0;
    if (select) select.onchange = async () => {
      const id = select.value, request = ++revision, detail = view.querySelector('#governanceBotDetail');
      if (!id) { detail.innerHTML = ''; return; }
      detail.innerHTML = '<p role="status">正在加载 Bot 治理信息...</p>';
      const path = '/api/bots/' + encodeURIComponent(id);
      const [botResult, shadowResult, modelsResult] = await Promise.allSettled([
        api(path), api(path + '/shadow?limit=1'), api('/api/models'),
      ]);
      if (!current(view) || request !== revision) return;
      const link = '#/admin/bots/' + encodeURIComponent(id);
      let html = '<p><a href="' + link + '?tab=shadow">查看影子期与人工处置</a>　<a href="' + link + '?tab=versions">查看 Charter 与版本</a></p>';
      const bot = botResult.status === 'fulfilled' ? botResult.value.bot : null;
      if (botResult.status === 'rejected') {
        html += '<p class="err" role="alert">Bot 详情加载失败：' + esc(botResult.reason.message) + '</p>';
      } else {
        const active = (botResult.value.versions || []).find(version => version.version === bot?.current_version);
        html += '<h3>当前版本与 Charter</h3><p>当前版本：' + (bot?.current_version == null ? '不可用' : 'v' + esc(bot.current_version)) +
          '；版本状态：' + esc(active?.status ?? '不可用') + '；Charter 摘要：<code>' + esc(active?.digest ?? '不可用') + '</code></p>' +
          (active?.yaml ? '<details><summary>查看当前 Charter</summary><pre>' + esc(active.yaml) + '</pre></details>' : '<p class="hint">当前版本的 Charter 不可用。</p>');
      }
      html += '<h3>影子期状态</h3>';
      if (shadowResult.status === 'rejected') {
        html += '<p class="err" role="alert">影子期加载失败：' + esc(shadowResult.reason.message) + '</p>';
      } else if (!shadowResult.value || !Object.hasOwn(shadowResult.value, 'period')) {
        html += '<p class="err">影子期响应格式无效。</p>';
      } else if (!shadowResult.value.period) {
        html += '<p>当前版本没有影子期记录。</p>';
      } else {
        const period = shadowResult.value.period;
        const gates = {
          waiting_for_expiry: '等待观察期结束', not_running: 'Bot 未运行', needs_observations: '缺少人工观察',
          unreviewed_proposals: '还有提案未观察', score_below_threshold: '未达到匹配率要求',
          eligible: '满足放行条件', promoted: '已放行',
        };
        const gate = Object.hasOwn(gates, period.gate) ? gates[period.gate] : '未知状态：' + (period.gate ?? '未提供');
        const percent = value => typeof value === 'number' && Number.isFinite(value) ? (Math.floor(value * 1000) / 10) + '%' : '不可用';
        html += '<p><strong>' + esc(gate) + '</strong>（' + esc(period.gate ?? '未提供') + '）</p><p>版本：v' + esc(period.version) +
          '；观察窗口：' + esc(fmt.time(period.startedAt)) + ' 至 ' + esc(fmt.time(period.endsAt)) +
          '；已观察 / 提案：' + esc(period.observations) + ' / ' + esc(period.proposals) +
          '；匹配率：' + (period.score == null ? '尚无评分' : percent(period.score)) +
          '；要求：' + percent(shadowResult.value.requiredScore) + '</p>';
      }
      html += '<h3>月度模型预算</h3>';
      const rows = modelsResult.status === 'fulfilled' ? modelsResult.value?.byBot : null;
      const budget = Array.isArray(rows) && bot?.name ? rows.find(row => row.bot === bot.name) : null;
      if (budget?.budget != null && Number.isFinite(Number(budget.budget))) {
        const cap = Number(budget.budget), cost = Number(budget.cost);
        html += '<p>预算：' + esc(fmt.cny(cap)) + (budget.cost != null && Number.isFinite(cost) ? '；实际费用：' + esc(fmt.cny(cost)) : '') + '</p>';
        if (cap > 0 && budget.cost != null && Number.isFinite(cost)) {
          html += '<meter aria-label="当月模型预算使用率" min="0" max="1" value="' + Math.max(0, Math.min(1, cost / cap)) + '"></meter>';
        }
      } else {
        html += '<p class="hint">待提供：' + (modelsResult.status === 'rejected' ? '预算数据不可访问或加载失败。' : '没有此 Bot 的可用预算数据。') + '</p>';
      }
      detail.innerHTML = html;
    };
    const verify = view.querySelector('#governanceVerify'), result = view.querySelector('#governanceVerifyResult');
    verify.onclick = async () => {
      verify.disabled = true;
      result.textContent = '正在校验...';
      result.className = '';
      try {
        const data = await api('/api/audit/verify');
        if (!current(view)) return;
        if (data.ok === true) result.textContent = '哈希链完整：' + data.count + ' 条，链头 ' + (data.head || '—');
        else if (data.ok === false) { result.className = 'err'; result.textContent = '哈希链断裂于第 ' + data.brokeAt + ' 条。'; }
        else { result.className = 'err'; result.textContent = '校验结果格式无效。'; }
      } catch (error) {
        if (current(view)) { result.className = 'err'; result.textContent = '校验失败：' + error.message; }
      } finally { if (current(view)) verify.disabled = false; }
    };
  }, {description: '查看 Bot 治理、MCP 工具与审计校验。'});
}

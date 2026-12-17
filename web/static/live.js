// 任务实时视图：正在做什么、在等什么、已等多久；模型摘要、人工介入、取消在途调用、完整轨迹。
// 优先使用服务端推送（EventSource），断线时退回定时刷新，并定期尝试重新连接推送。
const TERMINAL = ['completed', 'failed', 'stopped', 'cancelled'];
const POLL_MS = 3000, RECONNECT_MS = 30000, MAX_STREAM_ERRORS = 3, MAX_SUMMARIES = 20;
const INTERVENTION = { supplement: '补充信息后继续', retry_step: '重试当前步骤', skip_step: '跳过当前步骤' };
const RISK = { read: ['只读', ''], change: ['变更', 'warn'], high: ['高危', 'bad'] };

const duration = (seconds) => {
  const s = Math.max(0, Math.floor(seconds));
  if (s < 60) return s + ' 秒';
  if (s < 3600) return Math.floor(s / 60) + ' 分 ' + (s % 60) + ' 秒';
  if (s < 86400) return Math.floor(s / 3600) + ' 小时 ' + Math.floor((s % 3600) / 60) + ' 分';
  return Math.floor(s / 86400) + ' 天 ' + Math.floor((s % 86400) / 3600) + ' 小时';
};

/**
 * mountLive 返回一个常驻的 <section>，任务详情每次重绘后把它放回页面顶部即可（状态与连接不丢失）。
 * update(detail) 用最新的任务详情（含 live、interventions、trace、events）刷新；onStatus 在任务状态变化时回调。
 */
export function mountLive({ id, api, esc, fmt, toast, alive, onStatus }) {
  const root = document.createElement('section');
  root.className = 'panel live-panel';
  root.setAttribute('aria-label', '实时进展');
  root.innerHTML = `<div class="panel-head"><h2>实时进展</h2><span class="live-conn muted" aria-live="polite"></span></div>
    <div class="live-now" aria-live="polite"></div>
    <div class="live-inflight"></div>
    <div class="live-intervene"></div>
    <details class="live-models"><summary>模型摘要 <span class="muted live-model-count"></span></summary><ol class="live-model-list"></ol></details>
    <div id="plan-vs-actual"></div>
    <div class="live-trace"></div>`;
  const $ = (s) => root.querySelector(s);
  let state = null, interventions = [], trace = null, status = '', lastSeq = 0, busy = false;
  let es = null, errors = 0, pollTimer = null, reconnectTimer = null, tick = null, closed = false;
  const summaries = [];
  const seen = new Set();

  const setConn = (text) => { $('.live-conn').textContent = text; };

  function addEvent(e) {
    if (!e || seen.has(e.seq)) return;
    seen.add(e.seq);
    if (e.seq > lastSeq) lastSeq = e.seq;
    if (e.kind === 'model.step') {
      summaries.push(e);
      summaries.sort((a, b) => a.seq - b.seq);
      if (summaries.length > MAX_SUMMARIES) summaries.splice(0, summaries.length - MAX_SUMMARIES);
      drawModels();
    }
  }

  function drawModels() {
    $('.live-model-count').textContent = summaries.length ? `（最近 ${summaries.length} 条）` : '（暂无）';
    $('.live-model-list').innerHTML = summaries.slice().reverse().map(e => {
      const d = e.data || {};
      return `<li><div class="hint">${esc(fmt.time(e.at))}${e.step_idx != null ? ` · 第 ${esc(Number(e.step_idx) + 1)} 步` : ''}${d.attempt > 1 ? ` · 第 ${esc(d.attempt)} 次尝试` : ''}${d.model ? ' · ' + esc(d.model) : ''}</div>
        <p><b>输入</b> ${esc(d.input || '—')}</p><p><b>输出</b> ${esc(d.output || '—')}</p></li>`;
    }).join('');
  }

  function drawNow() {
    if (!state) { $('.live-now').innerHTML = '<p class="muted">正在获取进展…</p>'; return; }
    const step = state.step, w = state.waiting;
    const doing = TERMINAL.includes(state.status) ? '任务已结束' :
      step ? `第 ${esc(step.number)}${state.totalSteps ? ' / ' + esc(state.totalSteps) : ''} 步：${esc(step.title || '')}${step.attempts > 1 ? `（第 ${esc(step.attempts)} 次尝试）` : ''}` :
      state.status === 'planning' ? '正在生成执行计划' : state.status === 'queued' ? '等待开始' : '—';
    const since = w?.since ? new Date(w.since).getTime() : null;
    const waited = since ? (Date.now() - since) / 1000 : w?.seconds;
    $('.live-now').innerHTML = `<dl class="facts live-facts">
      <div><dt>正在做</dt><dd>${doing}</dd></div>
      <div><dt>在等</dt><dd>${w ? `${esc(w.label)}${w.detail ? `<span class="muted">：${esc(w.detail)}</span>` : ''}` : '—'}</dd></div>
      <div><dt>已等时长</dt><dd class="live-waited">${w && waited != null ? esc(duration(waited)) : '—'}</dd></div></dl>`;
  }

  function drawInflight() {
    const list = state?.inflight || [];
    const allowed = interventions.includes('cancel_call');
    $('.live-inflight').innerHTML = list.length ? `<h3>进行中的工具调用</h3><ul class="live-calls">${list.map(c => {
      const [label, cls] = RISK[c.risk] || [c.risk || '', ''];
      const cancel = allowed && c.cancelable && c.risk === 'read';
      return `<li><b>${esc(c.tool)}</b> <span class="tag ${cls}">${esc(label)}</span> <span class="muted">已运行 <span data-started="${esc(c.startedAt)}">${esc(duration((Date.now() - new Date(c.startedAt)) / 1000))}</span></span>
        ${cancel ? `<button type="button" data-cancel="${esc(c.toolCall)}">取消调用</button>` :
          c.risk && c.risk !== 'read' ? '<span class="hint">变更调用已发出，无法撤回；如需处理请终止任务后人工核对</span>' : ''}</li>`;
    }).join('')}</ul>` : '';
  }

  function drawIntervene() {
    const box = $('.live-intervene');
    const acts = interventions.filter(a => INTERVENTION[a]);
    if (!acts.length || !state || TERMINAL.includes(state.status)) { box.innerHTML = ''; box.dataset.sig = ''; return; }
    if (box.dataset.sig === acts.join(',') + '|' + (state.step?.idx ?? '')) return; // 保留正在填写的补充内容
    box.dataset.sig = acts.join(',') + '|' + (state.step?.idx ?? '');
    const stepText = state.step ? `第 ${esc(state.step.number)} 步` : '当前步骤';
    box.innerHTML = `<h3>人工介入</h3>
      ${state.status === 'needs_human' ? `<p class="hint">任务在等你处理${state.waiting?.detail ? '：' + esc(state.waiting.detail) : ''}。介入沿用原有执行授权，不会扩大权限。</p>` : ''}
      ${acts.includes('supplement') ? `<form class="live-supplement"><label for="liveText">补充信息</label>
        <textarea id="liveText" maxlength="4000" rows="3" required placeholder="补充 Bot 缺少的信息，例如正确的命名空间或排查方向"></textarea>
        <button class="primary" type="submit">补充并继续</button></form>` : ''}
      <div class="query">${acts.filter(a => a !== 'supplement').map(a => `<button type="button" data-intervene="${a}">${INTERVENTION[a]}（${stepText}）</button>`).join('')}</div>
      ${acts.includes('skip_step') ? '<p class="hint">只有只读步骤可以跳过；变更步骤不能跳过。</p>' : ''}`;
    const form = box.querySelector('.live-supplement');
    if (form) form.onsubmit = (e) => {
      e.preventDefault();
      const text = form.querySelector('textarea').value.trim();
      if (!text) { form.querySelector('textarea').focus(); return; }
      send({ action: 'supplement', text }, '已补充，任务继续');
    };
  }

  async function send(body, done) {
    if (busy) return;
    busy = true;
    root.querySelectorAll('button').forEach(b => { b.disabled = true; });
    try {
      await api('/api/tasks/' + encodeURIComponent(id) + '/intervene', { body });
      toast(done);
      $('.live-intervene').dataset.sig = '';
      if (body.action === 'supplement') { const t = $('#liveText'); if (t) t.value = ''; }
      await refresh();
    } catch (err) { toast(err.message); }
    finally { busy = false; root.querySelectorAll('button').forEach(b => { b.disabled = false; }); }
  }

  root.addEventListener('click', (e) => {
    const cancel = e.target.closest('[data-cancel]');
    if (cancel) {
      if (confirm('取消这次只读调用？Bot 会收到取消结果并继续后续步骤。')) send({ action: 'cancel_call', toolCall: cancel.dataset.cancel }, '已取消调用');
      return;
    }
    const b = e.target.closest('[data-intervene]');
    if (!b || !state?.step) return;
    const action = b.dataset.intervene;
    if (!confirm(`确认${INTERVENTION[action]}（第 ${state.step.number} 步）？`)) return;
    send({ action, step: state.step.idx }, action === 'retry_step' ? '已安排重试' : '已跳过该步骤');
  });

  function drawTrace() {
    const box = $('.live-trace');
    if (!trace?.available || !trace.traceId || box.dataset.id === trace.traceId) return;
    box.dataset.id = trace.traceId;
    box.innerHTML = `<details><summary>完整轨迹（审计与事件按时间合并）</summary><div class="live-trace-body"><p class="muted">展开后加载。</p></div></details>`;
    box.querySelector('details').addEventListener('toggle', async (e) => {
      if (!e.target.open || e.target.dataset.loaded) return;
      e.target.dataset.loaded = '1';
      const body = box.querySelector('.live-trace-body');
      try {
        const { entries } = await api('/api/traces?trace_id=' + encodeURIComponent(trace.traceId) + '&limit=500');
        body.innerHTML = entries?.length ? `<ol class="live-trace-list">${entries.map(x => {
          const r = x.record || {};
          return `<li><span class="hint">${esc(fmt.time(x.at))}</span> <span class="tag">${x.source === 'audit' ? '审计' : '事件'}</span> ${esc(r.action || r.kind || '')}
            <span class="hint">${esc(r.actor || (r.step_idx != null ? '第 ' + (Number(r.step_idx) + 1) + ' 步' : ''))}</span></li>`;
        }).join('')}</ol>` : '<p class="muted">没有找到轨迹记录。</p>';
      } catch (err) { e.target.dataset.loaded = ''; body.innerHTML = `<p class="muted">${esc(err.message)}</p>`; }
    });
  }

  function applyState(next) {
    if (!next) return;
    const changed = status !== '' && next.status !== status;
    state = next; status = next.status;
    drawNow(); drawInflight(); drawIntervene();
    if (changed && onStatus) onStatus(status);
    if (TERMINAL.includes(status)) stop('任务已结束');
  }

  async function refresh() {
    const d = await api('/api/tasks/' + encodeURIComponent(id));
    if (closed || !alive()) return;
    update(d);
  }

  function update(d) {
    if (!d) return;
    interventions = d.interventions || [];
    trace = d.trace || null;
    for (const e of d.events || []) addEvent(e);
    drawTrace();
    if (d.live) applyState({ ...d.live, status: d.live.status || d.task?.status });
  }

  function poll() {
    clearTimeout(pollTimer);
    if (closed || !alive()) return stop();
    pollTimer = setTimeout(async () => {
      try { await refresh(); } catch { /* 下次再试 */ }
      if (!closed) poll();
    }, POLL_MS);
  }

  function fallback() {
    if (es) { es.close(); es = null; }
    setConn('推送中断，每 3 秒刷新');
    poll();
    clearTimeout(reconnectTimer);
    reconnectTimer = setTimeout(() => { if (!closed && alive()) connect(); }, RECONNECT_MS);
  }

  function connect() {
    if (closed || typeof EventSource === 'undefined') { if (!closed) fallback(); return; }
    errors = 0;
    es = new EventSource('/api/tasks/' + encodeURIComponent(id) + '/stream' + (lastSeq ? '?after=' + lastSeq : ''), { withCredentials: true });
    es.onopen = () => { errors = 0; clearTimeout(pollTimer); setConn('实时'); };
    es.addEventListener('task', (m) => { try { addEvent(JSON.parse(m.data)); } catch { /* 忽略坏数据 */ } });
    es.addEventListener('state', (m) => { try { applyState(JSON.parse(m.data)); } catch { /* 忽略坏数据 */ } });
    es.addEventListener('end', () => stop('任务已结束'));
    es.addEventListener('denied', () => { stop('你已无权查看该任务的实时进展'); });
    es.onerror = () => {
      if (closed) return;
      errors++;
      // 浏览器会自动重连并带上 Last-Event-ID；连续失败或已关闭时退回轮询。
      if (es.readyState === EventSource.CLOSED || errors >= MAX_STREAM_ERRORS) fallback();
      else setConn('正在重新连接…');
    };
  }

  function stop(text) {
    closed = true;
    if (es) { es.close(); es = null; }
    clearTimeout(pollTimer); clearTimeout(reconnectTimer); clearInterval(tick);
    if (text) setConn(text);
    drawIntervene();
  }

  // 每秒刷新"已等时长"和在途调用的运行时间；页面离开后停止。
  tick = setInterval(() => {
    if (!alive()) return stop();
    if (state && !TERMINAL.includes(state.status)) {
      const w = state.waiting, el = $('.live-waited');
      if (w?.since && el) el.textContent = duration((Date.now() - new Date(w.since)) / 1000);
      root.querySelectorAll('[data-started]').forEach(span => { span.textContent = duration((Date.now() - new Date(span.dataset.started)) / 1000); });
    }
  }, 1000);

  drawNow(); drawModels();
  return {
    el: root,
    update,
    start() { if (!closed && !es && !TERMINAL.includes(status)) connect(); },
    stop,
  };
}

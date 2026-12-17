// 执行计划：方案详情里的步骤表、风险汇总与重新规划；任务详情里的「计划与实际执行对照」。
// 数据来自 /api/v3/plans/{id}（planning、executionPlan）与 /api/tasks/{id}（planVsActual）。
const RISK = { read: ['只读', ''], change: ['变更', 'warn'], high: ['高危', 'bad'] };
const PLANNING = { pending: ['等待规划', 'info'], running: ['规划中', 'info'], ready: ['计划已生成', 'ok'], failed: ['规划失败', 'bad'] };
const PREVIEW = { ok: ['预演通过', 'ok'], error: ['预演失败', 'bad'], unsupported: ['不支持预演', ''] };

function label(map, key, esc) {
  const [text, cls] = map[key] || [key || '—', ''];
  return `<span class="tag ${cls}">${esc(text)}</span>`;
}

function scopeText(scope, esc) {
  if (!scope) return '—';
  const parts = [['集群', scope.clusters], ['命名空间', scope.namespaces], ['仓库', scope.repos], ['指标', scope.metrics]]
    .filter(([, list]) => list?.length).map(([name, list]) => `${name}：${list.map(esc).join('、')}`);
  return parts.length ? parts.join('；') : '不限定（按授权范围）';
}

function params(step, esc) {
  const fixed = Object.entries(step.fixed || {});
  const fixedText = fixed.length ? fixed.map(([k, v]) => `<code>${esc(k)}=${esc(typeof v === 'string' ? v : JSON.stringify(v))}</code>`).join(' ') : '无';
  const variable = (step.variable || []).length ? step.variable.map((k) => `<code>${esc(k)}</code>`).join(' ') : '无';
  return `<div class="ep-params"><span>必须一致：${fixedText}</span><span>执行时可定：${variable}</span></div>`;
}

/** 方案能否由当前用户要求重新规划（服务端仍会校验）。 */
export function canReplan(plan, userId) {
  if (!plan?.planning || plan.review || !userId) return false;
  const actor = userId === plan.draft?.reviewerId || userId === plan.requestedBy || plan.reviewState?.canDecide;
  return Boolean(actor) && ['planning_failed', 'pending_review'].includes(plan.status);
}

/** 方案详情中的「执行计划」面板。 */
export function executionPlanPanel(plan, { esc, fmt, userId, historical }) {
  const info = plan.planning;
  if (!info) {
    return `<section class="panel ep" aria-labelledby="epTitle"><h2 id="epTitle">执行计划</h2><p class="hint">此修订没有执行计划：按已审查工具清单执行（早期方案或无工具步骤的方案）。</p></section>`;
  }
  const ep = plan.executionPlan;
  const head = `<div class="panel-head"><h2 id="epTitle">执行计划</h2>${label(PLANNING, info.status, esc)}<span class="hint">第 ${esc(info.attempt || 1)} 次规划${info.finishedAt ? ' · ' + esc(fmt.time(info.finishedAt)) : ''}</span></div>`;
  const replan = !historical && canReplan(plan, userId)
    ? `<div class="row"><button type="button" id="replanPlan">${info.status === 'failed' ? '重新规划' : '要求重新规划'}</button><span class="hint">重新规划会生成新计划，之前的确认作废，需按新计划审批。</span></div><p class="err" id="replanError" role="alert" hidden></p>` : '';
  if (!ep) {
    const body = info.status === 'failed'
      ? `<p class="bad-text">规划没有完成：${esc(info.error || '原因未知')}</p><p class="hint">计划生成前不能批准。可以要求重新规划，或退回让发起人补充需求。</p>`
      : `<p>Bot 正在以只读方式查看现状并编排步骤，完成后即可审阅。</p><p class="hint">规划阶段只能调用已审查的只读工具，变更工具只做预演，不会改动任何资源。</p>`;
    return `<section class="panel ep" aria-labelledby="epTitle" aria-live="polite">${head}${body}${replan}</section>`;
  }
  const s = ep.summary || {};
  const staticNote = ep.static ? '<p class="hint ep-static">执行总开关关闭时，规划只生成静态计划：没有做只读观察，变更步骤也没有预演。开启后可要求重新规划。</p>' : '';
  const byRisk = Object.entries(s.byRisk || {}).filter(([, n]) => n).map(([r, n]) => `${label(RISK, r, esc)} ${esc(n)}`).join(' ');
  const summary = `<dl class="ep-summary">
    <div><dt>步骤</dt><dd>${esc(s.steps ?? ep.steps.length)}</dd></div>
    <div><dt>会改动资源的步骤</dt><dd>${esc(s.mutating ?? 0)}</dd></div>
    <div><dt>最高风险</dt><dd>${label(RISK, s.maxRisk, esc)}</dd></div>
    <div><dt>无回滚方案</dt><dd class="${s.noRollback ? 'bad-text' : ''}">${esc(s.noRollback ?? 0)}</dd></div>
    <div><dt>已预演</dt><dd>${esc(s.previewed ?? 0)} / ${esc(s.mutating ?? 0)}</dd></div>
    <div class="ep-wide"><dt>影响范围</dt><dd>${scopeText(s.impact, esc)}</dd></div>
    ${byRisk ? `<div class="ep-wide"><dt>风险分布</dt><dd>${byRisk}</dd></div>` : ''}</dl>`;
  const rows = (ep.steps || []).map((step) => `<tr class="ep-risk-${esc(step.risk)}">
      <td>${esc(step.idx + 1)}</td>
      <td><b>${esc(step.title)}</b><div class="hint"><code>${esc(step.tool)}</code></div>${params(step, esc)}</td>
      <td>${label(RISK, step.risk, esc)}</td>
      <td>${scopeText(step.target, esc)}</td>
      <td><div>${esc(step.effect || '—')}</div>${step.risk !== 'read' ? `<div class="hint">回滚：${esc(step.rollback || '无')}</div>` : ''}<div class="hint">验证：${esc(step.verification || '—')}</div></td>
      <td>${step.preview ? `${label(PREVIEW, step.preview.status, esc)}<div class="hint">${esc(step.preview.summary || step.preview.error || '')}</div>` : (step.risk === 'read' ? '<span class="hint">只读</span>' : '<span class="hint">未预演</span>')}</td></tr>`).join('');
  const observations = (ep.observations || []).length
    ? `<details><summary>规划时的只读观察（${esc(ep.observations.length)} 条）</summary><ul class="ep-obs">${ep.observations.map((o) => `<li><code>${esc(o.tool)}</code> ${label({ ok: ['成功', 'ok'], error: ['出错', 'bad'], denied: ['已拒绝', 'bad'] }, o.status, esc)} <span class="hint">${esc(o.summary || '')}</span></li>`).join('')}</ul></details>` : '';
  return `<section class="panel ep" aria-labelledby="epTitle">${head}
    <p class="hint">批准即确认此计划：执行时每个会改动资源的调用都必须与某一步的工具、必须一致的参数和目标相符，偏离会被拦截并转人工。</p>
    ${staticNote}${summary}
    <div class="table-wrap"><table class="ep-steps"><thead><tr><th scope="col">#</th><th scope="col">步骤</th><th scope="col">风险</th><th scope="col">目标</th><th scope="col">效果 / 回滚 / 验证</th><th scope="col">预演</th></tr></thead><tbody>${rows}</tbody></table></div>
    ${observations}${replan}</section>`;
}

/** 绑定重新规划按钮；规划进行中时每 3 秒刷新一次。 */
export function bindExecutionPlan(v, plan, { api, toast, current, reload }) {
  const button = v.querySelector('#replanPlan');
  if (button) {
    button.onclick = async () => {
      if (!confirm('确认要求重新规划？当前计划的确认将作废。')) return;
      const error = v.querySelector('#replanError');
      button.disabled = true; error.hidden = true;
      try {
        await api('/api/v3/plans/' + encodeURIComponent(plan.planId) + '/replan', { body: { expectedRevision: plan.revision, digest: plan.digest } });
        if (!current(v)) return;
        toast('已要求重新规划');
        await reload();
      } catch (e) {
        if (current(v)) { error.textContent = e.message + (e.status === 409 ? '；请刷新后重试。' : ''); error.hidden = false; button.disabled = false; }
      }
    };
  }
  if (plan.status === 'planning') {
    setTimeout(async () => {
      if (!current(v)) return;
      try {
        const latest = await api('/api/v3/plans/' + encodeURIComponent(plan.planId));
        if (current(v) && (latest.status !== plan.status || latest.revision !== plan.revision)) await reload();
        else if (current(v)) bindExecutionPlan(v, plan, { api, toast, current, reload: reload });
      } catch { /* 下次打开时再刷新 */ }
    }, 3000);
  }
}

/** 任务详情：已批准计划与实际工具调用的对照，渲染到 <div id="plan-vs-actual">。 */
export function renderPlanVsActual(el, pva, { esc, fmt, tag }) {
  if (!el) return;
  if (!pva) { el.innerHTML = ''; return; }
  const call = (c) => `<li>${tag(c.status)} <code>${esc(c.tool)}</code> <span class="hint">${esc(fmt.time(c.createdAt))}</span>${c.deviation ? ` <span class="tag bad">偏离计划</span><div class="hint">${(c.reasons || []).map(esc).join('；')}</div>` : ''}</li>`;
  const steps = (pva.steps || []).map((s) => {
    const done = (s.calls || []).some((c) => c.status === 'ok');
    const state = s.calls?.length ? (done ? '<span class="tag ok">已执行</span>' : '<span class="tag warn">已尝试</span>') : '<span class="tag">未执行</span>';
    return `<li><div class="pva-head"><b>${esc(s.idx + 1)}. ${esc(s.title)}</b> ${label(RISK, s.risk, esc)} ${state}</div>
      ${s.calls?.length ? `<ul class="pva-calls">${s.calls.map(call).join('')}</ul>` : ''}</li>`;
  }).join('');
  const unplanned = pva.unplanned || [];
  el.innerHTML = `<section class="panel pva" aria-labelledby="pvaTitle"><div class="panel-head"><h2 id="pvaTitle">计划与实际执行对照</h2>
      <span class="hint">已批准计划共 ${esc((pva.steps || []).length)} 步；会改动资源的调用必须与计划一致</span></div>
    <ol class="pva-steps">${steps}</ol>
    ${unplanned.length ? `<h3>计划外的调用（${esc(unplanned.length)}）</h3><p class="hint">这些调用不属于任何计划步骤，已被拦截；任务转人工后，发起人可以修订方案重新送审。</p><ul class="pva-calls">${unplanned.map(call).join('')}</ul>` : '<p class="hint">没有计划外的调用。</p>'}</section>`;
}

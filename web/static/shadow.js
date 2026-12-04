const PAGE_SIZE = 20;
const GATES = {
  waiting_for_expiry: ['等待观察期结束', 'warn', '结束前可以记录人工处置，但不能放行。'],
  not_running: ['Bot 未运行', 'warn', 'Bot 必须处于运行状态才能放行。'],
  needs_observations: ['缺少人工观察', 'warn', '至少需要一条由独立人员记录的观察。'],
  unreviewed_proposals: ['还有提案未观察', 'warn', '记录全部提案的人工处置后才能放行。'],
  score_below_threshold: ['未达到匹配率要求', 'bad', '现有观察不能改分，需等待新的提案和独立观察。'],
  eligible: ['满足放行条件', 'ok', '等待管理员放行。'],
  promoted: ['已放行', 'ok', '本期影子限制已解除，原有信任等级与工具审批要求不变。'],
};

const percent = (rate) => `${Math.floor(rate * 1000) / 10}%`;

function shadowProposal(proposal, {esc, fmt, reviewer, promoted}) {
  const recorded = Boolean(proposal.observedAt);
  const plan = proposal.plan || {};
  const form = `<details><summary>记录人工处置</summary><form data-observe="${esc(proposal.toolCallId)}">
    <p class="hint">填写人工实际做的操作，而不是复制 Bot 提案。未操作时，工具填 <code>none</code>，参数填 <code>{}</code>。</p>
    <label>实际工具<input name="actualTool" required maxlength="128" spellcheck="false"></label>
    <label>实际参数<textarea name="actualArgs" required placeholder="JSON 对象" spellcheck="false"></textarea></label>
    <label>处置依据<textarea name="evidence" required maxlength="2000" placeholder="填写值班记录编号或说明，不要填凭据"></textarea></label>
    <button class="primary" type="submit">保存观察</button>
    <p class="err" role="alert"></p>
  </form></details>`;
  return `<article class="shadow-proposal">
    <div class="row"><strong>${esc(proposal.tool)}</strong>
      <span class="tag ${recorded ? (proposal.matched ? 'ok' : 'warn') : ''}">${recorded ? (proposal.matched ? '匹配' : '不匹配') : '待观察'}</span>
      <a href="#/admin/tasks/${encodeURIComponent(proposal.taskId)}">查看任务</a>
      <time class="hint">${fmt.time(proposal.proposedAt)}</time></div>
    ${plan.summary ? `<p>${esc(plan.summary)}</p>` : ''}
    <details><summary>Bot 提案详情（未执行）</summary>
      ${plan.impact ? `<p>影响：${esc(plan.impact)}</p>` : ''}
      ${plan.rollback ? `<p>回滚：${esc(plan.rollback)}</p>` : ''}
      <pre>${esc(JSON.stringify(proposal.args, null, 2))}</pre>
    </details>
    ${recorded ? `<details open><summary>人工处置：${esc(proposal.actualTool)}</summary>
      <p class="hint">${esc(proposal.observer)} · ${fmt.time(proposal.observedAt)}</p>
      <p class="shadow-evidence">${esc(proposal.evidence)}</p><pre>${esc(JSON.stringify(proposal.actualArgs, null, 2))}</pre>
    </details>` : proposal.canObserve && reviewer && !promoted ? form : reviewer && !promoted
      ? '<p class="hint">请由不是负责人、版本作者或任务发起人的管理员或安全人员记录。</p>' : ''}
  </article>`;
}

export async function renderShadow(container, {path, link, page, api, esc, fmt, current, reviewer, admin}) {
  const pageNumber = Number(page);
  const pageIndex = Number.isSafeInteger(pageNumber) && pageNumber >= 1 && pageNumber < Number.MAX_SAFE_INTEGER / PAGE_SIZE ? pageNumber : 1;
  const refresh = '<button type="button" id="shadowRefresh">刷新影子期</button>';
  let busy = false;

  const load = async (notice) => {
    const offset = (pageIndex - 1) * PAGE_SIZE;
    const {period, proposals, requiredScore} = await api(`${path}?limit=${PAGE_SIZE}&offset=${offset}`);
    if (!current()) return;
    const feedback = `<p id="shadowFeedback" tabindex="-1" class="${notice?.error ? 'err' : ''}" role="${notice?.error ? 'alert' : 'status'}">${esc(notice?.text)}</p>`;
    if (!period) {
      container.innerHTML = `<section class="panel"><h2>当前版本的影子期</h2><p>没有影子期记录。激活新版本或回滚时会开启观察期。</p>${refresh}${feedback}</section>`;
    } else {
      const [label, tone, hint] = Object.hasOwn(GATES, period.gate) ? GATES[period.gate] : ['状态未知', 'warn', '刷新后再检查状态。'];
      const promoted = period.gate === 'promoted', pages = Math.max(1, Math.ceil(period.proposals / PAGE_SIZE));
      const pageLink = (index, text) => `<a href="${link}&page=${index}">${text}</a>`;
      container.innerHTML = `<section class="panel shadow-period">
        <h2>当前版本的影子期 <span class="tag ${tone}">${label}</span></h2>
        <p>${promoted ? '这里保留本期提案与人工处置记录。' : '本期允许读取，变更和委派只生成提案，不会执行。'}</p>
        <dl class="shadow-facts">
          <div><dt>观察窗口</dt><dd>v${esc(period.version)}<br>${fmt.time(period.startedAt)} 至 ${fmt.time(period.endsAt)}</dd></div>
          <div><dt>已观察 / 提案</dt><dd>${esc(period.observations)} / ${esc(period.proposals)}</dd></div>
          <div><dt>匹配率（要求 ${percent(requiredScore)}）</dt><dd>${period.score == null ? '尚无评分' : `${percent(period.score)}（${esc(period.matches)} 条匹配）`}</dd></div>
        </dl>
        <p class="hint" id="shadowGate">${hint}${period.promotedAt ? ` 放行时间：${fmt.time(period.promotedAt)}。` : ''}</p>
        <div class="row">${refresh}${admin && !promoted ? `<button class="primary" type="button" id="shadowPromote" aria-describedby="shadowGate" ${period.gate === 'eligible' ? '' : 'disabled'}>放行本期</button>` : ''}</div>
        ${feedback}</section>
        <section class="panel"><h2>提案与人工处置</h2>
          ${proposals.map(proposal => shadowProposal(proposal, {esc, fmt, reviewer, promoted})).join('') ||
            (pageIndex > pages ? `<p>此页没有提案。${pageLink(pages, '返回最后一页')}</p>` : '<p class="muted">本期还没有提案。</p>')}
          ${proposals.length && pages > 1 ? `<nav class="row shadow-pages" aria-label="影子期提案分页">
            ${pageIndex > 1 ? pageLink(pageIndex - 1, '上一页') : ''}<span class="hint">第 ${pageIndex} 页 / 共 ${pages} 页</span>
            ${pageIndex < pages ? pageLink(pageIndex + 1, '下一页') : ''}</nav>` : ''}
        </section>`;
      container.querySelector('#shadowPromote')?.addEventListener('click', run(async () => {
        if (!confirm(`放行 v${period.version} 的本期影子限制？放行不会提升信任等级或跳过工具审批。`)) return null;
        await api(path + '/promote', {body: {periodId: period.id}});
        return {text: '已放行本期，信任等级未变。'};
      }));
      container.querySelectorAll('form[data-observe]').forEach((form) => {
        form.onsubmit = run(async () => {
          const fields = new FormData(form), evidence = fields.get('evidence').trim(), actualTool = fields.get('actualTool').trim();
          let actualArgs;
          try { actualArgs = JSON.parse(fields.get('actualArgs')); } catch { actualArgs = null; }
          if (!actualArgs || typeof actualArgs !== 'object' || Array.isArray(actualArgs)) throw new Error('实际参数必须是 JSON 对象，例如 {}。');
          if (!actualTool || !evidence) throw new Error('请填写实际工具和处置依据。');
          const receipt = await api(path + '/observations', {body: {periodId: period.id, toolCallId: form.dataset.observe, actualTool, actualArgs, evidence}});
          return {text: receipt.matched ? '已保存观察：匹配。' : '已保存观察：不匹配。'};
        }, form.querySelector('[role="alert"]'));
      });
    }
    container.querySelector('#shadowRefresh').onclick = run(async () => ({text: '已刷新影子期。'}));
    if (notice) container.querySelector('#shadowFeedback').focus();
  };

  function run(operation, errorBox = container.querySelector('#shadowFeedback')) {
    return async (event) => {
      event.preventDefault();
      if (busy || !current()) return;
      busy = true;
      const buttons = Array.from(container.querySelectorAll('button:not(:disabled)'));
      buttons.forEach(button => { button.disabled = true; });
      errorBox.textContent = '';
      try {
        let notice;
        try { notice = await operation(); } catch (error) {
          if (error.status !== 409) throw error;
          notice = {text: error.message, error: true};
        }
        if (notice && current()) {
          try { await load(notice); } catch (error) { throw new Error(`${notice.text} 刷新失败：${error.message}`); }
        }
      } catch (error) {
        if (current()) {
          errorBox.classList.add('err');
          errorBox.setAttribute('role', 'alert');
          errorBox.textContent = error.message;
        }
      } finally {
        buttons.forEach(button => { button.disabled = false; });
        busy = false;
      }
    };
  }

  await load();
}

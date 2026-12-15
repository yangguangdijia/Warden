const searchIcon = '<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><circle cx="10.5" cy="10.5" r="5.75"/><path d="m15 15 4.5 4.5"/></svg>';

export function jumpTrigger() {
  return `<button class="jump-trigger" type="button" data-jump aria-label="快速跳转" aria-haspopup="dialog" aria-keyshortcuts="Control+k Meta+k">
    ${searchIcon}<span>快速跳转</span><kbd aria-hidden="true">Ctrl K</kbd></button>`;
}

export function bindQuickJump(shell, {pages, api, esc, botHref}) {
  const dialog = document.createElement('dialog');
  dialog.className = 'jump-dialog';
  dialog.setAttribute('aria-labelledby', 'jumpTitle');
  dialog.innerHTML = `<div class="jump-heading"><h2 id="jumpTitle">快速跳转</h2><button type="button" data-close aria-label="关闭快速跳转">关闭</button></div>
    <label for="jumpQuery">搜索页面或 Bot</label><div class="jump-field">${searchIcon}<input id="jumpQuery" type="search" placeholder="输入名称或关键词" autocomplete="off"></div>
    <p class="jump-note" role="status"></p><ul class="jump-results"></ul>
    <footer><kbd>↑</kbd> <kbd>↓</kbd> 移动 <kbd>Enter</kbd> 打开 <kbd>Esc</kbd> 关闭</footer>`;
  shell.append(dialog);
  const input = dialog.querySelector('input');
  const results = dialog.querySelector('.jump-results');
  const note = dialog.querySelector('.jump-note');
  let bots = [], loading = false, failed = false, opener, request = 0;

  function draw() {
    const query = input.value.normalize('NFKC').trim().toLowerCase().split(/\s+/);
    const entries = [...pages, ...bots].filter(entry => query.every(term =>
      `${entry.title} ${entry.area} ${entry.keywords || ''}`.normalize('NFKC').toLowerCase().includes(term))).slice(0, 10);
    const focused = results.contains(document.activeElement) ? document.activeElement.getAttribute('href') : null;
    results.innerHTML = entries.map(({href, title, area}) =>
      `<li><a href="${href}"><b>${esc(title)}</b><span>${esc(area)}</span></a></li>`).join('');
    note.textContent = loading ? '正在加载可见 Bot…' : failed ? 'Bot 暂不可用，仍可跳转页面。' : !entries.length ? '没有匹配的页面或 Bot。' : '';
    if (focused) {
      const link = Array.from(results.querySelectorAll('a')).find(item => item.getAttribute('href') === focused);
      (link || input).focus();
    }
  }

  shell.querySelectorAll('[data-jump]').forEach(button => button.onclick = async () => {
    if (dialog.open || document.querySelector('dialog[open]')) return;
    const revision = ++request;
    opener = button;
    input.value = '';
    bots = [];
    loading = true;
    failed = false;
    dialog.showModal();
    input.focus();
    draw();
    try {
      const result = await api('/api/bots');
      if (request !== revision || !dialog.open || !dialog.isConnected) return;
      bots = result.bots.map(bot => ({href: botHref(bot), title: bot.display_name || bot.name,
        area: `Bot / ${bot.name}`, keywords: `${bot.role || ''} ${bot.owner || ''}`}));
    } catch {
      if (request !== revision || !dialog.open || !dialog.isConnected) return;
      failed = true;
    }
    loading = false;
    draw();
  });
  input.oninput = draw;
  dialog.querySelector('[data-close]').onclick = () => dialog.close();
  dialog.onclose = () => {
    if (!dialog.open && opener?.isConnected) opener.focus({preventScroll: true});
  };
  results.onclick = (event) => {
    if (event.target.closest('a')) dialog.close();
  };
  dialog.onkeydown = (event) => {
    if (event.isComposing || event.ctrlKey || event.metaKey || event.altKey) return;
    const links = Array.from(results.querySelectorAll('a'));
    const index = links.indexOf(document.activeElement);
    if (event.target === input && event.key === 'Enter' && links.length) {
      event.preventDefault();
      links[0].click();
    } else if (event.key === 'ArrowDown' && (index >= 0 || event.target === input) && links[index + 1]) {
      event.preventDefault();
      links[index + 1].focus();
    } else if (event.key === 'ArrowUp' && index >= 0) {
      event.preventDefault();
      (links[index - 1] || input).focus();
    }
  };
}

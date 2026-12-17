// 环境地图：资源列表与筛选、分层拓扑（原生 SVG，无外部依赖）、详情侧栏、N 跳邻居高亮、变化待确认。
// 拓扑渲染只依赖 {resources, relations} 两个数组，便于整体移植到其他平台。
export const TYPE_LABEL = {cluster: '集群', namespace: '命名空间', workload: '工作负载', service: '服务', ingress: '入口', host: '主机',
  database: '数据库', repo: '代码仓库', alert_target: '监控目标', alert_rule: '告警规则'};
export const REL_LABEL = {runs_in: '运行于', depends_on: '依赖', exposes: '暴露', monitors: '监控', deploys: '部署'};
const ENV_LABEL = {prod: '生产', staging: '预发', test: '测试'};
const CRIT_LABEL = {low: '低', medium: '中', high: '高', critical: '核心'};
const STATUS_LABEL = {draft: ['待确认', 'warn'], confirmed: ['已确认', 'ok'], retired: ['已下线', '']};
const CHANGE_LABEL = {added: ['新发现', 'info'], modified: ['属性变化', 'warn'], removed: ['已消失', 'bad']};
const LAYERS = [['入口', ['ingress']], ['服务', ['service']], ['工作负载', ['workload']], ['数据', ['database']],
  ['外部与支撑', ['host', 'repo', 'alert_target', 'alert_rule', 'cluster', 'namespace']]];
const LAYER_OF = Object.fromEntries(LAYERS.flatMap(([, types], i) => types.map(t => [t, i])));
// 类型颜色（图标底色）与关系样式。
const TYPE_COLOR = {ingress: '#6d4fc2', service: '#1f4e8c', workload: '#0f7b8a', database: '#a8620c', host: '#4b5563', repo: '#7a3e9d',
  alert_target: '#1a7f4b', alert_rule: '#c0362c', cluster: '#334155', namespace: '#64748b'};
const REL_STYLE = {exposes: {color: '#1f4e8c'}, depends_on: {color: '#475569'}, monitors: {color: '#1a7f4b', dash: '2 4'},
  deploys: {color: '#7a3e9d', dash: '6 4'}, runs_in: {color: '#a3acb9', dash: '1 3'}};
const ICON = {
  ingress: '<path d="M2 8h7.5M6.5 5l3 3-3 3M12 2.5h1.5v11H12"/>',
  service: '<path d="M8 1.8l5.4 3.1v6.2L8 14.2 2.6 11.1V4.9z"/><circle cx="8" cy="8" r="2"/>',
  workload: '<path d="M8 1.8l5.5 3v6.4L8 14.2l-5.5-3V4.8zM2.5 4.8L8 8l5.5-3.2M8 8v6.2"/>',
  database: '<ellipse cx="8" cy="3.8" rx="5" ry="1.8"/><path d="M3 3.8v8.4c0 1 2.2 1.8 5 1.8s5-.8 5-1.8V3.8M3 8c0 1 2.2 1.8 5 1.8s5-.8 5-1.8"/>',
  host: '<rect x="2.5" y="2.5" width="11" height="4.5" rx="1"/><rect x="2.5" y="9" width="11" height="4.5" rx="1"/><path d="M5 4.75h.5M5 11.25h.5"/>',
  repo: '<circle cx="5" cy="3.5" r="1.5"/><circle cx="5" cy="12.5" r="1.5"/><circle cx="11" cy="5" r="1.5"/><path d="M5 5v6M11 6.5c0 2.5-6 2-6 4.5"/>',
  alert_target: '<circle cx="8" cy="8" r="5.5"/><circle cx="8" cy="8" r="2.5"/><path d="M8 1v2M8 13v2M1 8h2M13 8h2"/>',
  alert_rule: '<path d="M4 11V7a4 4 0 018 0v4l1.5 1.5h-11zM6.5 14h3"/>',
  cluster: '<circle cx="8" cy="8" r="5.5"/><circle cx="8" cy="8" r="1.8"/><path d="M8 2.5v3.7M8 9.8v3.7M2.5 8h3.7M9.8 8h3.7"/>',
  namespace: '<path d="M2 4h4l1.5 1.5H14v7.5H2z"/>',
};
const NODE_W = 184, NODE_H = 50, GAP_X = 28, GAP_Y = 18, BAND_GAP = 46, LABEL_W = 104, PAD = 24;
const SVG_NS = 'http://www.w3.org/2000/svg';

const truncate = (s, n) => { const a = Array.from(String(s || '')); return a.length > n ? a.slice(0, n - 1).join('') + '…' : a.join(''); };
const sortKey = r => [r.businessSystem || '~', r.cluster, r.namespace, r.name].join('\u0001');

// ---------- layout (pure) ----------
// 按层分带；带内先按业务系统/集群/命名空间排序，再用重心法迭代减少连线交叉；超宽时折行，节点不重叠。
export function layoutGraph(nodes, edges) {
  const layers = LAYERS.map(() => []);
  nodes.forEach(n => layers[LAYER_OF[n.type] ?? 4].push(n));
  layers.forEach(l => l.sort((a, b) => sortKey(a).localeCompare(sortKey(b))));
  const adj = new Map(nodes.map(n => [n.id, []]));
  edges.forEach(e => { adj.get(e.from)?.push(e.to); adj.get(e.to)?.push(e.from); });
  const pos = new Map();
  const index = () => layers.forEach(l => l.forEach((n, i) => pos.set(n.id, l.length > 1 ? i / (l.length - 1) : 0.5)));
  index();
  for (let sweep = 0; sweep < 6; sweep++) {
    const order = sweep % 2 ? [...layers.keys()].reverse() : [...layers.keys()];
    for (const li of order) {
      const bary = new Map(layers[li].map(n => {
        const ns = adj.get(n.id).filter(id => pos.has(id));
        return [n.id, ns.length ? ns.reduce((s, id) => s + pos.get(id), 0) / ns.length : pos.get(n.id)];
      }));
      layers[li].sort((a, b) => bary.get(a.id) - bary.get(b.id) || sortKey(a).localeCompare(sortKey(b)));
      index();
    }
  }
  const maxCount = Math.max(1, ...layers.map(l => l.length));
  // 选择每行列数，使整体宽高比接近常见画布（约 1.8:1），避免过宽或过高。
  const dims = c => {
    const rows = layers.reduce((s, l) => s + Math.ceil(l.length / c), 0), used = layers.filter(l => l.length).length;
    return [LABEL_W + PAD * 2 + Math.min(maxCount, c) * (NODE_W + GAP_X), PAD * 2 + rows * (NODE_H + GAP_Y) + used * (BAND_GAP - GAP_Y)];
  };
  let cols = maxCount, best = Infinity;
  for (let c = Math.min(4, maxCount); c <= maxCount; c++) {
    const [w, h] = dims(c), score = Math.abs(Math.log(w / h / 1.8));
    if (score < best - 1e-9) { best = score; cols = c; }
  }
  const contentW = Math.min(maxCount, cols) * (NODE_W + GAP_X) - GAP_X;
  const place = new Map(), bands = [];
  let y = PAD;
  layers.forEach((l, li) => {
    if (!l.length) return;
    const rows = Math.ceil(l.length / cols);
    const top = y;
    for (let r = 0; r < rows; r++) {
      const row = l.slice(r * cols, (r + 1) * cols);
      const rowW = row.length * (NODE_W + GAP_X) - GAP_X;
      const x0 = LABEL_W + PAD + (contentW - rowW) / 2;
      row.forEach((n, i) => place.set(n.id, {x: x0 + i * (NODE_W + GAP_X), y, layer: li}));
      y += NODE_H + GAP_Y;
    }
    y += BAND_GAP - GAP_Y;
    bands.push({label: LAYERS[li][0], top: top - BAND_GAP / 2 + 6, bottom: y - BAND_GAP / 2 - 6, count: l.length});
  });
  return {place, bands, width: LABEL_W + PAD * 2 + contentW, height: y - BAND_GAP + PAD};
}

// 连线路径：跨带从节点下/上边中点出发，同带走上方弧线；返回路径与中点（放关系标签）。
export function edgePath(a, b) {
  const ax = a.x + NODE_W / 2, bx = b.x + NODE_W / 2;
  if (Math.abs(a.y - b.y) < 1) {
    const [l, r] = a.x < b.x ? [a, b] : [b, a];
    const sx = a === l ? l.x + NODE_W : l.x, tx = a === l ? r.x : r.x + NODE_W;
    const x1 = a.x < b.x ? a.x + NODE_W : a.x, x2 = a.x < b.x ? b.x : b.x + NODE_W, yy = a.y + NODE_H / 2;
    if (Math.abs(a.x - b.x) <= NODE_W + GAP_X + 1) return {d: `M${x1},${yy} L${x2},${yy}`, mx: (x1 + x2) / 2, my: yy};
    const lift = Math.min(60, 18 + Math.abs(sx - tx) / 12), top = a.y - lift;
    return {d: `M${ax},${a.y} C${ax},${top} ${bx},${top} ${bx},${b.y}`, mx: (ax + bx) / 2, my: top + lift * 0.25};
  }
  const down = b.y > a.y;
  const y1 = down ? a.y + NODE_H : a.y, y2 = down ? b.y : b.y + NODE_H;
  const c = Math.max(24, Math.abs(y2 - y1) / 2);
  return {d: `M${ax},${y1} C${ax},${y1 + (down ? c : -c)} ${bx},${y2 - (down ? c : -c)} ${bx},${y2}`, mx: (ax + bx) / 2, my: (y1 + y2) / 2};
}

// N 跳邻居（无向）。
export function neighbors(id, edges, hops) {
  const seen = new Map([[id, 0]]);
  let frontier = [id];
  for (let h = 1; h <= hops && frontier.length; h++) {
    const next = [];
    for (const e of edges) {
      for (const [x, y] of [[e.from, e.to], [e.to, e.from]]) {
        if (frontier.includes(x) && !seen.has(y)) { seen.set(y, h); next.push(y); }
      }
    }
    frontier = next;
  }
  return seen;
}

function svgEl(tag, attrs = {}, parent) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v !== undefined && v !== null) el.setAttribute(k, v);
  if (parent) parent.appendChild(el);
  return el;
}

// ---------- topology view ----------
// mountTopology(container, {resources, relations}, {onSelect}) → {select(id), setHops(n), search(q), fit()}
export function mountTopology(host, data, opts = {}) {
  const nodes = data.resources, ids = new Set(nodes.map(n => n.id));
  const edges = data.relations.filter(e => ids.has(e.from) && ids.has(e.to));
  host.innerHTML = '';
  if (!nodes.length) { host.innerHTML = '<div class="empty">当前筛选下没有资源。</div>'; return {select() {}, setHops() {}, search() {}, fit() {}}; }
  const lay = layoutGraph(nodes, edges);
  const svg = svgEl('svg', {class: 'em-svg', role: 'group', 'aria-label': `环境拓扑，${nodes.length} 个资源，${edges.length} 条关系`}, host);
  const defs = svgEl('defs', {}, svg);
  for (const [type, st] of Object.entries(REL_STYLE)) {
    const m = svgEl('marker', {id: 'em-arrow-' + type, viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse'}, defs);
    svgEl('path', {d: 'M0,1 L9,5 L0,9 z', fill: st.color}, m);
  }
  const root = svgEl('g', {class: 'em-root'}, svg);
  const bandG = svgEl('g', {class: 'em-bands'}, root);
  lay.bands.forEach((b, i) => {
    svgEl('rect', {x: 4, y: b.top, width: lay.width - 8, height: b.bottom - b.top, rx: 8, class: 'em-band' + (i % 2 ? ' alt' : '')}, bandG);
    const t = svgEl('text', {x: 20, y: b.top + 22, class: 'em-band-label'}, bandG); t.textContent = b.label;
    const c = svgEl('text', {x: 20, y: b.top + 40, class: 'em-band-count'}, bandG); c.textContent = `${b.count} 个`;
  });
  const edgeG = svgEl('g', {class: 'em-edges'}, root), labelG = svgEl('g', {class: 'em-edge-labels'}, root), nodeG = svgEl('g', {class: 'em-nodes'}, root);
  const byId = new Map(nodes.map(n => [n.id, n]));
  const edgeEls = edges.map(e => {
    const a = lay.place.get(e.from), b = lay.place.get(e.to), p = edgePath(a, b), st = REL_STYLE[e.type] || REL_STYLE.depends_on;
    const path = svgEl('path', {d: p.d, class: 'em-edge', stroke: st.color, 'stroke-dasharray': e.inferred && !st.dash ? '5 4' : st.dash, 'marker-end': `url(#em-arrow-${REL_STYLE[e.type] ? e.type : 'depends_on'})`}, edgeG);
    const title = svgEl('title', {}, path);
    title.textContent = `${byId.get(e.from).name} ${REL_LABEL[e.type] || e.type} ${byId.get(e.to).name}${e.inferred ? '（推断）' : ''}${e.evidence ? '：' + e.evidence : ''}`;
    const lab = svgEl('g', {class: 'em-edge-label', transform: `translate(${p.mx},${p.my})`}, labelG);
    const text = (REL_LABEL[e.type] || e.type) + (e.inferred ? '?' : '');
    svgEl('rect', {x: -(text.length * 6.5 + 8), y: -9, width: text.length * 13 + 16, height: 18, rx: 9}, lab);
    const tx = svgEl('text', {'text-anchor': 'middle', y: 4}, lab); tx.textContent = text;
    return {e, path, lab};
  });
  const nodeEls = new Map();
  nodes.forEach(n => {
    const p = lay.place.get(n.id);
    const g = svgEl('g', {class: `em-node status-${n.status}`, transform: `translate(${p.x},${p.y})`, tabindex: 0, role: 'button',
      'aria-label': `${TYPE_LABEL[n.type] || n.type} ${n.name}${n.status === 'draft' ? '，待确认' : ''}`, 'data-id': n.id}, nodeG);
    svgEl('rect', {class: 'em-node-box', width: NODE_W, height: NODE_H, rx: 7}, g);
    svgEl('rect', {class: 'em-node-chip', x: 8, y: 9, width: 32, height: 32, rx: 7, fill: TYPE_COLOR[n.type] || '#64748b'}, g);
    const ic = svgEl('g', {transform: 'translate(16,17)', class: 'em-node-icon'}, g); ic.innerHTML = ICON[n.type] || ICON.workload;
    const name = svgEl('text', {x: 48, y: 22, class: 'em-node-name'}, g); name.textContent = truncate(n.name, 17);
    const sub = [TYPE_LABEL[n.type], n.namespace || n.cluster, ENV_LABEL[n.env]].filter(Boolean).join(' · ');
    const s = svgEl('text', {x: 48, y: 39, class: 'em-node-sub'}, g); s.textContent = truncate(sub, 22);
    const t = svgEl('title', {}, g); t.textContent = `${n.name}\n${sub}${n.businessSystem ? '\n业务系统：' + n.businessSystem : ''}`;
    const health = n.attributes?.health;
    if (health === 'down' || n.pendingChanges) {
      svgEl('circle', {cx: NODE_W - 10, cy: 10, r: 4.5, class: health === 'down' ? 'em-dot bad' : 'em-dot warn'}, g);
    }
    if (n.criticality === 'critical' || n.criticality === 'high') svgEl('rect', {x: 0, y: 8, width: 3, height: NODE_H - 16, rx: 1.5, class: 'em-crit'}, g);
    nodeEls.set(n.id, g);
  });

  // 缩放平移：变换作用在 root 上；滚轮以光标为中心缩放，拖动背景平移。
  const view = {x: 0, y: 0, k: 1};
  const apply = () => root.setAttribute('transform', `translate(${view.x},${view.y}) scale(${view.k})`);
  const zoomAt = (factor, cx, cy) => {
    const k = Math.min(2.5, Math.max(0.15, view.k * factor));
    view.x = cx - (cx - view.x) * (k / view.k); view.y = cy - (cy - view.y) * (k / view.k); view.k = k; apply();
  };
  const fit = () => {
    const w = host.clientWidth || 900, h = host.clientHeight || 560;
    view.k = Math.min(1.1, Math.max(0.15, Math.min(w / lay.width, h / lay.height)));
    view.x = (w - lay.width * view.k) / 2; view.y = Math.max(0, (h - lay.height * view.k) / 2); apply();
  };
  const center = id => {
    const p = lay.place.get(id); if (!p) return;
    const w = host.clientWidth, h = host.clientHeight, k = Math.max(view.k, 0.8);
    view.k = k; view.x = w / 2 - (p.x + NODE_W / 2) * k; view.y = h / 2 - (p.y + NODE_H / 2) * k; apply();
  };
  svg.addEventListener('wheel', e => { e.preventDefault(); const r = svg.getBoundingClientRect(); zoomAt(e.deltaY < 0 ? 1.12 : 1 / 1.12, e.clientX - r.left, e.clientY - r.top); }, {passive: false});
  let drag = null;
  svg.addEventListener('pointerdown', e => { if (e.target.closest('.em-node')) return; drag = {x: e.clientX, y: e.clientY, vx: view.x, vy: view.y, moved: false}; svg.setPointerCapture(e.pointerId); svg.classList.add('dragging'); });
  svg.addEventListener('pointermove', e => { if (!drag) return; const dx = e.clientX - drag.x, dy = e.clientY - drag.y; drag.moved ||= Math.abs(dx) + Math.abs(dy) > 3; view.x = drag.vx + dx; view.y = drag.vy + dy; apply(); });
  svg.addEventListener('pointerup', e => { if (drag && !drag.moved && !e.target.closest('.em-node')) select(null); drag = null; svg.classList.remove('dragging'); });

  let selected = null, hops = opts.hops || 1, query = '';
  function paint() {
    const near = selected ? neighbors(selected, edges, hops) : null;
    const q = query.trim().toLowerCase();
    nodeEls.forEach((g, id) => {
      const n = byId.get(id), hit = q && [n.name, n.namespace, n.cluster, n.businessSystem].some(x => String(x || '').toLowerCase().includes(q));
      g.classList.toggle('selected', id === selected);
      g.classList.toggle('dim', near ? !near.has(id) : !!q && !hit);
      g.classList.toggle('hit', !!hit);
    });
    edgeEls.forEach(({e, path, lab}) => {
      const on = near && near.has(e.from) && near.has(e.to);
      path.classList.toggle('dim', !!near && !on); path.classList.toggle('on', !!on);
      lab.classList.toggle('show', !!on);
    });
  }
  function select(id, silent) { selected = id; paint(); if (!silent) opts.onSelect?.(id ? byId.get(id) : null); }
  nodeG.addEventListener('click', e => { const g = e.target.closest('.em-node'); if (g) select(g.dataset.id); });
  nodeG.addEventListener('keydown', e => {
    const g = e.target.closest('.em-node'); if (!g) return;
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); select(g.dataset.id); }
  });
  svg.addEventListener('keydown', e => {
    if (e.key === '+' || e.key === '=') zoomAt(1.2, host.clientWidth / 2, host.clientHeight / 2);
    else if (e.key === '-') zoomAt(1 / 1.2, host.clientWidth / 2, host.clientHeight / 2);
    else if (e.key === 'Escape') select(null);
  });
  requestAnimationFrame(fit);
  return {
    select: (id, focus) => { select(id, true); if (id && focus) center(id); },
    setHops: n => { hops = n; paint(); },
    search: q => { query = q; paint(); const first = q && [...nodeEls.keys()].find(id => nodeEls.get(id).classList.contains('hit')); if (first) center(first); },
    fit,
    zoom: f => zoomAt(f, host.clientWidth / 2, host.clientHeight / 2),
  };
}

// ---------- page ----------
export function registerEnvMap({route, api, esc, table, fmt, toast, act, current, user}) {
  const roles = () => user()?.roles || [];
  const privileged = () => roles().some(r => r === 'admin' || r === 'security');
  const auditor = () => roles().includes('auditor');
  const statusTag = s => { const [t, c] = STATUS_LABEL[s] || [s, '']; return `<span class="tag ${c}">${esc(t)}</span>`; };
  const typeTag = t => `<span class="em-type"><svg viewBox="0 0 16 16" aria-hidden="true" style="color:${TYPE_COLOR[t] || '#64748b'}">${ICON[t] || ''}</svg>${esc(TYPE_LABEL[t] || t)}</span>`;
  const where = r => esc([r.cluster, r.namespace].filter(Boolean).join(' / ') || '—');
  const opt = (pairs, value, empty) => (empty !== undefined ? `<option value="">${esc(empty)}</option>` : '') + pairs.map(([k, l]) => `<option value="${esc(k)}"${String(k) === String(value ?? '') ? ' selected' : ''}>${esc(l)}</option>`).join('');
  const attrText = v => Array.isArray(v) ? v.join('、') : v && typeof v === 'object' ? Object.entries(v).map(([k, x]) => `${k}=${x}`).join(', ') : String(v ?? '');
  const ATTR_LABEL = {kind: '种类', images: '镜像', replicas: '副本数', serviceType: '服务类型', ports: '端口', selector: '选择器', hosts: '域名', class: '入口类', ip: 'IP',
    hostname: '主机名', os: '操作系统', address: '地址', database: '库名', protocol: '协议', health: '健康', job: '抓取任务', instance: '实例', severity: '级别', expr: '表达式',
    group: '规则组', version: '版本', status: '状态', oncall: '当前值班', oncallSchedule: '值班表', assetTree: '资产树', suggestedSystem: '建议业务系统', datasource: '数据源',
    manifests: '部署清单', charts: 'Helm Chart', composeFiles: 'Compose 文件', labels: '标签', env: '来源环境标签'};
  const HIDDEN_ATTR = new Set(['xingshuId', 'bastionAssetId', 'bastionLink', 'apiServer', 'scrapeUrl']);

  function changeSummary(c) {
    const b = c.before?.attributes || {}, a = c.after?.attributes || {};
    if (c.kind === 'modified') {
      const keys = [...new Set([...Object.keys(a), ...Object.keys(b)])].filter(k => JSON.stringify(a[k]) !== JSON.stringify(b[k]) && !HIDDEN_ATTR.has(k));
      return keys.slice(0, 4).map(k => `<div><b>${esc(ATTR_LABEL[k] || k)}</b>：<span class="em-old">${esc(truncate(attrText(b[k]) || '空', 40))}</span> → ${esc(truncate(attrText(a[k]) || '空', 40))}</div>`).join('') + (keys.length > 4 ? `<div class="muted">另有 ${keys.length - 4} 项</div>` : '') || '<span class="muted">仅来源信息变化</span>';
    }
    if (c.kind === 'removed') return '<span class="muted">该数据源本次扫描未再发现</span>';
    const keys = Object.keys(a).filter(k => !HIDDEN_ATTR.has(k) && attrText(a[k])).slice(0, 2);
    return keys.map(k => `<div>${esc(ATTR_LABEL[k] || k)}：${esc(truncate(attrText(a[k]), 48))}</div>`).join('') || '<span class="muted">—</span>';
  }

  route('/envmap', '环境地图', async (v, _, params) => {
    const tab = ['topology', 'resources', 'changes', 'systems'].includes(params.tab) ? params.tab : 'topology';
    const canSeeChanges = privileged() || auditor();
    const f = {query: params.query || '', env: params.env || '', system: params.system || '', type: params.type || '', status: params.status || ''};
    const [{systems}, conns, pending] = await Promise.all([api('/api/envmap/systems'), canSeeChanges ? api('/api/envmap/connections').catch(() => null) : null,
      canSeeChanges ? api('/api/envmap/changes').catch(() => ({changes: []})) : {changes: []}]);
    if (!current(v)) return;
    const connByName = Object.fromEntries((conns?.connections || []).map(c => [c.name, c]));
    const sysPairs = [...systems.map(s => [s.id, s.name]), ['none', '未归属']];
    const qs = o => Object.entries({...f, tab, ...o}).filter(([, x]) => x).map(([k, x]) => `${k}=${encodeURIComponent(x)}`).join('&');
    const tabs = [['topology', '拓扑'], ['resources', '资源'], ...(canSeeChanges ? [['changes', `待确认变化${pending.changes.length ? ` <span class="badge">${pending.changes.length}</span>` : ''}`]] : []), ['systems', '业务系统']];
    const filters = tab === 'systems' || tab === 'changes' ? '' : `<form class="toolbar em-filters" role="search">
      <input id="emQuery" class="grow" type="search" placeholder="${tab === 'topology' ? '高亮名称、命名空间或业务系统' : '搜索名称、命名空间、集群或业务系统'}" value="${esc(f.query)}" aria-label="搜索">
      <select id="emSystem" aria-label="业务系统">${opt(sysPairs, f.system, '全部业务系统')}</select>
      <select id="emEnv" aria-label="环境">${opt(Object.entries(ENV_LABEL), f.env, '全部环境')}</select>
      ${tab === 'resources' ? `<select id="emType" aria-label="类型">${opt(Object.entries(TYPE_LABEL), f.type, '全部类型')}</select>` : ''}
      ${canSeeChanges ? `<select id="emStatus" aria-label="状态">${opt([['draft', '待确认'], ['confirmed', '已确认'], ['retired', '已下线']], f.status, '全部状态')}</select>` : ''}
      <button>筛选</button></form>`;
    v.innerHTML = `${conns && !conns.connections.length && privileged() ? '<div class="notice">还没有接入数据源。<a href="#/envmap/onboard">接入环境</a>，推荐先接入星枢。</div>' : ''}
      <nav class="tabs" aria-label="环境地图">${tabs.map(([k, t]) => `<a href="#/envmap?${qs({tab: k})}"${k === tab ? ' class="active" aria-current="page"' : ''}>${t}</a>`).join('')}</nav>
      ${filters}<div id="emBody"></div>`;
    const form = v.querySelector('.em-filters');
    if (form) form.onsubmit = e => {
      e.preventDefault();
      const val = id => v.querySelector('#' + id)?.value || '';
      Object.assign(f, {query: val('emQuery'), system: val('emSystem'), env: val('emEnv'), type: val('emType'), status: val('emStatus')});
      location.hash = '#/envmap?' + qs({});
    };
    const body = v.querySelector('#emBody');
    const refresh = () => window.dispatchEvent(new HashChangeEvent('hashchange'));
    // 选中项写进地址（不触发重新渲染），保存/确认后重新渲染时据此恢复选中。
    const keepHash = extra => history.replaceState(null, '', '#/envmap?' + qs(extra));
    const filterQuery = (extra = {}) => new URLSearchParams(Object.entries({env: f.env, system: f.system, status: f.status, ...extra}).filter(([, x]) => x)).toString();

    // ---- detail side panel ----
    async function detail(panel, id, {rels = [], onChanged = refresh, pick = () => {}} = {}) {
      if (!id) { panel.innerHTML = '<div class="em-detail-empty"><p>点选节点查看详情、关系与变化记录。</p><p class="muted">滚轮缩放，拖动空白处平移。</p></div>'; return; }
      panel.innerHTML = '<p class="muted" role="status">加载中…</p>';
      let d;
      try { d = await api('/api/envmap/resources/' + encodeURIComponent(id)); } catch (e) { panel.innerHTML = `<p class="bad-text">${esc(e.message)}</p>`; return; }
      if (!current(v) || !panel.isConnected) return;
      const r = d.resource;
      const sourceLink = (name, s) => {
        const c = connByName[name];
        if (!s.link) return '';
        if (c?.kind === 'xingshu') { try { return `<a href="${esc(new URL(c.endpoint).origin + '/' + s.link.replace(/^\//, ''))}" target="_blank" rel="noopener noreferrer">在星枢中打开</a>`; } catch { return ''; } }
        return '';
      };
      const attrs = Object.entries(r.attributes || {}).filter(([k, x]) => !HIDDEN_ATTR.has(k) && attrText(x) !== '');
      const target = r.target ? `${esc(r.target.label)}${r.target.executable ? '' : '<div class="field-hint">仅星枢来源：可选为任务目标，但暂无直连凭据，工具无法直接执行</div>'}` : '<span class="muted">不可作为任务目标</span>';
      const edit = privileged() ? `<form class="em-edit"><h3>人工维护</h3><div class="grid2">
          <label>业务系统<select name="businessSystemId">${opt(systems.map(s => [s.id, s.name]), r.businessSystemId, '未归属')}</select></label>
          <label>环境<select name="env">${opt(Object.entries(ENV_LABEL), r.env, '未设置')}</select></label>
          <label>负责团队<input name="ownerTeam" maxlength="64" value="${esc(r.ownerTeam)}"></label>
          <label>重要级别<select name="criticality">${opt(Object.entries(CRIT_LABEL), r.criticality, '未设置')}</select></label></div>
          <p class="field-hint">这些字段只由人维护，重新扫描不会覆盖。</p>
          <div class="form-actions">${r.status === 'draft' ? '<button type="button" data-decide="reject">驳回</button><button type="button" class="primary" data-decide="confirm">确认资源</button>' : ''}<button>保存</button></div></form>` : '';
      panel.innerHTML = `<div class="em-detail-head"><span class="em-detail-icon" style="background:${TYPE_COLOR[r.type] || '#64748b'}"><svg viewBox="0 0 16 16" aria-hidden="true">${ICON[r.type] || ''}</svg></span>
          <div><h2>${esc(r.name)}</h2><div class="muted">${esc(TYPE_LABEL[r.type] || r.type)} · ${statusTag(r.status)}${r.pendingChanges ? ' <span class="tag warn">有待确认变化</span>' : ''}</div></div>
          <button type="button" class="link em-close" aria-label="关闭详情">✕</button></div>
        <dl class="facts em-facts"><div><dt>环境</dt><dd>${esc(ENV_LABEL[r.env] || '未设置')}</dd></div><div><dt>业务系统</dt><dd>${esc(r.businessSystem || '未归属')}</dd></div>
          <div><dt>负责团队</dt><dd>${esc(r.ownerTeam || '—')}</dd></div><div><dt>重要级别</dt><dd>${esc(CRIT_LABEL[r.criticality] || '—')}</dd></div>
          <div><dt>位置</dt><dd>${where(r)}</dd></div><div><dt>任务目标</dt><dd>${target}</dd></div>
          <div><dt>首次发现</dt><dd>${fmt.time(r.firstSeenAt)}</dd></div><div><dt>最近发现</dt><dd>${fmt.ago(r.lastSeenAt)}</dd></div></dl>
        <h3>来源</h3><ul class="em-list">${Object.entries(r.sources || {}).map(([name, s]) => `<li><b>${esc(name)}</b><span class="muted">${esc(connByName[name]?.label || '')} · ${fmt.ago(s.seenAt)}</span>${sourceLink(name, s)}</li>`).join('') || '<li class="muted">人工录入</li>'}</ul>
        ${rels.length ? `<h3>关系</h3><ul class="em-list">${rels.map(x => `<li><span class="em-rel" style="--c:${(REL_STYLE[x.type] || REL_STYLE.depends_on).color}">${x.from === r.id ? '→' : '←'} ${esc(REL_LABEL[x.type] || x.type)}</span>
          <a href="#" data-pick="${esc(x.from === r.id ? x.to : x.from)}">${esc(x.otherName || '')}</a>${x.inferred ? '<span class="tag">推断</span>' : ''}</li>`).join('')}</ul>` : ''}
        ${attrs.length ? `<h3>属性</h3><dl class="em-attrs">${attrs.map(([k, x]) => `<dt>${esc(ATTR_LABEL[k] || k)}</dt><dd>${esc(truncate(attrText(x), 200))}</dd>`).join('')}</dl>` : ''}
        ${d.changes?.length ? `<h3>变化记录</h3><ul class="em-list">${d.changes.slice(0, 8).map(c => { const [t, cl] = CHANGE_LABEL[c.kind] || [c.kind, '']; return `<li><span class="tag ${cl}">${t}</span><span>${esc(c.connection)} · ${fmt.ago(c.createdAt)}</span><span class="muted">${esc({pending: '待确认', accepted: '已确认', rejected: '已忽略', superseded: '已失效'}[c.status] || c.status)}</span></li>`; }).join('')}</ul>` : ''}
        ${d.tasks?.length ? `<h3>相关任务</h3><ul class="em-list">${d.tasks.map(t => `<li><a href="#/admin/tasks/${encodeURIComponent(t.id)}">${esc(truncate(t.title || '任务', 40))}</a><span class="muted">${fmt.ago(t.createdAt)}</span></li>`).join('')}</ul>` : ''}
        ${edit}`;
      panel.querySelector('.em-close').onclick = () => pick(null);
      panel.querySelectorAll('[data-pick]').forEach(a => (a.onclick = e => { e.preventDefault(); pick(a.dataset.pick, true); }));
      const ef = panel.querySelector('.em-edit');
      if (ef) {
        ef.onsubmit = act(async e => {
          e.preventDefault();
          const fd = new FormData(ef);
          await api('/api/envmap/resources/edit', {body: {ids: [r.id], businessSystemId: fd.get('businessSystemId'), env: fd.get('env'), ownerTeam: fd.get('ownerTeam'), criticality: fd.get('criticality')}});
          toast('已保存'); onChanged?.();
        });
        ef.querySelectorAll('[data-decide]').forEach(b => (b.onclick = act(async () => {
          if (b.dataset.decide === 'reject' && !confirm('驳回后该资源从地图中移除，再次扫描到相同内容时不会重复提示。继续？')) return;
          await api('/api/envmap/resources/decide', {body: {ids: [r.id], action: b.dataset.decide}});
          toast(b.dataset.decide === 'confirm' ? '已确认' : '已驳回'); onChanged?.();
        })));
      }
    }

    // ---- topology ----
    if (tab === 'topology') {
      const show = {monitor: params.monitor === '1', repo: params.repo !== '0', host: params.host !== '0', infra: params.infra === '1'};
      const view = {monitor: params.monitor || '', repo: params.repo || '', host: params.host || '', infra: params.infra || '', hops: params.hops || ''};
      body.innerHTML = `<div class="em-topo-bar"><div class="row" role="group" aria-label="显示内容">
          <button type="button" class="chip" data-show="host" aria-pressed="${show.host}">主机</button><button type="button" class="chip" data-show="repo" aria-pressed="${show.repo}">代码仓库</button>
          <button type="button" class="chip" data-show="monitor" aria-pressed="${show.monitor}">监控</button><button type="button" class="chip" data-show="infra" aria-pressed="${show.infra}">集群与命名空间</button></div>
          <div class="row"><label for="emHops" class="nowrap">邻居层数</label><select id="emHops">${opt([[1, '1 跳'], [2, '2 跳'], [3, '3 跳']], params.hops || 1)}</select>
          <div class="em-zoom" role="group" aria-label="缩放"><button type="button" data-zoom="in" aria-label="放大">＋</button><button type="button" data-zoom="out" aria-label="缩小">－</button><button type="button" data-zoom="fit">适应</button></div></div></div>
        <div class="em-layout"><div class="em-canvas" id="emCanvas"><p class="muted" role="status">正在绘制…</p></div><aside class="em-detail" id="emDetail" aria-label="资源详情"></aside></div>
        <div class="em-legend" aria-label="图例">${Object.entries(REL_STYLE).map(([k, s]) => `<span><svg width="28" height="8" aria-hidden="true"><line x1="0" y1="4" x2="28" y2="4" stroke="${s.color}" stroke-width="2" ${s.dash ? `stroke-dasharray="${s.dash}"` : ''}/></svg>${REL_LABEL[k]}</span>`).join('')}
          <span><svg width="28" height="8" aria-hidden="true"><line x1="0" y1="4" x2="28" y2="4" stroke="#475569" stroke-width="2" stroke-dasharray="5 4"/></svg>推断关系</span>
          <span><i class="em-dot-l warn"></i>有待确认变化</span><span><i class="em-dot-l bad"></i>监控异常</span><span><i class="em-box-l"></i>待确认资源</span><span><i class="em-crit-l"></i>高/核心</span></div>`;
      const canvas = body.querySelector('#emCanvas'), panel = body.querySelector('#emDetail');
      const g = await api('/api/envmap/graph?' + filterQuery());
      if (!current(v)) return;
      const hidden = new Set([...(show.monitor ? [] : ['alert_target', 'alert_rule']), ...(show.repo ? [] : ['repo']), ...(show.host ? [] : ['host']), ...(show.infra ? [] : ['cluster', 'namespace'])]);
      const resources = g.resources.filter(r => !hidden.has(r.type));
      const relations = g.relations.filter(e => show.infra || e.type !== 'runs_in');
      const nameOf = Object.fromEntries(g.resources.map(r => [r.id, r.name]));
      let topo;
      const relsOf = id => g.relations.filter(e => e.from === id || e.to === id).map(e => ({...e, otherName: nameOf[e.from === id ? e.to : e.from] || '（已隐藏或无权查看）'}));
      const visible = new Set(resources.map(r => r.id));
      let cur = null;
      const remember = id => { cur = id || null; keepHash({...view, focus: cur || ''}); };
      const showDetail = id => { remember(id); return detail(panel, id, {rels: id ? relsOf(id) : [], pick: (x, focus) => { topo.select(x, focus); showDetail(x); }}); };
      topo = mountTopology(canvas, {resources, relations}, {hops: Number(params.hops) || 1, onSelect: n => showDetail(n?.id || null)});
      // 驳回或被筛掉的资源不再恢复选中。
      const focus = params.focus && visible.has(params.focus) ? params.focus : null;
      showDetail(focus);
      if (focus) topo.select(focus, true);
      if (f.query) topo.search(f.query);
      const q = v.querySelector('#emQuery');
      q.oninput = () => topo.search(q.value);
      body.querySelector('#emHops').onchange = e => { view.hops = e.target.value === '1' ? '' : e.target.value; topo.setHops(Number(e.target.value)); keepHash({...view, focus: cur || ''}); };
      body.querySelectorAll('[data-zoom]').forEach(b => (b.onclick = () => b.dataset.zoom === 'fit' ? topo.fit() : topo.zoom(b.dataset.zoom === 'in' ? 1.2 : 1 / 1.2)));
      body.querySelectorAll('[data-show]').forEach(b => (b.onclick = () => {
        const next = {...show, [b.dataset.show]: !show[b.dataset.show]};
        location.hash = '#/envmap?' + qs({monitor: next.monitor ? '1' : '', repo: next.repo ? '' : '0', host: next.host ? '' : '0', infra: next.infra ? '1' : '', hops: view.hops, focus: cur || ''});
      }));
      return;
    }

    // ---- resources ----
    if (tab === 'resources') {
      const {resources} = await api('/api/envmap/resources?' + filterQuery({query: f.query, type: f.type}));
      if (!current(v)) return;
      const sel = new Set();
      body.innerHTML = `${privileged() ? `<div class="em-batch" id="emBatch" hidden><b id="emSelCount"></b>
          <button type="button" data-batch="confirm" class="primary">确认</button><button type="button" data-batch="reject">驳回</button>
          <select id="emBSystem" aria-label="设置业务系统">${opt([['', '业务系统：不修改'], ['__none', '设为未归属'], ...systems.map(s => [s.id, s.name])], '')}</select>
          <select id="emBEnv" aria-label="设置环境">${opt([['', '环境：不修改'], ['__none', '清空'], ...Object.entries(ENV_LABEL)], '')}</select>
          <input id="emBTeam" placeholder="负责团队（不填不修改）" maxlength="64" aria-label="负责团队">
          <select id="emBCrit" aria-label="重要级别">${opt([['', '重要级别：不修改'], ['__none', '清空'], ...Object.entries(CRIT_LABEL)], '')}</select>
          <button type="button" data-batch="edit">应用到所选</button></div>` : ''}
        <div class="split"><section class="panel flush"><div class="panel-head"><h2>资源 <span class="muted">${resources.length}</span></h2></div><div id="emTable"></div></section>
        <aside class="detail em-detail" id="emDetail" aria-label="资源详情"></aside></div>`;
      const panel = body.querySelector('#emDetail'), tbl = body.querySelector('#emTable');
      const relsCache = {};
      const pick = async id => {
        keepHash({focus: id || ''});
        tbl.querySelectorAll('tr.selected').forEach(x => x.classList.remove('selected'));
        if (id) tbl.querySelector(`tr.click[data-i="${resources.findIndex(r => r.id === id)}"]`)?.classList.add('selected');
        if (id && !relsCache[id]) {
          const g = await api('/api/envmap/graph?' + filterQuery()).catch(() => ({resources: [], relations: []}));
          const nameOf = Object.fromEntries(g.resources.map(r => [r.id, r.name]));
          g.resources.forEach(r => (relsCache[r.id] = g.relations.filter(e => e.from === r.id || e.to === r.id).map(e => ({...e, otherName: nameOf[e.from === r.id ? e.to : e.from]}))));
        }
        await detail(panel, id, {rels: relsCache[id] || [], pick: x => pick(x)});
      };
      const cols = [
        ...(privileged() ? [['<input type="checkbox" id="emAll" aria-label="全选">', r => `<input type="checkbox" data-sel="${esc(r.id)}" aria-label="选择 ${esc(r.name)}">`]] : []),
        ['名称', r => `<b>${esc(r.name)}</b>${r.pendingChanges ? ' <span class="tag warn">变化</span>' : ''}`], ['类型', r => typeTag(r.type)], ['位置', where],
        ['环境', r => esc(ENV_LABEL[r.env] || '—')], ['业务系统', r => esc(r.businessSystem || '—')], ['团队', r => esc(r.ownerTeam || '—')],
        ['状态', r => statusTag(r.status)], ['来源', r => esc(Object.keys(r.sources || {}).join('、'))], ['最近发现', r => fmt.ago(r.lastSeenAt)]];
      tbl.innerHTML = table(cols, resources, true);
      tbl.querySelectorAll('tr.click').forEach(tr => (tr.onclick = e => { if (!e.target.closest('input,a,button')) pick(resources[tr.dataset.i].id); }));
      pick(params.focus && resources.some(r => r.id === params.focus) ? params.focus : null);
      const batch = body.querySelector('#emBatch');
      const sync = () => { if (!batch) return; batch.hidden = !sel.size; body.querySelector('#emSelCount').textContent = `已选 ${sel.size} 项`; };
      tbl.onchange = e => {
        if (e.target.id === 'emAll') { tbl.querySelectorAll('[data-sel]').forEach(c => { c.checked = e.target.checked; c.checked ? sel.add(c.dataset.sel) : sel.delete(c.dataset.sel); }); }
        else if (e.target.dataset.sel) e.target.checked ? sel.add(e.target.dataset.sel) : sel.delete(e.target.dataset.sel);
        sync();
      };
      batch?.querySelectorAll('[data-batch]').forEach(b => (b.onclick = act(async () => {
        const ids = [...sel]; if (!ids.length) return;
        if (b.dataset.batch === 'edit') {
          const val = id => body.querySelector('#' + id).value, pickVal = x => x === '' ? undefined : x === '__none' ? '' : x;
          const edit = {businessSystemId: pickVal(val('emBSystem')), env: pickVal(val('emBEnv')), ownerTeam: val('emBTeam').trim() || undefined, criticality: pickVal(val('emBCrit'))};
          if (Object.values(edit).every(x => x === undefined)) throw new Error('请选择要修改的字段');
          if (!confirm(`修改 ${ids.length} 个资源的人工维护字段？`)) return;
          await api('/api/envmap/resources/edit', {body: {ids, ...edit}});
        } else {
          if (!confirm(`${b.dataset.batch === 'confirm' ? '确认' : '驳回'} ${ids.length} 个资源？只有待确认的资源会被处理。`)) return;
          const r = await api('/api/envmap/resources/decide', {body: {ids, action: b.dataset.batch}});
          toast(`已处理 ${r.decided} 个`);
        }
        refresh();
      })));
      return;
    }

    // ---- changes ----
    if (tab === 'changes') {
      const changes = pending.changes;
      body.innerHTML = `<section class="panel flush"><div class="panel-head"><h2>待确认变化 <span class="muted">${changes.length}</span></h2>
        ${privileged() && changes.length ? '<div class="row"><button type="button" data-cd="reject">忽略所选</button><button type="button" class="primary" data-cd="accept">确认所选</button></div>' : ''}</div>
        <p class="field-hint em-pad">新发现的资源确认后才对团队可见；已确认资源的属性变化和消失，确认后才写入地图。业务系统、环境、团队等人工字段不受影响。</p>
        <div id="emChanges">${table([
          ...(privileged() ? [['<input type="checkbox" id="emAll" aria-label="全选">', c => `<input type="checkbox" data-sel="${esc(c.id)}" aria-label="选择 ${esc(c.name)}">`]] : []),
          ['变化', c => { const [t, cl] = CHANGE_LABEL[c.kind] || [c.kind, '']; return `<span class="tag ${cl}">${t}</span>`; }],
          ['资源', c => `<a href="#/envmap?tab=topology&focus=${encodeURIComponent(c.resourceId)}&infra=1&monitor=1"><b>${esc(c.name)}</b></a><div class="muted">${esc(TYPE_LABEL[c.type] || c.type)} · ${where(c)}</div>`],
          ['内容', changeSummary], ['数据源', c => esc(c.connection)], ['发现时间', c => fmt.ago(c.createdAt)]], changes)}</div></section>`;
      const box = body.querySelector('#emChanges');
      box.onchange = e => { if (e.target.id === 'emAll') box.querySelectorAll('[data-sel]').forEach(c => (c.checked = e.target.checked)); };
      body.querySelectorAll('[data-cd]').forEach(b => (b.onclick = act(async () => {
        const ids = [...box.querySelectorAll('[data-sel]:checked')].map(c => c.dataset.sel);
        if (!ids.length) throw new Error('请先勾选变化');
        if (!confirm(`${b.dataset.cd === 'accept' ? '确认' : '忽略'} ${ids.length} 条变化？`)) return;
        b.disabled = true;
        try { const r = await api('/api/envmap/changes/decide', {body: {ids, action: b.dataset.cd}}); toast(`已处理 ${r.decided} 条`); refresh(); } finally { b.disabled = false; }
      })));
      return;
    }

    // ---- systems ----
    body.innerHTML = `<div class="${privileged() ? 'grid2' : ''}"><section class="panel"><h2>业务系统</h2>${table([['名称', s => `<a href="#/envmap?tab=topology&system=${encodeURIComponent(s.id)}"><b>${esc(s.name)}</b></a><div class="muted">${esc(s.description)}</div>`],
        ['负责人', s => esc(s.owner || '—')], ['团队', s => esc(s.team || '—')], ['资源', s => esc(s.resources)],
        ...(privileged() ? [['操作', s => `<button type="button" data-del="${esc(s.id)}" data-name="${esc(s.name)}">删除</button>`]] : [])], systems)}</section>
      ${privileged() ? `<section class="panel"><h2>新增业务系统</h2><form id="emSys"><label for="sysName">名称</label><input id="sysName" required maxlength="128">
        <label for="sysDesc">描述</label><textarea id="sysDesc" maxlength="2000" rows="3"></textarea><div class="grid2"><label>负责人<input id="sysOwner" maxlength="128"></label><label>团队<input id="sysTeam" maxlength="64"></label></div>
        <p class="field-hint">接入星枢后，资产树中的业务分组会作为建议出现在资源详情里；名称一致时新发现的资源会自动归属。</p>
        <div class="form-actions"><button class="primary">创建</button></div></form></section>` : ''}</div>`;
    const sf = body.querySelector('#emSys');
    if (sf) sf.onsubmit = act(async e => {
      e.preventDefault();
      await api('/api/envmap/systems', {body: {name: sf.querySelector('#sysName').value.trim(), description: sf.querySelector('#sysDesc').value, owner: sf.querySelector('#sysOwner').value.trim(), team: sf.querySelector('#sysTeam').value.trim()}});
      toast('已创建'); refresh();
    });
    body.querySelectorAll('[data-del]').forEach(b => (b.onclick = act(async () => {
      if (!confirm(`删除业务系统「${b.dataset.name}」？其下资源保留，变为未归属。`)) return;
      await api('/api/envmap/systems/' + encodeURIComponent(b.dataset.del), {method: 'DELETE'}); refresh();
    })));
  }, {description: '公司环境的资源、依赖关系与变化；数据来自只读接入的数据源，人工确认后生效。'});
}

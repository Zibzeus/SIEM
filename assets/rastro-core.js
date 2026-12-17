let currentSafeStop = false;
let skillsCache = [];
let _falconZoom = 1.0;
let _lastFalconGraph = null;
let _lastSensorData = null;
let _activeSensorId = '000';
let _drawerItems = {};
let _drawerSeq = 0;

function esc(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function lvlClass(l) { return l >= 12 ? 'crit' : (l >= 8 ? 'high' : (l >= 5 ? 'med' : 'low')); }
function sevBadgeClass(sev) {
  const s = String(sev || '').toLowerCase();
  return s === 'critical' ? 'crit' : (s === 'high' ? 'high' : (s === 'medium' ? 'med' : 'low'));
}
function fmtWIB(ts, timeOnly=false) {
  if (!ts) return '-';
  const s = String(ts).trim();
  if (s.endsWith(' WIB')) return timeOnly ? s.slice(11, 23) : s;
  const m = s.match(/^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})/);
  if (!m) return s;
  const ms = Date.UTC(+m[1], +m[2]-1, +m[3], +m[4], +m[5], +m[6]) + 7 * 3600000;
  const d = new Date(ms);
  const pad = n => String(n).padStart(2, '0');
  const full = `${d.getUTCFullYear()}-${pad(d.getUTCMonth()+1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} WIB`;
  return timeOnly ? full.slice(11) : full;
}

function registerDrawerItem(obj) {
  const key = 'dr_' + (++_drawerSeq);
  _drawerItems[key] = obj;
  return key;
}

function openFalconDrawerByKey(key) {
  const item = _drawerItems[key];
  if (item) openFalconDrawer(item);
}

function openFalconDrawer(item) {
  const d = item.details ? { ...item.details, label: item.label, kind: item.kind, severity: item.severity, count: item.count, badge: item.badge } : item;
  const sev = d.severity || (d.rule_level >= 12 ? 'critical' : (d.rule_level >= 8 ? 'high' : (d.rule_level >= 5 ? 'medium' : 'info')));
  const kind = d.kind || d.kernel_syscall || d.source || 'telemetry';
  const title = d.label || d.proc_name || d.det_title || d.rule_description || 'Telemetry Event';
  const cmd = d.cmd || d.proc_cmd || '';
  const host = d.host || d.agent_name || '-';
  const srcIp = d.source_ip || d.src_ip || '-';
  const mitre = d.mitre_ids || [];

  document.getElementById('dr-badges').innerHTML = `
    <span class="lvl ${sevBadgeClass(sev)}">${esc(sev.toUpperCase())}</span>
    <span class="pill sky">${esc(String(kind).toUpperCase())}</span>
    ${d.count > 1 ? `<span class="pill">${d.count} events</span>` : ''}
    ${d.ioa_id ? `<span class="pill crit">${esc(d.ioa_id)}</span>` : ''}`;
  document.getElementById('dr-title').textContent = title;
  document.getElementById('dr-ts').textContent = `${d.ts_wib || fmtWIB(d.ts)} · Host: ${host}`;

  const bodyHtml = `
    <div class="kv-grid">
      <div class="kv-box"><div class="k">Kernel Syscall / Event</div><div class="v mono" style="color:var(--rastro-ice)">${esc(d.syscall || d.kernel_syscall || '-')}</div></div>
      <div class="kv-box"><div class="k">PID / PPID</div><div class="v mono">${esc(d.pid || d.proc_pid || '-')} / ${esc(d.ppid || d.kernel_ppid || '-')}</div></div>
      <div class="kv-box"><div class="k">UID / User</div><div class="v mono">${esc(d.uid || d.kernel_uid || '-')} (${esc(d.user || d.proc_user || '-')})</div></div>
      <div class="kv-box"><div class="k">Sensor / Source IP</div><div class="v mono">${esc(srcIp)}</div></div>
      <div class="kv-box"><div class="k">Network Flow</div><div class="v mono">${esc(d.src_ip || '-')} -&gt; ${esc(d.dst_ip || '-')}</div></div>
      <div class="kv-box"><div class="k">Rule ID / Level</div><div class="v mono">${esc(d.rule_id || '-')} (L${esc(d.rule_level ?? '-')})</div></div>
      <div class="kv-box span-2"><div class="k">Executable Image Path</div><div class="v mono">${esc(d.exe || d.kernel_exe || '-')}</div></div>
      <div class="kv-box span-2"><div class="k">Working Directory (CWD)</div><div class="v mono">${esc(d.cwd || d.kernel_cwd || '-')}</div></div>
    </div>
    ${cmd ? `
      <div class="mb-12">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
          <span style="font-size:11px; text-transform:uppercase; color:var(--muted); font-weight:700">Executed Command Line</span>
          <button class="btn sm" onclick="copyTextValue(${JSON.stringify(cmd)})">Copy Command</button>
        </div>
        <div class="detail-box mono" style="margin-top:0; color:#E0F2FE; border-color:var(--border-strong)">${esc(cmd)}</div>
      </div>` : ''}
    ${mitre.length ? `
      <div class="mb-12">
        <div style="font-size:11px; text-transform:uppercase; color:var(--muted); font-weight:700; margin-bottom:5px;">MITRE ATT&amp;CK Techniques</div>
        <div class="chips mt-0">${mitre.map(m => `<span class="chip" onclick="closeFalconDrawer();jumpSearch('mitre:${esc(m)}')">${esc(m)}</span>`).join('')}</div>
      </div>` : ''}
    ${d.raw_preview || d.det_description || d.full_log ? `
      <div style="margin-bottom:14px;">
        <div style="font-size:11px; text-transform:uppercase; color:var(--muted); font-weight:700; margin-bottom:4px;">Raw Telemetry Evidence</div>
        <div class="detail-box mono" style="margin-top:0; max-height:170px; overflow-y:auto; color:var(--text-sec)">${esc(d.raw_preview || d.det_description || d.full_log)}</div>
      </div>` : ''}
    <div class="flex flex-wrap gap-8 pt-8 border-t">
      ${host && host !== '-' ? `<button class="btn primary sm" onclick="closeFalconDrawer();openSensorFromAnywhere('${esc(d.agent_id || host)}')">Inspect in EDR</button>` : ''}
      ${host && host !== '-' ? `<button class="btn sm good" onclick="closeFalconDrawer();openRtrForSensor('${esc(d.agent_id || host)}')">Open RTR Shell</button>` : ''}
      ${d.src_ip || srcIp !== '-' ? `<button class="btn sm" onclick="closeFalconDrawer();jumpSearch('ip:${esc(d.src_ip || srcIp)}')">Search in SIEM</button>` : ''}
      <button class="btn sm warn" onclick="closeFalconDrawer();investigateInAgenticSoc(${JSON.stringify('Investigate telemetry event: ' + title + ' on host ' + host + ' (src=' + srcIp + ', rule=' + (d.rule_id||'-') + '). Recommend containment if malicious.')})">Investigate with Agentic SOC</button>
      ${d.src_ip || srcIp !== '-' ? `<button class="btn sm" onclick="closeFalconDrawer();document.getElementById('pull-ind').value='${esc(d.src_ip || srcIp)}';go('seams',document.querySelector('[data-view=seams]'));runSeamPull()">Pull Seam Context</button>` : ''}
      ${d.alert_id ? `<button class="btn sm good" onclick="triageInDrawer('${esc(d.alert_id)}')">AI Triage &amp; Pull</button>` : ''}
    </div>
    <div id="dr-ai-out" class="detail-box hidden mt-8"></div>
  `;
  document.getElementById('dr-body').innerHTML = bodyHtml;
  document.getElementById('drawer-backdrop').classList.add('open');
  document.getElementById('falcon-drawer').classList.add('open');
}

function closeFalconDrawer() {
  document.getElementById('drawer-backdrop').classList.remove('open');
  document.getElementById('falcon-drawer').classList.remove('open');
}
document.addEventListener('keydown', e => { if (e.key === 'Escape') closeFalconDrawer(); });

function copyTextValue(val) {
  navigator.clipboard?.writeText(val).catch(()=>{});
}

async function triageInDrawer(aid) {
  const box = document.getElementById('dr-ai-out');
  box.style.display = 'block';
  box.textContent = 'Running 2-Stage Agentic Triage + Seam Pull...';
  const r = await fetch('/rastro-api/harness/run-alert', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({alert_id: aid}) });
  const d = await r.json();
  if (!r.ok) { box.textContent = 'Error: ' + (d.error || r.status); return; }
  const a = d.advisory || {};
  box.innerHTML = renderRichHtml(`**Verdict:** ${a.verdict} (${a.confidence}%)\n\n${a.summary || ''}\n\n**Actions:**\n${(a.recommended_actions||[]).map(x=>`- ${x}`).join('\n')}`);
  loadHealth();
}

function switchTab(group, tabId, btn) {
  const secId = { corr: 'v-correlations', edr: 'v-edr', exp: 'v-exposure', auto: 'v-automation', adv: 'v-advisor', gov: 'v-governance', set: 'v-settings', pqc: 'v-pqc', rep: 'v-reports', hunt: 'v-hunt' }[group];
  const sec = document.getElementById(secId);
  if (!sec) return;
  sec.querySelectorAll('.subtab').forEach(b => b.classList.remove('active'));
  sec.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
  if (btn) btn.classList.add('active');
  else {
    const matchBtn = sec.querySelector(`.subtab[data-tab="${tabId}"]`);
    if (matchBtn) matchBtn.classList.add('active');
  }
  const pane = document.getElementById(tabId);
  if (pane) pane.classList.add('active');
}

function investigateInAgenticSoc(promptText) {
  go('advisor', document.querySelector('[data-view=advisor]'));
  switchTab('adv', 'adv-chat-tab', null);
  sendChat(promptText);
}

function renderRichHtml(mdText, meta=null) {
  let clean = String(mdText || '').replace(/\n*\[(?:Model|Tokens):[^\]]+\]\s*$/gi, '').trim();
  let verdictBadge = '';
  const vm = clean.match(/\*\*Verdict[:*]*\s*([^\n]+)/i);
  if (vm) {
    verdictBadge = `<div class="inv-verdict">${esc(vm[1].replace(/\*\*/g, '').trim())}</div>`;
  }
  let html = esc(clean)
    .replace(/```[\w-]*\n([\s\S]*?)```/g, (_, code) => `<pre class="code-strip">${code.trim()}</pre>`)
    .replace(/^####\s+(.+)$/gm, '<h4>$1</h4>')
    .replace(/^###\s+(.+)$/gm, '<h3>$1</h3>')
    .replace(/^##\s+(.+)$/gm, '<h2>$1</h2>')
    .replace(/^#\s+(.+)$/gm, '<h1>$1</h1>')
    .replace(/\*\*([^*\n]+)\*\*/g, '<strong>$1</strong>')
    .replace(/`([^`\n]+)`/g, '<code>$1</code>')
    .replace(/^[-*•]\s+(.+)$/gm, '<li>$1</li>')
    .replace(/(<li>[\s\S]*?<\/li>\n?)+/g, m => `<ul>${m}</ul>`)
    .replace(/\n{2,}/g, '</p><p>')
    .replace(/\n/g, '<br/>');
  html = `${verdictBadge}<div class="ai-rich"><p>${html}</p></div>`;

  const ips = [...new Set(clean.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [])].slice(0, 4);
  const mitres = [...new Set(clean.match(/\bT1\d{3}(?:\.\d{3})?\b/g) || [])].slice(0, 4);
  const cves = [...new Set(clean.match(/\bCVE-\d{4}-\d{4,7}\b/gi) || [])].slice(0, 4);
  if (ips.length || mitres.length || cves.length) {
    const pv = [];
    ips.forEach(ip => pv.push(`<span class="chip" onclick="jumpSearch('ip:${esc(ip)}')">IP ${esc(ip)}</span>`));
    mitres.forEach(mt => pv.push(`<span class="chip" onclick="jumpSearch('mitre:${esc(mt)}')">MITRE ${esc(mt)}</span>`));
    cves.forEach(cv => pv.push(`<span class="chip" onclick="go('exposure');switchTab('exp','exp-findings-tab',null);document.getElementById('exp-f-q').value='${esc(cv)}';loadExposureFindings()">${esc(cv)}</span>`));
    html += `<div class="inv-pivots"><span class="txt-xs muted">PIVOT:</span>${pv.join('')}</div>`;
  }

  if (meta && (meta.total_tokens || meta.model)) {
    const pills = [];
    if (meta.model) pills.push(`<span>Model: <b>${esc(meta.model)}</b></span>`);
    if (meta.total_tokens) pills.push(`<span>Tokens: <b>${meta.total_tokens}</b></span>`);
    if (meta.cost_usd !== undefined) pills.push(`<span>Cost: <b>$${Number(meta.cost_usd).toFixed(6)}</b></span>`);
    if (meta.latency_ms) pills.push(`<span>${meta.latency_ms} ms</span>`);
    html += `<div class="ai-meta-bar">${pills.join('')}</div>`;
  }
  return html;
}

/* Interactive NotebookLM-Style Collapsible Attack Mindmap Renderer */
const _mindmapState = {};

function _getMmState(containerId) {
  if (!_mindmapState[containerId]) {
    _mindmapState[containerId] = {
      graph: null,
      expanded: new Set(),
      cam: { x: 0, y: 0, w: 960, h: 480, baseW: 960, baseH: 480, zoom: 1, dragging: false, moved: false, startX: 0, startY: 0, startCamX: 0, startCamY: 0 },
    };
  }
  return _mindmapState[containerId];
}

function _applyMmViewBox(containerId) {
  const st = _getMmState(containerId);
  const svg = document.getElementById(`mm-svg-${containerId}`);
  if (svg) svg.setAttribute('viewBox', `${st.cam.x.toFixed(1)} ${st.cam.y.toFixed(1)} ${st.cam.w.toFixed(1)} ${st.cam.h.toFixed(1)}`);
  const pctEl = document.getElementById(`mm-zoom-pct-${containerId}`);
  if (pctEl) pctEl.textContent = `${Math.round(st.cam.zoom * 100)}%`;
}

function _bindMmPanZoom(containerId, box) {
  if (!box || box.dataset.mmBound) return;
  box.dataset.mmBound = '1';
  box.addEventListener('wheel', (e) => {
    e.preventDefault();
    const st = _getMmState(containerId);
    const c = st.cam;
    const rect = box.getBoundingClientRect();
    const rx = Math.max(0, Math.min(1, (e.clientX - rect.left) / Math.max(1, rect.width)));
    const ry = Math.max(0, Math.min(1, (e.clientY - rect.top) / Math.max(1, rect.height)));
    const factor = e.deltaY < 0 ? 1.15 : 0.87;
    const nextZoom = Math.max(0.35, Math.min(3.5, c.zoom * factor));
    const nextW = c.baseW / nextZoom;
    const nextH = c.baseH / nextZoom;
    c.x += (c.w - nextW) * rx;
    c.y += (c.h - nextH) * ry;
    c.w = nextW;
    c.h = nextH;
    c.zoom = nextZoom;
    _applyMmViewBox(containerId);
  }, { passive: false });
  box.addEventListener('pointerdown', (e) => {
    const st = _getMmState(containerId);
    st.cam.moved = false;
    if (e.target.closest('.f-node') || e.target.closest('.mm-toggle')) return;
    st.cam.dragging = true;
    st.cam.startX = e.clientX;
    st.cam.startY = e.clientY;
    st.cam.startCamX = st.cam.x;
    st.cam.startCamY = st.cam.y;
    box.classList.add('dragging');
    if (box.setPointerCapture) box.setPointerCapture(e.pointerId);
  });
  box.addEventListener('pointermove', (e) => {
    const st = _getMmState(containerId);
    const c = st.cam;
    if (!c.dragging) return;
    const rect = box.getBoundingClientRect();
    const dx = e.clientX - c.startX;
    const dy = e.clientY - c.startY;
    if (Math.abs(dx) > 2 || Math.abs(dy) > 2) c.moved = true;
    c.x = c.startCamX - dx * (c.w / Math.max(1, rect.width));
    c.y = c.startCamY - dy * (c.h / Math.max(1, rect.height));
    _applyMmViewBox(containerId);
  });
  const endMmDrag = (e) => {
    const st = _getMmState(containerId);
    st.cam.dragging = false;
    box.classList.remove('dragging');
    if (box.releasePointerCapture && e.pointerId !== undefined) {
      try { box.releasePointerCapture(e.pointerId); } catch (_) {}
    }
  };
  box.addEventListener('pointerup', endMmDrag);
  box.addEventListener('pointercancel', endMmDrag);
}

function toggleMindmapNode(containerId, nodeId) {
  const st = _getMmState(containerId);
  if (!st.graph) return;
  if (st.expanded.has(nodeId)) st.expanded.delete(nodeId);
  else st.expanded.add(nodeId);
  _drawMindmap(containerId);
}

function mindmapExpandAll(containerId) {
  const st = _getMmState(containerId);
  if (!st.graph) return;
  (st.graph.nodes || []).forEach(n => st.expanded.add(n.id));
  _drawMindmap(containerId, true);
}

function mindmapCollapseAll(containerId) {
  const st = _getMmState(containerId);
  if (!st.graph) return;
  st.expanded.clear();
  _drawMindmap(containerId, true);
}

function renderFalconSvgTree(containerId, graph, zoomScale=1.0) {
  const st = _getMmState(containerId);
  const isNewGraph = st.graph !== graph;
  st.graph = graph;
  if (isNewGraph) st.expanded = new Set(); // NotebookLM-style: start collapsed on root nodes
  _drawMindmap(containerId, isNewGraph, zoomScale);
}

function _drawMindmap(containerId, resetCam=false, zoomOverride=null) {
  const box = document.getElementById(containerId);
  if (!box) return;
  _bindMmPanZoom(containerId, box);
  const st = _getMmState(containerId);
  const graph = st.graph;
  const nodes = (graph && graph.nodes) || [];
  const edges = (graph && graph.edges) || [];
  if (!nodes.length) {
    box.innerHTML = '<div style="padding:36px; text-align:center; color:var(--muted)">No attack telemetry found for current filter/time range.</div>';
    return;
  }

  const nodeById = new Map(nodes.map(n => [n.id, n]));
  const childrenOf = new Map(nodes.map(n => [n.id, []]));
  const inDeg = new Map(nodes.map(n => [n.id, 0]));
  const edgeMeta = new Map();

  edges.forEach(e => {
    if (!nodeById.has(e.from) || !nodeById.has(e.to) || e.from === e.to) return;
    const arr = childrenOf.get(e.from);
    if (!arr.includes(e.to)) {
      arr.push(e.to);
      inDeg.set(e.to, (inDeg.get(e.to) || 0) + 1);
      edgeMeta.set(`${e.from}|${e.to}`, e);
    }
  });

  // Root nodes: col===0 or zero incoming edges
  let roots = nodes.filter(n => Number(n.col || 0) === 0 || (inDeg.get(n.id) || 0) === 0);
  if (!roots.length) roots = [nodes[0]];

  // Build clean spanning DAG tree from roots without infinite cycles
  const treeChildren = new Map(nodes.map(n => [n.id, []]));
  const seenTree = new Set(roots.map(r => r.id));
  const bfs = [...roots.map(r => r.id)];
  while (bfs.length) {
    const cur = bfs.shift();
    for (const ch of (childrenOf.get(cur) || [])) {
      if (!seenTree.has(ch)) {
        seenTree.add(ch);
        treeChildren.get(cur).push(ch);
        bfs.push(ch);
      }
    }
  }

  // Attach any disconnected components under closest column fallback or top root
  nodes.forEach(n => {
    if (!seenTree.has(n.id)) {
      seenTree.add(n.id);
      treeChildren.get(roots[0].id).push(n.id);
    }
  });

  const descCache = new Map();
  const countDescendants = (nid) => {
    if (descCache.has(nid)) return descCache.get(nid);
    let cnt = 0;
    for (const ch of (treeChildren.get(nid) || [])) cnt += 1 + countDescendants(ch);
    descCache.set(nid, cnt);
    return cnt;
  };
  nodes.forEach(n => countDescendants(n.id));

  const nodeW = 216, nodeH = 60, gapX = 76, gapY = 18, padX = 32, padY = 28;
  const subtreeH = (nid) => {
    const kids = st.expanded.has(nid) ? (treeChildren.get(nid) || []) : [];
    if (!kids.length) return nodeH;
    const sum = kids.reduce((acc, k) => acc + subtreeH(k), 0) + gapY * (kids.length - 1);
    return Math.max(nodeH, sum);
  };

  const visibleNodes = [];
  const visibleEdges = [];
  const layoutNode = (nid, depth, topY) => {
    const h = subtreeH(nid);
    const y = topY + (h - nodeH) / 2;
    const x = padX + depth * (nodeW + gapX);
    const n = nodeById.get(nid);
    visibleNodes.push({ n, x, y, cx: x + nodeW / 2, cy: y + nodeH / 2, depth });
    if (st.expanded.has(nid)) {
      let curY = topY;
      for (const kidId of (treeChildren.get(nid) || [])) {
        const kh = subtreeH(kidId);
        const ky = curY + (kh - nodeH) / 2;
        const kx = padX + (depth + 1) * (nodeW + gapX);
        const em = edgeMeta.get(`${nid}|${kidId}`) || { severity: 'low', label: '' };
        visibleEdges.push({ x1: x + nodeW, y1: y + nodeH / 2, x2: kx, y2: ky + nodeH / 2, severity: em.severity, label: em.label });
        layoutNode(kidId, depth + 1, curY);
        curY += kh + gapY;
      }
    }
  };

  let curRootY = padY;
  roots.forEach(r => {
    const rh = subtreeH(r.id);
    layoutNode(r.id, 0, curRootY);
    curRootY += rh + gapY * 1.4;
  });

  const maxX = Math.max(...visibleNodes.map(v => v.x + nodeW + 52), 780);
  const maxY = Math.max(curRootY + padY, 380);

  if (resetCam || !st.cam.baseW) {
    st.cam.baseW = maxX;
    st.cam.baseH = maxY;
    const z = zoomOverride || 1.0;
    st.cam.zoom = z;
    st.cam.w = maxX / z;
    st.cam.h = maxY / z;
    st.cam.x = 0;
    st.cam.y = 0;
  } else {
    st.cam.baseW = Math.max(st.cam.baseW, maxX);
    st.cam.baseH = Math.max(st.cam.baseH, maxY);
  }

  const accentColor = n => {
    if (n.kind === 'ioa' || n.severity === 'critical') return '#EF4444';
    if (n.kind === 'sensor') return '#0D9488';
    if (n.kind === 'mitre') return '#8B5CF6';
    if (n.kind === 'kernel') return '#14B8A6';
    if (n.kind === 'ndr' || n.severity === 'high') return '#F59E0B';
    if (n.kind === 'network') return '#10B981';
    return '#38BDF8';
  };

  const c = st.cam;
  const svgParts = [
    `<svg id="mm-svg-${esc(containerId)}" viewBox="${c.x.toFixed(1)} ${c.y.toFixed(1)} ${c.w.toFixed(1)} ${c.h.toFixed(1)}" style="width:100%;height:100%;display:block">`,
    `<defs>
      <marker id="arr-${containerId}" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#4B5563"/></marker>
      <marker id="arr-crit-${containerId}" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#EF4444"/></marker>
    </defs>`
  ];

  visibleEdges.forEach(e => {
    const mx = (e.x1 + e.x2) / 2;
    const isCrit = e.severity === 'critical';
    const stroke = isCrit ? '#EF4444' : (e.severity === 'high' ? '#F59E0B' : '#34343B');
    const marker = isCrit ? `url(#arr-crit-${containerId})` : `url(#arr-${containerId})`;
    svgParts.push(`<path d="M ${e.x1} ${e.y1} C ${mx} ${e.y1}, ${mx} ${e.y2}, ${e.x2 - 3} ${e.y2}" fill="none" stroke="${stroke}" stroke-width="${isCrit ? 1.8 : 1.3}" stroke-opacity="0.9" marker-end="${marker}"/>`);
    if (e.label) {
      svgParts.push(`<text x="${mx}" y="${((e.y1 + e.y2) / 2) - 4}" text-anchor="middle" fill="#A1A1AA" font-size="9" font-family="JetBrains Mono,monospace">${esc(e.label)}</text>`);
    }
  });

  visibleNodes.forEach(({ n, x, y }) => {
    const col = accentColor(n);
    const key = registerDrawerItem(n);
    const isCrit = n.severity === 'critical' || n.kind === 'ioa';
    const strokeCol = isCrit ? '#EF4444' : '#242429';
    const kidsCount = (treeChildren.get(n.id) || []).length;
    const descCnt = descCache.get(n.id) || 0;
    const isExp = st.expanded.has(n.id);

    svgParts.push(`<g class="f-node" data-nid="${esc(n.id)}" onclick="if(!window._mmWasMoved('${esc(containerId)}')) selectFalconNode(this,'${key}')">`);
    svgParts.push(`<rect class="f-box" x="${x}" y="${y}" width="${nodeW}" height="${nodeH}" rx="5" fill="#18181B" stroke="${strokeCol}" stroke-width="1.2"/>`);
    svgParts.push(`<rect x="${x}" y="${y}" width="3.5" height="${nodeH}" rx="1.5" fill="${col}"/>`);
    svgParts.push(`<text x="${x + 11}" y="${y + 17}" fill="#A1A1AA" font-size="9.5" font-weight="600" font-family="JetBrains Mono,monospace">${esc((n.badge || n.kind).toUpperCase())}${n.count > 1 ? ` · ×${n.count}` : ''}</text>`);
    svgParts.push(`<text x="${x + 11}" y="${y + 35}" fill="#E4E4E7" font-size="12" font-weight="600">${esc(String(n.label || '').slice(0, 23))}</text>`);
    svgParts.push(`<text x="${x + 11}" y="${y + 50}" fill="#71717A" font-size="10" font-family="JetBrains Mono,monospace">${esc(String(n.sublabel || '').slice(0, 27))}</text>`);
    svgParts.push(`</g>`);

    if (kidsCount > 0) {
      const pillW = isExp ? 22 : (descCnt >= 10 ? 34 : 28);
      const px = x + nodeW - pillW / 2 + 4;
      const py = y + nodeH / 2 - 10;
      const pillTxt = isExp ? '‹' : `+${descCnt}›`;
      svgParts.push(`<g class="mm-toggle" onclick="event.stopPropagation();toggleMindmapNode('${esc(containerId)}','${esc(n.id)}')" title="${isExp ? 'Collapse branch' : `Expand ${descCnt} child nodes`}">`);
      svgParts.push(`<rect x="${px}" y="${py}" width="${pillW}" height="20" rx="10" fill="${isExp ? '#0D9488' : '#111114'}" stroke="${isExp ? '#14B8A6' : '#34343B'}" stroke-width="1.2"/>`);
      svgParts.push(`<text x="${px + pillW / 2}" y="${py + 13.5}" text-anchor="middle" fill="${isExp ? '#FFFFFF' : '#E4E4E7'}" font-size="10" font-weight="700" font-family="JetBrains Mono,monospace">${pillTxt}</text>`);
      svgParts.push(`</g>`);
    }
  });

  svgParts.push(`</svg>`);
  box.innerHTML = svgParts.join('');
  const metaEl = document.getElementById('falcon-graph-meta');
  if (metaEl && containerId === 'corr-graph-svg') {
    metaEl.textContent = `${visibleNodes.length}/${nodes.length} Visible · ${edges.length} Total Edges · Click +N to expand branches`;
  }
  _applyMmViewBox(containerId);
}

function _mmWasMoved(containerId) {
  return !!_getMmState(containerId).cam.moved;
}

function selectFalconNode(gEl, key) {
  document.querySelectorAll('.f-node.f-sel').forEach(el => el.classList.remove('f-sel'));
  if (gEl) gEl.classList.add('f-sel');
  openFalconDrawerByKey(key);
}

function zoomFalcon(delta, reset=false) {
  const containerId = 'corr-graph-svg';
  const st = _getMmState(containerId);
  const c = st.cam;
  if (reset) {
    c.zoom = 1.0;
    c.w = c.baseW;
    c.h = c.baseH;
    c.x = 0;
    c.y = 0;
    _applyMmViewBox(containerId);
    return;
  }
  const nextZoom = Math.max(0.35, Math.min(3.5, c.zoom + delta));
  const nextW = c.baseW / nextZoom;
  const nextH = c.baseH / nextZoom;
  c.x += (c.w - nextW) * 0.5;
  c.y += (c.h - nextH) * 0.5;
  c.w = nextW;
  c.h = nextH;
  c.zoom = nextZoom;
  _applyMmViewBox(containerId);
}

let _lastTimeline = [];
function renderTimelineSvg(tl) {
  _lastTimeline = tl || [];
  const svg = document.getElementById('s-tl-svg');
  if (!svg) return;
  if (!_lastTimeline.length) {
    svg.innerHTML = '<text x="460" y="80" text-anchor="middle" fill="#7B8AA8" font-size="12">No timeline buckets for current query</text>';
    return;
  }
  const W = 920, H = 96, pad = { t: 8, r: 12, b: 20, l: 34 };
  const plotW = W - pad.l - pad.r;
  const plotH = H - pad.t - pad.b;
  const maxVal = Math.max(4, ..._lastTimeline.map(b => Number(b.total ?? ((b.critical||0)+(b.high||0)+(b.medium||0)+(b.low||0)))));
  const n = _lastTimeline.length;
  const step = plotW / n;
  const bw = Math.max(4, Math.min(34, step - 4));
  let parts = [];

  [0, 0.5, 1].forEach(f => {
    const y = pad.t + plotH * (1 - f);
    const val = Math.round(maxVal * f);
    parts.push(`<line x1="${pad.l}" y1="${y}" x2="${W - pad.r}" y2="${y}" stroke="#242429" stroke-dasharray="3,3" stroke-width="1"/>`);
    parts.push(`<text x="${pad.l - 6}" y="${y + 3}" text-anchor="end" fill="#71717A" font-size="9.5" font-family="JetBrains Mono,monospace">${val}</text>`);
  });

  const labelEvery = Math.max(1, Math.ceil(n / 8));
  _lastTimeline.forEach((b, i) => {
    const x = pad.l + i * step + (step - bw) / 2;
    const crit = Number(b.critical || 0), high = Number(b.high || 0), med = Number(b.medium || 0), low = Number(b.low || 0);
    const tot = Number(b.total ?? (crit + high + med + low));
    let curY = pad.t + plotH;
    const segs = [{ v: low, c: '#52525B' }, { v: med, c: '#38BDF8' }, { v: high, c: '#F59E0B' }, { v: crit, c: '#EF4444' }];
    if (tot === 0) {
      parts.push(`<rect x="${x.toFixed(1)}" y="${(curY - 2).toFixed(1)}" width="${bw.toFixed(1)}" height="2" rx="1" fill="#242429"/>`);
    } else {
      segs.forEach(sg => {
        if (sg.v > 0) {
          const sh = Math.max(2, (sg.v / maxVal) * plotH);
          curY -= sh;
          parts.push(`<rect x="${x.toFixed(1)}" y="${curY.toFixed(1)}" width="${bw.toFixed(1)}" height="${sh.toFixed(1)}" fill="${sg.c}"/>`);
        }
      });
    }
    if (i % labelEvery === 0 || i === n - 1) {
      const lx = pad.l + i * step + step / 2;
      parts.push(`<text x="${lx.toFixed(1)}" y="${H - 5}" text-anchor="middle" fill="#71717A" font-size="9.5" font-family="JetBrains Mono,monospace">${esc(b.label || '')}</text>`);
    }
    parts.push(`<rect x="${(pad.l + i * step).toFixed(1)}" y="${pad.t}" width="${step.toFixed(1)}" height="${plotH}" fill="transparent" style="cursor:crosshair" onmouseenter="showTlTip(evt,${i})" onmouseleave="hideTlTip()"/>`);
  });
  svg.innerHTML = parts.join('');
}

function showTlTip(evt, idx) {
  const b = _lastTimeline[idx];
  const tip = document.getElementById('s-tl-tip'), wrap = document.querySelector('.tl-wrap');
  if (!b || !tip || !wrap) return;
  tip.innerHTML = `<b>${esc(b.bucket_wib || b.label)}</b><br/>Total: <b>${b.total}</b> · <span class="txt-crit">Crit:${b.critical||0}</span> <span class="txt-warn">High:${b.high||0}</span> <span style="color:#7DD3FC">Med:${b.medium||0}</span> <span style="color:#CBD5E1">Low:${b.low||0}</span>`;
  tip.style.display = 'block';
  const rect = wrap.getBoundingClientRect();
  tip.style.left = Math.min(rect.width - 260, Math.max(8, evt.clientX - rect.left + 10)) + 'px';
  tip.style.top = '8px';
}
function hideTlTip() { const tip = document.getElementById('s-tl-tip'); if (tip) tip.style.display = 'none'; }

function toggleSidebar() {
  const sb = document.getElementById('main-sidebar');
  const btn = document.getElementById('rail-toggle');
  if (!sb) return;
  sb.classList.toggle('collapsed');
  const isCol = sb.classList.contains('collapsed');
  if (btn) btn.textContent = isCol ? '›' : '‹';
  try { localStorage.setItem('rastro_rail_collapsed', isCol ? '1' : '0'); } catch (e) {}
}
try {
  if (localStorage.getItem('rastro_rail_collapsed') === '1') {
    document.getElementById('main-sidebar')?.classList.add('collapsed');
    const b = document.getElementById('rail-toggle'); if (b) b.textContent = '›';
  }
} catch (e) {}

function toggleMobileNav() {
  const sb = document.getElementById('main-sidebar'), bd = document.getElementById('mobile-nav-backdrop');
  const open = !(sb?.classList.contains('mobile-open'));
  sb?.classList.toggle('mobile-open', open);
  bd?.classList.toggle('open', open);
}
function closeMobileNav() {
  document.getElementById('main-sidebar')?.classList.remove('mobile-open');
  document.getElementById('mobile-nav-backdrop')?.classList.remove('open');
}

function goShortcut(kind, el) {
  if (kind === 'cwpp') go('cwpp', el || document.querySelector('.nav-item[data-view="cwpp"]'));
  else if (kind === 'pqc') go('pqc', el || document.querySelector('.nav-item[data-view="pqc"]'));
}

function go(view, el) {
  closeMobileNav();
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
  const activeNav = el || document.querySelector(`.nav-item[data-view="${view}"]`);
  if (activeNav) {
    activeNav.classList.add('active');
    activeNav.closest('details.nav-group')?.setAttribute('open', '');
  }
  document.getElementById('v-' + view).classList.add('active');
  const titles = {
    overview: 'Agentic SOC — Mission Control',
    triage: 'Agentic SOC — Human-First Triage',
    cases: 'Agentic SOC — Investigations & Forensic Cases',
    approvals: 'Agentic SOC — HITL Approvals',
    hunt: 'Agentic SOC — Hunt & Deep Hunt',
    'context-graph': 'Agentic SOC — Context Graph & Path Analysis',
    advisor: 'Agentic SOC — Playbooks & Agents',
    reports: 'Agentic SOC — Provenance Reports & Export',
    slides: 'Agentic SOC — Executive Slides (.pptx)',
    replay: 'Agentic SOC — Forensic Replay',
    'tech-stack': 'Agentic SOC — How RastroSOC is Built',
    search: 'SIEM & Threat Intel — SIEM Log Explorer',
    correlations: 'SIEM & Threat Intel — Tuning & Rules',
    ndr: 'SIEM & Threat Intel — NDR Detections',
    mitre: 'SIEM & Threat Intel — MITRE ATT&CK',
    iocs: 'SIEM & Threat Intel — IOC Sweep & TI',
    edr: 'EDR & Active Response — EDR & RTR',
    exposure: 'Exposure, CWPP & PQC — Exposure & Vuln Management',
    cwpp: 'Exposure, CWPP & PQC — CWPP (Cloud, K8s & Serverless)',
    pqc: 'Exposure, CWPP & PQC — Posture & PQC (CBOM)',
    seams: 'Platform — Integrations & Seams',
    automation: 'Platform — SOAR, Fleet & Drift',
    governance: 'Platform — Governance & FinOps',
    settings: 'Platform — Settings & Connectors',
    docs: 'Platform — Docs Portal'
  };
  document.getElementById('view-title').textContent = titles[view] || 'RastroSOC';
  if (view === 'overview') { loadOverview(); if (typeof loadMissionControl === 'function') loadMissionControl(); }
  if (view === 'triage' && typeof loadTriage === 'function') loadTriage();
  if (view === 'hunt' && typeof loadHuntView === 'function') loadHuntView();
  if (view === 'context-graph' && typeof loadContextGraph === 'function') loadContextGraph();
  if (view === 'slides' && typeof loadSlidesView === 'function') loadSlidesView();
  if (view === 'replay' && typeof loadReplayView === 'function') loadReplayView();
  if (view === 'tech-stack' && typeof switchTechStackTab === 'function') switchTechStackTab('overview');
  if (view === 'search') runSearch();
  if (view === 'ndr') loadNDR();
  if (view === 'edr') loadEdr();
  if (view === 'exposure') loadExposure();
  if (view === 'pqc') loadPqcAudit();
  if (view === 'cwpp') loadCwppCloud();
  if (view === 'correlations') loadCorrelations();
  if (view === 'iocs') loadIocs();
  if (view === 'mitre') loadMitre();
  if (view === 'cases') loadCases();
  if (view === 'seams') loadSeams();
  if (view === 'advisor') loadAdvisorView();
  if (view === 'reports') { loadUnifiedReport(); if (typeof loadReportSnapshots === 'function') loadReportSnapshots(); }
  if (view === 'approvals') loadApprovals();
  if (view === 'automation') loadAutomation();
  if (view === 'governance') loadGovernance();
  if (view === 'settings') loadSettings();
}

function openSensorFromAnywhere(aid) {
  _activeSensorId = aid;
  go('edr', document.querySelector('[data-view=edr]'));
  switchTab('edr', 'edr-fleet-tab', null);
}

function onTenantChange() {
  const activeView = document.querySelector('.nav-item.active')?.dataset?.view || 'overview';
  go(activeView, document.querySelector('.nav-item.active'));
}

async function loadHealth() {
  const d = await fetch('/rastro-api/health').then(r=>r.json());
  document.getElementById('st-ch').textContent = d.clickhouse ? `CH: ${d.alerts_count}` : 'CH: offline';
  document.getElementById('st-ch').className = 't-metric ' + (d.clickhouse ? 'ok' : 'crit');
  const ingEl = document.getElementById('st-ing');
  if (ingEl && d.ingestor_metrics && d.ingestor_metrics.engine) {
    ingEl.style.display = 'inline-flex';
    ingEl.className = 't-metric ok';
    ingEl.textContent = `Rust Ingestor (${d.ingestor_metrics.rss_mb||0}MB)`;
  }
  document.getElementById('st-phase').textContent = d.phase_mode;
  const ai = document.getElementById('st-ai');
  ai.textContent = d.ai_enabled ? `AI: ${d.ai_model}` : 'AI: Pilot/Local';
  ai.className = 't-metric ' + (d.ai_enabled ? 'ok' : 'warn');
  const aprEl = document.getElementById('nav-apr-cnt');
  const aprN = d.pending_approvals || 0;
  aprEl.textContent = aprN;
  aprEl.className = aprN > 0 ? 'pill crit' : 'pill';
  if (document.getElementById('nav-case-cnt')) document.getElementById('nav-case-cnt').textContent = d.open_cases || 0;
  if (d.rbac && document.getElementById('st-role')) document.getElementById('st-role').textContent = d.rbac.role;
  if (d.tenants && document.getElementById('active-tenant')) {
    const sel = document.getElementById('active-tenant');
    const cur = sel.value;
    sel.innerHTML = d.tenants.map(t => `<option value="${esc(t.id)}">${esc(t.name)}</option>`).join('');
    if ([...sel.options].some(o => o.value === cur)) sel.value = cur;
  }
  const b = d.budget || {};
  const bp = document.getElementById('st-budget');
  bp.textContent = `FinOps: $${(b.today_cost_usd||0).toFixed(4)} (${b.budget_pct||0}%)`;
  bp.className = 't-metric ' + (b.breaker_active ? 'crit' : (b.warn_active ? 'warn' : 'ok'));
  currentSafeStop = !!d.safe_stop;
  const ss = document.getElementById('st-safestop');
  ss.textContent = currentSafeStop ? 'Safe-Stop: ON' : 'Safe-Stop: OFF';
  ss.className = currentSafeStop ? 'btn sm danger' : 'btn sm';
  fetch('/rastro-api/exposure/summary').then(r=>r.ok?r.json():null).then(es => {
    if (es && document.getElementById('nav-exp-cnt')) {
      const cnt = (es.critical_open || 0) + (es.high_open || 0);
      const el = document.getElementById('nav-exp-cnt');
      el.textContent = cnt;
      el.className = (es.critical_open || 0) > 0 ? 'pill crit' : 'pill';
    }
  }).catch(()=>{});
}

async function toggleSafeStop() {
  await fetch('/rastro-api/policy/safe-stop', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({safe_stop: !currentSafeStop}) });
  loadHealth();
}

async function loadOverview() {
  const tid = document.getElementById('active-tenant')?.value || 'rastro-hq';
  const [h, s, a, ndr, rba, auto, fleet] = await Promise.all([
    fetch('/rastro-api/health').then(r=>r.json()),
    fetch('/rastro-api/search?q=&range=24h&limit=8').then(r=>r.json()),
    fetch('/rastro-api/advisories?limit=6').then(r=>r.json()),
    fetch('/rastro-api/search?q=source:ndr&range=24h&limit=6').then(r=>r.json()),
    fetch(`/rastro-api/entities/risk?range=24h&tenant_id=${encodeURIComponent(tid)}`).then(r=>r.json()),
    fetch('/rastro-api/automation/status').then(r=>r.json()),
    fetch('/rastro-api/edr/agents').then(r=>r.json()),
  ]);
  document.getElementById('ov-total').textContent = s.total;
  document.getElementById('ov-ndr').textContent = s.extrahop_total;
  document.getElementById('ov-ch').textContent = (s.severity_counts.critical + s.severity_counts.high);
  document.getElementById('ov-apr').textContent = h.pending_approvals || 0;
  document.getElementById('ov-cost').textContent = `$${((h.budget||{}).today_cost_usd||0).toFixed(4)}`;

  const edrSensors = fleet.sensors || [];
  document.getElementById('ov-sensor-strip').innerHTML = edrSensors.map(sn => `
    <div class="sensor-card" onclick="openSensorFromAnywhere('${esc(sn.id)}')">
      <div class="sensor-card-top">
        <span class="sensor-name"><span class="dot ${sn.status==='active'?'on':'off'}"></span>${esc(sn.name)}</span>
        <span class="pill ${sn.rtr_ready?'ok':'warn'}">${sn.rtr_ready ? `RTR v${esc(sn.rtr_version||'2.0')}` : 'Telemetry+AR'}</span>
      </div>
      <div class="mt-4"><span class="pill sky sensor-id-pill">#${esc(sn.id)}</span></div>
      <div class="mono" style="color:var(--rastro-sky); font-size:11px; margin-top:6px;">${esc(sn.ip)} · ${esc(sn.os)}</div>
      <div class="mono" style="color:var(--muted); font-size:10.5px; margin-top:4px; display:flex; justify-content:space-between; gap:6px;">
        <span>${esc(sn.version||'Rastro EDR')} · <b style="color:${sn.policy_sync_status==='synced'?'#6EE7B7':'#FCD34D'}">${sn.policy_sync_status==='synced'?'Policy Synced':'Policy Stale'}</b></span>
        <span>${esc(sn.os_build||'-')}</span>
      </div>
      <div style="display:flex; justify-content:space-between; align-items:center; margin-top:7px; font-size:11px; color:var(--muted);">
        <span>${esc(sn.last_keepalive_wib || '-')}</span>
        <span style="display:flex; gap:8px;">
          <span style="color:#6EE7B7; font-weight:600" onclick="event.stopPropagation();openRtrForSensor('${esc(sn.id)}')">RTR Console</span>
          <span style="color:var(--rastro-ice); font-weight:600">Inspect Kernel →</span>
        </span>
      </div>
    </div>
  `).join('') || '<div class="muted">No enrolled sensors</div>';

  document.getElementById('ov-sources').innerHTML = '<span style="font-size:11px;color:var(--muted)">Stream IPs (click to inspect):</span> ' + (s.top_source_ips||[]).map(x =>
    `<span class="chip" onclick="openSensorFromAnywhere('${esc(x.source_ip)}')"><b>${esc(x.source_ip)}</b> (${esc(x.source)}) · ${x.cnt}</span>`
  ).join('');

  const sensors = auto.sensors || [];
  document.getElementById('ov-hb').innerHTML = sensors.map(sn =>
    `<span class="pill ${sn.status==='ONLINE'?'ok':(sn.status==='DEGRADED'?'warn':'crit')}" style="margin-right:6px">${esc(sn.source_ip)}: ${esc(sn.status)} (${sn.silence_minutes}m ago)</span>`
  ).join('') || 'No heartbeat telemetry';

  document.getElementById('ov-rba-body').innerHTML = (rba.entities||[]).slice(0,5).map(e => `
    <tr class="clickable" onclick="document.getElementById('graph-ip').value='${esc(e.entity_ip)}';go('correlations',document.querySelector('[data-view=correlations]'))">
      <td class="mono txt-accent"><b>${esc(e.entity_ip)}</b></td>
      <td><span class="lvl ${e.risk_tier==='CRITICAL'?'crit':(e.risk_tier==='HIGH'?'high':'med')}">${e.rba_score}</span></td>
      <td>${e.alert_count}</td>
      <td class="mono">${esc(e.last_seen_wib)}</td>
    </tr>`).join('') || '<tr><td colspan="4" class="muted">No scored entities</td></tr>';

  document.getElementById('ov-ndr-body').innerHTML = (ndr.hits||[]).map(x => {
    const k = registerDrawerItem(x);
    return `<tr class="clickable" onclick="openFalconDrawerByKey('${k}')">
      <td class="mono">${esc(x.ts_wib ? x.ts_wib.slice(11) : fmtWIB(x.ts, true))}</td>
      <td class="mono">${esc(x.source_ip||'-')}</td>
      <td>${esc(x.det_title||x.rule_description)}</td>
      <td class="mono">${esc(x.src_ip||x.src_mac||'-')} -&gt; ${esc(x.dst_ip||x.dst_mac||'-')}</td>
      <td><span class="lvl ${x.det_risk_score>=80?'crit':'high'}">${x.det_risk_score||'-'}</span></td>
    </tr>`;
  }).join('') || '<tr><td colspan="5" class="muted">No NDR detections yet</td></tr>';

  document.getElementById('ov-adv-body').innerHTML = (a.advisories||[]).map(x => `<tr><td class="mono">${esc(x.ts_wib ? x.ts_wib.slice(11) : fmtWIB(x.ts, true))}</td><td>${esc(x.title)}</td><td><span class="pill ok">${esc(x.verdict)} (${x.confidence}%)</span></td><td class="mono">${esc(x.model_used)}</td></tr>`).join('') || '<tr><td colspan="4" class="muted">No advisories yet</td></tr>';
}

function jumpSearch(q) {
  document.getElementById('q').value = q;
  go('search', document.querySelector('[data-view=search]'));
}
function setSearch(q) { document.getElementById('q').value = q; runSearch(); }

function toggleSearchFacets() {
  const sh = document.getElementById('s-explorer-shell');
  if (sh) sh.classList.toggle('facets-hidden');
}
function appendSearchFilter(tok) {
  const inp = document.getElementById('q');
  const cur = (inp.value || '').trim();
  if (!cur.includes(tok)) inp.value = cur ? `${cur} ${tok}` : tok;
  runSearch();
}
function renderSearchFacets(hits) {
  const box = document.getElementById('s-facets-body');
  if (!box) return;
  if (!hits || !hits.length) {
    box.innerHTML = '<div class="muted txt-sm">No events to aggregate.</div>';
    return;
  }
  const srcs = {}, sevs = {}, ips = {}, mitres = {};
  hits.forEach(h => {
    const sc = String(h.source || 'unknown');
    srcs[sc] = (srcs[sc] || 0) + 1;
    const lv = Number(h.rule_level || 0);
    const sv = lv >= 12 ? 'critical' : (lv >= 8 ? 'high' : (lv >= 5 ? 'medium' : 'low'));
    sevs[sv] = (sevs[sv] || 0) + 1;
    const ip = String(h.source_ip || h.src_ip || '');
    if (ip && ip !== '-') ips[ip] = (ips[ip] || 0) + 1;
    (h.mitre_ids || []).forEach(m => { if (m) mitres[m] = (mitres[m] || 0) + 1; });
  });
  const mkGrp = (title, map, prefix) => {
    const ent = Object.entries(map).sort((a, b) => b[1] - a[1]).slice(0, 6);
    if (!ent.length) return '';
    return `<div class="facet-group"><div class="facet-title">${title}</div>${ent.map(([k, v]) => `<div class="facet-item" onclick="appendSearchFilter('${prefix}:${esc(k)}')" title="Filter by ${prefix}:${esc(k)}"><span class="facet-val">${esc(k)}</span><span class="facet-cnt">${v}</span></div>`).join('')}</div>`;
  };
  box.innerHTML = mkGrp('Source', srcs, 'source') + mkGrp('Severity', sevs, 'sev') + mkGrp('Host / IP', ips, 'ip') + mkGrp('MITRE ATT&CK', mitres, 'mitre');
}

async function runSearch() {
  const q = document.getElementById('q').value;
  const range = document.getElementById('range').value;
  const d = await fetch(`/rastro-api/search?q=${encodeURIComponent(q)}&range=${encodeURIComponent(range)}&limit=60`).then(r=>r.json());
  document.getElementById('s-ms').textContent = `${d.query_ms} ms`;
  document.getElementById('nav-ms').textContent = `${d.query_ms}ms`;
  document.getElementById('s-ip-chips').innerHTML = '<span class="txt-sm muted">Source IPs:</span> ' + (d.top_source_ips||[]).map(x =>
    `<span class="chip" onclick="setSearch('source:${esc(x.source_ip)}')">${esc(x.source_ip)} (${esc(x.source)}: ${x.cnt})</span>`
  ).join('');
  renderTimelineSvg(d.timeline || []);
  renderSearchFacets(d.hits || []);

  document.getElementById('s-body').innerHTML = (d.hits||[]).map((h, i) => {
    const k = registerDrawerItem(h);
    return `<tr class="clickable" onclick="openFalconDrawerByKey('${k}')">
      <td class="mono">${esc(h.ts_wib || fmtWIB(h.ts))}</td>
      <td><span class="lvl ${lvlClass(h.rule_level)}">${h.rule_level}</span></td>
      <td><b>${esc(h.source_ip || '-')}</b><br/><span class="pill">${esc(h.source)}</span> <span class="mono">${esc(h.rule_id)}</span></td>
      <td><b>${esc(h.det_title||h.rule_description)}</b>${h.det_category?`<br/><span class="mono muted">${esc(h.det_category)}</span>`:''}${h.ai_advisory?`<br/><span class="pill ok">${esc(h.ai_advisory.verdict)} (${h.ai_advisory.confidence}%)</span>`:''}</td>
      <td class="mono">${esc(h.src_ip||h.src_mac||'-')}<br/>-&gt; ${esc(h.dst_ip||h.dst_mac||'-')}</td>
      <td class="mono">${h.det_risk_score?'Risk '+h.det_risk_score:'-'}${h.mitre_ids&&h.mitre_ids.length?'<br/>'+esc(h.mitre_ids.join(',')):''}</td>
      <td onclick="event.stopPropagation()">
        <button class="btn sm" onclick="openFalconDrawerByKey('${k}')">Inspect</button>
        <button class="btn sm primary" onclick="triageAlert('${esc(h.alert_id)}','sd-s-${i}')">Triage</button>
        <div id="sd-s-${i}" class="detail-box" style="display:none"></div>
      </td>
    </tr>`;
  }).join('');
}

async function triageAlert(aid, boxId) {
  const box = document.getElementById(boxId);
  box.style.display = 'block';
  box.textContent = 'Pulling Seam Context & Running 2-Stage Harness...';
  const r = await fetch('/rastro-api/harness/run-alert', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({alert_id: aid}) });
  const d = await r.json();
  if (!r.ok) { box.textContent = 'Error: ' + (d.error || r.status); return; }
  const a = d.advisory;
  const seams = (d.seam_pull_trace||[]).map(s => `${s.category}(${s.status}: ${s.summary})`).join(' | ');
  const apr = d.approval ? `\nHITL Approval: ${d.approval.id} [${d.approval.status}] (${d.approval.action_type} -> ${d.approval.target})` : '';
  box.textContent = `Stage: ${d.stage} | Verdict: ${a.verdict} (${a.confidence}%)\nSeams: ${seams || 'None'}\nSummary: ${a.summary}\nActions:\n- ${(a.recommended_actions||[]).join('\n- ')}${apr}`;
  loadHealth();
}

async function loadNDR() {
  const d = await fetch('/rastro-api/search?q=source:ndr&range=24h&limit=60').then(r=>r.json());
  document.getElementById('ndr-body').innerHTML = (d.hits||[]).map((h, i) => {
    const k = registerDrawerItem(h);
    return `<tr class="clickable" onclick="openFalconDrawerByKey('${k}')">
      <td class="mono">${esc(h.ts_wib || fmtWIB(h.ts))}</td>
      <td><span class="lvl ${lvlClass(h.rule_level)}">${h.rule_level}</span></td>
      <td class="mono"><b>${esc(h.source_ip||'-')}</b></td>
      <td><b>${esc(h.det_title||h.rule_description)}</b><br/><span class="mono muted">${esc(h.det_category)}</span><div id="nd-${i}" class="detail-box" style="display:none">${esc(h.det_description)}</div></td>
      <td class="mono">${h.det_risk_score||'-'}</td>
      <td class="mono">${esc(h.src_ip||h.src_mac||'-')}</td>
      <td class="mono">${esc(h.dst_ip||h.dst_mac||'-')}</td>
      <td class="mono">${esc((h.mitre_ids||[]).join(','))}</td>
      <td onclick="event.stopPropagation()"><button class="btn sm primary" onclick="triageAlert('${esc(h.alert_id)}','nd-${i}')">Investigate</button></td>
    </tr>`;
  }).join('');
}

async function loadMitre() {
  const rng = document.getElementById('mitre-range').value;
  const d = await fetch(`/rastro-api/mitre/matrix?range=${encodeURIComponent(rng)}`).then(r=>r.json());
  const s = d.summary || {};
  document.getElementById('nav-mitre').textContent = `${s.active_tactics||0}/14`;
  document.getElementById('mitre-kpis').innerHTML = `
    <div class="kpi"><div class="lbl">Active Tactics</div><div class="val">${s.active_tactics} / ${s.total_tactics}</div></div>
    <div class="kpi sky"><div class="lbl">Active Techniques</div><div class="val txt-accent">${s.active_techniques}</div></div>
    <div class="kpi ok"><div class="lbl">Mapped Alerts</div><div class="val txt-ok">${s.total_mapped_events}</div></div>
    <div class="kpi"><div class="lbl">Sensor IPs Covered</div><div class="val mono" style="font-size:13px; margin-top:7px">${(s.sensor_ips||[]).map(esc).join(', ') || '-'}</div></div>`;

  document.getElementById('mitre-matrix').innerHTML = (d.tactics||[]).map(t => `
    <div class="mitre-col">
      <div class="mitre-col-hdr">
        <b>${esc(t.name)}</b>
        <span>${esc(t.tactic_id)} · ${t.total_events} hits</span>
      </div>
      ${(t.techniques||[]).map(c => {
        const cls = c.count === 0 ? '' : (c.max_level >= 12 ? 'hit-crit' : (c.max_level >= 8 ? 'hit-high' : 'hit'));
        const click = c.count > 0 ? `onclick="jumpSearch('mitre:${esc(c.id)}')"` : '';
        const title = c.count > 0 ? `${c.id} (${c.count} hits, max lvl ${c.max_level}) — Click to search` : c.name;
        return `<div class="mtech ${cls}" title="${esc(title)}" ${click}>
          ${c.count > 0 ? `<span class="mcnt">${c.count}</span>` : ''}
          <b class="mono">${esc(c.id)}</b><div>${esc(c.name)}</div>
        </div>`;
      }).join('')}
    </div>`).join('');
}

let _corrIncidents = [];
async function loadCorrelations() {
  const [incData, rulesData] = await Promise.all([
    fetch('/rastro-api/correlations/incidents').then(r=>r.json()),
    fetch('/rastro-api/correlations/rules').then(r=>r.json()),
  ]);
  const incidents = incData.incidents || [];
  const rules = rulesData.rules || [];
  const rt = incData.realtime_triggers || [];
  _corrIncidents = incidents;
  document.getElementById('nav-corr-cnt').textContent = incidents.length;

  const enabledRules = rules.filter(r => r.enabled).length;
  const critStories = incidents.filter(x => x.severity === 'critical').length;
  document.getElementById('corr-kpis').innerHTML = `
    <div class="kpi"><div class="lbl">Correlated Incident Stories</div><div class="val">${incidents.length}</div></div>
    <div class="kpi crit"><div class="lbl">Critical Stories</div><div class="val txt-crit">${critStories}</div></div>
    <div class="kpi warn"><div class="lbl">Real-Time Triggers</div><div class="val txt-warn">${rt.length}</div></div>
    <div class="kpi sky"><div class="lbl">Active Rules (RT + Retro)</div><div class="val txt-accent">${(rulesData.realtime_rules||[]).length} + ${enabledRules}</div></div>`;

  renderCorrelatedIncidents(incidents);
  renderCorrelationRules(rules);
  loadGraph();
  loadEntityRisk();
  _syncCorrTargetInvestigations();

  document.getElementById('corr-rt-body').innerHTML = rt.map(x => `<tr>
    <td class="mono">${esc(x.ts_wib || fmtWIB(x.ts))}</td>
    <td class="mono">${esc(x.rule_id)}</td>
    <td><span class="lvl ${lvlClass(x.rule_level)}">${x.rule_level}</span></td>
    <td><span class="pill">${esc(x.source)}</span></td>
    <td class="mono">${esc(x.src_ip || '-')}</td>
    <td>${esc(x.rule_description)}</td>
  </tr>`).join('') || '<tr><td colspan="6" class="muted">No real-time correlation rules 101060–101068 triggered yet</td></tr>';
}

async function loadGraph(eipOverride, incId='') {
  const eip = eipOverride !== undefined ? eipOverride : (document.getElementById('graph-ip')?.value || '');
  const host = document.getElementById('graph-host')?.value || '';
  const rng = document.getElementById('graph-range')?.value || '30d';
  const d = await fetch(`/rastro-api/edr/process-tree?entity_ip=${encodeURIComponent(eip)}&host=${encodeURIComponent(host)}&incident_id=${encodeURIComponent(incId)}&range=${encodeURIComponent(rng)}`).then(r=>r.json());
  _lastFalconGraph = d;
  const sm = d.summary || {};
  document.getElementById('falcon-graph-meta').textContent = `${sm.nodes||0} Nodes · ${sm.edges||0} Edges · ${sm.ioa_nodes||0} IOAs · Click node to inspect`;
  renderFalconSvgTree('corr-graph-svg', d, _falconZoom);
  document.getElementById('falcon-steps-list').innerHTML = (d.timeline||[]).map(st => `
    <div class="step-item" onclick="focusGraphNode('${esc(st.node_id)}')">
      <div style="display:flex; justify-content:space-between; align-items:center;">
        <span class="mono txt-accent">#${st.step} ${esc((st.ts_wib||'').slice(11,19))} WIB</span>
        <span class="lvl ${sevBadgeClass(st.severity)}">${esc(st.severity)}</span>
      </div>
      <div style="margin-top:3px; color:#fff; font-weight:600">${esc(st.title)}</div>
    </div>
  `).join('') || '<div class="muted">No timeline steps</div>';
}

function focusGraphNode(nid) {
  const node = (_lastFalconGraph?.nodes || []).find(n => n.id === nid);
  const el = document.querySelector(`#corr-graph-svg .f-node[data-nid="${CSS.escape(nid)}"]`);
  document.querySelectorAll('#corr-graph-svg .f-node.f-sel').forEach(x => x.classList.remove('f-sel'));
  if (el) el.classList.add('f-sel');
  if (node) openFalconDrawer(node);
}

async function loadEntityRisk() {
  const d = await fetch('/rastro-api/entities/risk?range=30d').then(r=>r.json());
  const tierShort = t => t === 'CRITICAL' ? 'CRIT' : (t === 'HIGH' ? 'HIGH' : (t === 'MEDIUM' ? 'MED' : (t || 'LOW')));
  document.getElementById('corr-rba-body').innerHTML = (d.entities||[]).slice(0, 10).map(e => `
    <tr class="clickable" onclick="document.getElementById('graph-ip').value='${esc(e.entity_ip)}';loadGraph('${esc(e.entity_ip)}')">
      <td class="mono txt-accent"><b>${esc(e.entity_ip)}</b></td>
      <td class="mono"><b>${e.rba_score}</b></td>
      <td><span class="lvl ${e.risk_tier==='CRITICAL'?'crit':(e.risk_tier==='HIGH'?'high':'med')}">${esc(tierShort(e.risk_tier))}</span></td>
    </tr>`).join('') || '<tr><td colspan="3" class="muted">No entities</td></tr>';
}

function renderCorrelatedIncidents(incidents) {
  const box = document.getElementById('corr-incidents-list');
  if (!incidents.length) {
    box.innerHTML = '<div style="color:var(--muted); padding:10px 0">No correlated incident stories yet. Click <b>Run Retrospection Scan</b> to link ClickHouse telemetry.</div>';
    return;
  }
  box.innerHTML = incidents.map((inc, idx) => `
    <div class="inc-card ${inc.severity === 'critical' ? 'crit' : 'high'}">
      <div style="display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:8px;">
        <div class="flex items-center gap-6 flex-wrap">
          <input type="checkbox" class="corr-story-cb" value="${esc(inc.incident_id)}" title="Select to collect into Investigation" />
          <span class="lvl ${inc.severity === 'critical' ? 'crit' : 'high'}">${esc((inc.severity||'high').toUpperCase())} · RISK ${inc.risk_score}/100</span>
          <b style="font-size:13.5px">${esc(inc.rule_name)}</b>
          <span class="mono muted txt-sm">(${esc(inc.rule_id)})</span>
        </div>
        <div style="display:flex; gap:6px; flex-wrap:wrap;">
          ${(inc.sources||[]).map(s => `<span class="pill ok">${esc(s.toUpperCase())}</span>`).join('')}
          <span class="pill">${inc.event_count} events · ${inc.span_seconds}s span</span>
          <button class="btn sm" onclick="switchTab('corr','corr-graph-tab',null);loadGraph('','${esc(inc.incident_id)}')">View Mindmap</button>
          <button class="btn sm good" onclick="escalateIncident('${esc(inc.incident_id)}')">New Investigation</button>
          <button class="btn sm primary" onclick="analyzeStory('${esc(inc.incident_id)}', ${idx})">AI Root-Cause</button>
        </div>
      </div>
      <div class="mono" style="color:var(--rastro-sky); font-size:11.5px; margin-top:6px">
        Entity: <b>${esc(inc.entity_ip)}</b> &nbsp;|&nbsp; First Seen: ${esc(inc.first_seen_wib || fmtWIB(inc.first_seen))} &nbsp;-&gt;&nbsp; Last Seen: ${esc(inc.last_seen_wib || fmtWIB(inc.last_seen))}
      </div>
      <div style="margin-top:6px; font-size:12.5px; color:var(--text-sec)">${esc(inc.story_summary)}</div>
      <div style="margin-top:6px; display:flex; gap:6px; flex-wrap:wrap;">
        ${(inc.mitre_tactics||[]).map(t => `<span class="pill warn">${esc(t)}</span>`).join('')}
        ${(inc.mitre_techniques||[]).map(m => `<span class="chip" onclick="jumpSearch('mitre:${esc(m)}')">${esc(m)}</span>`).join('')}
      </div>
      <div class="inc-steps">
        ${(inc.timeline||[]).map(st => `
          <div class="inc-step">
            <span class="mono txt-accent">${esc(st.ts_wib || fmtWIB(st.ts))}</span>
            <span class="pill">${esc((st.source||'').toUpperCase())}</span>
            <span class="lvl ${lvlClass(st.rule_level)}" style="margin:0 4px">L${st.rule_level}</span>
            <b>${esc(st.title)}</b>
            <span class="mono muted"> [${esc(st.entity_ip)}${(st.mitre_ids&&st.mitre_ids.length)?' | '+esc(st.mitre_ids.join(',')):''}]</span>
          </div>
        `).join('')}
      </div>
      <div id="corr-ai-${idx}" class="detail-box" style="display:${inc.ai_analysis ? 'block' : 'none'}">${inc.ai_analysis ? renderRichHtml(inc.ai_analysis) : ''}</div>
    </div>
  `).join('');
}

function renderCorrelationRules(rules) {
  document.getElementById('corr-rules-body').innerHTML = rules.map(r => `
    <tr>
      <td><b>${esc(r.name)}</b><br/><span class="muted txt-sm">${esc(r.description||'')}</span><br/><span class="mono" style="color:var(--rastro-sky);font-size:11px">srcs:${(r.match_sources||[]).join(',')||'any'} | min_ev:${r.min_events} | tactics>=${r.min_distinct_tactics}</span></td>
      <td class="mono">${esc(r.rule_type)}<br/>${r.window_minutes}m · <span class="lvl ${r.severity==='critical'?'crit':'high'}">${esc(r.severity)}</span></td>
      <td><span class="pill ${r.enabled?'ok':'warn'}">${r.enabled?'Enabled':'Disabled'}</span></td>
      <td>
        <button class="btn sm" onclick="toggleCorrelationRule('${esc(r.id)}', ${!r.enabled})">${r.enabled?'Disable':'Enable'}</button>
        <button class="btn sm danger" onclick="deleteCorrelationRule('${esc(r.id)}')">Del</button>
      </td>
    </tr>`).join('');
}

async function runRetrospect() {
  const range = document.getElementById('corr-range').value;
  document.getElementById('corr-scan-note').textContent = `Scanning ClickHouse telemetry (${range})...`;
  const d = await fetch('/rastro-api/correlations/retrospect', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({range, save:true}) }).then(r=>r.json());
  document.getElementById('corr-scan-note').textContent = `Last scan (${d.range}): ${d.scanned_events} events analyzed across ${d.rules_evaluated} rules -> ${d.incidents_found} stories`;
  _corrIncidents = d.incidents || [];
  document.getElementById('nav-corr-cnt').textContent = _corrIncidents.length;
  renderCorrelatedIncidents(_corrIncidents);
  loadCorrelations();
}

async function analyzeStory(incId, idx) {
  const box = document.getElementById('corr-ai-' + idx);
  box.style.display = 'block';
  box.textContent = 'Running AI Root-Cause Analysis across chronological WIB events...';
  const inc = _corrIncidents.find(x => x.incident_id === incId) || _corrIncidents[idx];
  const r = await fetch('/rastro-api/correlations/analyze-story', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({incident_id: incId, incident: inc}) });
  const d = await r.json();
  if (!r.ok) { box.textContent = 'Error: ' + (d.error || r.status); return; }
  const meta = d.usage ? { ...d.usage, model: d.model, latency_ms: d.latency_ms } : null;
  box.innerHTML = d.ai_analysis_html ? (d.ai_analysis_html + (meta ? renderRichHtml('', meta) : '')) : renderRichHtml(d.ai_analysis || '', meta);
  loadHealth();
}

async function _syncCorrTargetInvestigations() {
  const sel = document.getElementById('corr-target-inv');
  if (!sel) return;
  try {
    const tid = document.getElementById('active-tenant')?.value || '';
    const d = await fetch(`/rastro-api/cases?tenant_id=${encodeURIComponent(tid)}`).then(r=>r.json());
    const opts = (d.cases || []).filter(c => c.status !== 'RESOLVED' && c.status !== 'CLOSED')
      .map(c => `<option value="${esc(c.case_id)}">${esc(c.case_id)} — ${esc(String(c.title||'').slice(0,48))}</option>`).join('');
    sel.innerHTML = `<option value="">Attach checked to existing investigation...</option>${opts}`;
  } catch (e) {}
}

async function collectSelectedStories(mode='new') {
  const checked = Array.from(document.querySelectorAll('.corr-story-cb:checked')).map(c => c.value);
  if (!checked.length) { showToast('Select at least one Correlation / Retrospection detection checkbox first.', 'warn'); return; }
  const tid = document.getElementById('active-tenant')?.value || 'rastro-hq';
  if (mode === 'attach') {
    const cid = document.getElementById('corr-target-inv')?.value || '';
    if (!cid) { showToast('Choose a target Investigation from the dropdown.', 'warn'); return; }
    const r = await fetch(`/rastro-api/cases/${encodeURIComponent(cid)}/attach`, { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({incident_ids: checked}) });
    const d = await r.json();
    if (!r.ok) { showToast(d.error || 'Failed to attach detections', 'crit'); return; }
    _activeInvestigationId = cid;
    showToast(`Attached ${checked.length} correlated story(s) to ${cid}.`);
    go('cases', document.querySelector('[data-view=cases]'));
  } else {
    const firstInc = _corrIncidents.find(x => x.incident_id === checked[0]);
    const title = checked.length === 1 && firstInc ? `[${firstInc.rule_name}] ${firstInc.entity_ip}` : `Correlated Investigation (${checked.length} Detections)`;
    const r = await fetch('/rastro-api/cases', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({
      title,
      severity: checked.some(id => (_corrIncidents.find(x=>x.incident_id===id)||{}).severity === 'critical') ? 'critical' : 'high',
      entity_ip: firstInc?.entity_ip || '',
      summary: `Collected ${checked.length} detection(s) from Correlation & Retrospection Rules.`,
      incident_ids: checked,
      tenant_id: tid,
    })});
    const d = await r.json();
    if (!r.ok) { showToast(d.error || 'Failed to create investigation', 'crit'); return; }
    _activeInvestigationId = d.case.case_id;
    showToast(`Created Investigation ${d.case.case_id} with ${checked.length} collected detection(s).`);
    go('cases', document.querySelector('[data-view=cases]'));
  }
}

async function escalateIncident(iid) {
  const tid = document.getElementById('active-tenant')?.value || 'rastro-hq';
  const r = await fetch('/rastro-api/cases/from-incident', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({incident_id: iid, tenant_id: tid}) });
  const d = await r.json();
  if (!r.ok) { showToast(d.error || 'Failed', 'crit'); return; }
  _activeInvestigationId = d.case.case_id;
  showToast(`Investigation ${d.case.case_id} created.`);
  go('cases', document.querySelector('[data-view=cases]'));
}

let _parsedSigmaRule = null;
function loadSampleSigma() {
  document.getElementById('sigma-yaml').value = `title: Telegram or Suspicious Network C2 Tunnel\nid: sigma-rastro-sample-001\nlevel: high\ndescription: Detects NDR detections mentioning Telegram or anomalous C2 activity\nlogsource:\n  category: network\n  product: extrahop\ndetection:\n  keywords:\n    - Telegram\ntags:\n  - attack.command_and_control\n  - attack.t1071`;
}
async function parseSigma() {
  const y = document.getElementById('sigma-yaml').value;
  const d = await fetch('/rastro-api/sigma/parse', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({yaml:y})}).then(r=>r.json());
  if (!d.ok) { document.getElementById('sigma-out').textContent = 'Parse error: ' + d.error; return null; }
  _parsedSigmaRule = d.rule;
  document.getElementById('sigma-out').textContent = JSON.stringify(d.rule, null, 2);
  return d.rule;
}
async function backtestSigma() {
  const rule = await parseSigma();
  if (!rule) return;
  document.getElementById('sigma-out').textContent = 'Backtesting Sigma rule against 30d ClickHouse history...';
  const d = await fetch('/rastro-api/correlations/backtest', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({rule, range:'30d'})}).then(r=>r.json());
  document.getElementById('sigma-out').innerHTML = renderRichHtml(`### Sigma 30d Historical Backtest\n- **Rule:** ${rule.name}\n- **Events Scanned:** ${d.scanned_events}\n- **Incidents Matched:** **${d.incidents_found}**\n- **Noise Rating:** **${d.noise_rating}**\n- **Filter Query:** \`${rule.match_query || '*'}\` | MITRE: \`${(rule.match_techniques||[]).join(',') || '-'}\``);
}
async function saveSigmaRule() {
  const rule = _parsedSigmaRule || await parseSigma();
  if (!rule) return;
  const r = await fetch('/rastro-api/correlations/rules', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(rule)});
  if (r.ok) { alert('Sigma rule activated in Rastro Correlation Engine.'); loadCorrelations(); }
}
async function saveCorrelationRule() {
  const name = document.getElementById('cr-name').value.trim();
  if (!name) { alert('Rule name is required.'); return; }
  const payload = {
    name, rule_type: document.getElementById('cr-type').value, severity: document.getElementById('cr-sev').value,
    window_minutes: Number(document.getElementById('cr-win').value || 60), min_events: Number(document.getElementById('cr-min-ev').value || 2),
    min_distinct_tactics: Number(document.getElementById('cr-min-tac').value || 1), min_distinct_sources: Number(document.getElementById('cr-min-src').value || 1),
    match_sources: document.getElementById('cr-sources').value, match_tactics: document.getElementById('cr-tactics').value,
    match_query: document.getElementById('cr-query').value.trim(), description: document.getElementById('cr-desc').value.trim(), enabled: true,
  };
  const r = await fetch('/rastro-api/correlations/rules', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload) });
  if (r.ok) { document.getElementById('cr-name').value = ''; await loadCorrelations(); }
}
async function toggleCorrelationRule(rid, enabled) {
  await fetch('/rastro-api/correlations/rules', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({id: rid, enabled}) });
  loadCorrelations();
}
async function deleteCorrelationRule(rid) {
  if (!confirm('Delete correlation rule ' + rid + '?')) return;
  await fetch(`/rastro-api/correlations/rules/${encodeURIComponent(rid)}`, {method:'DELETE'});
  loadCorrelations();
}

/* ---------- EDR FLEET, PER-SENSOR KERNEL DEEP-DIVE & IOAs ---------- */
async function loadEdr() {
  await Promise.all([loadEdrFleet(), buildInstallerCmd(), loadRustAgentInstaller(), loadProcFeed(), loadIoaRules(), runIoaScan()]);
  await openSensorDeepDive(_activeSensorId);
}

function renderEdrFleetData(d, checkedAtWib) {
  const s = d.summary || {};
  const b = d.baselines || {};
  if (document.getElementById('nav-edr-cnt')) document.getElementById('nav-edr-cnt').textContent = `${s.active||0}/${s.total||0}`;
  const upAll = (s.total||0) > 0 && (s.up_to_date||0) === (s.total||0);
  document.getElementById('edr-kpis').innerHTML = `
    <div class="kpi"><div class="lbl">Enrolled Sensors</div><div class="val">${s.total||0}</div><div class="sub">${s.windows||0} Win · ${s.linux||0} Linux/Core</div></div>
    <div class="kpi ok"><div class="lbl">Active Online</div><div class="val txt-ok">${s.active||0}</div><div class="sub">${s.disconnected||0} Disconnected</div></div>
    <div class="kpi ${upAll?'ok':'warn'}"><div class="lbl">Agent Up-to-Date</div><div class="val" style="color:${upAll?'#6EE7B7':'#FCD34D'}">${s.up_to_date||0}/${s.total||0}</div><div class="sub mono">${esc(b.latest_agent_version||'Rastro EDR v4.14.10')}</div></div>
    <div class="kpi sky"><div class="lbl">Policy Synced</div><div class="val txt-accent">${s.policy_synced||0}/${s.total||0}</div><div class="sub mono">MD5 ${esc((b.latest_merged_sum||'-').slice(0,8))}</div></div>
    <div class="kpi ${(s.rtr_ready||0)>0?'ok':'warn'}"><div class="lbl">RTR Live Ready</div><div class="val" style="color:${(s.rtr_ready||0)>0?'#6EE7B7':'#FCD34D'}">${s.rtr_ready||0}/${s.total||0}</div><div class="sub mono">RTR Core v${esc(b.latest_rtr_version||'2.0.0')}</div></div>`;

  const baseEl = document.getElementById('edr-version-baseline');
  if (baseEl) {
    const md5Short = b.latest_merged_sum ? `${b.latest_merged_sum.slice(0,12)}...` : 'unavailable';
    const chkTxt = checkedAtWib ? ` · Checked Live: <b class="txt-ok">${esc(checkedAtWib)}</b>` : '';
    baseEl.innerHTML = `Baseline → Agent: <b class="txt-accent">${esc(b.latest_agent_version||'-')}</b> · RTR Core: <b class="txt-ok">v${esc(b.latest_rtr_version||'2.0.0')}</b> · Policy Bundle MD5: <b>${esc(md5Short)}</b>${chkTxt}`;
  }

  document.getElementById('edr-agents-body').innerHTML = (d.sensors||[]).map(x => {
    const hashShort = x.is_core ? 'core-src' : ((x.merged_sum||'-').slice(0,8));
    return `<tr class="clickable ${x.id===_activeSensorId?'selected-row':''}" onclick="openSensorDeepDive('${esc(x.id)}')">
      <td class="mono"><span class="dot ${x.status==='active'?'on':'off'}" style="margin-right:6px"></span><b>#${esc(x.id)}</b> · ${esc(x.name)}<br/><span class="muted txt-sm">grp: ${esc((x.groups||[]).join(','))}</span></td>
      <td class="mono">${esc(x.ip)}<br/><span class="muted txt-sm">${esc(x.os)}</span><br/><span style="color:var(--rastro-sky);font-size:10.5px">Build/Kernel: ${esc(x.os_build||'-')} (${esc(x.os_arch||'-')})</span></td>
      <td class="mono">
        <div style="display:flex;gap:4px;flex-wrap:wrap;align-items:center">
          <b>${esc(x.version)}</b>
          <span class="pill ${x.version_status==='up_to_date'?'ok':'crit'}">${x.version_status==='up_to_date'?'Up-to-Date':'Outdated'}</span>
        </div>
        <div style="margin-top:4px;display:flex;gap:4px;flex-wrap:wrap">
          <span class="pill ${x.rtr_ready ? (x.rtr_version_status==='up_to_date'?'ok':'warn') : 'warn'}">${x.rtr_ready ? `RTR v${esc(x.rtr_version||'2.0.0')}` : 'RTR Not Installed'}</span>
          ${x.rust_agent_online ? `<span class="pill ok">Rust Native v${esc(x.rust_agent_version||'1.0.0')}</span>` : ''}
        </div>
      </td>
      <td>
        <span class="pill ${x.status==='active'?'ok':'crit'}">${esc(x.status)}</span>
        <div style="margin-top:4px; display:flex; gap:4px; flex-wrap:wrap">
          <span class="pill ${x.policy_sync_status==='synced'?'sky':'warn'}">${x.policy_sync_status==='synced' ? `Policy Latest (${esc(hashShort)})` : `Policy Stale (${esc(hashShort)})`}</span>
        </div>
      </td>
      <td class="mono">${esc(x.last_keepalive_wib || '-')}</td>
      <td onclick="event.stopPropagation()">
        <div style="display:flex;gap:5px;flex-wrap:wrap">
          <button class="btn sm primary" onclick="openSensorDeepDive('${esc(x.id)}')">Inspect Commands &amp; Kernel</button>
          <button class="btn sm good" onclick="openRtrForSensor('${esc(x.id)}')">RTR Console</button>
          ${x.is_core?'':`<button class="btn sm danger" onclick="isolateSensor('${esc(x.id)}')">Isolate (HITL)</button>`}
        </div>
      </td>
    </tr>`;
  }).join('') || '<tr><td colspan="6" class="muted">No sensors enrolled</td></tr>';
}

async function loadEdrFleet() {
  const d = await fetch('/rastro-api/edr/agents').then(r=>r.json());
  renderEdrFleetData(d);
}

async function checkAllSensorVersions() {
  const btn = document.getElementById('btn-check-versions');
  const baseEl = document.getElementById('edr-version-baseline');
  if (btn) { btn.disabled = true; btn.textContent = 'Checking Versions & RTR...'; }
  if (baseEl) baseEl.textContent = 'Memeriksa versi agent, OS build, hash policy 1514, dan melakukan live RTR probe pada semua sensor aktif...';
  try {
    const d = await fetch('/rastro-api/edr/check-versions', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({probe_rtr: true})
    }).then(r=>r.json());
    renderEdrFleetData(d, d.checked_at_wib || '');
  } catch (e) {
    if (baseEl) baseEl.innerHTML = `<span class="txt-crit">Version check failed: ${esc(e.message || e)}</span>`;
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Check All Sensor Versions'; }
  }
}

async function openSensorDeepDive(aid) {
  _activeSensorId = aid || '000';
  document.querySelectorAll('#edr-agents-body tr').forEach(tr => tr.classList.remove('selected-row'));
  await refreshSensorDeepDive();
  document.getElementById('sensor-deepdive')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

async function refreshSensorDeepDive() {
  const aid = _activeSensorId || '000';
  const q = document.getElementById('sd-q')?.value || '';
  const rng = document.getElementById('sd-range')?.value || '24h';
  const d = await fetch(`/rastro-api/edr/agents/${encodeURIComponent(aid)}/telemetry?q=${encodeURIComponent(q)}&range=${encodeURIComponent(rng)}&limit=120`).then(r=>r.json());
  _lastSensorData = d;
  const sn = d.sensor || {};
  const sm = d.summary || {};

  document.getElementById('sd-title').innerHTML = `Sensor Inspector: <span class="txt-accent">${esc(sn.name || aid)}</span> <span class="pill ${sn.status==='active'?'ok':'crit'}">${esc(sn.status || 'active')}</span>`;
  document.getElementById('sd-subtitle').textContent = `ID: #${sn.id || '-'} · IP: ${sn.ip || '-'} · OS: ${sn.os || '-'} · Agent: ${sn.version || '-'} · Build: ${sn.os_build || '-'} · Policy: ${sn.policy_sync_status || '-'} · Last Keepalive: ${sn.last_keepalive_wib || '-'}`;
  const isoBtn = document.getElementById('sd-iso-btn');
  if (isoBtn) isoBtn.style.display = (sn.is_core || sn.platform === 'network') ? 'none' : 'inline-flex';

  const topSc = (sm.top_syscalls || []).slice(0, 4).map(x => `${x.name}(${x.count})`).join(', ') || '-';
  document.getElementById('sd-kpis').innerHTML = `
    <div class="kpi"><div class="lbl">Events Captured</div><div class="val">${sm.total_events || 0}</div></div>
    <div class="kpi sky"><div class="lbl">Executed Commands</div><div class="val txt-accent">${sm.commands_count || 0}</div></div>
    <div class="kpi ok"><div class="lbl">Kernel Syscalls</div><div class="val txt-ok">${sm.kernel_syscalls_count || 0}</div><div class="sub mono">${esc(topSc)}</div></div>
    <div class="kpi crit"><div class="lbl">IOA Matches</div><div class="val txt-crit">${sm.ioa_hits || 0}</div></div>
    <div class="kpi warn"><div class="lbl">Unique Binaries</div><div class="val txt-warn">${sm.unique_binaries || 0}</div></div>`;

  renderFalconSvgTree('sensor-tree-canvas', d.tree, 1.0);

  document.getElementById('sensor-ev-body').innerHTML = (d.events || []).map(ev => {
    const k = registerDrawerItem(ev);
    return `<tr class="clickable" onclick="openFalconDrawerByKey('${k}')">
      <td class="mono">${esc(ev.ts_wib)}</td>
      <td><span class="pill sky">${esc(ev.kernel_syscall)}</span><br/><span class="lvl ${lvlClass(ev.rule_level)}" style="margin-top:3px">R${esc(ev.rule_id)}</span></td>
      <td class="mono">${esc(ev.proc_pid)}<br/><span class="muted">PPID ${esc(ev.kernel_ppid)}</span></td>
      <td class="mono">${esc(ev.kernel_uid)}<br/><span class="muted">${esc(ev.proc_user)}</span></td>
      <td class="mono"><b>${esc(ev.proc_name)}</b><br/><span style="color:var(--muted); font-size:10.5px">${esc(ev.kernel_cwd !== '-' ? ev.kernel_cwd : ev.kernel_exe)}</span></td>
      <td class="mono" style="max-width:420px; word-break:break-all; color:#E0F2FE">${esc(ev.proc_cmd)}</td>
      <td class="mono">${ev.ioa_id ? `<span class="lvl crit">${esc(ev.ioa_id)}</span><br/>` : ''}${esc((ev.mitre_ids||[]).join(','))}</td>
    </tr>`;
  }).join('') || '<tr><td colspan="7" class="muted">No commands or kernel syscall events found for this sensor in selected window.</td></tr>';
}

async function isolateCurrentSensor() {
  if (_activeSensorId) await isolateSensor(_activeSensorId);
}

/* ---------- REAL TIME RESPONSE (RTR) CONSOLE ---------- */
let _rtrSession = null;
let _rtrCmdHist = [];
let _rtrHistIdx = -1;
let _rtrSensorsCache = [];
const _rtrVerbs = ['help','clear','sysinfo','uname','ps','netstat','ifconfig','ipconfig','packages','software','hotfixes','fim','history','commands','ioa','whoami','pwd','ls','cat','hash','env','cd','kill','blockip','unblockip','route-null','self-update','restart-sensor','isolate','run','shell','runscript'];

async function openRtrForSensor(aid) {
  _activeSensorId = aid || '000';
  go('edr', document.querySelector('[data-view=edr]'));
  switchTab('edr', 'edr-rtr-tab', null);
  await initRtrTab(aid);
  await connectRtrSession(aid);
  setTimeout(() => document.getElementById('rtr-input')?.focus(), 80);
}

async function initRtrTab(forceSensor='') {
  const fleet = await fetch('/rastro-api/edr/agents').then(r=>r.json());
  _rtrSensorsCache = fleet.sensors || [];
  const sel = document.getElementById('rtr-sensor-sel');
  if (sel) {
    const prev = forceSensor || sel.value || _activeSensorId || '000';
    sel.innerHTML = _rtrSensorsCache.map(s => `<option value="${esc(s.id)}">#${esc(s.id)} · ${esc(s.name)} (${esc(s.ip)} · ${s.status})</option>`).join('');
    const match = _rtrSensorsCache.find(s => s.id === prev || s.name.toLowerCase() === String(prev).toLowerCase() || s.ip === prev);
    if (match) sel.value = match.id;
  }
  await Promise.all([loadRtrScripts(), loadRtrHistory(), loadRtrDeploySnippet()]);
  if (!_rtrSession && sel && sel.value) {
    await connectRtrSession(sel.value);
  }
}

function updateRtrStatusBar(sess) {
  const sEl = document.getElementById('rtr-st-sess');
  const rEl = document.getElementById('rtr-st-ready');
  const hEl = document.getElementById('rtr-st-host');
  const cEl = document.getElementById('rtr-st-cwd');
  const tEl = document.getElementById('rtr-st-trans');
  const pEl = document.getElementById('rtr-prompt-lbl');
  const depBtn = document.getElementById('rtr-dep-toggle-btn');
  if (!sess || sess.session_status === 'CLOSED') {
    sEl.textContent = 'Session: Disconnected'; sEl.className = 'pill warn';
    if (rEl) { rEl.textContent = 'RTR Capability: -'; rEl.className = 'pill'; }
    hEl.textContent = 'Target: -';
    cEl.textContent = 'CWD: -';
    tEl.textContent = 'Transport: -';
    pEl.textContent = 'rastro-rtr [disconnected] #';
    return;
  }
  const meta = _rtrSensorsCache.find(x => x.id === sess.sensor_id);
  const isReady = sess.is_core || (meta && meta.rtr_ready);
  if (rEl) {
    rEl.textContent = isReady ? `RTR Ready v${meta?.rtr_version || '2.0.0'} (${meta?.rtr_core_source || 'auto-sync'})` : 'Telemetry + AR (Needs 1-Time Legacy Bootstrap)';
    rEl.className = 'pill ' + (isReady ? 'ok' : 'warn');
  }
  if (depBtn) depBtn.style.display = sess.is_core ? 'none' : 'inline-flex';
  sEl.textContent = `Session: ${sess.session_id} (${sess.session_status})`; sEl.className = 'pill ok';
  hEl.textContent = `#${sess.sensor_id} ${sess.sensor_name} (${sess.sensor_ip} · ${sess.platform})`;
  cEl.textContent = `CWD: ${sess.cwd || '/'}`;
  tEl.textContent = sess.is_core ? 'Transport: Local Core + 1514 Shared' : 'Transport: Active Response + 1514 Auto-Sync';
  pEl.textContent = `rastro-rtr [${sess.operator}@${sess.sensor_name}:${sess.cwd || '/'}] #`;
}

async function probeCurrentRtr() {
  const sid = _rtrSession?.sensor_id || document.getElementById('rtr-sensor-sel')?.value || '000';
  appendRtrBanner(`Probing Live RTR Shell capability on sensor #${sid}...`);
  const d = await fetch(`/rastro-api/rtr/probe/${encodeURIComponent(sid)}`, { method:'POST' }).then(r=>r.json());
  if (d.rtr_ready) {
    appendRtrBanner(`Sensor #${sid} (${d.sensor_name}) is RTR READY v${d.rtr_version} (${d.core_source}): ${d.pong || 'OK'}`);
  } else {
    appendRtrBanner(`Sensor #${sid} (${d.sensor_name || sid}) is currently Telemetry+AR only. Click "Legacy 1-Time Bootstrap" above to enable Live Shell + hourly Self-Updater.`);
  }
  const fleet = await fetch('/rastro-api/edr/agents').then(r=>r.json());
  _rtrSensorsCache = fleet.sensors || [];
  updateRtrStatusBar(_rtrSession);
  loadEdrFleet();
}

async function pushRtrCoreSync() {
  const d = await fetch('/rastro-api/rtr/sync-core', { method:'POST' }).then(r=>r.json());
  appendRtrBanner(`Synced RTR Core v${d.rtr_version} into 1514/TCP shared/default (${(d.synced_files||[]).join(', ')}). Connected endpoints receive updates automatically.`);
}

async function connectRtrSession(sensorOverride='') {
  const sid = sensorOverride || document.getElementById('rtr-sensor-sel')?.value || '000';
  const r = await fetch('/rastro-api/rtr/sessions', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({sensor_id: sid}) });
  const d = await r.json();
  if (!r.ok) { alert(d.error || 'Failed to start RTR session'); return; }
  _rtrSession = d.session;
  updateRtrStatusBar(_rtrSession);
  appendRtrBanner(`Connected to #${_rtrSession.sensor_id} ${_rtrSession.sensor_name} (${_rtrSession.os}, ${_rtrSession.sensor_ip}) · Session ${_rtrSession.session_id} · ${_rtrSession.started_at_wib}`);
  const depOs = document.getElementById('rtr-dep-os');
  if (depOs) { depOs.value = _rtrSession.platform === 'windows' ? 'windows' : 'linux'; loadRtrDeploySnippet(); }
}

async function disconnectRtrSession() {
  if (!_rtrSession) return;
  await fetch(`/rastro-api/rtr/sessions/${encodeURIComponent(_rtrSession.session_id)}/close`, { method:'POST' });
  appendRtrBanner(`Closed RTR session ${_rtrSession.session_id}.`);
  _rtrSession = null;
  updateRtrStatusBar(null);
}

function appendRtrBanner(text) {
  const scr = document.getElementById('rtr-screen');
  if (!scr) return;
  scr.innerHTML += `<div class="rtr-entry txt-accent">[RTR] ${esc(text)}</div>`;
  scr.scrollTop = scr.scrollHeight;
}

function clearRtrScreen() {
  const scr = document.getElementById('rtr-screen');
  if (scr) scr.innerHTML = '';
}

function exportRtrLog() {
  const scr = document.getElementById('rtr-screen');
  const blob = new Blob([scr ? scr.innerText : ''], { type: 'text/plain;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `rastro-rtr-${_rtrSession?.sensor_name || 'session'}.txt`;
  a.click();
}

async function sendRtrCommand(cmdOverride=null) {
  const inp = document.getElementById('rtr-input');
  const cmd = (cmdOverride !== null ? cmdOverride : (inp?.value || '')).trim();
  if (!cmd) return;
  if (cmdOverride === null && inp) inp.value = '';
  if (cmd.toLowerCase() === 'clear') { clearRtrScreen(); return; }
  _rtrCmdHist.unshift(cmd);
  _rtrHistIdx = -1;

  if (!_rtrSession) {
    const sid = document.getElementById('rtr-sensor-sel')?.value || '000';
    await connectRtrSession(sid);
  }
  const scr = document.getElementById('rtr-screen');
  const waitId = 'rtr-w-' + Date.now();
  scr.innerHTML += `<div id="${waitId}" class="rtr-entry"><div class="rtr-entry-hdr"><span class="rtr-cmd-line">&gt; ${esc(cmd)}</span><span class="pill">running...</span></div></div>`;
  scr.scrollTop = scr.scrollHeight;

  const r = await fetch('/rastro-api/rtr/exec', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({ session_id: _rtrSession?.session_id || '', sensor_id: _rtrSession?.sensor_id || '000', command: cmd })
  });
  const d = await r.json();
  const el = document.getElementById(waitId);
  if (!r.ok || !d.ok) {
    el.innerHTML = `<div class="rtr-entry-hdr"><span class="rtr-cmd-line">&gt; ${esc(cmd)}</span><span class="pill crit">ERROR</span></div><pre class="rtr-err">${esc(d.error || 'Execution error')}</pre>`;
    scr.scrollTop = scr.scrollHeight;
    return;
  }
  _rtrSession = d.session;
  updateRtrStatusBar(_rtrSession);
  const res = d.result;
  const badgeCls = res.policy_decision !== 'ALLOW' ? 'crit' : (res.exit_code === 0 ? 'ok' : 'warn');
  el.innerHTML = `
    <div class="rtr-entry-hdr">
      <span class="rtr-cmd-line">&gt; ${esc(res.command)}</span>
      <span style="display:flex;gap:6px;align-items:center">
        <span class="mono muted txt-sm">${esc(res.ts_wib)}</span>
        <span class="pill ${badgeCls}">${esc(res.transport)} · exit ${res.exit_code} · ${res.duration_ms}ms${res.policy_decision!=='ALLOW'?' · '+esc(res.policy_decision):''}</span>
      </span>
    </div>
    ${res.stdout ? `<pre class="rtr-out">${esc(res.stdout)}</pre>` : ''}
    ${res.stderr ? `<pre class="rtr-err">${esc(res.stderr)}</pre>` : ''}
  `;
  scr.scrollTop = scr.scrollHeight;
  loadRtrHistory();
}

function rtrKeyDown(e) {
  const inp = e.target;
  if (e.key === 'Enter') { e.preventDefault(); sendRtrCommand(); return; }
  if (e.key === 'ArrowUp') {
    e.preventDefault();
    if (_rtrHistIdx + 1 < _rtrCmdHist.length) { _rtrHistIdx++; inp.value = _rtrCmdHist[_rtrHistIdx]; }
  } else if (e.key === 'ArrowDown') {
    e.preventDefault();
    if (_rtrHistIdx > 0) { _rtrHistIdx--; inp.value = _rtrCmdHist[_rtrHistIdx]; }
    else { _rtrHistIdx = -1; inp.value = ''; }
  } else if (e.key === 'Tab') {
    e.preventDefault();
    const cur = inp.value.trim().toLowerCase();
    if (cur) {
      const hit = _rtrVerbs.find(v => v.startsWith(cur));
      if (hit) inp.value = hit + ' ';
    }
  } else if (e.ctrlKey && e.key.toLowerCase() === 'l') {
    e.preventDefault(); clearRtrScreen();
  }
}

function toggleRtrDeploy() {
  const box = document.getElementById('rtr-deploy-box');
  box.style.display = box.style.display === 'none' ? 'block' : 'none';
  if (box.style.display === 'block') loadRtrDeploySnippet();
}
async function loadRtrDeploySnippet() {
  const os = document.getElementById('rtr-dep-os')?.value || 'windows';
  const srv = document.getElementById('inst-srv')?.value?.trim() || '10.100.31.111';
  const d = await fetch('/rastro-api/rtr/deploy-snippet', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({os, server_ip: srv}) }).then(r=>r.json());
  if (document.getElementById('rtr-dep-cmd')) document.getElementById('rtr-dep-cmd').value = d.command || '';
  if (document.getElementById('rtr-dep-note')) document.getElementById('rtr-dep-note').textContent = d.notes || '';
}

async function loadRtrScripts() {
  const d = await fetch('/rastro-api/rtr/scripts').then(r=>r.json());
  const scripts = d.scripts || [];
  const sel = document.getElementById('rtr-script-sel');
  if (sel) sel.innerHTML = scripts.map(s => `<option value="${esc(s.name)}">${esc(s.name)} (${esc(s.os)})</option>`).join('');
  const tb = document.getElementById('rtr-scripts-body');
  if (tb) tb.innerHTML = scripts.map(s => `
    <tr>
      <td class="mono"><b>${esc(s.name)}</b><br/><span class="pill">${esc(s.os)}</span></td>
      <td style="font-size:11.5px; color:var(--text-sec)">${esc(s.description)}</td>
      <td>
        <div style="display:flex; gap:5px">
          <button class="btn sm good" onclick="sendRtrCommand('runscript ${esc(s.name)}')">Run</button>
          ${s.builtin ? '' : `<button class="btn sm danger" onclick="deleteRtrScript('${esc(s.name)}')">Del</button>`}
        </div>
      </td>
    </tr>`).join('');
}
function runSelectedRtrScript() {
  const sname = document.getElementById('rtr-script-sel')?.value;
  if (sname) sendRtrCommand(`runscript ${sname}`);
}
async function saveRtrScript() {
  const name = document.getElementById('rtr-sc-name').value.trim();
  const content = document.getElementById('rtr-sc-body').value.trim();
  if (!name || !content) { alert('Script name & content required.'); return; }
  const r = await fetch('/rastro-api/rtr/scripts', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({ name, os: document.getElementById('rtr-sc-os').value, description: document.getElementById('rtr-sc-desc').value.trim(), content })
  });
  if (r.ok) {
    document.getElementById('rtr-sc-name').value = ''; document.getElementById('rtr-sc-desc').value = ''; document.getElementById('rtr-sc-body').value = '';
    await loadRtrScripts();
  } else { const d = await r.json(); alert(d.error || 'Failed'); }
}
async function deleteRtrScript(name) {
  await fetch(`/rastro-api/rtr/scripts/${encodeURIComponent(name)}`, { method:'DELETE' });
  loadRtrScripts();
}

async function loadRtrHistory() {
  const d = await fetch('/rastro-api/rtr/history?limit=40').then(r=>r.json());
  const tb = document.getElementById('rtr-hist-body');
  if (!tb) return;
  tb.innerHTML = (d.commands || []).map(c => `
    <tr class="clickable" onclick="sendRtrCommand(${JSON.stringify(c.command)})" title="Click to re-run command">
      <td class="mono">${esc(c.ts_wib)}</td>
      <td class="mono"><b>${esc(c.operator)}</b><br/><span class="muted">#${esc(c.sensor_id)} ${esc(c.sensor_name)}</span></td>
      <td class="mono txt-accent">${esc(c.command)}<br/><span style="color:var(--muted); font-size:10.5px">${esc((c.stdout||c.stderr||'').slice(0,75))}</span></td>
      <td><span class="pill ${c.policy_decision==='ALLOW'&&c.exit_code===0?'ok':'crit'}">${esc(c.tier)} · ${c.exit_code}</span></td>
    </tr>`).join('') || '<tr><td colspan="4" class="muted">No RTR commands logged yet.</td></tr>';
}

async function buildInstallerCmd() {
  const payload = {
    os: document.getElementById('inst-os').value,
    server_ip: document.getElementById('inst-srv').value.trim() || '10.100.31.111',
    sensor_name: document.getElementById('inst-name').value.trim(),
    group: document.getElementById('inst-grp').value.trim() || 'default',
    include_cmd_capture: document.getElementById('inst-cap').checked,
  };
  const d = await fetch('/rastro-api/edr/installer-command', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)}).then(r=>r.json());
  document.getElementById('inst-cmd').value = d.command || '';
  document.getElementById('inst-dl').href = d.script_url || '#';
  document.getElementById('inst-notes').innerHTML = (d.features||[]).map(f => `• ${esc(f)}`).join('<br/>') + '<br/>Required Ports: ' + esc((d.ports_required||[]).join(' | '));
}
async function loadRustAgentInstaller() {
  const box = document.getElementById('rust-inst-cmd');
  if (!box) return;
  const payload = {
    os: document.getElementById('rust-inst-os')?.value || 'windows',
    server_ip: document.getElementById('inst-srv')?.value.trim() || '10.100.31.111',
    sensor_id: document.getElementById('rust-inst-sid')?.value.trim() || '',
  };
  const d = await fetch('/rastro-api/agent/installer-command', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)}).then(r=>r.json());
  box.value = d.command || d.error || '';
}
function copyInstallerCmd() {
  const el = document.getElementById('inst-cmd');
  el.select();
  navigator.clipboard?.writeText(el.value).catch(()=>{});
  alert('Installer command copied to clipboard!');
}
async function isolateSensor(aid) {
  const r = await fetch(`/rastro-api/edr/agents/${encodeURIComponent(aid)}/isolate`, {method:'POST'});
  const d = await r.json();
  if (!r.ok) { alert(d.error || 'Blocked'); return; }
  alert(`HITL Isolate Approval queued (${d.approval.id}). Review in HITL Approvals.`);
  loadHealth();
}
async function loadProcFeed() {
  const q = document.getElementById('proc-q').value;
  const host = document.getElementById('proc-host').value;
  const rng = document.getElementById('proc-range').value;
  const d = await fetch(`/rastro-api/edr/processes?q=${encodeURIComponent(q)}&host=${encodeURIComponent(host)}&range=${encodeURIComponent(rng)}&limit=80`).then(r=>r.json());
  document.getElementById('edr-proc-body').innerHTML = (d.processes||[]).map(p => {
    const k = registerDrawerItem(p);
    return `<tr class="clickable" onclick="openFalconDrawerByKey('${k}')">
      <td class="mono">${esc(p.ts_wib)}</td>
      <td class="mono"><b>${esc(p.host)}</b><br/><span class="muted">${esc(p.source_ip)}</span></td>
      <td class="mono"><span class="pill sky">${esc(p.kernel_syscall || '-')}</span><br/><span class="muted">${esc(p.proc_user)}</span></td>
      <td class="mono"><b>${esc(p.proc_name)}</b><br/><span class="muted">PID ${esc(p.proc_pid)} · PPID ${esc(p.kernel_ppid)}</span></td>
      <td class="mono" style="max-width:420px; word-break:break-all; color:#E0F2FE">${esc(p.proc_cmd)}</td>
      <td class="mono">${p.ioa_id?`<span class="lvl crit">${esc(p.ioa_id)}</span><br/>`:''}${esc((p.mitre_ids||[]).join(','))}</td>
    </tr>`;
  }).join('') || '<tr><td colspan="6" class="muted">No process command-line events in window.</td></tr>';
}
async function loadIoaRules() {
  const d = await fetch('/rastro-api/ioa/rules').then(r=>r.json());
  document.getElementById('ioa-rules-body').innerHTML = (d.rules||[]).map(r => `
    <tr>
      <td class="mono"><b>${esc(r.id)}</b><br/><span class="muted">${esc(r.tactic)}</span></td>
      <td><b>${esc(r.name)}</b><br/><span class="mono" style="color:var(--rastro-sky);font-size:11px">${esc(r.mitre_id)} · ${esc(r.pattern.slice(0,48))}</span></td>
      <td><span class="lvl ${r.severity==='critical'?'crit':(r.severity==='high'?'high':'med')}">${esc(r.severity)}</span></td>
      <td><button class="btn sm danger" onclick="delIoaRule('${esc(r.id)}')">Del</button></td>
    </tr>`).join('');
}
async function runIoaScan() {
  const rng = document.getElementById('ioa-range')?.value || '30d';
  const d = await fetch('/rastro-api/ioa/scan', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({range: rng})}).then(r=>r.json());
  document.getElementById('ioa-scan-summary').textContent = `Scanned ${d.scanned_events} events across ${d.ioas_evaluated} IOA rules -> ${d.total_detections} behavioral IOA matches (${rng})`;
  document.getElementById('ioa-hits-body').innerHTML = (d.detections||[]).map(x => {
    const k = registerDrawerItem(x);
    return `<tr class="clickable" onclick="openFalconDrawerByKey('${k}')">
      <td class="mono">${esc(x.ts_wib)}</td>
      <td><span class="lvl ${x.severity==='critical'?'crit':'high'}">${esc(x.ioa_id)}</span> <b>${esc(x.ioa_name)}</b><br/><span class="mono muted">${esc(x.tactic)} · ${esc(x.mitre_id)}</span></td>
      <td class="mono">${esc(x.host)}<br/><span class="muted">${esc(x.source_ip)}</span></td>
      <td class="mono" style="word-break:break-all">${esc(x.proc_cmd)}</td>
    </tr>`;
  }).join('') || '<tr><td colspan="4" class="muted">No behavioral IOAs matched in window.</td></tr>';
}
async function saveIoaRule() {
  const name = document.getElementById('ioa-new-name').value.trim();
  const pattern = document.getElementById('ioa-new-pat').value.trim();
  if (!name || !pattern) { alert('Name & regex pattern required.'); return; }
  const r = await fetch('/rastro-api/ioa/rules', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({
    name, pattern, mitre_id: document.getElementById('ioa-new-mitre').value.trim(),
    severity: document.getElementById('ioa-new-sev').value, tactic: document.getElementById('ioa-new-tactic').value.trim(),
  })});
  if (r.ok) { document.getElementById('ioa-new-name').value=''; document.getElementById('ioa-new-pat').value=''; await loadIoaRules(); await runIoaScan(); }
  else { const d=await r.json(); alert(d.error||'Failed'); }
}
async function delIoaRule(rid) { await fetch(`/rastro-api/ioa/rules/${encodeURIComponent(rid)}`, {method:'DELETE'}); loadIoaRules(); }

/* ---------- MODULAR AUTH BUILDER (Static / OAuth2 / Session Rotating) ---------- */
const _authBoxState = {};
function renderAuthBox(containerId, authCfg, title) {
  const box = document.getElementById(containerId);
  if (!box) return;
  const a = Object.assign({ type: 'none', placement: 'bearer', header_name: 'X-API-Key', header_prefix: '', query_param_name: 'api_key', grant_type: 'client_credentials', token_placement: 'bearer', refresh_buffer_sec: 60, login_method: 'POST', login_auth_mode: 'json_body', token_source: 'json_path', token_key: 'access_token', inject_as: 'bearer', inject_name: 'X-Session-Token', ttl_seconds: 300, verify_tls: true }, authCfg || {});
  _authBoxState[containerId] = a;
  const p = containerId;
  box.innerHTML = `
    <div class="auth-box-hdr">
      <span class="txt-xs fw-700 muted">${esc(title || 'AUTHENTICATION FLOW')}</span>
      <select id="${p}-type" class="w-auto" onchange="onAuthTypeChange('${p}')">
        <option value="none" ${a.type==='none'?'selected':''}>None / Anonymous</option>
        <option value="static_token" ${a.type==='static_token'?'selected':''}>Static Token / API Key / Basic</option>
        <option value="oauth2" ${a.type==='oauth2'?'selected':''}>OAuth 2.0 (Token &amp; Refresh)</option>
        <option value="session_rotating" ${a.type==='session_rotating'?'selected':''}>Session / Rotating Token (TTL + 401 Retry)</option>
      </select>
    </div>
    <div id="${p}-sec-static" class="${a.type==='static_token'?'':'hidden'}">
      <div class="grid-2 gap-8">
        <div class="field mb-6"><label>Credential Placement</label>
          <select id="${p}-st-place" onchange="onAuthStaticPlaceChange('${p}')">
            <option value="bearer" ${a.placement==='bearer'?'selected':''}>Authorization: Bearer &lt;token&gt;</option>
            <option value="header" ${a.placement==='header'?'selected':''}>Custom HTTP Header</option>
            <option value="query" ${a.placement==='query'?'selected':''}>URL Query Parameter</option>
            <option value="basic" ${a.placement==='basic'?'selected':''}>HTTP Basic Auth</option>
          </select>
        </div>
        <div id="${p}-st-tok-wrap" class="field mb-6 ${a.placement==='basic'?'hidden':''}">
          <label>Token / API Key ${a.token_set||a.api_key_set?'(saved)':''}</label>
          <input id="${p}-st-tok" type="password" value="${esc(a.token||a.api_key||'')}" placeholder="Secret token or leave **** to keep" />
        </div>
      </div>
      <div id="${p}-st-hdr-wrap" class="grid-2 gap-8 ${a.placement==='header'?'':'hidden'}">
        <div class="field mb-6"><label>Header Name</label><input id="${p}-st-hname" type="text" value="${esc(a.header_name||'X-API-Key')}" placeholder="X-API-Key or Authorization" /></div>
        <div class="field mb-6"><label>Header Prefix (optional)</label><input id="${p}-st-hpref" type="text" value="${esc(a.header_prefix||'')}" placeholder="e.g. ExtraHop apikey= " /></div>
      </div>
      <div id="${p}-st-qry-wrap" class="field mb-6 ${a.placement==='query'?'':'hidden'}">
        <label>Query Param Name</label><input id="${p}-st-qname" type="text" value="${esc(a.query_param_name||'api_key')}" />
      </div>
      <div id="${p}-st-bas-wrap" class="grid-2 gap-8 ${a.placement==='basic'?'':'hidden'}">
        <div class="field mb-6"><label>Username</label><input id="${p}-st-user" type="text" value="${esc(a.username||'')}" /></div>
        <div class="field mb-6"><label>Password</label><input id="${p}-st-pass" type="password" value="${esc(a.password||'')}" /></div>
      </div>
    </div>

    <div id="${p}-sec-oauth2" class="${a.type==='oauth2'?'':'hidden'}">
      <div class="grid-2 gap-8">
        <div class="field mb-6"><label>OAuth 2.0 Grant Type</label>
          <select id="${p}-oa-grant" onchange="onOAuthGrantChange('${p}')">
            <option value="client_credentials" ${a.grant_type!=='refresh_token'?'selected':''}>Client Credentials</option>
            <option value="refresh_token" ${a.grant_type==='refresh_token'?'selected':''}>Refresh Token Flow</option>
          </select>
        </div>
        <div class="field mb-6"><label>Token Endpoint URL</label><input id="${p}-oa-url" type="text" value="${esc(a.token_url||'')}" placeholder="https://idp.example.com/oauth2/token" /></div>
      </div>
      <div class="grid-2 gap-8">
        <div class="field mb-6"><label>Client ID</label><input id="${p}-oa-cid" type="text" value="${esc(a.client_id||'')}" /></div>
        <div class="field mb-6"><label>Client Secret ${a.client_secret_set?'(saved)':''}</label><input id="${p}-oa-csec" type="password" value="${esc(a.client_secret||'')}" /></div>
      </div>
      <div class="grid-2 gap-8">
        <div class="field mb-6"><label>Scope (optional)</label><input id="${p}-oa-scope" type="text" value="${esc(a.scope||'')}" placeholder="read:alerts read:hosts" /></div>
        <div class="field mb-6"><label>Proactive Refresh Buffer (sec)</label><input id="${p}-oa-buf" type="number" min="5" value="${Number(a.refresh_buffer_sec||60)}" /></div>
      </div>
      <div id="${p}-oa-rt-wrap" class="field mb-6 ${a.grant_type==='refresh_token'?'':'hidden'}">
        <label>Refresh Token ${a.refresh_token_set?'(saved)':''}</label><input id="${p}-oa-rt" type="password" value="${esc(a.refresh_token||'')}" />
      </div>
    </div>

    <div id="${p}-sec-session" class="${a.type==='session_rotating'?'':'hidden'}">
      <div class="grid-2 gap-8">
        <div class="field mb-6"><label>Session Login / Auth URL</label><input id="${p}-sr-url" type="text" value="${esc(a.login_url||'')}" placeholder="https://host/api/auth/login" /></div>
        <div class="field mb-6"><label>Login Request Method &amp; Auth Mode</label>
          <div class="flex gap-6">
            <select id="${p}-sr-method" class="w-auto"><option value="POST" ${a.login_method!=='GET'?'selected':''}>POST</option><option value="GET" ${a.login_method==='GET'?'selected':''}>GET</option></select>
            <select id="${p}-sr-mode" class="flex-1">
              <option value="json_body" ${a.login_auth_mode==='json_body'?'selected':''}>JSON Credentials</option>
              <option value="basic" ${a.login_auth_mode==='basic'?'selected':''}>HTTP Basic -&gt; JWT</option>
              <option value="form_body" ${a.login_auth_mode==='form_body'?'selected':''}>Form URL-Encoded</option>
              <option value="header_key" ${a.login_auth_mode==='header_key'?'selected':''}>API Key Exchange</option>
            </select>
          </div>
        </div>
      </div>
      <div class="grid-2 gap-8">
        <div class="field mb-6"><label>Username / Key ID</label><input id="${p}-sr-user" type="text" value="${esc(a.username||'')}" /></div>
        <div class="field mb-6"><label>Password / Exchange Secret ${a.password_set?'(saved)':''}</label><input id="${p}-sr-pass" type="password" value="${esc(a.password||a.api_key||'')}" /></div>
      </div>
      <div class="grid-2 gap-8">
        <div class="field mb-6"><label>Extract Token From</label>
          <select id="${p}-sr-tsrc"><option value="json_path" ${a.token_source==='json_path'?'selected':''}>JSON Response Path</option><option value="header" ${a.token_source==='header'?'selected':''}>Response Header</option><option value="cookie" ${a.token_source==='cookie'?'selected':''}>Response Cookie</option></select>
        </div>
        <div class="field mb-6"><label>Token Key / JSON Dot-Path</label><input id="${p}-sr-tkey" type="text" value="${esc(a.token_key||'data.token')}" placeholder="access_token or data.token" /></div>
      </div>
      <div class="grid-2 gap-8">
        <div class="field mb-6"><label>Inject Token As</label>
          <div class="flex gap-6">
            <select id="${p}-sr-inj" class="w-auto"><option value="bearer" ${a.inject_as==='bearer'?'selected':''}>Bearer Header</option><option value="header" ${a.inject_as==='header'?'selected':''}>Custom Header</option><option value="cookie" ${a.inject_as==='cookie'?'selected':''}>Cookie</option></select>
            <input id="${p}-sr-injname" type="text" class="flex-1" value="${esc(a.inject_name||'X-Session-Token')}" placeholder="Header/Cookie name" />
          </div>
        </div>
        <div class="field mb-6"><label>Session TTL (seconds, auto-refresh + 401 retry)</label><input id="${p}-sr-ttl" type="number" min="15" value="${Number(a.ttl_seconds||300)}" /></div>
      </div>
      <div class="field mb-0"><label>Custom Login JSON Template (optional, supports <code>{{username}}</code> / <code>{{password}}</code>)</label><input id="${p}-sr-tpl" type="text" class="mono" value="${esc(a.login_body_template||'')}" placeholder='{"username":"{{username}}","password":"{{password}}"}' /></div>
    </div>
  `;
}
function onAuthTypeChange(p) {
  const t = document.getElementById(`${p}-type`)?.value || 'none';
  document.getElementById(`${p}-sec-static`)?.classList.toggle('hidden', t !== 'static_token');
  document.getElementById(`${p}-sec-oauth2`)?.classList.toggle('hidden', t !== 'oauth2');
  document.getElementById(`${p}-sec-session`)?.classList.toggle('hidden', t !== 'session_rotating');
}
function onAuthStaticPlaceChange(p) {
  const pl = document.getElementById(`${p}-st-place`)?.value || 'bearer';
  document.getElementById(`${p}-st-tok-wrap`)?.classList.toggle('hidden', pl === 'basic');
  document.getElementById(`${p}-st-hdr-wrap`)?.classList.toggle('hidden', pl !== 'header');
  document.getElementById(`${p}-st-qry-wrap`)?.classList.toggle('hidden', pl !== 'query');
  document.getElementById(`${p}-st-bas-wrap`)?.classList.toggle('hidden', pl !== 'basic');
}
function onOAuthGrantChange(p) {
  const gt = document.getElementById(`${p}-oa-grant`)?.value || 'client_credentials';
  document.getElementById(`${p}-oa-rt-wrap`)?.classList.toggle('hidden', gt !== 'refresh_token');
}
function collectAuthBox(p) {
  const t = document.getElementById(`${p}-type`)?.value || 'none';
  const base = { type: t };
  if (t === 'static_token') {
    base.placement = document.getElementById(`${p}-st-place`)?.value || 'bearer';
    base.token = document.getElementById(`${p}-st-tok`)?.value.trim() || '';
    base.header_name = document.getElementById(`${p}-st-hname`)?.value.trim() || 'X-API-Key';
    base.header_prefix = document.getElementById(`${p}-st-hpref`)?.value || '';
    base.query_param_name = document.getElementById(`${p}-st-qname`)?.value.trim() || 'api_key';
    base.username = document.getElementById(`${p}-st-user`)?.value.trim() || '';
    base.password = document.getElementById(`${p}-st-pass`)?.value || '';
  } else if (t === 'oauth2') {
    base.grant_type = document.getElementById(`${p}-oa-grant`)?.value || 'client_credentials';
    base.token_url = document.getElementById(`${p}-oa-url`)?.value.trim() || '';
    base.client_id = document.getElementById(`${p}-oa-cid`)?.value.trim() || '';
    base.client_secret = document.getElementById(`${p}-oa-csec`)?.value.trim() || '';
    base.scope = document.getElementById(`${p}-oa-scope`)?.value.trim() || '';
    base.refresh_buffer_sec = Number(document.getElementById(`${p}-oa-buf`)?.value || 60);
    base.refresh_token = document.getElementById(`${p}-oa-rt`)?.value.trim() || '';
  } else if (t === 'session_rotating') {
    base.login_url = document.getElementById(`${p}-sr-url`)?.value.trim() || '';
    base.login_method = document.getElementById(`${p}-sr-method`)?.value || 'POST';
    base.login_auth_mode = document.getElementById(`${p}-sr-mode`)?.value || 'json_body';
    base.username = document.getElementById(`${p}-sr-user`)?.value.trim() || '';
    base.password = document.getElementById(`${p}-sr-pass`)?.value || '';
    base.token_source = document.getElementById(`${p}-sr-tsrc`)?.value || 'json_path';
    base.token_key = document.getElementById(`${p}-sr-tkey`)?.value.trim() || 'access_token';
    base.inject_as = document.getElementById(`${p}-sr-inj`)?.value || 'bearer';
    base.inject_name = document.getElementById(`${p}-sr-injname`)?.value.trim() || 'X-Session-Token';
    base.ttl_seconds = Number(document.getElementById(`${p}-sr-ttl`)?.value || 300);
    base.login_body_template = document.getElementById(`${p}-sr-tpl`)?.value.trim() || '';
  }
  return base;
}

async function testInlineAuth(kind, overrideCfg) {
  let payload = overrideCfg;
  let outEl = null;
  if (kind === 'seam') {
    outEl = document.getElementById('sm-auth-out');
    payload = {
      id: document.getElementById('sm-id').value.trim(),
      base_url: document.getElementById('sm-url').value.trim(),
      verify_tls: document.getElementById('sm-tls')?.checked ?? true,
      auth: collectAuthBox('sm-auth-box'),
    };
  } else if (kind === 'mcp') {
    outEl = document.getElementById('mcp-rem-auth-out');
    payload = {
      id: document.getElementById('mcp-rem-id').value.trim(),
      url: document.getElementById('mcp-rem-url').value.trim(),
      verify_tls: document.getElementById('mcp-rem-tls')?.checked ?? true,
      auth: collectAuthBox('mcp-rem-auth-box'),
    };
  }
  if (outEl) { outEl.style.display = 'block'; outEl.textContent = 'Testing authentication flow...'; }
  const d = await fetch('/rastro-api/auth/test-connector', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload) }).then(r=>r.json());
  if (outEl) {
    outEl.textContent = d.ok ? `[OK] ${d.summary} (${d.latency_ms||0} ms · token=${d.token_preview||'-'})` : `[FAIL] ${d.error||'Auth test failed'}`;
  } else {
    showToast(d.ok ? d.summary : (d.error || 'Auth failed'), d.ok ? 'ok' : 'crit');
  }
  return d;
}

/* ---------- SEAMS, ADVISOR, SKILLS, CUSTOM AGENTS ---------- */
let _seamsCache = [];
function switchSeamType(stype) {
  document.querySelectorAll('#sm-type-tabs .type-tab').forEach(b => b.classList.toggle('active', b.dataset.stype === stype));
  const vProto = document.getElementById('sm-vendor-proto')?.value || 'extrahop_api';
  const proto = stype === 'mcp' ? 'mcp_http' : (stype === 'ti' ? 'ti_builtin' : (stype === 'vendor' ? vProto : 'rest_api'));
  document.getElementById('sm-proto').value = proto;
  document.getElementById('sm-sec-rest')?.classList.toggle('hidden', stype !== 'rest');
  document.getElementById('sm-sec-mcp')?.classList.toggle('hidden', stype !== 'mcp');
  document.getElementById('sm-vendor-bar')?.classList.toggle('hidden', stype !== 'vendor');
  document.getElementById('sm-sec-ti')?.classList.toggle('hidden', stype !== 'ti');
  document.getElementById('sm-url-wrap')?.classList.toggle('hidden', stype === 'ti');
  document.getElementById('sm-ip-wrap')?.classList.toggle('hidden', stype === 'ti');
  document.getElementById('sm-auth-box')?.classList.toggle('hidden', stype === 'ti');
  document.getElementById('sm-test-auth-btn')?.classList.toggle('hidden', stype === 'ti');
  const lbl = document.getElementById('sm-url-lbl');
  const urlInp = document.getElementById('sm-url');
  if (lbl) lbl.textContent = stype === 'mcp' ? 'MCP JSON-RPC 2.0 URL' : 'Base URL';
  if (urlInp && stype === 'mcp' && (!urlInp.value || urlInp.value.includes('api.vendor'))) urlInp.placeholder = 'https://mcp.vendor.local/mcp';
  if (urlInp && stype === 'rest') urlInp.placeholder = 'https://api.vendor.local';
}
function onVendorDriverChange() {
  const vp = document.getElementById('sm-vendor-proto')?.value || 'extrahop_api';
  document.getElementById('sm-proto').value = vp;
  if (vp === 'extrahop_api') {
    renderAuthBox('sm-auth-box', { type: 'static_token', placement: 'header', header_name: 'Authorization', header_prefix: 'ExtraHop apikey=' }, 'EXTRAHOP API AUTH');
  } else {
    renderAuthBox('sm-auth-box', { type: 'session_rotating', login_auth_mode: 'basic', token_source: 'json_path', token_key: 'data.token', inject_as: 'bearer', ttl_seconds: 600 }, 'ENDPOINT JWT SESSION AUTH');
  }
}
function resetSeamForm() {
  document.getElementById('sm-id').value = '';
  document.getElementById('sm-cat').value = 'EDR';
  document.getElementById('sm-name').value = '';
  document.getElementById('sm-ip').value = '';
  document.getElementById('sm-url').value = '';
  document.getElementById('sm-qpath').value = '/api/v1/hosts?ip={indicator}';
  if (document.getElementById('sm-http-method')) document.getElementById('sm-http-method').value = 'GET';
  document.getElementById('sm-body-wrap')?.classList.add('hidden');
  if (document.getElementById('sm-body-tpl')) document.getElementById('sm-body-tpl').value = '';
  if (document.getElementById('sm-mcp-tool')) document.getElementById('sm-mcp-tool').value = 'get_host_timeline';
  if (document.getElementById('sm-mcp-args')) document.getElementById('sm-mcp-args').value = '{"ip": "{indicator}"}';
  if (document.getElementById('sm-tls')) document.getElementById('sm-tls').checked = true;
  document.getElementById('sm-key').value = '';
  document.getElementById('sm-en').checked = true;
  const outEl = document.getElementById('sm-auth-out'); if (outEl) outEl.style.display = 'none';
  switchSeamType('rest');
  renderAuthBox('sm-auth-box', { type: 'static_token', placement: 'bearer' }, 'AUTHENTICATION FLOW');
}
async function loadSeams() {
  const d = await fetch('/rastro-api/seams').then(r=>r.json());
  const seams = d.seams || [];
  _seamsCache = seams;
  if (!document.getElementById('sm-auth-box-type')) renderAuthBox('sm-auth-box', { type: 'static_token', placement: 'bearer' }, 'AUTHENTICATION FLOW');
  const cats = ['NDR', 'EDR', 'Identity', 'CDR', 'Threat Intel'];
  document.getElementById('seam-strip').innerHTML = cats.map(c => {
    const matches = seams.filter(x => x.category === c), active = matches.filter(x => x.enabled);
    return `<div class="seam-box ${active.length?'on':''}">
      <div style="display:flex;justify-content:space-between;align-items:center"><b>${esc(c)}</b><span class="pill ${active.length?'ok':'warn'}">${active.length} active</span></div>
      <div class="mono" style="color:var(--muted);font-size:11px;margin-top:6px">${matches.map(m=>`${esc(m.name)} (${esc(m.ip||'unassigned')})`).join('<br/>') || 'None'}</div>
    </div>`;
  }).join('');
  document.getElementById('seams-body').innerHTML = seams.map(s => {
    const at = ((s.auth||{}).type || s.auth_type || 'none').toUpperCase();
    return `
    <tr>
      <td><span class="pill">${esc(s.category)}</span> <b>${esc(s.name)}</b><br/><span class="mono muted">${esc(s.notes)}</span></td>
      <td class="mono">${esc(s.ip||'-')}<br/><span class="muted">${esc(s.base_url||'-')}</span></td>
      <td class="mono">${esc(s.protocol)}<br/><span class="pill info txt-xs">${esc(at)}</span></td>
      <td><span class="pill ${s.enabled?'ok':'warn'}">${s.enabled?'Enabled':'Disabled'}</span></td>
      <td>
        <div class="action-row">
          <button class="btn sm" onclick='editSeam(${JSON.stringify(s).replace(/'/g,"&#39;")})'>Edit</button>
          <button class="btn sm primary" onclick="testSeam('${esc(s.id)}')">Test Pull</button>
          <button class="btn sm danger" onclick="delSeam('${esc(s.id)}')">Del</button>
        </div>
      </td>
    </tr>`;
  }).join('');
}
function editSeam(s) {
  document.getElementById('sm-id').value = s.id || '';
  document.getElementById('sm-cat').value = s.category || 'EDR';
  document.getElementById('sm-name').value = s.name || '';
  document.getElementById('sm-ip').value = s.ip || '';
  document.getElementById('sm-url').value = s.base_url || '';
  document.getElementById('sm-qpath').value = s.query_path || '/api/v1/hosts?ip={indicator}';
  if (document.getElementById('sm-http-method')) {
    const hm = (s.http_method || 'GET').toUpperCase();
    document.getElementById('sm-http-method').value = hm;
    document.getElementById('sm-body-wrap')?.classList.toggle('hidden', hm === 'GET');
  }
  if (document.getElementById('sm-body-tpl')) document.getElementById('sm-body-tpl').value = s.request_body_template || '';
  if (document.getElementById('sm-mcp-tool')) document.getElementById('sm-mcp-tool').value = s.mcp_tool_name || 'get_host_timeline';
  if (document.getElementById('sm-mcp-args')) document.getElementById('sm-mcp-args').value = s.mcp_args_template || '{"ip": "{indicator}"}';
  if (document.getElementById('sm-tls')) document.getElementById('sm-tls').checked = s.verify_tls !== false;
  document.getElementById('sm-key').value = s.api_key || '';
  document.getElementById('sm-en').checked = !!s.enabled;

  const proto = s.protocol || 'rest_api';
  if (proto === 'mcp_http') {
    switchSeamType('mcp');
  } else if (proto === 'ti_builtin') {
    switchSeamType('ti');
  } else if (proto === 'extrahop_api' || proto === 'endpoint_api') {
    if (document.getElementById('sm-vendor-proto')) document.getElementById('sm-vendor-proto').value = proto;
    switchSeamType('vendor');
  } else {
    switchSeamType('rest');
  }
  renderAuthBox('sm-auth-box', s.auth || { type: s.auth_type || 'none', token: s.api_key || '' }, 'AUTHENTICATION FLOW');
}
async function saveSeam() {
  const proto = document.getElementById('sm-proto').value || 'rest_api';
  const auth = proto === 'ti_builtin' ? { type: 'none' } : collectAuthBox('sm-auth-box');
  const payload = {
    id: document.getElementById('sm-id').value.trim(),
    category: document.getElementById('sm-cat').value,
    protocol: proto,
    name: document.getElementById('sm-name').value.trim(),
    ip: document.getElementById('sm-ip').value.trim(),
    base_url: document.getElementById('sm-url').value.trim(),
    http_method: document.getElementById('sm-http-method')?.value || 'GET',
    query_path: document.getElementById('sm-qpath').value.trim(),
    request_body_template: document.getElementById('sm-body-tpl')?.value || '',
    mcp_tool_name: document.getElementById('sm-mcp-tool')?.value.trim() || 'get_host_timeline',
    mcp_args_template: document.getElementById('sm-mcp-args')?.value.trim() || '{"ip": "{indicator}"}',
    verify_tls: document.getElementById('sm-tls')?.checked ?? true,
    auth,
    api_key: auth.token || document.getElementById('sm-key').value.trim(),
    enabled: document.getElementById('sm-en').checked,
  };
  const r = await fetch('/rastro-api/seams', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)});
  if (r.ok) { showToast('Seam connector saved.'); loadSeams(); }
}
async function delSeam(id) { await fetch(`/rastro-api/seams/${encodeURIComponent(id)}`, {method:'DELETE'}); loadSeams(); }
async function testSeam(id) {
  const out = document.getElementById('pull-out'); out.style.display = 'block'; out.textContent = `Testing pull on seam ${id}...`;
  const ind = document.getElementById('pull-ind').value.trim();
  const d = await fetch(`/rastro-api/seams/${encodeURIComponent(id)}/test`, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({indicator: ind})}).then(r=>r.json());
  out.textContent = JSON.stringify(d, null, 2);
}
async function runSeamPull() {
  const out = document.getElementById('pull-out'), ind = document.getElementById('pull-ind').value.trim();
  if (!ind) return;
  out.style.display = 'block'; out.textContent = `Pulling on-demand context for '${ind}' across NDR, EDR, Identity, CDR & Threat Intel...`;
  const d = await fetch('/rastro-api/seams/pull', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({indicator: ind})}).then(r=>r.json());
  out.textContent = JSON.stringify(d, null, 2);
}

async function loadAdvisorView() {
  const [sk, cfg] = await Promise.all([ fetch('/rastro-api/skills').then(r=>r.json()), fetch('/rastro-api/settings').then(r=>r.json()) ]);
  skillsCache = sk.skills || [];
  const opts = skillsCache.map(s => `<option value="${esc(s.name)}">${esc(s.filename)}</option>`).join('');
  document.getElementById('chat-skill').innerHTML = opts;
  document.getElementById('skill-edit-sel').innerHTML = opts;
  loadSkillEditor();
  const tok = cfg.mcp_api_token || '<MCP_TOKEN>';
  document.getElementById('mcp-snippet').textContent = JSON.stringify({
    mcpServers: {
      "rastrosoc-full": { url: `${location.origin}/rastro-mcp`, headers: { "Authorization": `Bearer ${tok}` } },
      "extrahop-ndr-only": { url: `${location.origin}/rastro-mcp/ndr`, headers: { "Authorization": `Bearer ${tok}` } },
      "edr-kernel-only": { url: `${location.origin}/rastro-mcp/edr`, headers: { "Authorization": `Bearer ${tok}` } }
    }
  }, null, 2);
  await Promise.all([loadAgentsStudio(), loadMcpRegistry(), loadRagDocs()]);
}
function openExecReport(download=false) {
  const tid = document.getElementById('active-tenant')?.value || 'rastro-hq';
  window.open(`/rastro-api/reports/executive.html?range=24h&tenant_id=${encodeURIComponent(tid)}${download ? '&download=1' : ''}`, download ? '_self' : '_blank');
}

let _repDays = 7;
function setReportDays(days, btn) {
  const n = Math.max(1, Math.min(90, parseInt(days || 7, 10) || 7));
  _repDays = n;
  const inp = document.getElementById('rep-custom-days');
  if (inp) inp.value = n;
  document.querySelectorAll('#rep-presets button').forEach(b => {
    const match = parseInt(b.dataset.days, 10) === n;
    b.classList.toggle('primary', btn ? b === btn : match);
  });
  loadUnifiedReport();
}
function _buildUnifiedReportParams(includeAiFlag=null) {
  const tid = document.getElementById('active-tenant')?.value || 'rastro-hq';
  const secs = Array.from(document.querySelectorAll('.rep-sec-cb:checked')).map(c => c.value);
  const aiOn = includeAiFlag !== null ? includeAiFlag : !!document.getElementById('rep-include-ai')?.checked;
  const p = new URLSearchParams();
  p.set('days', String(_repDays));
  p.set('tenant_id', tid);
  if (secs.length) p.set('sections', secs.join(','));
  if (aiOn) p.set('ai', '1');
  return p;
}
function openUnifiedReport(fmt='html', download=false) {
  const p = _buildUnifiedReportParams();
  if (download) p.set('download', '1');
  const ep = fmt === 'json' ? '/rastro-api/reports/unified.json' : '/rastro-api/reports/unified.html';
  window.open(`${ep}?${p.toString()}`, download ? '_self' : '_blank');
}
async function loadUnifiedReport() {
  const metaEl = document.getElementById('rep-meta');
  const grid = document.getElementById('rep-preview-grid');
  if (metaEl) metaEl.textContent = `Generating unified report preview for Last ${_repDays} ${_repDays === 1 ? 'Day' : 'Days'}...`;
  try {
    const p = _buildUnifiedReportParams();
    const r = await fetch(`/rastro-api/reports/unified.json?${p.toString()}`);
    const d = await r.json();
    if (!r.ok) {
      if (metaEl) metaEl.textContent = d.error || 'Failed to load unified report.';
      return;
    }
    const m = d.meta || {}, k = d.executive_kpis || {};
    if (metaEl) {
      metaEl.textContent = `${m.window_label || ''} · ${m.window_start_wib || '-'} -> ${m.window_end_wib || '-'} · Tenant: ${m.tenant_name || 'Rastro HQ'} · Generated: ${m.generated_wib || '-'}`;
    }
    const setTxt = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
    setTxt('rk-alerts', Number(k.total_alerts || 0).toLocaleString());
    setTxt('rk-alerts-sub', `Crit: ${k.crit_alerts || 0} · High: ${k.high_alerts || 0}`);
    setTxt('rk-edr', `${k.edr_active || 0}/${k.edr_total || 0}`);
    setTxt('rk-edr-sub', `IOA Hits: ${k.ioa_hits || 0}`);
    setTxt('rk-exp', String(k.open_exposure || 0));
    setTxt('rk-exp-sub', `Crit/High: ${k.crit_high_exposure || 0}`);
    setTxt('rk-pqc', `${Number(k.pqc_readiness_pct || 0).toFixed(1)}%`);
    setTxt('rk-pqc-sub', `HNDL/Weak: ${k.pqc_quantum_vuln || 0}`);
    setTxt('rk-cwpp', String(k.cwpp_workloads || 0));
    setTxt('rk-cwpp-sub', `Privileged: ${k.cwpp_privileged || 0}`);
    setTxt('rk-comp', `${k.compliance_pct || 0}%`);
    setTxt('rk-comp-sub', `Audit: ${k.audit_valid ? 'VERIFIED' : 'CHECK'}`);

    const enabled = new Set(m.sections || []);
    const cards = [];

    if (d.ai_narrative_md) {
      cards.push(`<div class="card col-span-2"><div class="card-hdr"><h3>Executive AI Security Synthesis (${esc(m.window_label)})</h3><span class="badge info mono">${esc(d.ai_usage?.model || 'AI')} · ${Number(d.ai_usage?.total_tokens || 0).toLocaleString()} tok</span></div><div class="ai-rich">${renderRichHtml(d.ai_narrative_md)}</div></div>`);
    }

    if (enabled.has('siem') && d.siem) {
      const dets = (d.siem.top_detections || []).slice(0, 8).map(x => `<tr><td>${esc(x.title)}</td><td class="mono">Lvl ${x.max_lvl || 0}</td><td class="mono fw-700">${x.cnt || 0}</td></tr>`).join('') || '<tr><td colspan="3" class="muted">No detections in window</td></tr>';
      const srcs = (d.siem.source_breakdown || []).map(s => `<span class="pill mono">${esc(String(s.source || '').toUpperCase())}: ${s.cnt}</span>`).join(' ');
      cards.push(`<div class="card"><div class="card-hdr"><h3>1. SIEM &amp; NDR Telemetry</h3><span class="mono txt-xs muted">${esc(m.window_label)}</span></div><div class="flex flex-wrap gap-6 mb-10">${srcs || '<span class="muted txt-xs">No sources in window</span>'}</div><div class="tbl-wrap"><table><thead><tr><th>Top Detection</th><th>Max Lvl</th><th>Count</th></tr></thead><tbody>${dets}</tbody></table></div></div>`);
    }

    if (enabled.has('edr') && d.edr) {
      const fl = d.edr.fleet || {};
      const ioas = (d.edr.ioa_hits || []).slice(0, 8).map(i => `<tr><td class="mono fw-700">${esc(i.id)}</td><td>${esc(i.name)}</td><td class="mono">${esc(i.mitre_id || '-')}</td><td class="mono fw-700">${i.hits}</td></tr>`).join('') || '<tr><td colspan="4" class="muted">No behavioral IOA hits in window</td></tr>';
      cards.push(`<div class="card"><div class="card-hdr"><h3>2. EDR Fleet, IOAs &amp; RTR</h3><span class="mono txt-xs muted">Active ${fl.active || 0}/${fl.total || 0} · Proc ${Number(d.edr.process_events_count || 0).toLocaleString()} · RTR ${d.edr.rtr_count || 0}</span></div><div class="tbl-wrap"><table><thead><tr><th>IOA</th><th>Behavior Rule</th><th>MITRE</th><th>Hits</th></tr></thead><tbody>${ioas}</tbody></table></div></div>`);
    }

    if (enabled.has('exposure') && d.exposure) {
      const es = d.exposure.summary || {};
      const rows = (d.exposure.findings || []).slice(0, 8).map(f => `<tr><td class="mono fw-700">${esc(f.cve_id || f.finding_id || '-')}</td><td>${esc(String(f.title || '').slice(0, 58))}</td><td class="mono">${esc(f.hostname || f.ip || '-')}</td><td><span class="lvl ${sevCls(f.severity === 'critical' ? 12 : (f.severity === 'high' ? 8 : 5))}">${esc(String(f.severity || '').toUpperCase())}</span></td></tr>`).join('') || '<tr><td colspan="4" class="muted">No open exposure findings</td></tr>';
      cards.push(`<div class="card"><div class="card-hdr"><h3>3. Exposure &amp; Vulnerability Mgmt</h3><span class="mono txt-xs muted">Assets ${es.assets_total || 0} · KEV ${es.kev_open || 0} · Drifts ${d.exposure.drift_count || 0}</span></div><div class="tbl-wrap"><table><thead><tr><th>CVE / Check</th><th>Finding</th><th>Asset</th><th>Severity</th></tr></thead><tbody>${rows}</tbody></table></div></div>`);
    }

    if (enabled.has('pqc') && d.pqc) {
      const ps = d.pqc.summary || {};
      const tot = Math.max(1, Number(ps.total_items || 0));
      const pct = n => ps.total_items ? ((Number(n || 0) * 100) / tot).toFixed(1) : '0';
      const pRows = (d.pqc.audits || []).slice(0, 8).map(a => `<tr><td class="mono">${esc(a.hostname || a.ip || a.target_key || '-')}</td><td class="mono">${esc(a.protocol || 'TLS')}:${a.port || 0}</td><td class="mono">${esc(a.kex_algorithm || a.cipher_suite || '-')}</td><td><span class="badge">${esc(a.quantum_grade || '-')}</span></td><td class="mono fw-700">${a.readiness_score || 0}</td></tr>`).join('') || '<tr><td colspan="5" class="muted">No PQC CBOM audits yet</td></tr>';
      cards.push(`<div class="card"><div class="card-hdr"><h3>4. PQC Readiness &amp; CBOM</h3><span class="mono txt-xs txt-accent">Score ${Number(ps.avg_readiness_score || 0).toFixed(1)}% · Items ${ps.total_items || 0}</span></div><div class="pqc-progress-bar mb-8"><div class="pqc-seg ready" style="width:${pct(ps.hybrid_pqc_ready)}%"></div><div class="pqc-seg agile" style="width:${pct(ps.crypto_agile)}%"></div><div class="pqc-seg hndl" style="width:${pct(ps.hndl_high_risk)}%"></div><div class="pqc-seg crit" style="width:${pct(ps.deprecated_critical)}%"></div></div><div class="tbl-wrap"><table><thead><tr><th>Asset</th><th>Port</th><th>KEX / Cipher</th><th>Grade</th><th>Score</th></tr></thead><tbody>${pRows}</tbody></table></div></div>`);
    }

    if (enabled.has('cwpp') && d.cwpp) {
      const cs = d.cwpp.summary || {};
      const wRows = (d.cwpp.workloads || []).slice(0, 8).map(w => `<tr><td class="mono fw-700">${esc(w.pod_name || w.container_name || '-')}</td><td>${esc(w.runtime || '-')}</td><td class="mono">${esc(w.namespace || 'default')}</td><td class="mono">${esc(w.hostname || '-')}</td><td class="mono fw-700">${w.risk_score || 0}</td></tr>`).join('') || '<tr><td colspan="5" class="muted">No CWPP container workloads reported</td></tr>';
      cards.push(`<div class="card"><div class="card-hdr"><h3>5. CWPP (Cloud, K8s &amp; Serverless)</h3><span class="mono txt-xs muted">Workloads ${cs.total || 0} · Privileged ${cs.privileged || 0} · Cloud Alerts ${d.cwpp.cloud_k8s_alerts_count || 0}</span></div><div class="tbl-wrap"><table><thead><tr><th>Workload</th><th>Runtime</th><th>Namespace</th><th>Node</th><th>Risk</th></tr></thead><tbody>${wRows}</tbody></table></div></div>`);
    }

    if (enabled.has('mitre_soar') && d.mitre_soar) {
      const ms = d.mitre_soar;
      const mSum = (ms.mitre || {}).summary || {};
      const cRows = (ms.cases || []).slice(0, 6).map(c => `<tr><td class="mono fw-700">${esc(c.case_id)}</td><td>${esc(String(c.title || '').slice(0, 48))}</td><td><span class="badge">${esc(c.status)}</span></td><td class="mono">${esc(c.created_at_wib || '-')}</td></tr>`).join('') || '<tr><td colspan="4" class="muted">No cases in window</td></tr>';
      cards.push(`<div class="card"><div class="card-hdr"><h3>6. MITRE ATT&amp;CK, IOCs, Cases &amp; SOAR</h3><span class="mono txt-xs muted">Tactics ${mSum.active_tactics || 0}/14 · Corr ${ms.correlated_count || 0} · IOCs ${ms.iocs_count || 0} · SOAR ${ms.soar_runs_count || 0}</span></div><div class="tbl-wrap"><table><thead><tr><th>Case ID</th><th>Title</th><th>Status</th><th>Opened (WIB)</th></tr></thead><tbody>${cRows}</tbody></table></div></div>`);
    }

    if (enabled.has('governance') && d.governance) {
      const g = d.governance, comp = g.compliance || {}, fin = g.finops || {}, hitl = g.hitl || {}, aud = g.audit_ledger || {};
      const ctrlRows = (comp.controls || []).slice(0, 8).map(c => `<tr><td>${esc(c.framework)}</td><td class="mono">${esc(c.control_id)}</td><td>${esc(c.title)}</td><td><span class="badge ${c.status === 'PASS' ? 'good' : (c.status === 'WARN' ? 'warn' : 'crit')}">${esc(c.status)}</span></td></tr>`).join('') || '<tr><td colspan="4" class="muted">No controls evaluated</td></tr>';
      cards.push(`<div class="card col-span-2"><div class="card-hdr"><h3>7. Governance, Compliance, HITL, FinOps &amp; Audit Ledger</h3><span class="mono txt-xs muted">Compliance ${comp.score_pct || 0}% · HITL ${hitl.total || 0} (Pending ${hitl.pending || 0}) · FinOps $${Number(fin.cost_usd || 0).toFixed(4)} (${Number(fin.total_tokens || 0).toLocaleString()} tok) · Audit ${aud.valid ? 'VERIFIED' : 'CHECK'} (${aud.checked || 0})</span></div><div class="tbl-wrap"><table><thead><tr><th>Framework</th><th>Control</th><th>Requirement</th><th>Status</th></tr></thead><tbody>${ctrlRows}</tbody></table></div></div>`);
    }

    if (grid) grid.innerHTML = cards.join('') || '<div class="card col-span-2"><div class="muted">Select at least one module above to preview.</div></div>';
  } catch (e) {
    if (metaEl) metaEl.textContent = 'Error loading unified report: ' + String(e);
  }
}
function loadSkillEditor() {
  const name = document.getElementById('skill-edit-sel').value, found = skillsCache.find(s => s.name === name);
  document.getElementById('skill-editor').value = found ? found.content : '';
}
async function saveSkillEditor() {
  const name = document.getElementById('skill-edit-sel').value, content = document.getElementById('skill-editor').value;
  await fetch(`/rastro-api/skills/${encodeURIComponent(name)}`, { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({content}) });
  const found = skillsCache.find(s => s.name === name); if (found) found.content = content;
  alert('Skill saved.');
}
async function createNewSkill() {
  const name = document.getElementById('sk-new-name').value.trim(), template = document.getElementById('sk-new-tpl').value;
  if (!name) { alert('Enter a skill name first.'); return; }
  const r = await fetch('/rastro-api/skills', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({name, template}) });
  const d = await r.json(); if (!r.ok) { alert(d.error || 'Failed'); return; }
  document.getElementById('sk-new-name').value = '';
  await loadAdvisorView(); document.getElementById('skill-edit-sel').value = d.name; loadSkillEditor();
}
async function deleteSkillEditor() {
  const name = document.getElementById('skill-edit-sel').value;
  if (!name || !confirm(`Delete skill '${name}.md'?`)) return;
  const r = await fetch(`/rastro-api/skills/${encodeURIComponent(name)}`, { method:'DELETE' });
  if (r.ok) await loadAdvisorView();
}
function uploadSkillFile(inp) {
  const file = inp.files?.[0]; if (!file) return;
  const reader = new FileReader();
  reader.onload = async e => {
    const r = await fetch('/rastro-api/skills', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({name: file.name.replace(/\.md$/i,''), content: String(e.target.result || '')}) });
    if (r.ok) { await loadAdvisorView(); alert(`Uploaded skill ${file.name}`); }
  };
  reader.readAsText(file);
}

let _agentsCache = [], _toolsAvail = [], _mcpDomains = [], _aiEndpointsCache = {}, _remoteMcpCache = [];
function refreshAgentSlotDropdown() {
  const sel = document.getElementById('ag-slot');
  if (!sel) return;
  const prev = sel.value || 'investigation';
  const slots = ['triage', 'investigation', 'frontier', 'local_private'];
  const fallbackLabels = {
    triage: 'Triage (Cheap / Default)',
    investigation: 'Investigation (Standard Reasoning)',
    frontier: 'Frontier (L3 / SOC Manager)',
    local_private: 'Local Private (Ollama)',
  };
  sel.innerHTML = slots.map(k => {
    const ep = _aiEndpointsCache[k];
    if (!ep) return `<option value="${k}">${esc(fallbackLabels[k])}</option>`;
    let host = 'unconfigured';
    try { if (ep.base_url) host = new URL(ep.base_url).host; } catch (e) { host = ep.base_url || 'configured'; }
    const mdl = ep.active_model || 'no-model';
    const cnt = ep.model_count ? ` · ${ep.model_count} models` : '';
    return `<option value="${k}">${esc(ep.label)} — ${esc(host)} · ${esc(mdl)}${cnt}</option>`;
  }).join('');
  sel.value = slots.includes(prev) ? prev : 'investigation';
  onAgentSlotChange();
}
function onAgentSlotChange(preferredModel) {
  const slot = document.getElementById('ag-slot')?.value || 'investigation';
  const ep = _aiEndpointsCache[slot] || {};
  const sel = document.getElementById('ag-model-override');
  const customInp = document.getElementById('ag-model-override-custom');
  const stEl = document.getElementById('ag-endpoint-status');
  const models = ep.models || [];
  const activeMdl = ep.active_model || 'default';
  if (sel) {
    const curVal = preferredModel !== undefined ? preferredModel : (sel.value === '__custom__' ? (customInp?.value || '') : sel.value);
    let opts = `<option value="">Use Connected Endpoint Default (${esc(activeMdl)})</option>`;
    opts += models.map(m => `<option value="${esc(m.id)}">${esc(m.id)}${m.context_length ? ` (${Math.round(m.context_length/1000)}k)` : ''}</option>`).join('');
    opts += `<option value="__custom__">Custom model ID...</option>`;
    sel.innerHTML = opts;
    if (!curVal) {
      sel.value = '';
      customInp?.classList.add('hidden');
    } else if (models.some(m => m.id === curVal)) {
      sel.value = curVal;
      customInp?.classList.add('hidden');
    } else {
      sel.value = '__custom__';
      if (customInp) { customInp.value = curVal; customInp.classList.remove('hidden'); }
    }
  }
  if (stEl) {
    const badge = ep.verified ? `VERIFIED (${ep.model_count||0} models)` : (ep.configured ? 'Configured (click Sync Models to fetch)' : 'Endpoint not configured in Settings');
    stEl.textContent = `Bound Endpoint: ${ep.base_url || '-'} | Default: ${activeMdl} | ${badge}`;
  }
}
function onAgentModelSelectChange() {
  const sel = document.getElementById('ag-model-override');
  const customInp = document.getElementById('ag-model-override-custom');
  if (!sel || !customInp) return;
  customInp.classList.toggle('hidden', sel.value !== '__custom__');
}
async function syncAgentSlotModels() {
  const slot = document.getElementById('ag-slot')?.value || 'investigation';
  const d = await fetch('/rastro-api/ai/models/discover', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({ slot }) }).then(r=>r.json());
  if (d.endpoints) _aiEndpointsCache = d.endpoints;
  refreshAgentSlotDropdown();
  showToast(d.ok ? `Synced ${d.count} model(s) for ${slot}` : (d.error || 'Model discovery failed'), d.ok ? 'ok' : 'warn');
}
async function loadAgentsStudio() {
  const d = await fetch('/rastro-api/agents').then(r=>r.json());
  _agentsCache = d.agents || [];
  _toolsAvail = d.available_tools || [];
  _mcpDomains = d.mcp_domains || [];
  if (d.connected_endpoints) _aiEndpointsCache = d.connected_endpoints;
  document.getElementById('ag-body').innerHTML = _agentsCache.map(a => `
    <tr>
      <td>
        <span class="pill info">${esc(a.agent_tier||'L2')}</span> <b>${esc(a.name)}</b><br/>
        <span class="mono txt-accent txt-xs">${esc(a.model_slot)}${a.model_override ? ' ('+esc(a.model_override)+')' : ''} · ${esc(a.trigger_mode)}</span>
      </td>
      <td class="mono txt-sm">
        MCP: ${(a.allowed_mcp_servers||['*']).map(m=>`<span class="pill ok">${esc(m)}</span>`).join(' ')}<br/>
        <span class="muted">Tools: ${esc((a.tools||[]).join(', '))}</span>
      </td>
      <td class="mono txt-xs">RAG:${a.allow_rag!==false?'ON':'OFF'}<br/>Web:${a.allow_web_search!==false?'ON':'OFF'}</td>
      <td>
        <div class="action-row">
          <button class="btn sm primary" onclick="runCustomAgent('${esc(a.id)}')">Run</button>
          <button class="btn sm" onclick='editCustomAgent(${JSON.stringify(a).replace(/'/g,"&#39;")})'>Edit</button>
          <button class="btn sm danger" onclick="deleteCustomAgent('${esc(a.id)}')">Del</button>
        </div>
      </td>
    </tr>`).join('');
  refreshAgentSlotDropdown();
  renderAgentCheckboxes([], ['search_alerts'], ['siem', 'ndr']);
}
function renderAgentCheckboxes(selSkills, selTools, selMcp) {
  const mcpList = (_mcpDomains || []).length ? _mcpDomains : [{id:'ndr'},{id:'edr'},{id:'itdr'},{id:'exposure'},{id:'siem'}];
  const mcpBox = document.getElementById('ag-mcp-box');
  if (mcpBox) {
    mcpBox.innerHTML = mcpList.map(m => `<label class="chip"><input type="checkbox" class="ag-mcp-chk" value="${esc(m.id)}" ${(selMcp||[]).includes(m.id)?'checked':''} style="width:auto;margin-right:4px" onchange="syncAgentToolsFromMcp()" />${esc(m.id.toUpperCase())}</label>`).join('');
  }
  document.getElementById('ag-skills-box').innerHTML = (skillsCache||[]).map(s => `<label class="chip"><input type="checkbox" class="ag-sk-chk" value="${esc(s.name)}" ${selSkills.includes(s.name)?'checked':''} style="width:auto;margin-right:4px" />${esc(s.name)}</label>`).join('');
  document.getElementById('ag-tools-box').innerHTML = (_toolsAvail||[]).map(t => `<label class="chip"><input type="checkbox" class="ag-tl-chk" value="${esc(t)}" ${selTools.includes(t)?'checked':''} style="width:auto;margin-right:4px" />${esc(t)}</label>`).join('');
}
function syncAgentToolsFromMcp() {
  const activeScopes = new Set([...document.querySelectorAll('.ag-mcp-chk:checked')].map(x => x.value));
  const allowedTools = new Set();
  (_mcpDomains || []).forEach(m => { if (!activeScopes.size || activeScopes.has(m.id)) (m.tools || []).forEach(t => allowedTools.add(t)); });
  document.querySelectorAll('.ag-tl-chk').forEach(cb => {
    const ok = !allowedTools.size || allowedTools.has(cb.value);
    cb.disabled = !ok;
    if (!ok) cb.checked = false;
  });
}
function editCustomAgent(a) {
  document.getElementById('ag-id').value = a.id || ''; document.getElementById('ag-name').value = a.name || '';
  if (document.getElementById('ag-tier')) document.getElementById('ag-tier').value = a.agent_tier || 'L2';
  document.getElementById('ag-slot').value = a.model_slot || 'investigation';
  onAgentSlotChange(a.model_override || '');
  document.getElementById('ag-tenant').value = a.tenant_id || '*';
  document.getElementById('ag-trig').value = a.trigger_mode || 'manual';
  document.getElementById('ag-sys').value = a.system_prompt || '';
  if (document.getElementById('ag-allow-rag')) document.getElementById('ag-allow-rag').checked = a.allow_rag !== false;
  if (document.getElementById('ag-allow-web')) document.getElementById('ag-allow-web').checked = a.allow_web_search !== false;
  renderAgentCheckboxes(a.skills || [], a.tools || [], a.allowed_mcp_servers || ['siem', 'ndr']);
  syncAgentToolsFromMcp();
}
function resetAgentForm() {
  document.getElementById('ag-id').value = ''; document.getElementById('ag-name').value = '';
  if (document.getElementById('ag-tier')) document.getElementById('ag-tier').value = 'L2';
  if (document.getElementById('ag-model-override-custom')) { document.getElementById('ag-model-override-custom').value = ''; document.getElementById('ag-model-override-custom').classList.add('hidden'); }
  onAgentSlotChange('');
  document.getElementById('ag-tenant').value = '*'; document.getElementById('ag-sys').value = '';
  if (document.getElementById('ag-allow-rag')) document.getElementById('ag-allow-rag').checked = true;
  if (document.getElementById('ag-allow-web')) document.getElementById('ag-allow-web').checked = true;
  renderAgentCheckboxes([], ['search_alerts'], ['siem', 'ndr']);
  syncAgentToolsFromMcp();
}
async function saveCustomAgent() {
  const name = document.getElementById('ag-name').value.trim(); if (!name) { alert('Agent Name is required.'); return; }
  const skills = [...document.querySelectorAll('.ag-sk-chk:checked')].map(x => x.value);
  const tools = [...document.querySelectorAll('.ag-tl-chk:checked')].map(x => x.value);
  const allowed_mcp_servers = [...document.querySelectorAll('.ag-mcp-chk:checked')].map(x => x.value);
  const ovSel = document.getElementById('ag-model-override')?.value || '';
  const model_override = ovSel === '__custom__' ? (document.getElementById('ag-model-override-custom')?.value.trim() || '') : ovSel;
  const r = await fetch('/rastro-api/agents', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({
      id: document.getElementById('ag-id').value.trim(),
      name,
      agent_tier: document.getElementById('ag-tier')?.value || 'L2',
      model_slot: document.getElementById('ag-slot').value,
      model_override,
      allowed_mcp_servers,
      allow_rag: document.getElementById('ag-allow-rag')?.checked ?? true,
      allow_web_search: document.getElementById('ag-allow-web')?.checked ?? true,
      tenant_id: document.getElementById('ag-tenant').value.trim() || '*',
      trigger_mode: document.getElementById('ag-trig').value,
      system_prompt: document.getElementById('ag-sys').value.trim(),
      skills, tools, enabled: true
    })
  });
  if (r.ok) { resetAgentForm(); await loadAgentsStudio(); showToast('Custom agent saved.'); }
}
async function deleteCustomAgent(aid) { if (!confirm(`Delete agent '${aid}'?`)) return; await fetch(`/rastro-api/agents/${encodeURIComponent(aid)}`, {method:'DELETE'}); loadAgentsStudio(); }
async function runCustomAgent(aid) {
  const out = document.getElementById('agent-run-out'); out.classList.remove('hidden'); out.style.display = 'block';
  out.textContent = `Running Agent '${aid}' across scoped MCP tools, RAG docs & Web intel...`;
  const prompt = document.getElementById('ag-run-prompt').value.trim(), tid = document.getElementById('active-tenant')?.value || 'rastro-hq';
  const r = await fetch(`/rastro-api/agents/${encodeURIComponent(aid)}/run`, { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({prompt, tenant_id: tid, range:'24h'}) });
  const d = await r.json(); if (!r.ok) { out.textContent = 'Error: ' + (d.error || r.status); return; }
  const meta = d.usage && d.usage.total_tokens ? { ...d.usage, model: d.model, latency_ms: d.latency_ms } : null;
  const hdr = `<div class="mono txt-info txt-sm mb-6">Agent: <b>${esc(d.agent_name)}</b> (${esc(d.agent_tier||'L2')}) · Scopes: ${esc((d.mcp_scopes_used||[]).join(','))} · Tools: ${esc((d.tools_used||[]).join(','))} · RAG: ${(d.rag_hits||[]).length} · Web: ${(d.web_results||[]).length}</div>`;
  out.innerHTML = hdr + (d.reply_html || renderRichHtml(d.reply||'')) + (meta ? renderRichHtml('', meta) : '');
  loadHealth();
}

async function loadMcpRegistry() {
  try {
    const [reg, st] = await Promise.all([fetch('/rastro-api/mcp-servers').then(r=>r.json()), fetch('/rastro-api/settings').then(r=>r.json())]);
    const tok = st.mcp_api_token || '<MCP_TOKEN>';
    if (!document.getElementById('mcp-rem-auth-box-type')) renderAuthBox('mcp-rem-auth-box', { type: 'static_token', placement: 'bearer' }, 'MCP SERVER AUTHENTICATION');
    const nTb = document.getElementById('mcp-native-body');
    if (nTb) {
      nTb.innerHTML = (reg.native_domains || []).map(m => `<tr>
        <td><span class="pill ok">${esc(m.category)}</span> <b>${esc(m.name)}</b><div class="muted txt-xs">${esc(m.description)}</div></td>
        <td class="mono txt-sm">${esc(location.origin + m.endpoint)}</td>
        <td class="mono txt-xs">${(m.tools||[]).map(t=>`<span class="chip">${esc(t)}</span>`).join(' ')}</td>
        <td><button class="btn sm primary" onclick="copyScopedMcpJson('${esc(m.id)}','${esc(m.endpoint)}','${esc(tok)}')">Copy MCP JSON</button></td>
      </tr>`).join('');
    }
    _remoteMcpCache = reg.remote_servers || [];
    const rTb = document.getElementById('mcp-remote-body');
    if (rTb) {
      rTb.innerHTML = _remoteMcpCache.map(s => {
        const at = ((s.auth||{}).type || 'none').toUpperCase();
        return `<tr>
        <td><b>${esc(s.name)}</b><div class="mono txt-xs muted">${esc(s.id)}</div></td>
        <td><span class="pill">${esc(s.category)}</span></td>
        <td class="mono txt-sm">${esc(s.url)}<br/><span class="pill info txt-xs">${esc(at)}</span></td>
        <td class="mono txt-xs">${(s.cached_tools||[]).length} tools</td>
        <td><div class="action-row"><button class="btn sm" onclick='editRemoteMcpServer(${JSON.stringify(s).replace(/'/g,"&#39;")})'>Edit</button><button class="btn sm primary" onclick="testRemoteMcpServer('${esc(s.id)}')">Discover</button><button class="btn sm danger" onclick="delRemoteMcpServer('${esc(s.id)}')">Del</button></div></td>
      </tr>`;
      }).join('') || '<tr><td colspan="5" class="muted">No external remote MCP servers registered yet.</td></tr>';
    }
  } catch (e) {}
}
function editRemoteMcpServer(s) {
  document.getElementById('mcp-rem-id').value = s.id || '';
  document.getElementById('mcp-rem-name').value = s.name || '';
  document.getElementById('mcp-rem-cat').value = s.category || 'NDR';
  document.getElementById('mcp-rem-url').value = s.url || '';
  document.getElementById('mcp-rem-tls').checked = s.verify_tls !== false;
  renderAuthBox('mcp-rem-auth-box', s.auth || { type: s.auth_token ? 'static_token' : 'none', token: s.auth_token || '' }, 'MCP SERVER AUTHENTICATION');
}
function resetRemoteMcpForm() {
  document.getElementById('mcp-rem-id').value = '';
  document.getElementById('mcp-rem-name').value = '';
  document.getElementById('mcp-rem-url').value = '';
  document.getElementById('mcp-rem-tok').value = '';
  document.getElementById('mcp-rem-tls').checked = true;
  const outEl = document.getElementById('mcp-rem-auth-out'); if (outEl) outEl.style.display = 'none';
  renderAuthBox('mcp-rem-auth-box', { type: 'static_token', placement: 'bearer' }, 'MCP SERVER AUTHENTICATION');
}
async function copyScopedMcpJson(id, ep, tok) {
  const snippet = JSON.stringify({ mcpServers: { [`rastrosoc-${id}`]: { url: location.origin + ep, headers: { Authorization: `Bearer ${tok}` } } } }, null, 2);
  await navigator.clipboard.writeText(snippet);
  showToast(`Copied MCP client config for '${id}'.`);
}
async function saveRemoteMcpServer() {
  const name = document.getElementById('mcp-rem-name').value.trim(), url = document.getElementById('mcp-rem-url').value.trim();
  if (!name || !url) { showToast('Name & URL required.', 'warn'); return; }
  const auth = collectAuthBox('mcp-rem-auth-box');
  const r = await fetch('/rastro-api/mcp-servers', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({
    id: document.getElementById('mcp-rem-id').value.trim(),
    name, category: document.getElementById('mcp-rem-cat').value, url,
    auth,
    auth_token: auth.token || document.getElementById('mcp-rem-tok').value.trim(),
    verify_tls: document.getElementById('mcp-rem-tls').checked,
  })});
  if (r.ok) { resetRemoteMcpForm(); showToast('Remote MCP server saved.'); loadMcpRegistry(); }
}
async function testRemoteMcpServer(sid) {
  const d = await fetch(`/rastro-api/mcp-servers/${encodeURIComponent(sid)}/test`, {method:'POST'}).then(r=>r.json());
  showToast(d.ok ? `Discovered ${d.count} tools on ${sid}` : `Discovery failed: ${d.error}`, d.ok ? 'ok' : 'crit');
  loadMcpRegistry();
}
async function delRemoteMcpServer(sid) { await fetch(`/rastro-api/mcp-servers/${encodeURIComponent(sid)}`, {method:'DELETE'}); loadMcpRegistry(); }

async function loadRagDocs() {
  try {
    const d = await fetch('/rastro-api/rag/docs').then(r=>r.json());
    const tb = document.getElementById('rag-docs-body');
    if (tb) {
      tb.innerHTML = (d.docs || []).map(x => `<tr>
        <td><b>${esc(x.title)}</b><div class="muted mono txt-xs">${esc(x.doc_id)}${x.filename ? ' · '+esc(x.filename) : ''}</div></td>
        <td><span class="pill">${esc(x.category)}</span> ${(x.domain_tags||[]).map(t=>`<span class="chip">${esc(t)}</span>`).join(' ')}</td>
        <td class="mono">${x.chunk_count} chunks · ${Math.round((x.char_count||0)/1024*10)/10} KB</td>
        <td class="mono txt-sm">${esc(x.updated_at_wib||'-')}</td>
        <td><button class="btn sm danger" onclick="delRagDoc('${esc(x.doc_id)}')">Del</button></td>
      </tr>`).join('') || '<tr><td colspan="5" class="muted">No RAG knowledge base documents indexed yet. Upload an SOP, runbook, or advisory above.</td></tr>';
    }
  } catch (e) {}
}
async function uploadRagDoc() {
  const f = document.getElementById('rag-file')?.files?.[0];
  if (!f) { showToast('Choose a file first (.md/.txt/.pdf/.json/.yaml).', 'warn'); return; }
  const fd = new FormData();
  fd.append('file', f);
  fd.append('title', document.getElementById('rag-title').value.trim() || f.name);
  fd.append('category', document.getElementById('rag-cat').value);
  fd.append('domain_tags', document.getElementById('rag-tags').value.trim() || 'siem');
  const r = await fetch('/rastro-api/rag/docs', { method:'POST', body: fd });
  const d = await r.json();
  if (!r.ok) { showToast(d.error || 'Upload failed', 'crit'); return; }
  document.getElementById('rag-title').value = ''; document.getElementById('rag-file').value = '';
  showToast(`Indexed '${d.doc.title}' (${d.doc.chunk_count} chunks).`);
  loadRagDocs();
}
async function saveRagTextDoc() {
  const title = document.getElementById('rag-title').value.trim(), content = document.getElementById('rag-content').value.trim();
  if (!title || !content) { showToast('Title & Content are required.', 'warn'); return; }
  const r = await fetch('/rastro-api/rag/docs', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({
    title, content, category: document.getElementById('rag-cat').value, domain_tags: document.getElementById('rag-tags').value.trim(),
  })});
  const d = await r.json();
  if (!r.ok) { showToast(d.error || 'Failed', 'crit'); return; }
  document.getElementById('rag-title').value = ''; document.getElementById('rag-content').value = '';
  showToast(`Indexed '${d.doc.title}' (${d.doc.chunk_count} chunks).`);
  loadRagDocs();
}
async function delRagDoc(did) { await fetch(`/rastro-api/rag/docs/${encodeURIComponent(did)}`, {method:'DELETE'}); loadRagDocs(); }
async function testRagAndWebSearch() {
  const q = document.getElementById('rag-test-q').value.trim(), out = document.getElementById('rag-test-out');
  if (!q) return;
  out.textContent = 'Searching RAG Knowledge Base + checking Live Internet fallback...';
  const [ragR, webR] = await Promise.all([
    fetch('/rastro-api/rag/search', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({query: q, top_k: 4})}).then(r=>r.json()),
    fetch('/rastro-api/web-intel/search', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({query: q, max_results: 4})}).then(r=>r.json()),
  ]);
  out.innerHTML = `<div class="mb-8"><b>RAG Hits (${(ragR.hits||[]).length} · Best Score: ${ragR.best_score||0}):</b><br/>` +
    ((ragR.hits||[]).map(h => `<div class="mt-4"><span class="pill ok">${h.score}</span> <b>${esc(h.doc_title)}</b>: <span class="muted">${esc(String(h.snippet||'').slice(0,220))}</span></div>`).join('') || '<span class="muted">No RAG document matches.</span>') +
    `</div><div class="border-t pt-8"><b>Live Internet Search (${esc((webR.sources_queried||[]).join(', ')||'none')}):</b><br/>` +
    ((webR.results||[]).map(w => `<div class="mt-4"><span class="pill info">${esc(w.source)}</span> <a href="${esc(w.url)}" target="_blank" class="txt-accent">${esc(w.title)}</a><div class="muted txt-xs">${esc(String(w.snippet||'').slice(0,180))}</div></div>`).join('') || '<span class="muted">No Internet results.</span>') + `</div>`;
}

async function sendChat(preset) {
  const inp = document.getElementById('chat-in'), msg = preset || inp.value.trim(); if (!msg) return;
  if (!preset) inp.value = '';
  const mode = document.getElementById('chat-mode')?.value || 'copilot';
  const webMode = document.getElementById('chat-web-mode')?.value || 'auto';
  const tid = document.getElementById('active-tenant')?.value || 'rastro-hq';
  const box = document.getElementById('chat-box');
  box.innerHTML += `<div class="msg user">${esc(msg)}</div>`;
  const wid = 'w-' + Date.now();
  box.innerHTML += `<div id="${wid}" class="msg ai">${mode === 'orchestrator' ? 'Running Tiered L1 -> L2 Scoped MCP -> RAG/Web -> L3 SOC Manager Orchestration...' : 'Querying ClickHouse + RAG + Live Web Fallback...'}</div>`;
  box.scrollTop = box.scrollHeight;
  const ep = mode === 'orchestrator' ? '/rastro-api/orchestrator/run' : '/rastro-api/ai/chat';
  const bodyPayload = mode === 'orchestrator'
    ? { prompt: msg, tenant_id: tid, range: '24h', web_fallback_mode: webMode }
    : { message: msg, skill: document.getElementById('chat-skill').value, tenant_id: tid, web_fallback_mode: webMode };
  const r = await fetch(ep, { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(bodyPayload) });
  const d = await r.json();
  if (!r.ok) document.getElementById(wid).textContent = 'Error: ' + (d.error || r.status);
  else {
    let extra = '';
    if (d.stages && d.stages.length) {
      extra += `<div class="mb-8"><div class="txt-xs fw-700 muted mb-4">ORCHESTRATION TRACE (TIERED L1–L3)</div>` +
        d.stages.map(st => `<div class="inc-step"><span class="pill info">${esc(st.agent_tier||'')}</span> <b>${esc(st.agent_name)}</b> <span class="mono txt-xs txt-accent">[${esc(st.model||st.model_slot)}]</span> <span class="mono txt-xs muted">MCP:${esc((st.mcp_scopes||[]).join(','))} · Tools:${esc((st.tools_used||[]).join(','))}</span></div>`).join('') + `</div>`;
    }
    if (d.policy_decisions && d.policy_decisions.length) {
      extra += `<div class="flex flex-wrap gap-4 mb-8">` + d.policy_decisions.map(p => `<span class="pill ${String(p.decision).startsWith('BLOCKED')?'crit':(p.decision==='ALLOW_AUTO'?'ok':'warn')}">${esc(p.action)}: ${esc(p.decision)}</span>`).join('') + `</div>`;
    }
    if ((d.rag_hits||[]).length || (d.web_results||[]).length) {
      extra += `<div class="inv-pivots mb-8">`;
      (d.rag_hits||[]).forEach(h => { extra += `<span class="pill ok">RAG: ${esc(h.doc_title)} (${h.score})</span>`; });
      (d.web_results||[]).forEach(w => { extra += `<a class="chip" href="${esc(w.url)}" target="_blank">Web[${esc(w.source)}]: ${esc(String(w.title||'').slice(0,42))}</a>`; });
      extra += `</div>`;
    }
    const meta = d.usage && d.usage.total_tokens ? { ...d.usage, model: d.model, latency_ms: d.latency_ms } : null;
    document.getElementById(wid).innerHTML = extra + renderRichHtml(d.reply || '', meta);
  }
  box.scrollTop = box.scrollHeight; loadHealth();
}
async function genReport() {
  const el = document.getElementById('exec-out'); el.textContent = 'Generating formatted HTML briefing...';
  const d = await fetch('/rastro-api/ai/executive-report', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({range:'24h'}) }).then(r=>r.json());
  if (d.error) { el.textContent = d.error; return; }
  const meta = d.usage && d.usage.total_tokens ? { ...d.usage, model: d.model, latency_ms: d.latency_ms } : null;
  el.innerHTML = renderRichHtml(d.report || '', meta);
}

/* ---------- IOC, CASES, AUTOMATION, APPROVALS ---------- */
async function loadIocs() {
  const d = await fetch('/rastro-api/iocs').then(r=>r.json());
  document.getElementById('ioc-body').innerHTML = (d.iocs||[]).map(x => `
    <tr>
      <td class="mono">${esc(x.added_at_wib)}</td>
      <td><span class="pill">${esc(x.ioc_type)}</span></td>
      <td class="mono"><b>${esc(x.ioc_value)}</b></td>
      <td class="mono">${esc(x.feed_source)}</td>
      <td><span class="lvl ${x.severity==='critical'?'crit':'high'}">${esc(x.severity)}</span></td>
      <td><b>${x.hit_count}</b></td>
      <td class="mono">${esc(x.last_swept_wib || '-')}</td>
      <td><button class="btn sm danger" onclick="delIoc('${esc(x.ioc_value)}')">Del</button></td>
    </tr>`).join('') || '<tr><td colspan="8" class="muted">Watchlist empty.</td></tr>';
}
async function importIocs() {
  const payload = document.getElementById('ioc-payload').value.trim(); if (!payload) return;
  const d = await fetch('/rastro-api/iocs', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ payload, feed_source: document.getElementById('ioc-feed').value, severity: document.getElementById('ioc-sev').value, tenant_id: document.getElementById('active-tenant')?.value || 'rastro-hq' }) }).then(r=>r.json());
  document.getElementById('ioc-payload').value = ''; loadIocs(); alert(`Imported ${d.imported || 0} IOCs.`);
}
async function delIoc(val) { await fetch(`/rastro-api/iocs/${encodeURIComponent(val)}`, {method:'DELETE'}); loadIocs(); }
async function runIocSweepNow() {
  const rng = document.getElementById('ioc-sweep-range').value, box = document.getElementById('ioc-sweep-out');
  box.textContent = `Sweeping historical ClickHouse telemetry (${rng})...`;
  const d = await fetch('/rastro-api/iocs/sweep', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({range: rng}) }).then(r=>r.json());
  const lines = [`### Retroactive Sweep (${d.range}) · ${d.swept_at_wib}`, `- **IOCs Checked:** ${d.iocs_checked} | **Total Historical Hits:** **${d.total_hits}**`];
  (d.matches||[]).forEach(m => lines.push(`- \`${m.ioc_value}\` (${m.ioc_type}): **${m.hit_count} hits** (latest: ${(m.sample_hits[0]||{}).ts_wib || '-'})`));
  box.innerHTML = renderRichHtml(lines.join('\n')); loadIocs();
}

let _casesCache = [], _activeInvestigationId = '', _invPickerOpen = false;
async function loadCases() {
  const tid = document.getElementById('active-tenant')?.value || '';
  const d = await fetch(`/rastro-api/cases?tenant_id=${encodeURIComponent(tid)}`).then(r=>r.json());
  _casesCache = d.cases || [];
  const k = d.kpis || {};
  if (document.getElementById('nav-case-cnt')) document.getElementById('nav-case-cnt').textContent = k.open || 0;
  const kEl = document.getElementById('case-kpis');
  if (kEl) {
    kEl.innerHTML = `
      <div class="kpi"><div class="lbl">Investigations</div><div class="val">${k.total||0}</div></div>
      <div class="kpi warn"><div class="lbl">Active / Open</div><div class="val txt-warn">${k.open||0}</div></div>
      <div class="kpi ok"><div class="lbl">Resolved</div><div class="val txt-ok">${k.resolved||0}</div></div>
      <div class="kpi sky"><div class="lbl">Avg MTTA / MTTR</div><div class="val txt-accent">${k.avg_mtta_min||0}m / ${k.avg_mttr_min||0}m</div></div>`;
  }
  if (!_activeInvestigationId || !_casesCache.some(c => c.case_id === _activeInvestigationId)) {
    _activeInvestigationId = _casesCache[0]?.case_id || '';
  }
  renderInvestigationList();
  renderActiveInvestigation();
}

function renderInvestigationList() {
  const box = document.getElementById('cases-list');
  if (!box) return;
  const stFilt = document.getElementById('inv-filter-status')?.value || '';
  const qFilt = (document.getElementById('inv-filter-q')?.value || '').trim().toLowerCase();
  const filtered = _casesCache.filter(c => {
    if (stFilt === 'ACTIVE') {
      if (!['OPEN', 'INVESTIGATING'].includes(c.status)) return false;
    } else if (stFilt && c.status !== stFilt) {
      return false;
    }
    if (qFilt) {
      const hay = `${c.case_id} ${c.title} ${c.entity_ip} ${c.assignee}`.toLowerCase();
      if (!hay.includes(qFilt)) return false;
    }
    return true;
  });
  box.innerHTML = filtered.length ? filtered.map(c => {
    const isAct = c.case_id === _activeInvestigationId;
    const sevCls = c.severity === 'critical' ? 'crit' : (c.severity === 'high' ? 'high' : 'med');
    const stCls = (c.status === 'RESOLVED' || c.status === 'CLOSED') ? 'ok' : (c.status === 'INVESTIGATING' ? 'info' : 'warn');
    const ev = c.evidence || [];
    const srcs = ev.map(x => String(x.source || '').toLowerCase());
    const hasL = srcs.some(s => s.includes('siem') || s.includes('syslog') || s.includes('wazuh'));
    const hasE = srcs.some(s => s.includes('edr') || s.includes('rtr') || s.includes('kernel'));
    const hasN = srcs.some(s => s.includes('ndr') || s.includes('extrahop'));
    const hasP = srcs.some(s => s.includes('pqc') || s.includes('exp') || s.includes('cis'));
    const conf = Number((c.brief && c.brief.confidence) || 0);
    return `<div class="case-list-row ${isAct ? 'active' : ''}" onclick="selectInvestigation('${esc(c.case_id)}')">
      <div class="flex justify-between items-center gap-6 mb-4">
        <span class="mono fw-700 txt-accent">${esc(c.case_id)}</span>
        <div class="flex gap-4">
          ${conf ? `<span class="pill">${conf}%</span>` : ''}
          <span class="lvl ${sevCls}">${esc(String(c.severity||'high').toUpperCase())}</span>
          <span class="pill ${stCls}">${esc(c.status)}</span>
        </div>
      </div>
      <div class="fw-600 txt-hi mb-4">${esc(c.title)}</div>
      <div class="flex justify-between items-center txt-xs muted mono">
        <span class="flex gap-4 items-center">
          <span class="src-badge ${hasL?'on':''}" title="Logs">L</span>
          <span class="src-badge ${hasE?'on':''}" title="EDR">E</span>
          <span class="src-badge ${hasN?'on':''}" title="NDR">N</span>
          <span class="src-badge ${hasP?'on':''}" title="Posture">P</span>
          <span>${esc(c.entity_ip || 'No Entity IP')} · ${ev.length}</span>
        </span>
        <span>${esc(c.created_at_wib || '')}</span>
      </div>
    </div>`;
  }).join('') : '<div class="muted txt-sm p-10">No investigations match current filter. Click "+ New Investigation" to open one and collect detections.</div>';
  const endedBox = document.getElementById('cases-recently-ended');
  if (endedBox) {
    const ended = _casesCache.filter(c => ['CONTAINED', 'RESOLVED', 'CLOSED', 'STOPPED'].includes(c.status)).slice(0, 5);
    endedBox.innerHTML = ended.length ? ended.map(c => `
      <div class="mc-verdict-row" onclick="selectInvestigation('${esc(c.case_id)}')">
        <span class="mono txt-accent">${esc(c.case_id)}</span>
        <span class="pill">${esc(c.status)}</span>
      </div>`).join('') : '<span class="muted">No concluded cases yet.</span>';
  }
}

function selectInvestigation(cid) {
  _activeInvestigationId = cid;
  _invPickerOpen = false;
  renderInvestigationList();
  renderActiveInvestigation();
}

function renderActiveInvestigation() {
  const pane = document.getElementById('inv-detail-pane');
  if (!pane) return;
  const c = _casesCache.find(x => x.case_id === _activeInvestigationId);
  if (!c) {
    pane.innerHTML = '<div class="muted txt-sm">No investigation selected. Click <b>+ New Investigation</b> above or collect detections from <b>Tuning &amp; Rules -> Incident Stories</b>.</div>';
    return;
  }
  setTimeout(() => { if (typeof loadCaseWorkspace === 'function') loadCaseWorkspace(c.case_id); }, 10);
  const evRows = (c.evidence || []).map((ev, idx) => {
    const mts = (ev.mitre_ids || []).map(m => `<span class="chip" onclick="jumpSearch('mitre:${esc(m)}')">${esc(m)}</span>`).join(' ');
    const lvl = Number(ev.rule_level || 0);
    return `<tr>
      <td class="mono txt-sm">${esc(ev.ts_wib || fmtWIB(ev.ts) || '-')}</td>
      <td><span class="pill">${esc(String(ev.source||'siem').toUpperCase())}</span>${ev.rule_id ? `<div class="mono txt-xs muted">${esc(ev.rule_id)}</div>` : ''}</td>
      <td><span class="lvl ${lvlClass(lvl)}">L${lvl}</span></td>
      <td><b>${esc(ev.title || '-')}</b>${ev.rule_name ? `<div class="muted txt-xs">Rule: ${esc(ev.rule_name)}</div>` : ''}</td>
      <td class="mono txt-sm">${esc(ev.entity_ip || '-')}</td>
      <td>${mts || '<span class="muted">-</span>'}</td>
      <td><button class="btn sm danger" onclick="detachEvidenceItem('${esc(c.case_id)}', ${idx})">Remove</button></td>
    </tr>`;
  }).join('') || '<tr><td colspan="7" class="muted">No detections collected yet. Click "+ Collect Detections (Correlation &amp; Retrospection)" below to attach findings.</td></tr>';

  const notesHtml = (c.notes || []).slice().reverse().map(n => `
    <div class="inc-step">
      <span class="mono txt-accent">${esc(n.ts_wib || '-')}</span>
      <span class="pill">${esc(n.author || 'analyst')}</span>
      <span class="txt-hi">${esc(n.note || '')}</span>
    </div>`).join('') || '<div class="muted txt-sm">No investigation notes recorded yet.</div>';

  const mitreTags = (c.mitre_techniques || []).map(m => `<span class="chip" onclick="jumpSearch('mitre:${esc(m)}')">${esc(m)}</span>`).join(' ');
  const srcTags = (c.sources || []).map(s => `<span class="pill ok">${esc(String(s).toUpperCase())}</span>`).join(' ');

  pane.innerHTML = `
    <div class="card-hdr">
      <div>
        <div class="flex items-center gap-8 flex-wrap">
          <span class="mono fw-700 txt-accent">${esc(c.case_id)}</span>
          <span class="pill ${c.sla_status==='BREACHED'?'crit':'ok'}">${esc(c.sla_status)} (${c.sla_minutes}m)</span>
          <span class="mono txt-xs muted">MTTA: ${c.mtta_minutes??'-'}m · MTTR: ${c.mttr_minutes??'-'}m</span>
        </div>
        <div class="muted txt-xs mono mt-4">Opened: ${esc(c.created_at_wib||'-')} · Updated: ${esc(c.updated_at_wib||'-')} · Tenant: ${esc(c.tenant_id||'rastro-hq')}</div>
      </div>
      <div class="action-row">
        <a class="btn sm good" href="/rastro-api/reports/case/${encodeURIComponent(c.case_id)}.html" target="_blank">HTML / Print PDF</a>
        <a class="btn sm" href="/rastro-api/reports/case/${encodeURIComponent(c.case_id)}.html?download=1">Download .html</a>
        <button class="btn sm" onclick="go('replay'); document.getElementById('rp-case-filter').value='${esc(c.case_id)}'; loadReplayView()">Open Replay</button>
        <button class="btn sm danger" onclick="deleteActiveInvestigation('${esc(c.case_id)}')">Delete</button>
      </div>
    </div>

    <div id="case-ws3-root" class="mb-12"><div class="muted txt-sm">Loading 3-column forensic case workspace...</div></div>

    <details class="disclosure-box mt-8">
      <summary><span>Case Metadata Editor, Detection Collector &amp; Notes (${(c.evidence||[]).length} Detections · ${(c.notes||[]).length} Notes)</span><span class="mono txt-xs muted">Expand to edit</span></summary>
    <div class="grid-2 gap-8 mb-8">
      <div class="field"><label>Investigation Title</label><input id="inv-ed-title" type="text" value="${esc(c.title)}" /></div>
      <div class="field"><label>Primary Entity IPs (e.g. ip1 &lt;-&gt; ip2)</label><input id="inv-ed-ip" type="text" class="mono" value="${esc(c.entity_ip||'')}" /></div>
    </div>
    <div class="kpi-grid mb-8" style="background:var(--input-bg)">
      <div class="p-10"><label class="txt-xs muted" style="display:block;margin-bottom:3px">Status</label>
        <select id="inv-ed-status" class="w-full">${['OPEN','INVESTIGATING','CONTAINED','RESOLVED','CLOSED'].map(st=>`<option value="${st}" ${c.status===st?'selected':''}>${st}</option>`).join('')}</select>
      </div>
      <div class="p-10"><label class="txt-xs muted" style="display:block;margin-bottom:3px">Severity</label>
        <select id="inv-ed-sev" class="w-full">${['critical','high','medium','low'].map(sv=>`<option value="${sv}" ${c.severity===sv?'selected':''}>${sv.toUpperCase()}</option>`).join('')}</select>
      </div>
      <div class="p-10"><label class="txt-xs muted" style="display:block;margin-bottom:3px">Assignee</label>
        <input id="inv-ed-assignee" type="text" value="${esc(c.assignee||'')}" />
      </div>
      <div class="p-10"><label class="txt-xs muted" style="display:block;margin-bottom:3px">SLA (Minutes)</label>
        <input id="inv-ed-sla" type="number" min="5" max="10080" value="${Number(c.sla_minutes||60)}" />
      </div>
    </div>
    <div class="field"><label>Investigation Summary / Root-Cause Analysis</label><textarea id="inv-ed-summary" rows="3">${esc(c.summary || c.ai_report_md || '')}</textarea></div>
    <div class="flex flex-wrap justify-between items-center gap-8 mb-12">
      <div class="flex flex-wrap gap-6 items-center">${srcTags} ${mitreTags}</div>
      <button class="btn primary sm" onclick="saveInvestigationEdits('${esc(c.case_id)}')">Save Investigation Changes</button>
    </div>

    <div class="border-t pt-8 mb-12">
      <div class="card-hdr mb-8">
        <h4 class="m-0">Collected Detections &amp; Evidence (${(c.evidence||[]).length})</h4>
        <button class="btn sm good" onclick="toggleInvAttachPicker('${esc(c.case_id)}')">+ Collect Detections (Correlation &amp; Retrospection)</button>
      </div>
      <div id="inv-attach-panel" class="inv-picker hidden">
        <div class="flex justify-between items-center gap-8 mb-8 flex-wrap">
          <b class="txt-sm">Select Correlation / Retrospection Stories to Collect:</b>
          <div class="flex gap-6">
            <button class="btn sm" onclick="runRetroAndReloadPicker('${esc(c.case_id)}')">Run Retrospection Scan</button>
            <button class="btn sm primary" onclick="attachSelectedToInvestigation('${esc(c.case_id)}')">Attach Selected Detections</button>
          </div>
        </div>
        <div id="inv-attach-list" class="muted txt-sm">Loading correlated detections...</div>
      </div>
      <div class="tbl-wrap" style="max-height:320px">
        <table>
          <thead><tr><th>Time (WIB)</th><th>Source / Rule</th><th>Lvl</th><th>Detection Title</th><th>Entity IP</th><th>MITRE</th><th>Action</th></tr></thead>
          <tbody>${evRows}</tbody>
        </table>
      </div>
    </div>

    <div class="border-t pt-8">
      <h4 class="m-0 mb-8">Analyst Investigation Log</h4>
      <div class="flex gap-6 mb-8 flex-wrap">
        <input id="inv-note-in" type="text" class="search-input" placeholder="Record investigation finding, hypothesis, or action (saved with WIB timestamp)..." onkeydown="if(event.key==='Enter') addCaseNoteInline('${esc(c.case_id)}')" />
        <button class="btn primary sm" onclick="addCaseNoteInline('${esc(c.case_id)}')">+ Add Note</button>
      </div>
      <div class="inc-steps scroll-240">${notesHtml}</div>
    </div>
    </details>`;
}

async function _populateCorrelationPicker(targetElId) {
  const box = document.getElementById(targetElId);
  if (!box) return;
  box.innerHTML = '<span class="muted txt-sm">Loading Correlation & Retrospection stories...</span>';
  try {
    const d = await fetch('/rastro-api/correlations/incidents').then(r=>r.json());
    const stories = d.incidents || [];
    if (!stories.length) {
      box.innerHTML = '<span class="muted txt-sm">No correlated/retrospective stories found in ClickHouse yet. Click "Run Retrospection Scan" to evaluate rules over telemetry.</span>';
      return;
    }
    box.innerHTML = stories.map(inc => `
      <label class="flex items-start gap-8 p-10 mb-4" style="background:var(--surface);border:1px solid var(--border);border-radius:4px;cursor:pointer">
        <input type="checkbox" class="${targetElId}-cb" value="${esc(inc.incident_id)}" style="margin-top:2px" />
        <div class="flex-1">
          <div class="flex flex-wrap items-center gap-6">
            <span class="lvl ${inc.severity==='critical'?'crit':'high'}">${esc(String(inc.severity||'high').toUpperCase())}</span>
            <b class="txt-hi">${esc(inc.rule_name)}</b>
            <span class="mono txt-xs muted">${esc(inc.entity_ip)} · ${inc.event_count} events · ${esc(inc.last_seen_wib || fmtWIB(inc.last_seen))}</span>
          </div>
          <div class="txt-xs muted mt-4">${esc(String(inc.story_summary||'').slice(0,140))}</div>
        </div>
      </label>`).join('');
  } catch (e) {
    box.innerHTML = '<span class="txt-crit txt-sm">Failed to load correlation stories.</span>';
  }
}

function toggleNewInvestigationForm(forceState) {
  const box = document.getElementById('inv-create-box');
  if (!box) return;
  const show = forceState !== undefined ? forceState : box.classList.contains('hidden');
  box.classList.toggle('hidden', !show);
  if (show) _populateCorrelationPicker('inv-new-corr-list');
}

async function saveNewInvestigation() {
  const title = document.getElementById('inv-new-title')?.value.trim();
  if (!title) { showToast('Investigation Title is required.', 'warn'); return; }
  const incIds = Array.from(document.querySelectorAll('.inv-new-corr-list-cb:checked')).map(c => c.value);
  const r = await fetch('/rastro-api/cases', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({
    title,
    severity: document.getElementById('inv-new-sev')?.value || 'high',
    entity_ip: document.getElementById('inv-new-ip')?.value.trim() || '',
    summary: document.getElementById('inv-new-summary')?.value.trim() || '',
    incident_ids: incIds,
    tenant_id: document.getElementById('active-tenant')?.value || 'rastro-hq',
  })});
  const d = await r.json();
  if (!r.ok) { showToast(d.error || 'Failed to create investigation', 'crit'); return; }
  document.getElementById('inv-new-title').value = '';
  document.getElementById('inv-new-ip').value = '';
  document.getElementById('inv-new-summary').value = '';
  toggleNewInvestigationForm(false);
  _activeInvestigationId = d.case?.case_id || '';
  showToast(`Created investigation ${_activeInvestigationId}.`);
  loadCases(); loadHealth();
}

async function saveInvestigationEdits(cid) {
  const payload = {
    title: document.getElementById('inv-ed-title')?.value.trim(),
    entity_ip: document.getElementById('inv-ed-ip')?.value.trim(),
    status: document.getElementById('inv-ed-status')?.value,
    severity: document.getElementById('inv-ed-sev')?.value,
    assignee: document.getElementById('inv-ed-assignee')?.value.trim(),
    sla_minutes: Number(document.getElementById('inv-ed-sla')?.value || 60),
    summary: document.getElementById('inv-ed-summary')?.value,
  };
  const r = await fetch(`/rastro-api/cases/${encodeURIComponent(cid)}`, { method:'PATCH', headers:{'Content-Type':'application/json'}, body: JSON.stringify(payload) });
  const d = await r.json();
  if (!r.ok) { showToast(d.error || 'Failed to update investigation', 'crit'); return; }
  showToast(`Saved changes to ${cid}.`);
  loadCases(); loadHealth();
}

async function deleteActiveInvestigation(cid) {
  if (!confirm(`Delete investigation ${cid} permanently from ClickHouse?`)) return;
  const r = await fetch(`/rastro-api/cases/${encodeURIComponent(cid)}`, { method:'DELETE' });
  if (!r.ok) { showToast('Failed to delete investigation', 'crit'); return; }
  if (_activeInvestigationId === cid) _activeInvestigationId = '';
  showToast(`Deleted investigation ${cid}.`);
  loadCases(); loadHealth();
}

function toggleInvAttachPicker(cid) {
  const p = document.getElementById('inv-attach-panel');
  if (!p) return;
  _invPickerOpen = p.classList.contains('hidden');
  p.classList.toggle('hidden', !_invPickerOpen);
  if (_invPickerOpen) _populateCorrelationPicker('inv-attach-list');
}

async function runRetroAndReloadPicker(cid) {
  await fetch('/rastro-api/correlations/retrospect', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({range:'30d', save:true}) });
  _populateCorrelationPicker('inv-attach-list');
  showToast('Retrospection scan refreshed correlated stories.');
}

async function attachSelectedToInvestigation(cid) {
  const ids = Array.from(document.querySelectorAll('.inv-attach-list-cb:checked')).map(c => c.value);
  if (!ids.length) { showToast('Select at least one detection to attach.', 'warn'); return; }
  const r = await fetch(`/rastro-api/cases/${encodeURIComponent(cid)}/attach`, { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({incident_ids: ids}) });
  const d = await r.json();
  if (!r.ok) { showToast(d.error || 'Attach failed', 'crit'); return; }
  showToast(`Attached ${ids.length} detection story(s) to ${cid}.`);
  loadCases();
}

async function detachEvidenceItem(cid, idx) {
  const r = await fetch(`/rastro-api/cases/${encodeURIComponent(cid)}/detach`, { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({index: idx}) });
  if (!r.ok) { showToast('Failed to remove detection', 'crit'); return; }
  showToast('Removed detection from investigation.');
  loadCases();
}

async function addCaseNoteInline(cid) {
  const inp = document.getElementById('inv-note-in');
  const note = inp?.value.trim();
  if (!note) return;
  await fetch(`/rastro-api/cases/${encodeURIComponent(cid)}/notes`, { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({note}) });
  inp.value = '';
  showToast('Investigation note recorded (WIB).');
  loadCases();
}

function showToast(msg, kind='ok', ms=3800) {
  const box = document.getElementById('toast-stack');
  if (!box) return;
  const el = document.createElement('div');
  el.className = 'toast ' + kind;
  el.textContent = String(msg || '');
  box.appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; el.style.transition = 'opacity 0.2s'; setTimeout(() => el.remove(), 220); }, ms);
}

const CMDK_ITEMS = [
  { label: 'Agentic SOC — Mission Control', hint: 'Waiting for You, Triage & Verdicts', run: () => go('overview') },
  { label: 'Agentic SOC — Human-First Triage', hint: 'Device kill-chain groups & queue', run: () => go('triage') },
  { label: 'Agentic SOC — Investigations (3-Col)', hint: 'Brief, Hypotheses, Would Settle It & Replay', run: () => go('cases') },
  { label: 'Agentic SOC — HITL Approvals Gate', hint: 'Approve containment & remediation', run: () => go('approvals') },
  { label: 'Agentic SOC — Hunt & Deep Hunt', hint: 'Bounded multi-round hunt & metric compare', run: () => go('hunt') },
  { label: 'Agentic SOC — Context Graph', hint: 'Entity graph, Table & Path analysis', run: () => go('context-graph') },
  { label: 'Agentic SOC — Playbooks & Agents', hint: 'Custom agents, RAG & SKILL.md SOPs', run: () => go('advisor') },
  { label: 'Agentic SOC — Provenance Reports', hint: '3-col SHA-256 checksummed reports & PDF/HTML', run: () => go('reports') },
  { label: 'Agentic SOC — Executive Slides (.pptx)', hint: 'Board decks + speaker notes export', run: () => go('slides') },
  { label: 'Agentic SOC — Forensic Replay', hint: 'Step-by-step audit & tool timeline', run: () => go('replay') },
  { label: 'Agentic SOC — How RastroSOC is Built (Tech Stack)', hint: 'Architecture, AI layer & guardrails', run: () => go('tech-stack') },
  { label: 'SIEM & Threat Intel — Log Explorer', hint: 'Simple Search DSL & WIB histogram', run: () => go('search') },
  { label: 'SIEM & Threat Intel — Tuning & Rules', hint: 'Attack Mindmap, Sigma, correlation & RBA', run: () => go('correlations') },
  { label: 'SIEM & Threat Intel — NDR Detections (ExtraHop)', hint: 'Network CEF telemetry', run: () => go('ndr') },
  { label: 'SIEM & Threat Intel — MITRE ATT&CK Coverage', hint: '14 Enterprise tactics matrix', run: () => go('mitre') },
  { label: 'SIEM & Threat Intel — IOC Sweep & Threat Intel', hint: 'STIX / MISP watchlist sweep', run: () => go('iocs') },
  { label: 'EDR & Active Response — EDR Fleet & RTR', hint: 'Sensors, RTR shell, IOAs & installers', run: () => go('edr') },
  { label: 'Exposure, CWPP & PQC — Exposure & Vuln Management', hint: 'OS/App SBOM CVEs, CIS posture, Open Ports', run: () => go('exposure') },
  { label: 'Exposure, CWPP & PQC — CWPP (Cloud & K8s)', hint: 'DaemonSet v1.4.0, Lambda Ext & containers', run: () => go('cwpp') },
  { label: 'Exposure, CWPP & PQC — Posture & PQC (CBOM)', hint: 'ML-KEM, Certificates, Cyber Hygiene, Coverage', run: () => go('pqc') },
  { label: 'Platform — Integrations & Seams', hint: 'Zero-copy pull seams', run: () => go('seams') },
  { label: 'Platform — SOAR, Drift & Automation', hint: 'Playbooks, ticketing, K8s & serverless', run: () => go('automation') },
  { label: 'Platform — Governance, Compliance & Users', hint: 'RBAC, 2FA, FinOps & Audit Ledger', run: () => go('governance') },
  { label: 'Platform — Settings & Connectors', hint: 'Models, auth flows & webhooks', run: () => go('settings') },
  { label: 'Platform — Documentation Portal', hint: 'Interactive guides & Mermaid architecture', run: () => go('docs') },
  { label: 'Action: Trigger Rust Agent Exposure Scan', hint: 'Run live CVE + CIS + SBOM scan', run: () => { go('exposure'); triggerAgentExposureScan(''); } },
  { label: 'Action: Check Exposure Drifts Now', hint: 'Detect port/KEV/CIS/TLS regressions', run: () => { go('automation'); switchTab('auto','auto-drift-tab',null); checkDriftsNow(); } },
  { label: 'Action: Sync CISA KEV Feed', hint: 'Refresh Known Exploited CVEs', run: () => { go('exposure'); syncKevFeed(); } },
  { label: 'Action: Open Full Docs Portal (/rastro-docs/)', hint: 'New tab', run: () => window.open('/rastro-docs/', '_blank') },
];
let _cmdkFiltered = CMDK_ITEMS.slice(), _cmdkIdx = 0;
function openCmdK() {
  const bd = document.getElementById('cmdk-backdrop');
  if (!bd) return;
  bd.classList.add('open');
  const inp = document.getElementById('cmdk-input');
  inp.value = '';
  filterCmdK('');
  setTimeout(() => inp.focus(), 20);
}
function closeCmdK() { document.getElementById('cmdk-backdrop')?.classList.remove('open'); }
function filterCmdK(q) {
  const ql = String(q || '').toLowerCase().trim();
  _cmdkFiltered = ql ? CMDK_ITEMS.filter(x => x.label.toLowerCase().includes(ql) || x.hint.toLowerCase().includes(ql)) : CMDK_ITEMS.slice();
  _cmdkIdx = 0;
  renderCmdK();
}
function renderCmdK() {
  const box = document.getElementById('cmdk-list');
  if (!box) return;
  box.innerHTML = _cmdkFiltered.map((it, i) => `<div class="cmdk-item ${i===_cmdkIdx?'sel':''}" onclick="execCmdK(${i})"><span>${esc(it.label)}</span><small>${esc(it.hint)}</small></div>`).join('') || '<div class="cmdk-item"><span>No matching view or action</span></div>';
}
function execCmdK(idx) {
  const it = _cmdkFiltered[idx];
  closeCmdK();
  if (it && typeof it.run === 'function') it.run();
}
document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); openCmdK(); return; }
  const bd = document.getElementById('cmdk-backdrop');
  if (!bd || !bd.classList.contains('open')) return;
  if (e.key === 'Escape') { closeCmdK(); return; }
  if (e.key === 'ArrowDown') { e.preventDefault(); _cmdkIdx = Math.min(_cmdkFiltered.length - 1, _cmdkIdx + 1); renderCmdK(); }
  else if (e.key === 'ArrowUp') { e.preventDefault(); _cmdkIdx = Math.max(0, _cmdkIdx - 1); renderCmdK(); }
  else if (e.key === 'Enter') { e.preventDefault(); execCmdK(_cmdkIdx); }
});

function showAutoBanner(msg, isErr=false) {
  showToast(msg, isErr ? 'crit' : 'ok');
  const el = document.getElementById('auto-banner');
  if (!el) return;
  el.style.display = 'block';
  el.style.borderColor = isErr ? 'var(--crit)' : 'var(--ok)';
  el.textContent = msg;
}
async function loadAutomation() {
  const [d, pbs, runs, drifts, tk, man] = await Promise.all([
    fetch('/rastro-api/automation/status').then(r=>r.json()),
    fetch('/rastro-api/playbooks').then(r=>r.json()),
    fetch('/rastro-api/playbooks/runs').then(r=>r.json()),
    fetch('/rastro-api/exposure/drifts').then(r=>r.json()),
    fetch('/rastro-api/ticketing/config').then(r=>r.json()),
    fetch('/rastro-assets/rastro-agent-manifest.json').then(r=>r.ok?r.json():{}).catch(()=>({})),
  ]);
  const sensors = d.sensors || [], st = d.scheduler_state || {}, ret = st.last_retrospect_summary || {};
  document.getElementById('auto-kpis').innerHTML = `
    <div class="kpi ok"><div class="lbl">Sensors Online</div><div class="val txt-ok">${sensors.filter(s=>s.status==='ONLINE').length}</div></div>
    <div class="kpi crit"><div class="lbl">Degraded / Silent</div><div class="val txt-crit">${sensors.filter(s=>s.status!=='ONLINE').length}</div></div>
    <div class="kpi"><div class="lbl">Last Auto-Retrospect</div><div class="val" style="font-size:13px;margin-top:8px">${esc(ret.ran_at_wib || 'Pending cycle')}</div></div>
    <div class="kpi sky"><div class="lbl">Auto-Retrospect Hits</div><div class="val txt-accent">${ret.incidents_found ?? 0}</div></div>`;
  document.getElementById('hb-body').innerHTML = sensors.map(s => `
    <tr class="clickable" onclick="openSensorFromAnywhere('${esc(s.source_ip)}')">
      <td class="mono txt-accent"><b>${esc(s.source_ip)}</b></td>
      <td><span class="pill">${esc((s.source_type||'').toUpperCase())}</span></td>
      <td><span class="pill ${s.status==='ONLINE'?'ok':(s.status==='DEGRADED'?'warn':'crit')}">${esc(s.status)}</span></td>
      <td class="mono">${esc(s.last_event_wib)}</td>
      <td class="mono">${s.silence_minutes}m</td>
      <td>${s.events_1h}</td>
      <td>${s.events_24h}</td>
    </tr>`).join('') || '<tr><td colspan="7" class="muted">No sensors discovered yet</td></tr>';
  if (document.getElementById('auto-manifest-box')) document.getElementById('auto-manifest-box').textContent = JSON.stringify(man, null, 2);

  const pbList = pbs.playbooks || [];
  document.getElementById('soar-pb-tb').innerHTML = pbList.map(p => `<tr>
    <td><strong>${esc(p.id)}</strong><div class="muted txt-sm">${esc(p.name)}</div></td>
    <td class="mono txt-sm">${esc((p.trigger_sources||[]).join(', ') || '*')} (lvl&gt;=${p.min_level||0})</td>
    <td class="mono txt-sm">${esc((p.actions||[]).join(', '))}</td>
    <td><button class="btn sm primary" onclick="runPlaybookNow('${esc(p.id)}')">Run Playbook</button></td>
  </tr>`).join('');
  document.getElementById('soar-runs-tb').innerHTML = (runs.runs || []).map(r => `<tr>
    <td class="mono txt-sm">${esc(r.ts_wib)}</td>
    <td class="mono">${esc(r.playbook_id)}</td>
    <td>${esc(r.trigger_source)}</td>
    <td><span class="pill ${r.status==='completed'?'ok':'info'}">${esc(r.status)}</span></td>
    <td>${r.actions_executed}</td>
    <td class="mono">${r.duration_ms} ms</td>
    <td>${esc(r.actor)}</td>
  </tr>`).join('') || '<tr><td colspan="7" class="muted">No SOAR runs yet.</td></tr>';
  document.getElementById('drift-tb').innerHTML = (drifts.drifts || []).map(dr => `<tr>
    <td class="mono txt-sm">${esc(dr.ts_wib)}</td>
    <td><strong>${esc(dr.hostname)}</strong> <span class="muted mono">${esc(dr.ip)}</span></td>
    <td><span class="pill warn">${esc(dr.drift_type)}</span></td>
    <td><span class="pill ${dr.severity==='critical'?'crit':'warn'}">${esc(dr.severity)}</span></td>
    <td>${esc(dr.title)}</td>
    <td>${dr.notified ? 'Yes' : 'No'}</td>
  </tr>`).join('') || '<tr><td colspan="6" class="muted">No exposure drifts recorded yet.</td></tr>';

  const tcfg = tk.ticketing || {};
  document.getElementById('tk-prov').value = tcfg.provider || 'jira';
  document.getElementById('tk-url').value = tcfg.base_url || '';
  document.getElementById('tk-proj').value = tcfg.project_key || 'SEC';
  document.getElementById('tk-tok').value = tcfg.api_token || '';
  document.getElementById('tk-en').checked = !!tcfg.enabled;
}

function showCwppBanner(msg, isErr=false) {
  showToast(msg, isErr ? 'crit' : 'ok');
  const el = document.getElementById('cwpp-action-banner');
  if (!el) return;
  el.style.display = 'block';
  el.style.borderColor = isErr ? 'var(--crit)' : 'var(--ok)';
  el.textContent = msg;
}

let _cachedK8sYaml = '';
async function loadCwppCloud() {
  try {
    const [wl, ds, cc] = await Promise.all([
      fetch('/rastro-api/cwpp/workloads').then(r=>r.json()),
      fetch('/rastro-api/cwpp/k8s-daemonset').then(r=>r.json()),
      fetch('/rastro-api/cloud/config').then(r=>r.json()),
    ]);
    if (document.getElementById('cld-tok')) document.getElementById('cld-tok').value = cc.cloud_ingest_token || '';
    const ms = (cc.cloud_connectors || {}).entra_id || {}, gw = (cc.cloud_connectors || {}).google_workspace || {};
    if (document.getElementById('cld-ms-tid')) document.getElementById('cld-ms-tid').value = ms.tenant_id || '';
    if (document.getElementById('cld-ms-cid')) document.getElementById('cld-ms-cid').value = ms.client_id || '';
    if (document.getElementById('cld-ms-sec')) document.getElementById('cld-ms-sec').value = ms.client_secret || '';
    if (document.getElementById('cld-ms-en')) document.getElementById('cld-ms-en').checked = !!ms.enabled;
    if (document.getElementById('cld-gws-tok')) document.getElementById('cld-gws-tok').value = gw.access_token || '';
    if (document.getElementById('cld-gws-en')) document.getElementById('cld-gws-en').checked = !!gw.enabled;

    _cachedK8sYaml = ds.yaml || '';
    const ext = ds.serverless_extension || {};
    if (ext.version && document.getElementById('sls-ext-badge')) {
      document.getElementById('sls-ext-badge').textContent = `rastro-serverless-ext v${ext.version}`;
    }
    if (ext.sha256 && document.getElementById('sls-ext-meta')) {
      const kb = Math.round((ext.size_bytes || 0) / 1024);
      document.getElementById('sls-ext-meta').innerHTML = `
        <div>Binary: <code>rastro-serverless-ext-linux-amd64</code> (${kb} KB) · SHA-256: <code>${esc(String(ext.sha256).slice(0,16))}...</code></div>
        <div>Endpoint: <code>POST ${esc(ds.server_url||'')}/rastro-api/ingest/serverless?provider=aws_lambda</code></div>`;
    }
    const sum = wl.summary || {};
    if (document.getElementById('cwpp-k-tot')) document.getElementById('cwpp-k-tot').textContent = sum.total || 0;
    if (document.getElementById('cwpp-k-hosts')) document.getElementById('cwpp-k-hosts').textContent = `Across ${sum.hosts||0} host(s)`;
    if (document.getElementById('cwpp-k-priv')) document.getElementById('cwpp-k-priv').textContent = sum.privileged || 0;
    if (document.getElementById('cwpp-k-esc')) document.getElementById('cwpp-k-esc').textContent = sum.host_escape || 0;
    if (document.getElementById('cwpp-k-root')) document.getElementById('cwpp-k-root').textContent = sum.run_as_root || 0;
    if (document.getElementById('cwpp-summary-line')) {
      document.getElementById('cwpp-summary-line').textContent = `Containers: ${sum.total||0} across ${sum.hosts||0} host(s) · Privileged: ${sum.privileged||0} · Host Escape/Socket: ${sum.host_escape||0} · Run as Root: ${sum.run_as_root||0}`;
    }
    const tb = document.getElementById('cwpp-workloads-tb');
    const rows = wl.workloads || [];
    if (tb) {
      tb.innerHTML = rows.length ? rows.map(w => {
        const flags = (w.risk_flags || []).map(f => `<span class="pill ${f==='privileged'||f==='runtime_socket_mounted'?'crit':'warn'}">${esc(f)}</span>`).join(' ') || '<span class="pill ok">hardened</span>';
        const rCls = w.risk_score >= 60 ? 'crit' : (w.risk_score >= 25 ? 'warn' : 'ok');
        return `<tr>
          <td><strong>${esc(w.hostname)}</strong><div class="muted mono txt-sm">${esc(w.ip)}</div></td>
          <td><strong>${esc(w.container_name)}</strong><div class="muted mono txt-sm">${esc(w.pod_name)}</div></td>
          <td>${esc(w.namespace)} <span class="pill">${esc(w.runtime)}</span></td>
          <td class="mono txt-sm">${esc(w.image)}</td>
          <td>${flags}</td>
          <td><span class="pill ${rCls}">${w.risk_score}/100</span></td>
          <td class="mono txt-sm">${esc(w.scanned_wib||'-')}</td>
        </tr>`;
      }).join('') : '<tr><td colspan="7" class="muted">No running container workloads reported yet by rastro-agent sensors. Deploy DaemonSet or Docker host sensor v1.4.0+.</td></tr>';
    }
  } catch (e) {}
}
async function copyK8sDaemonSetYaml() {
  if (!_cachedK8sYaml) await loadCwppCloud();
  if (!_cachedK8sYaml) { showCwppBanner('DaemonSet YAML unavailable.', true); return; }
  await navigator.clipboard.writeText(_cachedK8sYaml);
  showCwppBanner('Copied K8s DaemonSet YAML (pre-filled with server URL & agent token).');
}
function downloadK8sDaemonSetYaml() {
  window.location.href = '/rastro-api/cwpp/k8s-daemonset?download=1';
}
async function copyServerlessSnippet() {
  const tok = document.getElementById('cld-tok')?.value || 'YOUR_INGEST_TOKEN';
  const sn = `RASTRO_SERVER_URL=https://10.100.31.111\nRASTRO_INGEST_TOKEN=${tok}\nRASTRO_PROVIDER=aws_lambda\nRASTRO_INSECURE=true`;
  await navigator.clipboard.writeText(sn);
  showCwppBanner('Copied Serverless CWPP environment variables to clipboard.');
}
async function runHeartbeatNow() { await fetch('/rastro-api/automation/run-heartbeat', {method:'POST'}); showToast('Sensor heartbeats checked.'); loadAutomation(); }
async function runRetroNow() { const d = await fetch('/rastro-api/automation/run-retrospect-now', {method:'POST'}).then(r=>r.json()); showToast(`Auto-retrospect scanned ${d.scanned_events} events -> ${d.incidents_found} stories.`); loadAutomation(); }
async function checkDriftsNow() {
  const d = await fetch('/rastro-api/exposure/drifts/check', {method:'POST'}).then(r=>r.json());
  showAutoBanner(`Drift check checked ${d.assets_checked||0} assets -> ${d.drifts_detected||0} drifts (${d.checked_at_wib||''}).`);
  loadAutomation();
}
async function triggerSelfUpdateAll(force) {
  const r = await fetch('/rastro-api/agent/self-update', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({force})});
  const d = await r.json();
  showAutoBanner(r.ok ? `Self-update result: ${JSON.stringify(d.results)}` : `Self-update error: ${d.error||r.status}`, !r.ok);
}
async function savePlaybookYaml() {
  const yaml = document.getElementById('soar-pb-yaml').value.trim();
  const r = await fetch('/rastro-api/playbooks', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({yaml})});
  const d = await r.json();
  showAutoBanner(r.ok ? `Saved playbook ${d.playbook?.id}` : `Playbook error: ${d.error||r.status}`, !r.ok);
  if (r.ok) loadAutomation();
}
async function runPlaybookNow(pbId) {
  const r = await fetch(`/rastro-api/playbooks/${encodeURIComponent(pbId)}/run`, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({})});
  const d = await r.json();
  showAutoBanner(r.ok ? `Playbook ${pbId} executed: ${JSON.stringify(d.runs)}` : `Error: ${d.error}`, !r.ok);
  if (r.ok) loadAutomation();
}
async function saveTicketingCfg() {
  const r = await fetch('/rastro-api/ticketing/config', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({
    provider: document.getElementById('tk-prov').value,
    base_url: document.getElementById('tk-url').value.trim(),
    project_key: document.getElementById('tk-proj').value.trim(),
    api_token: document.getElementById('tk-tok').value.trim(),
    enabled: document.getElementById('tk-en').checked,
  })});
  if (r.ok) showAutoBanner('Ticketing configuration saved.');
}
async function saveCloudCfg() {
  const r = await fetch('/rastro-api/cloud/config', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({
    entra_id: { enabled: document.getElementById('cld-ms-en').checked, tenant_id: document.getElementById('cld-ms-tid').value.trim(), client_id: document.getElementById('cld-ms-cid').value.trim(), client_secret: document.getElementById('cld-ms-sec').value.trim() },
    google_workspace: { enabled: document.getElementById('cld-gws-en').checked, access_token: document.getElementById('cld-gws-tok').value.trim() },
  })});
  if (r.ok) showCwppBanner('Cloud Identity poller settings saved.');
}
async function pollCloudNow() {
  const d = await fetch('/rastro-api/cloud/poll-now', {method:'POST'}).then(r=>r.json());
  showCwppBanner(`Cloud poll completed: ${d.polled_events ?? 0} event(s) ingested.`);
  loadCwppCloud();
}

async function loadApprovals() {
  const d = await fetch('/rastro-api/approvals').then(r=>r.json());
  document.getElementById('nav-apr-cnt').textContent = d.pending_count || 0;
  document.getElementById('apr-body').innerHTML = (d.approvals||[]).map((a, i) => {
    const badgeCls = a.status === 'APPROVED' ? 'ok' : (a.status === 'PENDING' ? 'warn' : 'crit');
    const controls = a.status === 'PENDING' ? `
      <select id="hv-${i}" style="margin-bottom:5px; width:100%">
        <option value="True Positive">Verdict: True Positive</option>
        <option value="False Positive">Verdict: False Positive</option>
        <option value="Benign">Verdict: Benign</option>
      </select>
      <input id="hn-${i}" type="text" placeholder="Optional note..." style="width:100%; margin-bottom:6px" />
      <div class="flex gap-6">
        <button class="btn sm good" onclick="decide('${esc(a.id)}','approve',${i})">Approve</button>
        <button class="btn sm danger" onclick="decide('${esc(a.id)}','reject',${i})">Reject</button>
      </div>` : `<div class="mono">${esc(a.decided_by)}<br/>Human: ${esc(a.human_verdict||'-')}<br/>${esc(a.execution_result||a.decision_note)}</div>`;
    return `<tr>
      <td class="mono">${esc(a.created_at_wib || fmtWIB(a.created_at))}<br/><span class="pill ${badgeCls}">${esc(a.status)}</span></td>
      <td><b>${esc(a.title)}</b><br/><span class="mono muted">${esc(a.cited_evidence)}</span></td>
      <td class="mono">Tier ${a.action_tier}: <b>${esc(a.action_type)}</b><br/>Target: ${esc(a.target)}</td>
      <td><span class="pill">${esc(a.ai_verdict)} (${a.ai_confidence}%)</span><br/><div class="mt-4">${esc(a.ai_summary)}</div></td>
      <td style="min-width:190px">${controls}</td>
    </tr>`;
  }).join('') || '<tr><td colspan="5" class="muted">No items in HITL Approval Queue yet.</td></tr>';
}
async function decide(id, decision, i) {
  const hv = document.getElementById('hv-' + i).value, note = document.getElementById('hn-' + i).value;
  const r = await fetch(`/rastro-api/approvals/${encodeURIComponent(id)}/decide`, { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({decision, human_verdict: hv, note}) });
  const d = await r.json(); if (!r.ok) { alert(d.error || 'Failed'); return; }
  loadApprovals(); loadHealth();
}

/* ---------- GOVERNANCE, MSSP, FINOPS & SETTINGS ---------- */
let _curCustomCtrls = [];
async function loadGovernance() {
  const activeTop = document.getElementById('active-tenant')?.value || 'rastro-hq';
  const tens = await fetch('/rastro-api/tenants').then(r=>r.json());
  const sel = document.getElementById('gov-ten-sel');
  const prevSel = sel.value || activeTop;
  sel.innerHTML = (tens.tenants||[]).map(t => `<option value="${esc(t.id)}">${esc(t.name)} (${esc(t.id)})</option>`).join('');
  sel.value = [...sel.options].some(o => o.value === prevSel) ? prevSel : (sel.options[0]?.value || 'rastro-hq');
  const tid = sel.value;

  const [fin, ev, aud, comp, rb, prof] = await Promise.all([
    fetch('/rastro-api/finops/summary?days=7').then(r=>r.json()),
    fetch('/rastro-api/eval/summary').then(r=>r.json()),
    fetch('/rastro-api/audit').then(r=>r.json()),
    fetch(`/rastro-api/compliance?tenant_id=${encodeURIComponent(tid)}`).then(r=>r.json()),
    fetch('/rastro-api/rbac').then(r=>r.json()),
    fetch(`/rastro-api/tenants/${encodeURIComponent(tid)}/governance`).then(r=>r.json()),
  ]);
  populateTenantGovForm(prof);
  renderComplianceMatrix(comp);
  document.getElementById('ten-body').innerHTML = (tens.tenants||[]).map(t => `
    <tr><td class="mono">${esc(t.id)}</td><td><b>${esc(t.name)}</b></td><td class="mono">${esc((t.cidrs||[]).join(', '))}</td><td>${t.sla_minutes}m</td><td>${t.id==='rastro-hq'?'-':`<button class="btn sm danger" onclick="delTenant('${esc(t.id)}')">Del</button>`}</td></tr>`
  ).join('');
  document.getElementById('rbac-body').innerHTML = Object.entries(rb.rbac||{}).map(([u, v]) => `
    <tr><td class="mono"><b>${esc(u)}</b></td><td><span class="pill">${esc(v.role)}</span></td><td class="mono">${esc((v.tenants||[]).join(','))}</td></tr>`
  ).join('');
  const b = fin.budget || {}, t = fin.totals || {};
  document.getElementById('fin-summary').innerHTML = `Today: <b>${b.today_tokens||0}</b> tokens ($${(b.today_cost_usd||0).toFixed(4)}) / $${b.daily_budget_usd} (${b.budget_pct||0}%)<br/>7-Day Total: <b>${t.total_tokens||0}</b> tokens | Cached: <b>${t.cached_tokens||0}</b> | Dedup Hits: <b>${t.cache_hits||0}</b>`;
  const bar = document.getElementById('fin-bar');
  bar.style.width = `${Math.min(100, b.budget_pct||0)}%`;
  bar.className = 'bar-fill ' + ((b.warn_active||b.breaker_active)?'warn':'');
  document.getElementById('fin-agents').innerHTML = (fin.by_agent||[]).map(x=>`<tr><td class="mono">${esc(x.agent_name)}</td><td>${x.calls}</td><td>${x.tokens}</td><td>$${x.cost_usd}</td></tr>`).join('') || '<tr><td colspan="4" class="muted">No LLM calls yet</td></tr>';

  document.getElementById('eval-kpis').innerHTML = `
    <div class="kpi"><div class="lbl">Scored Cases</div><div class="val">${ev.total_scored}</div></div>
    <div class="kpi ok"><div class="lbl">AI-Human Agreement</div><div class="val txt-ok">${ev.agreement_pct}%</div></div>
    <div class="kpi crit"><div class="lbl">False Negatives</div><div class="val txt-crit">${ev.false_negatives}</div></div>`;
  document.getElementById('eval-body').innerHTML = (ev.recent||[]).map(x=>`<tr><td class="mono">${esc(x.ts_wib ? x.ts_wib.slice(11) : fmtWIB(x.ts, true))}</td><td>${esc(x.title)}</td><td>${esc(x.ai_verdict)}</td><td>${esc(x.human_verdict)}</td><td>${x.agreed?'YES':'NO'}</td></tr>`).join('') || '<tr><td colspan="5" class="muted">Score cases via HITL Approvals</td></tr>';
  document.getElementById('aud-body').innerHTML = (aud.entries||[]).map(x=>`<tr><td class="mono">${x.seq}</td><td class="mono">${esc(x.ts_wib || fmtWIB(x.ts))}</td><td class="mono">${esc(x.event_type)}</td><td class="mono">${esc(x.actor)} / ${esc(x.agent_name)}</td><td class="mono">${esc(x.action)} -&gt; ${esc(x.target)}</td><td><span class="pill">${esc(x.policy_decision)}</span></td><td class="mono">${esc((x.entry_hash||'').slice(0,12))}...</td></tr>`).join('');
  loadPolicyGateRules();
}

let _pgRulesCache = [];
async function loadPolicyGateRules() {
  try {
    const d = await fetch('/rastro-api/policy/rules').then(r=>r.json());
    _pgRulesCache = d.rules || [];
    const wi = d.web_intel || {};
    if (document.getElementById('pg-web-en')) document.getElementById('pg-web-en').checked = wi.enabled !== false;
    if (document.getElementById('pg-web-mode')) document.getElementById('pg-web-mode').value = wi.mode || 'auto';
    if (document.getElementById('pg-web-allow-dom')) document.getElementById('pg-web-allow-dom').value = (wi.allowed_domains || []).join(', ');
    if (document.getElementById('pg-web-block-dom')) document.getElementById('pg-web-block-dom').value = (wi.blocked_domains || []).join(', ');
    renderPolicyRulesTable();
  } catch (e) {}
}
function renderPolicyRulesTable() {
  const tb = document.getElementById('pg-rules-body');
  if (!tb) return;
  tb.innerHTML = _pgRulesCache.map((r, i) => `<tr>
    <td class="mono">${esc(r.id)}</td>
    <td class="mono"><b>${esc(r.action_type)}</b><div class="muted txt-xs">${esc(r.description||'')}</div></td>
    <td><select class="w-auto" onchange="_pgRulesCache[${i}].tier=Number(this.value)">${[0,1,2,3].map(t=>`<option value="${t}" ${Number(r.tier)===t?'selected':''}>Tier ${t}</option>`).join('')}</select></td>
    <td><select class="w-auto" onchange="_pgRulesCache[${i}].decision=this.value">${['AUTO_ALLOW','REQUIRE_HITL','REQUIRE_DUAL_HITL','DENY'].map(dc=>`<option value="${dc}" ${r.decision===dc?'selected':''}>${dc}</option>`).join('')}</select></td>
    <td><input type="text" class="mono" style="width:135px" value="${esc((r.allowed_agent_tiers||[]).join(','))}" onchange="_pgRulesCache[${i}].allowed_agent_tiers=this.value.split(',').map(x=>x.trim()).filter(Boolean)" /></td>
    <td><input type="checkbox" ${r.enabled!==false?'checked':''} onchange="_pgRulesCache[${i}].enabled=this.checked" /></td>
    <td><button class="btn sm danger" onclick="_pgRulesCache.splice(${i},1);renderPolicyRulesTable()">Del</button></td>
  </tr>`).join('');
}
function addPolicyRuleRow() {
  const act = document.getElementById('pg-add-act')?.value.trim();
  if (!act) { showToast('Enter Action Type first.', 'warn'); return; }
  _pgRulesCache.push({
    id: `PG-${String(_pgRulesCache.length + 1).padStart(2, '0')}`,
    action_type: act,
    tier: Number(document.getElementById('pg-add-tier')?.value || 2),
    decision: document.getElementById('pg-add-dec')?.value || 'REQUIRE_HITL',
    allowed_agent_tiers: (document.getElementById('pg-add-agtiers')?.value || 'L2,L3,MANAGER').split(',').map(x=>x.trim()).filter(Boolean),
    allowed_roles: ['*'],
    description: document.getElementById('pg-add-desc')?.value.trim() || '',
    enabled: true,
  });
  document.getElementById('pg-add-act').value = '';
  document.getElementById('pg-add-desc').value = '';
  renderPolicyRulesTable();
}
async function savePolicyGateRules() {
  const r = await fetch('/rastro-api/policy/rules', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({
    rules: _pgRulesCache,
    web_intel: {
      enabled: document.getElementById('pg-web-en')?.checked ?? true,
      mode: document.getElementById('pg-web-mode')?.value || 'auto',
      allowed_domains: document.getElementById('pg-web-allow-dom')?.value || '',
      blocked_domains: document.getElementById('pg-web-block-dom')?.value || '',
    },
  })});
  const d = await r.json();
  if (!r.ok) { showToast(d.error || 'Failed to save Policy Gate rules', 'crit'); return; }
  showToast('Policy Gate rules & Web guardrails saved.');
  loadPolicyGateRules();
}
async function resetPolicyGateRules() {
  if (!confirm('Reset Policy Gate rules back to platform defaults?')) return;
  await fetch('/rastro-api/policy/rules', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({reset_defaults: true}) });
  loadPolicyGateRules();
  showToast('Policy Gate rules reset to defaults.');
}
async function runHunt() { const el = document.getElementById('gov-out'); el.style.display='block'; el.textContent='Running Threat Hunt...'; const d=await fetch('/rastro-api/harness/hunt',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({range:'24h'})}).then(r=>r.json()); el.textContent=d.report+'\n\nTop Offenders:\n'+JSON.stringify(d.offenders,null,2); loadGovernance(); }
async function verifyAudit() { const el = document.getElementById('gov-out'); el.style.display='block'; const d=await fetch('/rastro-api/audit/verify').then(r=>r.json()); el.textContent=`Audit Ledger Hash Chain Verification:\nValid: ${d.valid}\nEntries Checked: ${d.checked}\nBroken Links: ${JSON.stringify(d.broken)}`; }
function presetAI(base, model) {
  document.getElementById('s-ai-base').value = base;
  document.getElementById('s-ai-model').value = model;
  document.getElementById('s-ai-en').checked = true;
  const sel = document.getElementById('s-ai-model-sel');
  if (sel) sel.value = [...sel.options].some(o => o.value === model) ? model : '__custom__';
}

function populateTenantGovForm(prof) {
  const p = prof.policy || {}, g = prof.governance || {};
  document.getElementById('gp-phase').value = p.phase_mode || 'phase2_pilot';
  document.getElementById('gp-res').value = p.data_residency || 'cloud_allowed';
  document.getElementById('gp-slac').value = p.sla_critical_minutes || 60;
  document.getElementById('gp-slah').value = p.sla_high_minutes || 120;
  document.getElementById('gp-maxc').value = p.max_containment_per_hour || 3;
  document.getElementById('gp-budg').value = p.daily_budget_usd || 5.0;
  document.getElementById('gp-prot').value = (p.protected_assets || []).join(', ');
  document.getElementById('gp-dual').checked = !!p.require_dual_approval_tier2;
  document.getElementById('gp-auto1').checked = !!p.auto_approve_tier1;
  document.getElementById('gp-stop').checked = !!p.safe_stop;
  const enabledFws = g.enabled_frameworks || [];
  document.getElementById('gov-fws-box').innerHTML = (g.available_frameworks || []).map(fw => `<label class="chip"><input type="checkbox" class="gov-fw-chk" value="${esc(fw)}" ${enabledFws.includes(fw)?'checked':''} style="width:auto;margin-right:4px" />${esc(fw)}</label>`).join('');
  _curCustomCtrls = JSON.parse(JSON.stringify(g.custom_controls || []));
  renderCustomCtrlsTable();
}
function renderCustomCtrlsTable() {
  document.getElementById('gov-cust-body').innerHTML = _curCustomCtrls.map((c, idx) => `<tr><td><b>${esc(c.id)}</b> · ${esc(c.framework)}<br/><span class="muted txt-sm">${esc(c.title)}</span></td><td class="mono">${esc(c.check_type)}</td><td><button class="btn sm danger" onclick="_curCustomCtrls.splice(${idx},1);renderCustomCtrlsTable()">Del</button></td></tr>`).join('') || '<tr><td colspan="3" class="muted">No custom company controls added</td></tr>';
}
function addCustomControl() {
  const framework = document.getElementById('gc-fw').value.trim() || 'ISO/IEC 27001:2022';
  const id = document.getElementById('gc-id').value.trim() || ('CTRL-' + (_curCustomCtrls.length + 1));
  const title = document.getElementById('gc-title').value.trim(), check_type = document.getElementById('gc-chk').value;
  if (!title) { alert('Control title required.'); return; }
  _curCustomCtrls.push({id, framework, title, check_type}); document.getElementById('gc-title').value = ''; renderCustomCtrlsTable();
}
let _compControlsCache = [];
function renderComplianceMatrix(comp) {
  const ov = comp.overall || {};
  const strip = document.getElementById('comp-overall-strip');
  if (strip) {
    strip.innerHTML = `
      <div class="metric-cell"><div class="lbl">Overall Posture</div><div class="val ${ov.score_pct>=80?'txt-ok':'txt-warn'}">${ov.score_pct ?? 0}%</div></div>
      <div class="metric-cell"><div class="lbl">Frameworks</div><div class="val">${ov.frameworks_count || Object.keys(comp.frameworks||{}).length}</div></div>
      <div class="metric-cell"><div class="lbl">Controls Evaluated</div><div class="val">${ov.total_controls || (comp.controls||[]).length}</div></div>
      <div class="metric-cell"><div class="lbl">PASS</div><div class="val txt-ok">${ov.pass ?? 0}</div></div>
      <div class="metric-cell"><div class="lbl">WARN</div><div class="val txt-warn">${ov.warn ?? 0}</div></div>
      <div class="metric-cell"><div class="lbl">GAP</div><div class="val txt-crit">${ov.gap ?? 0}</div></div>`;
  }
  const fws = comp.frameworks || {};
  document.getElementById('comp-kpis').innerHTML = Object.entries(fws).map(([name, info]) => `
    <div class="kpi ${info.score_pct>=80?'ok':(info.gap>0?'crit':'warn')}"><div class="lbl">${esc(name)}</div><div class="val" style="color:${info.score_pct>=80?'#6EE7B7':(info.gap>0?'#F87171':'#FCD34D')}">${info.score_pct}%</div><div class="sub">${info.pass} Pass · ${info.warn} Warn · ${info.gap} Gap</div></div>`
  ).join('');
  const fwSel = document.getElementById('comp-fw-filter');
  if (fwSel) {
    const cur = fwSel.value;
    fwSel.innerHTML = '<option value="">All Enabled Frameworks</option>' + Object.keys(fws).map(fw => `<option value="${esc(fw)}">${esc(fw)} (${fws[fw].score_pct}%)</option>`).join('');
    if (cur && fws[cur]) fwSel.value = cur;
  }
  _compControlsCache = comp.controls || [];
  filterComplianceRows();
}
function filterComplianceRows() {
  const fw = document.getElementById('comp-fw-filter')?.value || '';
  const st = document.getElementById('comp-st-filter')?.value || '';
  const q = (document.getElementById('comp-q-filter')?.value || '').trim().toLowerCase();
  const rows = _compControlsCache.filter(c => {
    if (fw && c.framework !== fw) return false;
    if (st && c.status !== st) return false;
    if (q) {
      const hay = `${c.framework} ${c.control_id} ${c.domain||''} ${c.title} ${c.evidence} ${c.remediation||''}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  document.getElementById('comp-body').innerHTML = rows.map(c => `
    <tr>
      <td class="mono">${esc(c.framework)}</td>
      <td><b>${esc(c.control_id)}</b>${c.domain?` <span class="pill">${esc(c.domain)}</span>`:''}${c.custom?' <span class="pill info">CUSTOM</span>':''}<br/><span class="muted txt-sm">${esc(c.title)}</span></td>
      <td><span class="pill ${c.status==='PASS'?'ok':(c.status==='WARN'?'warn':'crit')}">${esc(c.status)}</span></td>
      <td class="mono txt-sm">${esc(c.evidence)}<div class="muted txt-xs">${esc(c.telemetry_source||'live')}</div></td>
      <td class="txt-sm muted">${esc(c.remediation||'-')}</td>
    </tr>`).join('') || '<tr><td colspan="5" class="muted">No controls match active filter.</td></tr>';
}
async function loadTenantGovernance() {
  const tid = document.getElementById('gov-ten-sel').value || 'rastro-hq';
  const [prof, comp] = await Promise.all([ fetch(`/rastro-api/tenants/${encodeURIComponent(tid)}/governance`).then(r=>r.json()), fetch(`/rastro-api/compliance?tenant_id=${encodeURIComponent(tid)}`).then(r=>r.json()) ]);
  populateTenantGovForm(prof);
  renderComplianceMatrix(comp);
}
async function applyIndustryPreset() {
  const tid = document.getElementById('gov-ten-sel').value || 'rastro-hq', preset = document.getElementById('gov-preset-sel').value;
  await fetch(`/rastro-api/tenants/${encodeURIComponent(tid)}/governance`, { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({apply_preset: preset}) });
  await loadTenantGovernance();
}
async function saveTenantGovernance() {
  const tid = document.getElementById('gov-ten-sel').value || 'rastro-hq';
  const enabled_frameworks = [...document.querySelectorAll('.gov-fw-chk:checked')].map(x => x.value);
  const payload = {
    policy: {
      phase_mode: document.getElementById('gp-phase').value, data_residency: document.getElementById('gp-res').value,
      sla_critical_minutes: Number(document.getElementById('gp-slac').value || 60), sla_high_minutes: Number(document.getElementById('gp-slah').value || 120),
      max_containment_per_hour: Number(document.getElementById('gp-maxc').value || 3), daily_budget_usd: Number(document.getElementById('gp-budg').value || 5.0),
      protected_assets: document.getElementById('gp-prot').value, require_dual_approval_tier2: document.getElementById('gp-dual').checked,
      auto_approve_tier1: document.getElementById('gp-auto1').checked, safe_stop: document.getElementById('gp-stop').checked,
    },
    governance: { enabled_frameworks, custom_controls: _curCustomCtrls }
  };
  const r = await fetch(`/rastro-api/tenants/${encodeURIComponent(tid)}/governance`, { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(payload) });
  if (r.ok) { alert(`Policy & Governance saved for ${tid}.`); await loadTenantGovernance(); }
}
async function saveTenant() {
  const name = document.getElementById('ten-name').value.trim(); if (!name) return;
  await fetch('/rastro-api/tenants', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({name, cidrs: document.getElementById('ten-cidrs').value, sla_minutes: Number(document.getElementById('ten-sla').value||60)})});
  document.getElementById('ten-name').value = ''; loadGovernance(); loadHealth();
}
async function delTenant(tid) { if (!confirm(`Delete tenant '${tid}'?`)) return; await fetch(`/rastro-api/tenants/${encodeURIComponent(tid)}`, {method:'DELETE'}); loadGovernance(); loadHealth(); }
async function saveRbac() {
  const username = document.getElementById('rb-user').value.trim(); if (!username) return;
  await fetch('/rastro-api/rbac', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({username, role: document.getElementById('rb-role').value, tenants: document.getElementById('rb-ten').value})});
  document.getElementById('rb-user').value = ''; loadGovernance();
}

let _connCache = [];
function populateModelSelect(selId, inpId, models, allowBlankLabel) {
  const sel = document.getElementById(selId);
  const inp = document.getElementById(inpId);
  if (!sel || !inp) return;
  const cur = (inp.value || '').trim();
  const list = models || [];
  let opts = allowBlankLabel ? `<option value="">${esc(allowBlankLabel)}</option>` : `<option value="">-- Select Discovered Model --</option>`;
  opts += list.map(m => `<option value="${esc(m.id)}">${esc(m.id)}${m.context_length ? ` (${Math.round(m.context_length/1000)}k)` : ''}</option>`).join('');
  opts += `<option value="__custom__">Custom model ID (type below)...</option>`;
  sel.innerHTML = opts;
  if (!cur && allowBlankLabel) {
    sel.value = '';
  } else if (cur && list.some(m => m.id === cur)) {
    sel.value = cur;
  } else if (cur) {
    sel.value = '__custom__';
  } else if (list.length && !allowBlankLabel) {
    sel.value = list[0].id;
    inp.value = list[0].id;
  }
}
function onModelDropdownChange(inpId) {
  const sel = document.getElementById(inpId + '-sel');
  const inp = document.getElementById(inpId);
  if (!sel || !inp) return;
  if (sel.value === '__custom__') {
    inp.focus();
  } else {
    inp.value = sel.value;
  }
}
function syncAllSettingsModelDropdowns(endpoints) {
  if (!endpoints) return;
  _aiEndpointsCache = endpoints;
  const tr = endpoints.triage || {}, inv = endpoints.investigation || {}, fr = endpoints.frontier || {}, loc = endpoints.local_private || {};
  populateModelSelect('s-ai-model-sel', 's-ai-model', tr.models || []);
  populateModelSelect('s-inv-model-sel', 's-inv-model', inv.models || tr.models || [], 'Inherit L1 Default Model');
  populateModelSelect('s-fr-model-sel', 's-fr-model', fr.models || tr.models || [], 'Inherit Default Model');
  populateModelSelect('s-loc-model-sel', 's-loc-model', loc.models || [], 'Select Local Model');

  const setBadge = (id, ep, fallbackTxt) => {
    const el = document.getElementById(id);
    if (!el) return;
    if (ep && ep.verified && ep.model_count > 0) {
      el.className = 'pill ok'; el.textContent = `Verified · ${ep.model_count} models`;
    } else if (ep && ep.model_count > 0) {
      el.className = 'pill info'; el.textContent = `${ep.model_count} models cached`;
    } else {
      el.className = 'pill'; el.textContent = fallbackTxt;
    }
  };
  setBadge('s-def-cat-badge', tr, 'Not Verified');
  setBadge('s-fr-cat-badge', fr, fr.dedicated_endpoint ? 'Unverified' : 'Inherits Default');
  setBadge('s-loc-cat-badge', loc, 'Unverified');
  refreshAgentSlotDropdown();
}
async function loadSettings() {
  const [d, cd, md] = await Promise.all([
    fetch('/rastro-api/settings').then(r=>r.json()),
    fetch('/rastro-api/connectors').then(r=>r.json()),
    fetch('/rastro-api/ai/models').then(r=>r.json()).catch(()=>({})),
  ]);
  const aut = d.automation || {};
  if (document.getElementById('s-aut-ret')) {
    document.getElementById('s-aut-ret').checked = aut.auto_retrospect_enabled !== false;
    document.getElementById('s-aut-tghitl').checked = aut.telegram_interactive_hitl !== false;
    document.getElementById('s-aut-retm').value = aut.retrospect_interval_minutes || 15;
    document.getElementById('s-aut-silm').value = aut.silence_threshold_minutes || 30;
  }
  _connCache = cd.connectors || [];
  if (document.getElementById('conn-body')) {
    document.getElementById('conn-body').innerHTML = _connCache.map((c, i) => {
      const at = ((c.auth||{}).type || 'bearer').toUpperCase();
      return `
      <tr>
        <td><b>${esc(c.name)}</b><br/><span class="muted txt-sm">${esc(c.notes)}</span></td>
        <td class="mono">${esc(c.type)}<br/><span class="pill info txt-xs">${esc(at)}</span></td>
        <td><input id="cn-url-${i}" type="text" value="${esc(c.base_url)}" placeholder="https://..." style="margin-bottom:4px" /><input id="cn-key-${i}" type="password" value="${esc(c.api_key)}" placeholder="API Key / Bearer" /></td>
        <td><label class="chk-inline txt-sm"><input id="cn-en-${i}" type="checkbox" ${c.enabled?'checked':''} /> Enabled</label><br/><select id="cn-md-${i}" style="margin-top:4px; padding:3px 6px; font-size:11.5px"><option value="live" ${c.mode!=='manual_only'?'selected':''}>live</option><option value="manual_only" ${c.mode==='manual_only'?'selected':''}>manual_only</option></select></td>
        <td><div class="action-row"><button class="btn sm primary" onclick="saveConnector('${esc(c.id)}',${i})">Save</button><button class="btn sm" onclick="toggleConnAuthDrawer('${esc(c.id)}',${i})">Auth</button><button class="btn sm" onclick="testConnector('${esc(c.id)}')">Test</button></div></td>
      </tr>
      <tr id="cn-auth-row-${i}" class="hidden"><td colspan="5"><div id="cn-auth-box-${i}" class="auth-box mb-0"></div><div class="flex gap-8 mt-6"><button class="btn sm primary" onclick="saveConnector('${esc(c.id)}',${i})">Save Auth + Connector</button></div></td></tr>`;
    }).join('');
  }
  document.getElementById('s-ai-en').checked = !!d.ai.enabled; document.getElementById('s-ai-base').value = d.ai.base_url || '';
  document.getElementById('s-ai-key').value = d.ai.api_key || ''; document.getElementById('s-ai-model').value = d.ai.model || '';
  document.getElementById('s-inv-model').value = ((d.portfolio||{}).investigation||{}).model || ''; document.getElementById('s-ai-lang').value = d.ai.language || 'id';
  document.getElementById('s-ai-min').value = d.ai.auto_triage_min_level || 5; document.getElementById('s-ai-auto').checked = !!d.ai.auto_triage_enabled;
  const fr = (d.portfolio||{}).frontier || {};
  if (document.getElementById('s-fr-base')) document.getElementById('s-fr-base').value = fr.base_url || '';
  if (document.getElementById('s-fr-key')) document.getElementById('s-fr-key').value = fr.api_key || '';
  if (document.getElementById('s-fr-model')) document.getElementById('s-fr-model').value = fr.model || '';
  const wi = d.web_intel || {};
  if (document.getElementById('s-web-prov')) document.getElementById('s-web-prov').value = wi.provider || 'builtin';
  if (document.getElementById('s-web-key')) document.getElementById('s-web-key').value = wi.api_key || '';
  if (document.getElementById('s-web-url')) document.getElementById('s-web-url').value = wi.searxng_url || '';
  const loc = (d.portfolio||{}).local_private || {};
  document.getElementById('s-loc-en').checked = !!loc.enabled; document.getElementById('s-loc-base').value = loc.base_url || ''; document.getElementById('s-loc-model').value = loc.model || '';
  if (md && md.endpoints) syncAllSettingsModelDropdowns(md.endpoints);
  document.getElementById('s-fin-usd').value = (d.finops||{}).daily_budget_usd || 5.0; document.getElementById('s-fin-tok').value = (d.finops||{}).daily_token_limit || 500000;
  document.getElementById('s-pol-phase').value = (d.policy||{}).phase_mode || 'phase2_pilot'; document.getElementById('s-pol-exec').value = (d.policy||{}).response_execution_mode === 'manual_only' ? 'manual_only' : 'live';
  document.getElementById('s-pol-prot').value = ((d.policy||{}).protected_assets || []).join(', '); document.getElementById('s-pol-wh').value = (d.policy||{}).response_webhook_url || '';
  document.getElementById('s-mcp-tok').value = d.mcp_api_token || '';
  document.getElementById('s-ti-vt').value = d.threat_intel.virustotal_api_key || ''; document.getElementById('s-ti-ab').value = d.threat_intel.abuseipdb_api_key || '';
  document.getElementById('s-n-en').checked = !!d.notifications.enabled; document.getElementById('s-n-tg').value = d.notifications.telegram_bot_token || '';
  document.getElementById('s-n-chat').value = d.notifications.telegram_chat_id || ''; document.getElementById('s-n-slack').value = d.notifications.slack_webhook_url || '';
  loadUsers().catch(()=>{});
  loadMyAuthInfo().catch(()=>{});
}

async function loadMyAuthInfo() {
  const r = await fetch('/rastro-api/auth/me');
  if (!r.ok) return;
  const d = await r.json();
  const u = d.user || {};
  const badge = document.getElementById('my-2fa-badge');
  const disBtn = document.getElementById('btn-2fa-disable');
  if (badge) {
    badge.className = 'pill ' + (u.totp_enabled ? 'ok' : 'warn');
    badge.textContent = u.totp_enabled ? '2FA: ACTIVE' : '2FA: OFF';
  }
  if (disBtn) disBtn.style.display = u.totp_enabled ? 'inline-flex' : 'none';
}

async function setupMy2fa() {
  const msg = document.getElementById('my-2fa-msg');
  const r = await fetch('/rastro-api/auth/2fa/setup', {method:'POST'});
  const d = await r.json();
  if (!r.ok) { if (msg) msg.innerHTML = `<span class="txt-crit">${esc(d.error||'Failed')}</span>`; return; }
  document.getElementById('my-2fa-box').style.display = 'block';
  document.getElementById('my-2fa-secret').textContent = d.secret || '';
  document.getElementById('my-2fa-qr').innerHTML = d.qr_svg || '<span style="color:#0f172a;font-size:11px">Scan URI / masukkan secret key manual di Authenticator app</span>';
  document.getElementById('my-2fa-code').value = '';
  if (msg) msg.innerHTML = '<span class="txt-accent">Scan QR atau masukkan secret ke Google Authenticator, lalu masukkan kode 6-digit.</span>';
}

async function enableMy2fa() {
  const msg = document.getElementById('my-2fa-msg');
  const code = document.getElementById('my-2fa-code').value.trim();
  const r = await fetch('/rastro-api/auth/2fa/enable', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({code})});
  const d = await r.json();
  if (!r.ok) { if (msg) msg.innerHTML = `<span class="txt-crit">${esc(d.error||'Failed')}</span>`; return; }
  document.getElementById('my-2fa-box').style.display = 'none';
  if (msg) msg.innerHTML = '<span class="txt-ok">TOTP 2FA berhasil diaktifkan!</span>';
  await Promise.all([loadMyAuthInfo(), loadUsers()]);
}

async function disableMy2fa() {
  const pw = prompt('Masukkan password akun Anda untuk menonaktifkan 2FA:');
  if (!pw) return;
  const msg = document.getElementById('my-2fa-msg');
  const r = await fetch('/rastro-api/auth/2fa/disable', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({password: pw})});
  const d = await r.json();
  if (!r.ok) { if (msg) msg.innerHTML = `<span class="txt-crit">${esc(d.error||'Failed')}</span>`; return; }
  if (msg) msg.innerHTML = '<span class="txt-warn">TOTP 2FA dinonaktifkan.</span>';
  await Promise.all([loadMyAuthInfo(), loadUsers()]);
}

async function changeMyPassword() {
  const msg = document.getElementById('my-pw-msg');
  const cur = document.getElementById('my-pw-cur').value;
  const nw = document.getElementById('my-pw-new').value;
  const nw2 = document.getElementById('my-pw-new2').value;
  if (!cur || !nw) { msg.innerHTML = '<span class="txt-crit">Lengkapi semua field password.</span>'; return; }
  if (nw !== nw2) { msg.innerHTML = '<span class="txt-crit">Konfirmasi password baru tidak cocok.</span>'; return; }
  const r = await fetch('/rastro-api/auth/change-password', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({current_password: cur, new_password: nw})});
  const d = await r.json();
  if (!r.ok) { msg.innerHTML = `<span class="txt-crit">${esc(d.error||'Failed')}</span>`; return; }
  document.getElementById('my-pw-cur').value = '';
  document.getElementById('my-pw-new').value = '';
  document.getElementById('my-pw-new2').value = '';
  msg.innerHTML = '<span class="txt-ok">Password berhasil diperbarui!</span>';
}

let _rastroUsers = [];
async function loadUsers() {
  const tb = document.getElementById('users-body');
  if (!tb) return;
  try {
    const r = await fetch('/rastro-api/users');
    const d = await r.json();
    if (r.status === 403) {
      tb.innerHTML = '<tr><td colspan="5" class="txt-warn">Hanya role <b>containment_approver</b> (Admin) yang dapat melihat &amp; mengelola akun login.</td></tr>';
      return;
    }
    if (!r.ok) {
      tb.innerHTML = `<tr><td colspan="5" class="txt-crit">${esc(d.error || 'Gagal memuat daftar user')}</td></tr>`;
      return;
    }
    _rastroUsers = d.users || [];
    tb.innerHTML = _rastroUsers.map(u => `
      <tr>
        <td class="mono"><b>${esc(u.username)}</b>${u.is_system ? ' <span class="pill sky">SYSTEM</span>' : ''} ${u.totp_enabled ? '<span class="pill ok">2FA ON</span>' : '<span class="pill warn">2FA OFF</span>'}</td>
        <td><span class="pill ${u.role==='containment_approver'?'crit':(u.role==='tier1_analyst'?'sky':'ok')}">${esc(u.role)}</span></td>
        <td class="mono">${esc((u.tenants||[]).join(', '))}</td>
        <td class="mono">${esc(u.department || 'SOC')}</td>
        <td>
          <div style="display:flex; gap:5px; flex-wrap:wrap">
            <button class="btn sm primary" onclick="openEditUser('${esc(u.username)}')">Edit / Reset PW</button>
            ${u.can_delete ? `<button class="btn sm danger" onclick="deleteRastroUser('${esc(u.username)}')">Delete</button>` : ''}
          </div>
        </td>
      </tr>`).join('') || '<tr><td colspan="5" class="muted">No login users found</td></tr>';
  } catch (e) {
    tb.innerHTML = `<tr><td colspan="5" class="txt-crit">${esc(e.message || e)}</td></tr>`;
  }
}

function genStrongUserPass() {
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ', lower = 'abcdefghijkmnopqrstuvwxyz', digits = '23456789', syms = '!@#$%^&*';
  const all = upper + lower + digits + syms;
  const arr = [
    upper[Math.floor(Math.random() * upper.length)],
    lower[Math.floor(Math.random() * lower.length)],
    digits[Math.floor(Math.random() * digits.length)],
    syms[Math.floor(Math.random() * syms.length)],
  ];
  for (let i = 0; i < 10; i++) arr.push(all[Math.floor(Math.random() * all.length)]);
  for (let i = arr.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [arr[i], arr[j]] = [arr[j], arr[i]]; }
  const pw = arr.join('');
  document.getElementById('usr-new-pass').value = pw;
  document.getElementById('usr-new-pass2').value = pw;
  const msgEl = document.getElementById('usr-msg');
  if (msgEl) msgEl.innerHTML = `<span class="txt-accent">Generated Password (simpan dulu): <b>${esc(pw)}</b></span>`;
}

async function createRastroUser() {
  const msgEl = document.getElementById('usr-msg');
  const btn = document.getElementById('btn-create-usr');
  const username = document.getElementById('usr-new-name').value.trim();
  const password = document.getElementById('usr-new-pass').value;
  const password2 = document.getElementById('usr-new-pass2').value;
  const role = document.getElementById('usr-new-role').value;
  const tenants = document.getElementById('usr-new-ten').value.trim();
  const department = document.getElementById('usr-new-dept').value.trim() || 'SOC';

  if (!username || !password) {
    if (msgEl) msgEl.innerHTML = '<span class="txt-crit">Username dan Password wajib diisi.</span>';
    return;
  }
  if (password !== password2) {
    if (msgEl) msgEl.innerHTML = '<span class="txt-crit">Konfirmasi password tidak cocok.</span>';
    return;
  }
  if (btn) btn.disabled = true;
  if (msgEl) msgEl.innerHTML = '<span class="txt-accent">Creating login account...</span>';
  try {
    const r = await fetch('/rastro-api/users', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({username, password, role, tenants, department}),
    });
    const txt = await r.text();
    let d = {};
    try { d = JSON.parse(txt); } catch { d = {error: `HTTP ${r.status}`}; }
    if (!r.ok) {
      if (msgEl) msgEl.innerHTML = `<span class="txt-crit">Error: ${esc(d.error || ('HTTP ' + r.status))}</span>`;
      return;
    }
    if (msgEl) msgEl.innerHTML = `<span class="txt-ok">User <b>${esc(d.username)}</b> (${esc(d.role)}) berhasil dibuat dan siap login di /rastro/login.</span>`;
    document.getElementById('usr-new-name').value = '';
    document.getElementById('usr-new-pass').value = '';
    document.getElementById('usr-new-pass2').value = '';
    await Promise.all([loadUsers(), loadGovernance()]);
  } catch (e) {
    if (msgEl) msgEl.innerHTML = `<span class="txt-crit">Request error: ${esc(e.message || e)}</span>`;
  } finally {
    if (btn) btn.disabled = false;
  }
}

function openEditUser(username) {
  const u = (_rastroUsers || []).find(x => x.username === username);
  if (!u) return;
  document.getElementById('usr-edit-box').style.display = 'block';
  document.getElementById('usr-ed-label').textContent = u.username;
  document.getElementById('usr-ed-name').value = u.username;
  document.getElementById('usr-ed-role').value = u.role || 'tier1_analyst';
  document.getElementById('usr-ed-ten').value = (u.tenants || ['rastro-hq']).join(', ');
  document.getElementById('usr-ed-dept').value = u.department || 'SOC';
  const pwIn = document.getElementById('usr-ed-pass');
  pwIn.value = '';
  pwIn.disabled = u.username === 'admin';
  pwIn.placeholder = u.username === 'admin' ? 'Gunakan Change My Password di bawah untuk ganti password admin' : 'Min 8 chars: A-Z, a-z, 0-9, symbol';
  const r2f = document.getElementById('usr-ed-reset2fa');
  if (r2f) r2f.checked = false;
  document.getElementById('usr-ed-msg').textContent = '';
}

function cancelEditUser() {
  const box = document.getElementById('usr-edit-box');
  if (box) box.style.display = 'none';
}

async function saveEditUser() {
  const uname = document.getElementById('usr-ed-name').value.trim();
  if (!uname) return;
  const msgEl = document.getElementById('usr-ed-msg');
  const payload = {
    role: document.getElementById('usr-ed-role').value,
    tenants: document.getElementById('usr-ed-ten').value.trim(),
    department: document.getElementById('usr-ed-dept').value.trim() || 'SOC',
  };
  const newPw = document.getElementById('usr-ed-pass').value;
  if (newPw) payload.password = newPw;
  if (document.getElementById('usr-ed-reset2fa')?.checked) payload.reset_2fa = true;
  try {
    const r = await fetch(`/rastro-api/users/${encodeURIComponent(uname)}`, {
      method: 'PUT',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload),
    });
    const txt = await r.text();
    let d = {};
    try { d = JSON.parse(txt); } catch { d = {error: `HTTP ${r.status}`}; }
    if (!r.ok) {
      if (msgEl) msgEl.innerHTML = `<span class="txt-crit">${esc(d.error || 'Update gagal')}</span>`;
      return;
    }
    cancelEditUser();
    await Promise.all([loadUsers(), loadGovernance()]);
  } catch (e) {
    if (msgEl) msgEl.innerHTML = `<span class="txt-crit">Request error: ${esc(e.message || e)}</span>`;
  }
}

async function deleteRastroUser(username) {
  if (!confirm(`Hapus user login '${username}' dari RastroSOC?`)) return;
  try {
    const r = await fetch(`/rastro-api/users/${encodeURIComponent(username)}`, {method: 'DELETE'});
    const txt = await r.text();
    let d = {};
    try { d = JSON.parse(txt); } catch { d = {error: `HTTP ${r.status}`}; }
    if (!r.ok) { alert(d.error || 'Gagal menghapus user'); return; }
    await Promise.all([loadUsers(), loadGovernance()]);
  } catch (e) {
    alert(e.message || e);
  }
}
async function saveSettings() {
  const prot = document.getElementById('s-pol-prot').value.split(',').map(x=>x.trim()).filter(Boolean);
  const payload = {
    ai: { enabled: document.getElementById('s-ai-en').checked, base_url: document.getElementById('s-ai-base').value.trim(), api_key: document.getElementById('s-ai-key').value.trim(), model: document.getElementById('s-ai-model').value.trim(), language: document.getElementById('s-ai-lang').value, auto_triage_min_level: Number(document.getElementById('s-ai-min').value || 5), auto_triage_enabled: document.getElementById('s-ai-auto').checked },
    portfolio: {
      investigation: { model: document.getElementById('s-inv-model').value.trim() },
      frontier: { base_url: document.getElementById('s-fr-base')?.value.trim() || '', api_key: document.getElementById('s-fr-key')?.value.trim() || '', model: document.getElementById('s-fr-model')?.value.trim() || '' },
      local_private: { enabled: document.getElementById('s-loc-en').checked, base_url: document.getElementById('s-loc-base').value.trim(), model: document.getElementById('s-loc-model').value.trim() }
    },
    web_intel: {
      provider: document.getElementById('s-web-prov')?.value || 'builtin',
      api_key: document.getElementById('s-web-key')?.value.trim() || '',
      searxng_url: document.getElementById('s-web-url')?.value.trim() || '',
    },
    finops: { daily_budget_usd: Number(document.getElementById('s-fin-usd').value || 5.0), daily_token_limit: Number(document.getElementById('s-fin-tok').value || 500000) },
    policy: { phase_mode: document.getElementById('s-pol-phase').value, response_execution_mode: document.getElementById('s-pol-exec').value, protected_assets: prot, response_webhook_url: document.getElementById('s-pol-wh').value.trim() },
    threat_intel: { enabled: !!(document.getElementById('s-ti-vt').value.trim() || document.getElementById('s-ti-ab').value.trim()), virustotal_api_key: document.getElementById('s-ti-vt').value.trim(), abuseipdb_api_key: document.getElementById('s-ti-ab').value.trim() },
    notifications: { enabled: document.getElementById('s-n-en').checked, telegram_bot_token: document.getElementById('s-n-tg').value.trim(), telegram_chat_id: document.getElementById('s-n-chat').value.trim(), slack_webhook_url: document.getElementById('s-n-slack').value.trim() },
    automation: { auto_retrospect_enabled: document.getElementById('s-aut-ret')?.checked ?? true, telegram_interactive_hitl: document.getElementById('s-aut-tghitl')?.checked ?? true, retrospect_interval_minutes: Number(document.getElementById('s-aut-retm')?.value || 15), silence_threshold_minutes: Number(document.getElementById('s-aut-silm')?.value || 30) }
  };
  const r = await fetch('/rastro-api/settings', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload) });
  if (r.ok) { showToast('RastroSOC settings saved.'); loadHealth(); }
}
function toggleConnAuthDrawer(cid, i) {
  const row = document.getElementById(`cn-auth-row-${i}`);
  if (!row) return;
  const opening = row.classList.contains('hidden');
  row.classList.toggle('hidden', !opening);
  if (opening && !document.getElementById(`cn-auth-box-${i}-type`)) {
    const c = _connCache.find(x => x.id === cid) || {};
    renderAuthBox(`cn-auth-box-${i}`, c.auth || { type: c.api_key ? 'static_token' : 'none', token: c.api_key || '' }, `${c.name || cid} AUTH`);
  }
}
async function saveConnector(cid, i) {
  const hasAuthBox = !!document.getElementById(`cn-auth-box-${i}-type`);
  const auth = hasAuthBox ? collectAuthBox(`cn-auth-box-${i}`) : undefined;
  const r = await fetch('/rastro-api/connectors', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({
    id: cid,
    base_url: document.getElementById(`cn-url-${i}`).value.trim(),
    api_key: (auth && auth.token) || document.getElementById(`cn-key-${i}`).value.trim(),
    ...(auth ? { auth } : {}),
    enabled: document.getElementById(`cn-en-${i}`).checked,
    mode: document.getElementById(`cn-md-${i}`).value
  })});
  if (r.ok) { showToast('Connector saved.'); loadSettings(); }
}
async function testConnector(cid) { const d = await fetch(`/rastro-api/connectors/${encodeURIComponent(cid)}/test`, {method:'POST'}).then(r=>r.json()); showToast(`${cid}: ${d.result || d.error}`, d.error ? 'crit' : 'ok'); }
async function rotateMcp() { const d = await fetch('/rastro-api/settings/rotate-mcp-token', {method:'POST'}).then(r=>r.json()); if (d.mcp_api_token) document.getElementById('s-mcp-tok').value = d.mcp_api_token; }
async function discoverAiModels(slot='default') {
  const baseId = slot === 'frontier' ? 's-fr-base' : (slot === 'local_private' ? 's-loc-base' : 's-ai-base');
  const keyId = slot === 'frontier' ? 's-fr-key' : (slot === 'local_private' ? 's-loc-key' : 's-ai-key');
  const out = document.getElementById('s-test-ai');
  if (out) { out.style.display = 'block'; out.textContent = `Discovering models from ${slot} endpoint...`; }
  const r = await fetch('/rastro-api/ai/models/discover', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({
    slot,
    base_url: document.getElementById(baseId)?.value.trim() || '',
    api_key: document.getElementById(keyId)?.value.trim() || '',
  })});
  const d = await r.json();
  if (d.endpoints) syncAllSettingsModelDropdowns(d.endpoints);
  if (out) out.textContent = JSON.stringify({ ok: d.ok, slot, endpoint_url: d.endpoint_url, count: d.count, sample: (d.models||[]).slice(0,12).map(m=>m.id), error: d.error }, null, 2);
  showToast(d.ok ? `Discovered ${d.count} models for ${slot}` : (d.error || 'Model discovery failed'), d.ok ? 'ok' : 'warn');
}
async function testAI(slot='default') {
  const out = document.getElementById('s-test-ai'); out.style.display = 'block'; out.textContent = `Testing ${slot} AI endpoint & discovering models...`;
  let payload = { slot };
  if (slot === 'frontier') {
    payload.base_url = document.getElementById('s-fr-base')?.value.trim() || '';
    payload.api_key = document.getElementById('s-fr-key')?.value.trim() || '';
    payload.model = document.getElementById('s-fr-model')?.value.trim() || '';
  } else if (slot === 'local_private') {
    payload.base_url = document.getElementById('s-loc-base')?.value.trim() || '';
    payload.model = document.getElementById('s-loc-model')?.value.trim() || '';
  } else {
    payload.base_url = document.getElementById('s-ai-base').value.trim();
    payload.api_key = document.getElementById('s-ai-key').value.trim();
    payload.model = document.getElementById('s-ai-model').value.trim();
  }
  const r = await fetch('/rastro-api/settings/test-ai', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload) });
  const d = await r.json();
  if (d.endpoints) syncAllSettingsModelDropdowns(d.endpoints);
  out.textContent = JSON.stringify({ ...d, discovered_models: (d.discovered_models||[]).slice(0, 12).map(m=>m.id), endpoints: undefined }, null, 2);
  showToast(d.ok ? `Connected (${d.discovered_count||0} models synced)` : (d.error || 'Connection failed'), d.ok ? 'ok' : 'crit');
}
async function testNotify() {
  const out = document.getElementById('s-test-n'); out.style.display = 'block'; out.textContent = 'Sending...';
  const r = await fetch('/rastro-api/settings/test-notify', { method:'POST' });
  out.textContent = JSON.stringify(await r.json(), null, 2);
}
async function signOut() { await fetch('/rastro-api/auth/logout', { method:'POST' }).catch(()=>{}); window.location.href = '/rastro/login'; }

let _expSelectedAsset = '';
function showExpBanner(msg, isErr=false) {
  showToast(msg, isErr ? 'crit' : 'ok');
  const el = document.getElementById('exp-action-banner');
  if (!el) return;
  el.style.display = 'block';
  el.style.borderColor = isErr ? 'var(--crit)' : 'var(--ok)';
  el.textContent = msg;
}
function expSevPill(sev) {
  const s = String(sev || 'medium').toLowerCase();
  const cls = s === 'critical' ? 'crit' : (s === 'high' ? 'warn' : (s === 'medium' ? 'info' : 'ok'));
  return `<span class="pill ${cls}">${esc(s.toUpperCase())}</span>`;
}
async function loadExposure(nocache=false) {
  const qs = nocache ? '?nocache=1' : '';
  const [sum, assetsRes, scansRes] = await Promise.all([
    fetch('/rastro-api/exposure/summary' + qs).then(r=>r.json()),
    fetch('/rastro-api/exposure/assets').then(r=>r.json()),
    fetch('/rastro-api/exposure/scans').then(r=>r.json()),
  ]);
  document.getElementById('exp-k-risk').textContent = `${sum.avg_exposure_score ?? 0}/100`;
  document.getElementById('exp-k-post').textContent = `${sum.avg_posture_score ?? 100}%`;
  document.getElementById('exp-k-pfail').textContent = `${sum.posture_open || 0} open posture fails`;
  document.getElementById('exp-k-kev').textContent = sum.kev_open || 0;
  document.getElementById('exp-k-kevfeed').textContent = `CISA KEV: ${sum.kev_feed_count || 0} (${sum.kev_synced_wib || 'never'})`;
  document.getElementById('exp-k-ch').textContent = (sum.critical_open || 0) + (sum.high_open || 0);
  document.getElementById('exp-k-open').textContent = `${sum.findings_open || 0} total open findings`;
  document.getElementById('exp-k-assets').textContent = sum.assets_total || 0;
  document.getElementById('exp-k-ports').textContent = `${sum.total_open_ports || 0} exposed ports`;
  if (document.getElementById('nav-exp-cnt')) document.getElementById('nav-exp-cnt').textContent = (sum.critical_open || 0) + (sum.high_open || 0);

  const assets = assetsRes.assets || [];
  const atb = document.getElementById('exp-assets-tb');
  atb.innerHTML = assets.length ? assets.map(a => {
    const portsHtml = (a.open_ports || []).slice(0, 6).map(p => `<span class="pill ${p.exposed_all ? 'warn' : ''}">${esc(p.port)}/${esc(p.process || p.proto)}</span>`).join(' ');
    const riskCls = a.exposure_score >= 70 ? 'crit' : (a.exposure_score >= 40 ? 'warn' : 'ok');
    const postCls = a.posture_score >= 80 ? 'ok' : (a.posture_score >= 50 ? 'warn' : 'crit');
    const srcBadge = a.source === 'rust_agent' ? '<span class="pill ok">Unified Sensor</span>' : (a.source === 'network_probe' ? '<span class="pill info">Net Probe</span>' : `<span class="pill">${esc(a.source)}</span>`);
    const scanBtn = a.sensor_id ? `<button class="btn sm" onclick="triggerAgentExposureScan('${esc(a.sensor_id)}')">Scan</button> <button class="btn sm" onclick="openSensorFromAnywhere('${esc(a.sensor_id)}')">EDR/RTR</button>` : '';
    return `<tr>
      <td><strong>${esc(a.hostname)}</strong><div class="muted mono txt-sm">${esc(a.ip)}</div></td>
      <td>${srcBadge}</td>
      <td>${esc(a.os_name)}<div class="muted txt-sm">${a.packages_count || 0} pkgs</div></td>
      <td>${portsHtml || '<span class="muted">-</span>'}</td>
      <td><div class="bar-wrap"><div class="bar-track"><div class="bar-fill ${postCls}" style="width:${Math.min(100,a.posture_score||0)}%"></div></div><span class="mono">${a.posture_score}%</span></div><div class="muted txt-xs">${a.posture_pass}/${(a.posture_pass||0)+(a.posture_fail||0)} checks</div></td>
      <td><div class="bar-wrap"><div class="bar-track"><div class="bar-fill ${riskCls}" style="width:${Math.min(100,a.exposure_score||0)}%"></div></div><span class="pill ${riskCls}">${a.exposure_score}/100</span></div></td>
      <td><span class="pill crit">KEV:${a.kev_count||0}</span> C:${a.cve_critical||0} H:${a.cve_high||0}</td>
      <td class="mono txt-sm">${esc(a.scanned_at_wib || '-')}</td>
      <td><div class="action-row"><button class="btn sm primary" onclick="_expSelectedAsset='${esc(a.asset_id)}';switchTab('exp','exp-findings-tab',null);loadExposureFindings()">Inspect</button>${scanBtn}</div></td>
    </tr>`;
  }).join('') : '<tr><td colspan="9" class="muted">No exposure assets scanned yet. Click Trigger Rust Agent Scan or Run Network/TLS Probe.</td></tr>';

  const scans = scansRes.scans || [];
  const stb = document.getElementById('exp-scans-tb');
  stb.innerHTML = scans.length ? scans.map(s => `<tr>
    <td class="mono txt-sm">${esc(s.started_at_wib)}</td>
    <td><span class="pill">${esc(s.scan_type)}</span></td>
    <td class="mono">${esc(s.target)}</td>
    <td>${esc(s.triggered_by)}</td>
    <td>${s.assets_scanned}</td>
    <td>${s.findings_total}</td>
    <td>${s.critical_high}</td>
    <td class="mono">${s.duration_ms} ms</td>
  </tr>`).join('') : '<tr><td colspan="8" class="muted">No exposure scans recorded yet.</td></tr>';

  await Promise.all([loadExposureFindings(), loadExposurePosture()]);
}

function showPqcBanner(msg, isErr=false) {
  showToast(msg, isErr ? 'crit' : 'ok');
  const el = document.getElementById('pqc-action-banner');
  if (!el) return;
  el.style.display = 'block';
  el.style.borderColor = isErr ? 'var(--crit)' : 'var(--ok)';
  el.textContent = msg;
}

function pqcGradeBadge(grade) {
  const g = String(grade || '');
  const cls = g === 'Hybrid-PQC Ready' ? 'ok' : (g === 'Crypto-Agile' ? 'info' : (g === 'HNDL High Risk' ? 'warn' : 'crit'));
  return `<span class="pill ${cls}">${esc(g)}</span>`;
}

async function loadPqcAudit() {
  try {
    const grade = document.getElementById('pqc-grade-filter')?.value || '';
    const [sum, res] = await Promise.all([
      fetch('/rastro-api/pqc/summary').then(r=>r.json()),
      fetch('/rastro-api/pqc/audits?limit=150&grade=' + encodeURIComponent(grade)).then(r=>r.json()),
    ]);
    if (document.getElementById('pqc-k-score')) document.getElementById('pqc-k-score').textContent = `${sum.avg_readiness_score ?? 0}/100`;
    if (document.getElementById('pqc-k-total')) document.getElementById('pqc-k-total').textContent = ` · ${sum.total_items || 0} crypto items`;
    if (document.getElementById('pqc-k-ready')) document.getElementById('pqc-k-ready').textContent = sum.hybrid_pqc_ready || 0;
    if (document.getElementById('pqc-k-kex')) document.getElementById('pqc-k-kex').textContent = `${sum.pqc_kex_enabled || 0} PQC KEX`;
    if (document.getElementById('pqc-k-hndl')) document.getElementById('pqc-k-hndl').textContent = sum.hndl_high_risk || 0;
    if (document.getElementById('pqc-k-agile')) document.getElementById('pqc-k-agile').textContent = sum.crypto_agile || 0;
    if (document.getElementById('pqc-k-crit')) document.getElementById('pqc-k-crit').textContent = sum.deprecated_critical || 0;
    const totPqc = Math.max(1, Number(sum.total_items || 0));
    if (document.getElementById('pqc-bar-ready')) document.getElementById('pqc-bar-ready').style.width = `${((sum.hybrid_pqc_ready||0)/totPqc*100).toFixed(1)}%`;
    if (document.getElementById('pqc-bar-agile')) document.getElementById('pqc-bar-agile').style.width = `${((sum.crypto_agile||0)/totPqc*100).toFixed(1)}%`;
    if (document.getElementById('pqc-bar-hndl')) document.getElementById('pqc-bar-hndl').style.width = `${((sum.hndl_high_risk||0)/totPqc*100).toFixed(1)}%`;
    if (document.getElementById('pqc-bar-crit')) document.getElementById('pqc-bar-crit').style.width = `${((sum.deprecated_critical||0)/totPqc*100).toFixed(1)}%`;

    const rows = res.audits || [];
    const tb = document.getElementById('exp-pqc-tb');
    if (tb) {
      tb.innerHTML = rows.length ? rows.map(r => {
        const scCls = r.readiness_score >= 85 ? 'ok' : (r.readiness_score >= 55 ? 'warn' : 'crit');
        return `<tr>
          <td><strong>${esc(r.hostname)}</strong><div class="muted mono txt-sm">${esc(r.ip)} (${esc(r.target_key)})</div></td>
          <td><span class="pill">${esc(r.audit_kind)}</span></td>
          <td class="mono txt-sm"><strong>${esc(r.protocol)}</strong><div>${esc(r.kex_algorithm)}</div></td>
          <td class="mono txt-sm">${esc(r.cipher_suite)} (${r.symmetric_bits}b)<div class="muted">${esc(r.public_key_algo)}</div></td>
          <td>${pqcGradeBadge(r.quantum_grade)}</td>
          <td><div class="bar-wrap"><div class="bar-track"><div class="bar-fill ${scCls}" style="width:${Math.min(100,r.readiness_score||0)}%"></div></div><span class="mono">${r.readiness_score}%</span></div></td>
          <td style="max-width:290px; white-space:normal"><div class="mono txt-xs txt-accent">${esc(r.nist_reference)}</div><div class="muted txt-sm">${esc(r.remediation)}</div></td>
        </tr>`;
      }).join('') : '<tr><td colspan="7" class="muted">No PQC audit data yet. Click "Run PQC Audit (TLS &amp; SSH)" or trigger a Rust agent v1.4.0 scan.</td></tr>';
    }
  } catch (e) {}
}

async function runPqcAuditScan() {
  const target = document.getElementById('pqc-scan-target')?.value.trim() || '10.100.31.111';
  const ports = document.getElementById('pqc-scan-ports')?.value.trim() || '';
  showPqcBanner(`Running PQC readiness audit (TLS 1.3 ML-KEM & SSH KEXINIT) against ${target}...`);
  const r = await fetch('/rastro-api/pqc/scan', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({target, ports}) });
  const d = await r.json();
  if (!r.ok) { showPqcBanner('PQC audit failed: ' + (d.error || r.status), true); return; }
  showPqcBanner(`PQC audit completed in ${d.duration_ms}ms · ${d.pqc_items_audited} crypto services inspected · ${d.hybrid_pqc_ready} Hybrid-PQC Ready · ${d.hndl_high_critical} HNDL Risk`);
  loadPqcAudit();
}

function exportCycloneDxCbom() {
  window.location.href = '/rastro-api/pqc/cbom';
}

async function loadExposureFindings() {
  const fPill = document.getElementById('exp-asset-filter-pill');
  const fLbl = document.getElementById('exp-asset-filter-lbl');
  if (fPill && fLbl) {
    if (_expSelectedAsset) { fPill.style.display = 'inline-flex'; fLbl.textContent = 'Asset: ' + _expSelectedAsset; }
    else fPill.style.display = 'none';
  }
  const params = new URLSearchParams();
  const cat = document.getElementById('exp-f-cat')?.value || '';
  const sev = document.getElementById('exp-f-sev')?.value || '';
  const stat = document.getElementById('exp-f-stat')?.value || 'open';
  const q = document.getElementById('exp-f-q')?.value.trim() || '';
  const kev = document.getElementById('exp-f-kev')?.checked ? '1' : '';
  if (_expSelectedAsset) params.set('asset_id', _expSelectedAsset);
  if (cat) params.set('category', cat);
  if (sev) params.set('severity', sev);
  if (stat) params.set('status', stat);
  if (q) params.set('q', q);
  if (kev) params.set('kev_only', '1');
  const d = await fetch('/rastro-api/exposure/findings?' + params.toString()).then(r=>r.json());
  const rows = d.findings || [];
  const tb = document.getElementById('exp-findings-tb');
  tb.innerHTML = rows.length ? rows.map(f => {
    const tiBadges = `${expSevPill(f.severity)} ${f.is_kev ? '<span class="pill crit">KEV</span>' : ''} ${f.epss_score > 0 ? `<span class="pill info">EPSS ${(f.epss_score*100).toFixed(1)}%</span>` : ''} ${f.runtime_exposed ? '<span class="pill warn">EXPOSED</span>' : ''}`;
    const fixBtn = f.remediation_cmd && f.sensor_id ? `<button class="btn sm warn" onclick="queueExposureRemediation('${esc(f.asset_id)}','${esc(f.finding_id)}','${esc(f.sensor_id)}','${esc(f.ip)}',${JSON.stringify(f.remediation_cmd)},${JSON.stringify(f.title)})">HITL Fix</button>` : '';
    return `<tr>
      <td><strong class="mono">${f.priority_score}</strong>/100</td>
      <td><strong>${esc(f.hostname)}</strong><div class="muted mono txt-sm">${esc(f.ip)}</div></td>
      <td class="mono">${esc(f.cve_id)}<div class="muted txt-sm">${esc(f.category)}</div></td>
      <td>${esc(f.title)}<div class="muted mono txt-sm">${esc(f.package_name)} ${esc(f.installed_version)} ${f.fixed_version ? '-> ' + esc(f.fixed_version) : ''}</div></td>
      <td>${tiBadges}</td>
      <td class="mono" style="font-size:11px; max-width:260px; white-space:normal">${esc(f.evidence)}</td>
      <td class="nowrap">${fixBtn} <button class="btn sm ok" onclick="setExposureFindingStatus('${esc(f.asset_id)}','${esc(f.finding_id)}','remediated')">Remediated</button> <button class="btn sm" onclick="setExposureFindingStatus('${esc(f.asset_id)}','${esc(f.finding_id)}','accepted_risk')">Accept</button></td>
    </tr>`;
  }).join('') : '<tr><td colspan="7" class="muted">No matching exposure findings.</td></tr>';
}

async function loadExposurePosture() {
  const d = await fetch('/rastro-api/exposure/findings?category=posture&status=all&limit=100').then(r=>r.json());
  const rows = d.findings || [];
  const tb = document.getElementById('exp-posture-tb');
  tb.innerHTML = rows.length ? rows.map(f => {
    const isPass = f.status === 'remediated';
    const fixBtn = !isPass && f.remediation_cmd && f.sensor_id ? `<button class="btn sm warn" onclick="queueExposureRemediation('${esc(f.asset_id)}','${esc(f.finding_id)}','${esc(f.sensor_id)}','${esc(f.ip)}',${JSON.stringify(f.remediation_cmd)},${JSON.stringify(f.title)})">Queue HITL Fix</button>` : '';
    return `<tr>
      <td><strong>${esc(f.hostname)}</strong></td>
      <td class="mono">${esc(f.cve_id)}</td>
      <td><span class="pill ${isPass ? 'ok' : 'crit'}">${isPass ? 'PASS' : 'FAIL'}</span></td>
      <td>${expSevPill(f.severity)}</td>
      <td>${esc(f.title)}<div class="muted mono txt-sm">${esc(f.evidence)}</div></td>
      <td class="mono" style="font-size:11px; max-width:260px; white-space:normal">${esc(f.remediation_cmd || '-')}</td>
      <td>${fixBtn}</td>
    </tr>`;
  }).join('') : '<tr><td colspan="7" class="muted">No CIS posture findings recorded yet.</td></tr>';
}

async function triggerAgentExposureScan(sensorId='') {
  showExpBanner('Triggering live Rust agent exposure inventory & CIS scan...');
  const r = await fetch('/rastro-api/exposure/scan/agent', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({sensor_id: sensorId}) });
  const d = await r.json();
  if (!r.ok) { showExpBanner('Agent scan failed: ' + (d.error || r.status), true); return; }
  const s = (d.results || [])[0]?.summary || {};
  showExpBanner(`Agent scan completed (${d.scanned || 0} sensor) · ${s.packages_count || 0} pkgs · ${s.open_findings || 0} findings · ${s.kev_count || 0} KEV · ${s.open_ports_count || 0} ports · ${s.pqc_items || 0} PQC items · CIS ${s.posture_score ?? '-'}% (${s.duration_ms || 0} ms)`);
  loadExposure(true);
}

async function syncKevFeed() {
  showExpBanner('Syncing CISA Known Exploited Vulnerabilities (KEV) feed...');
  const r = await fetch('/rastro-api/exposure/feeds/sync', { method:'POST' });
  const d = await r.json();
  if (!r.ok) { showExpBanner('KEV sync failed: ' + (d.error || r.status), true); return; }
  showExpBanner(`CISA KEV synced: ${d.count} CVEs at ${d.synced_at_wib}`);
  loadExposure(true);
}

async function runNetworkProbeScan() {
  const target = document.getElementById('exp-probe-target').value.trim();
  const ports = document.getElementById('exp-probe-ports').value.trim();
  const out = document.getElementById('exp-probe-out');
  out.style.display = 'block';
  out.textContent = 'Running defensive TCP/TLS/HTTP probe...';
  const r = await fetch('/rastro-api/exposure/scan/network', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({target, ports}) });
  const d = await r.json();
  out.textContent = JSON.stringify(d, null, 2);
  if (r.ok) loadExposure(true);
}

function loadExposureImportFile(input) {
  const file = input?.files?.[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => { document.getElementById('exp-imp-raw').value = String(reader.result || ''); };
  reader.readAsText(file);
}

async function importExposureReport() {
  const payload = document.getElementById('exp-imp-raw').value.trim();
  const format = document.getElementById('exp-imp-fmt').value;
  const r = await fetch('/rastro-api/exposure/import', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({payload, format}) });
  const d = await r.json();
  if (!r.ok) { showExpBanner('Import failed: ' + (d.error || r.status), true); return; }
  showExpBanner(`Imported ${d.findings_imported} findings (${d.format}), ${d.kev_matched} matched CISA KEV.`);
  loadExposure(true);
}

async function setExposureFindingStatus(assetId, findingId, status) {
  const r = await fetch('/rastro-api/exposure/findings/status', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({asset_id: assetId, finding_id: findingId, status}) });
  if (r.ok) { showExpBanner(`Finding ${findingId} marked as ${status}.`); loadExposure(true); }
}

async function queueExposureRemediation(assetId, findingId, sensorId, ip, command, title) {
  const r = await fetch('/rastro-api/exposure/remediate', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({asset_id: assetId, finding_id: findingId, sensor_id: sensorId, ip, command, title}) });
  const d = await r.json();
  if (r.ok) { showExpBanner(`Queued HITL approval ${d.approval_id} for #${sensorId} — review in HITL Approvals tab.`); loadHealth(); }
  else showExpBanner('Failed to queue remediation: ' + (d.error || r.status), true);
}

loadHealth();
const h = (location.hash || '').replace('#', '');
if (h && document.querySelector(`[data-view="${h}"]`)) go(h, document.querySelector(`[data-view="${h}"]`));
else { loadOverview(); if (typeof loadMissionControl === 'function') loadMissionControl(); }

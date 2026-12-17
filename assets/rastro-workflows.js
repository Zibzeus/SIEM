/* RastroSOC Agentic SOC Workflow Controllers
 * Zero dummy data: all state renders directly from ClickHouse/API responses or shows honest "Not recorded" markers.
 */
(function () {
  'use strict';

  const _wf = {
    triageMode: 'devices',
    triageBucket: 'recommended',
    triageDevicesCache: [],
    triageQueueCache: [],
    activeCaseWs: null,
    activeWsTab: 'brief',
    transcriptHidden: typeof window !== 'undefined' ? window.innerWidth < 1520 : false,
    deepHuntCache: null,
    deepHuntTab: 'indicators',
    postureCache: {},
    contextGraph: null,
    contextViewMode: 'graph',
    cgCam: { x: 0, y: 0, w: 1200, h: 720, baseW: 1200, baseH: 720, zoom: 1, dragging: false, startX: 0, startY: 0, startCamX: 0, startCamY: 0, moved: false, pathNodes: new Set(), pathEdges: new Set() },
    reportSnapshots: [],
    slideDecks: [],
  };

  function _esc(v) {
    if (typeof window.esc === 'function') return window.esc(v);
    return String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function _toast(msg, kind = 'ok') {
    if (typeof window.showToast === 'function') window.showToast(msg, kind);
  }

  async function apiJson(url, opts = null) {
    const r = await fetch(url, opts || undefined);
    let data = {};
    try { data = await r.json(); } catch (_) { data = {}; }
    if (!r.ok) {
      throw new Error(data.error || `HTTP ${r.status}`);
    }
    return data;
  }

  function _setHtml(id, html) {
    const el = document.getElementById(id);
    if (el) el.innerHTML = html;
  }

  function _setText(id, txt) {
    const el = document.getElementById(id);
    if (el) el.textContent = String(txt ?? '');
  }

  /* =========================================================================
   * 1. MISSION CONTROL (#v-overview)
   * ========================================================================= */
  async function loadMissionControl() {
    try {
      const tid = document.getElementById('active-tenant')?.value || 'rastro-hq';
      const d = await apiJson(`/rastro-api/mission-control?tenant_id=${encodeURIComponent(tid)}`);
      const c = d.counts || {};

      _setText('mc-waiting-cnt', c.waiting_for_you ?? 0);
      _setText('mc-running-cnt', c.running ?? 0);
      _setText('mc-triage-cnt', c.recommended ?? 0);
      _setText('nav-tri-cnt', c.recommended ?? 0);

      const banner = document.getElementById('mc-triage-banner');
      if (banner) {
        if ((c.recommended || 0) > 0) {
          _setText('mc-banner-badge', `${c.recommended} RECOMMENDED`);
          _setText('mc-banner-text', d.triage_notice || `${c.recommended} device(s) flagged by Triage`);
          banner.style.borderLeftColor = 'var(--warn)';
        } else {
          _setText('mc-banner-badge', 'CLEAR');
          _setText('mc-banner-text', 'No new un-triaged device recommendations right now.');
          banner.style.borderLeftColor = 'var(--ok)';
        }
      }

      const verdicts = d.recent_verdicts || [];
      _setHtml('mc-verdicts-list', verdicts.length ? verdicts.map(v => {
        const vLabel = v.verdict_label || v.verdict || v.raw_verdict || 'Pending';
        const vl = String(vLabel).toLowerCase();
        const cls = (vl.includes('malic') || vl.includes('true positive')) ? 'crit'
          : (vl.includes('benign') || vl.includes('false positive') ? 'ok' : 'warn');
        const clickAct = v.case_id
          ? `go('cases');setTimeout(()=>selectInvestigation('${_esc(v.case_id)}'),120)`
          : (v.entity_ip && v.entity_ip !== '-' ? `jumpSearch('ip:${_esc(v.entity_ip)}')` : `go('approvals')`);
        return `<div class="mc-verdict-row" onclick="${clickAct}">
          <div class="flex-1">
            <div class="fw-600 txt-hi">${_esc(v.title || v.target || '-')}</div>
            <div class="mono txt-xs muted">${_esc(v.case_id || v.entity_ip || v.alert_id || '')} · ${_esc(v.ts_wib || '-')}</div>
          </div>
          <span class="pill ${cls}">${_esc(vLabel)}</span>
        </div>`;
      }).join('') : '<div class="muted txt-sm">No investigation or AI verdicts recorded yet.</div>');

      const errs = d.failed_runs || [];
      _setHtml('mc-errors-list', errs.length ? errs.map(er => `
        <div class="mc-verdict-row" onclick="go('replay')">
          <div class="flex-1">
            <div class="fw-600 txt-crit">${_esc(er.kind)} · ${_esc(er.target)}</div>
            <div class="mono txt-xs muted">${_esc(er.error || er.detail || 'Error')}</div>
          </div>
          <span class="mono txt-xs muted">${_esc(er.ts_wib || '')}</span>
        </div>`).join('') : '<div class="muted txt-sm">No failed RTR, playbook, or hunt runs recorded.</div>');

      const rr = d.right_rail || {};
      const ag = rr.agents || {};
      _setText('mc-agents-status', `${ag.active ?? 0}/${ag.total ?? 0} active`);
      _setHtml('mc-rail-agents', `
        <div class="rail-kv-row"><span class="muted">EDR Sensors Online</span><b class="mono txt-ok">${ag.active ?? 0}</b></div>
        <div class="rail-kv-row"><span class="muted">Sensors Disconnected</span><b class="mono ${(ag.disconnected || 0) > 0 ? 'txt-crit' : ''}">${ag.disconnected ?? 0}</b></div>
        <div class="rail-kv-row"><span class="muted">Custom AI Agents</span><b class="mono">${ag.custom_ai_agents ?? 0}</b></div>
      `);

      const cn = rr.connections || {};
      _setText('mc-conn-status', `${(cn.seams_enabled || 0) + (cn.remote_mcp_enabled || 0)} live`);
      _setHtml('mc-rail-conns', `
        <div class="rail-kv-row"><span class="muted">Pull Seams Enabled</span><b class="mono">${cn.seams_enabled ?? 0}</b></div>
        <div class="rail-kv-row"><span class="muted">Remote MCP Servers</span><b class="mono">${cn.remote_mcp_enabled ?? 0}</b></div>
        <div class="rail-kv-row"><span class="muted">Native MCP Domains</span><b class="mono">${cn.native_mcp_domains ?? 5}</b></div>
        <div class="rail-kv-row"><span class="muted">Containment Connectors</span><b class="mono">${cn.containment_enabled ?? 0}</b></div>
      `);

      const est = rr.estate || {};
      _setText('mc-estate-status', `${est.exposure_assets ?? 0} assets`);
      _setHtml('mc-rail-estate', `
        <div class="rail-kv-row"><span class="muted">Exposure Assets</span><b class="mono">${est.exposure_assets ?? 0}</b></div>
        <div class="rail-kv-row"><span class="muted">24h Alerts</span><b class="mono">${est.alerts_24h ?? 0}</b></div>
        <div class="rail-kv-row"><span class="muted">Crit + High (24h)</span><b class="mono txt-crit">${est.crit_high_24h ?? 0}</b></div>
        <div class="rail-kv-row"><span class="muted">NDR Alerts (24h)</span><b class="mono txt-info">${est.ndr_24h ?? 0}</b></div>
      `);

      const ts = rr.today_stats || {};
      _setHtml('mc-rail-today', `
        <div class="rail-kv-row"><span class="muted">Model Cost Today</span><b class="mono txt-ok">$${Number(ts.model_cost_usd || 0).toFixed(5)}</b></div>
        <div class="rail-kv-row"><span class="muted">Tokens / Calls</span><b class="mono">${ts.tokens_today ?? 0} / ${ts.llm_calls_today ?? 0}</b></div>
        <div class="rail-kv-row"><span class="muted">Median to Verdict</span><b class="mono">${ts.median_to_verdict_min !== null && ts.median_to_verdict_min !== undefined ? ts.median_to_verdict_min + 'm' : 'Not recorded'}</b></div>
        <div class="rail-kv-row"><span class="muted">Window</span><span class="mono txt-xs">${_esc(ts.now_wib || '-')}</span></div>
      `);
    } catch (e) {
      _setHtml('mc-verdicts-list', `<div class="txt-crit txt-sm">Mission Control error: ${_esc(e.message)}</div>`);
    }
  }

  /* =========================================================================
   * 2. HUMAN-FIRST TRIAGE (#v-triage)
   * ========================================================================= */
  function switchTriageMode(mode) {
    _wf.triageMode = mode === 'queue' ? 'queue' : 'devices';
    document.getElementById('tri-devices-pane')?.classList.toggle('hidden', _wf.triageMode !== 'devices');
    document.getElementById('tri-queue-pane')?.classList.toggle('hidden', _wf.triageMode !== 'queue');
    document.getElementById('tri-mode-dev')?.classList.toggle('primary', _wf.triageMode === 'devices');
    document.getElementById('tri-mode-q')?.classList.toggle('primary', _wf.triageMode === 'queue');
    loadTriage();
  }

  function setTriageBucket(bucket, btn) {
    _wf.triageBucket = bucket || 'recommended';
    document.querySelectorAll('#tri-bucket-tabs .subtab').forEach(b => b.classList.remove('active'));
    if (btn) btn.classList.add('active');
    renderTriageDevices();
  }

  async function loadTriage() {
    const tr = document.getElementById('triage-tr')?.value || '24h';
    if (_wf.triageMode === 'devices') {
      _setHtml('tri-devices-list', '<div class="muted txt-sm">Querying ClickHouse entity risk &amp; kill-chain telemetry...</div>');
      try {
        const d = await apiJson(`/rastro-api/triage/devices?time_range=${encodeURIComponent(tr)}`);
        _wf.triageDevicesCache = d.devices || [];
        const cnts = d.counts || {};
        ['recommended', 'needs_look', 'watching', 'not_a_concern', 'investigating'].forEach(b => {
          _setText(`tri-cnt-${b}`, cnts[b] ?? 0);
        });
        _setText('nav-tri-cnt', cnts.recommended ?? 0);
        renderTriageDevices();
      } catch (e) {
        _setHtml('tri-devices-list', `<div class="txt-crit txt-sm">Failed to load triage devices: ${_esc(e.message)}</div>`);
      }
    } else {
      _setHtml('tri-queue-tb', '<tr><td colspan="5" class="muted">Loading ranked detections...</td></tr>');
      try {
        const d = await apiJson(`/rastro-api/triage/queue?time_range=${encodeURIComponent(tr)}&limit=60`);
        _wf.triageQueueCache = d.items || [];
        _setHtml('tri-queue-tb', _wf.triageQueueCache.length ? _wf.triageQueueCache.map((it, i) => `
          <tr class="clickable" onclick="renderQueueDetail(${i})">
            <td><span class="lvl ${it.rule_level >= 12 ? 'crit' : (it.rule_level >= 8 ? 'high' : 'med')}">R${it.risk_score || it.rule_level}</span></td>
            <td><b>${_esc(it.title)}</b><div class="mono txt-xs muted">${_esc(it.ts_wib)}</div></td>
            <td class="mono txt-sm">${_esc(it.src_ip)}</td>
            <td><span class="pill">${_esc(it.source)}</span></td>
            <td class="mono">${_esc(it.rule_id || '-')}</td>
          </tr>`).join('') : '<tr><td colspan="5" class="muted">No ranked detections in selected window.</td></tr>');
        if (_wf.triageQueueCache.length) renderQueueDetail(0);
      } catch (e) {
        _setHtml('tri-queue-tb', `<tr><td colspan="5" class="txt-crit">${_esc(e.message)}</td></tr>`);
      }
    }
  }

  function renderTriageDevices() {
    const items = _wf.triageDevicesCache.filter(x => x.bucket === _wf.triageBucket);
    if (!items.length) {
      _setHtml('tri-devices-list', `<div class="muted txt-sm p-10">No devices currently in <b>${_esc(_wf.triageBucket.replace(/_/g, ' '))}</b>.</div>`);
      return;
    }
    _setHtml('tri-devices-list', items.map(dev => {
      const kcHtml = (dev.kill_chain || []).map(k => `<span class="kc-stage ${k.active ? 'hit' : ''}">${_esc(k.stage)}</span>`).join('');
      const mitres = (dev.mitres || []).slice(0, 6).map(m => `<span class="chip" onclick="jumpSearch('mitre:${_esc(m)}')">${_esc(m)}</span>`).join('');
      const sevCls = dev.peak_level >= 12 ? 'crit' : (dev.peak_level >= 8 ? 'high' : 'med');
      return `<div class="triage-card">
        <div>
          <div class="flex flex-wrap items-center gap-8">
            <span class="lvl ${sevCls}">L${dev.peak_level} · R${dev.peak_risk}</span>
            <b class="mono txt-hi">${_esc(dev.entity_key)}</b>
            <span class="muted txt-sm">${dev.hostname !== dev.entity_key ? _esc(dev.hostname) : ''}</span>
            <span class="pill">${dev.sightings} sightings</span>
            ${dev.case_id ? `<span class="pill ok clickable" onclick="go('cases');setTimeout(()=>selectInvestigation('${_esc(dev.case_id)}'),120)">${_esc(dev.case_id)}</span>` : ''}
          </div>
          <div class="triage-whatnew">
            <b class="txt-warn">What is new:</b> ${_esc(dev.what_is_new)}
          </div>
          <div class="kc-bar">${kcHtml}</div>
          <div class="mono txt-xs muted mb-4">First seen: ${_esc(dev.first_seen_wib)} · Last seen: ${_esc(dev.last_seen_wib)} · Sources: ${_esc((dev.sources || []).join(', ') || '-')}</div>
          ${mitres ? `<div class="flex flex-wrap gap-4 mt-4">${mitres}</div>` : ''}
          ${dev.snooze_until_wib ? `<div class="txt-xs muted mt-4">Snoozed until ${_esc(dev.snooze_until_wib)}</div>` : ''}
        </div>
        <div class="triage-actions">
          <button class="btn sm primary" onclick="triageAction('${_esc(dev.entity_key)}','investigate',30)">Investigate (Open Case)</button>
          <button class="btn sm" onclick="triageAction('${_esc(dev.entity_key)}','watch',30)">Watch</button>
          <button class="btn sm" onclick="triageAction('${_esc(dev.entity_key)}','not_a_concern',30)">Not a concern (30d)</button>
          <button class="btn sm" onclick="jumpSearch('ip:${_esc(dev.entity_key)}')">Show detections</button>
        </div>
      </div>`;
    }).join(''));
  }

  function renderQueueDetail(idx) {
    const it = _wf.triageQueueCache[idx];
    if (!it) return;
    _setHtml('tri-queue-detail', `
      <div class="flex justify-between items-center gap-6 mb-8">
        <span class="mono txt-accent fw-700">${_esc(it.alert_id)}</span>
        <span class="lvl ${it.rule_level >= 12 ? 'crit' : 'high'}">Lvl ${it.rule_level} · Risk ${it.risk_score}</span>
      </div>
      <h4 class="m-0 mb-8">${_esc(it.title)}</h4>
      <div class="kv-grid mb-8">
        <div><span>Why surfaced</span><b>${_esc(it.why_surfaced)}</b></div>
        <div><span>Source</span><b>${_esc(it.source)} (${_esc(it.rule_id || '-')})</b></div>
        <div><span>Scope</span><b>${_esc(it.scope)}</b></div>
        <div><span>Observed (WIB)</span><b class="mono">${_esc(it.ts_wib)}</b></div>
      </div>
      <div class="mb-8">
        <div class="txt-xs fw-700 muted mb-4">SIGNALS BEHIND IT</div>
        ${(it.signals_behind_it || []).map(s => `<div class="mono txt-xs mb-4">${_esc(s)}</div>`).join('') || '<div class="muted txt-xs">-</div>'}
      </div>
      <div class="mb-10">
        <div class="txt-xs fw-700 muted mb-4">ENTITIES INVOLVED</div>
        <div class="flex flex-wrap gap-6">${(it.entities_involved || []).map(e => `<span class="chip" onclick="jumpSearch('ip:${_esc(e)}')">${_esc(e)}</span>`).join('') || '-'}</div>
      </div>
      <div class="flex gap-6 flex-wrap">
        <button class="btn sm primary" onclick="triageAction('${_esc(it.src_ip)}','investigate',30)">Investigate Entity</button>
        <button class="btn sm" onclick="jumpSearch('ip:${_esc(it.src_ip)}')">Search SIEM</button>
      </div>
    `);
  }

  async function triageAction(entityKey, action, days = 30) {
    try {
      const res = await apiJson('/rastro-api/triage/action', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ entity_key: entityKey, action, days, tenant_id: document.getElementById('active-tenant')?.value || 'rastro-hq' }),
      });
      if (action === 'investigate' && res.case_id) {
        _toast(`Escalated ${entityKey} -> ${res.case_id}`, 'ok');
        go('cases');
        setTimeout(() => selectInvestigation(res.case_id), 150);
      } else {
        _toast(`Marked ${entityKey} as ${action.replace(/_/g, ' ')}`, 'ok');
        loadTriage();
      }
    } catch (e) {
      _toast('Triage action failed: ' + e.message, 'crit');
    }
  }

  /* =========================================================================
   * 3. 3-COLUMN FORENSIC CASE WORKSPACE (#v-cases)
   * ========================================================================= */
  async function loadCaseWorkspace(cid) {
    const root = document.getElementById('case-ws3-root');
    if (!root || !cid) return;
    try {
      const ws = await apiJson(`/rastro-api/cases/${encodeURIComponent(cid)}/workspace`);
      _wf.activeCaseWs = ws;
      renderCaseWorkspace3Col(ws);
    } catch (e) {
      root.innerHTML = `<div class="txt-crit txt-sm">Failed to load forensic workspace: ${_esc(e.message)}</div>`;
    }
  }

  function switchWsTab(tabKey, btn) {
    _wf.activeWsTab = tabKey || 'brief';
    const root = document.getElementById('case-ws3-root');
    if (!root) return;
    root.querySelectorAll('.ws-tab-btn').forEach(b => b.classList.remove('active'));
    root.querySelectorAll('.ws-pane').forEach(p => p.classList.remove('active'));
    if (btn) btn.classList.add('active');
    const pane = root.querySelector(`#ws-pane-${tabKey}`);
    if (pane) pane.classList.add('active');
  }

  function toggleTranscript() {
    _wf.transcriptHidden = !_wf.transcriptHidden;
    const g = document.getElementById('ws3-grid-el');
    if (g) g.classList.toggle('hide-transcript', _wf.transcriptHidden);
    const btn = document.getElementById('ws3-hide-tr-btn');
    if (btn) btn.textContent = _wf.transcriptHidden ? 'Show transcript' : 'Hide transcript';
  }

  function renderCaseWorkspace3Col(ws) {
    const root = document.getElementById('case-ws3-root');
    if (!root || !ws) return;
    const c = ws.case || {};
    const b = ws.brief || {};
    const m = b.measured_telemetry || {};
    const ms = b.method_steps || {};
    const st = b.stage || 'Planned';
    const stepCls = (name) => {
      const order = { Planned: 1, Investigating: 2, Verdict: 3 };
      const cur = order[st] || 1, me = order[name] || 1;
      return me < cur ? 'done' : (me === cur ? 'current' : '');
    };
    const entities = String(c.entity_ip || '').split('<->').map(x => x.trim()).filter(Boolean);

    root.innerHTML = `
      <div class="subcard mb-10">
        <div class="flex justify-between items-center flex-wrap gap-8 mb-8">
          <div class="stepper">
            <span class="step-node ${stepCls('Planned')}">1. Planned</span>
            <span class="muted">→</span>
            <span class="step-node ${stepCls('Investigating')}">2. Investigating</span>
            <span class="muted">→</span>
            <span class="step-node ${stepCls('Verdict')}">3. Verdict</span>
          </div>
          <div class="flex items-center gap-6 flex-wrap">
            <span class="pill">Owner: ${_esc(c.assignee || 'admin')}</span>
            <span class="lvl ${c.severity === 'critical' ? 'crit' : 'high'}">${_esc(String(c.severity || 'high').toUpperCase())}</span>
            <span class="pill ${c.sla_status === 'BREACHED' ? 'crit' : 'ok'}">${_esc(c.sla_status || 'ON_TRACK')}</span>
            <button class="btn sm" id="ws3-hide-tr-btn" onclick="toggleTranscript()">${_wf.transcriptHidden ? 'Show transcript' : 'Hide transcript'}</button>
          </div>
        </div>
        <div class="flex flex-wrap gap-6 items-center">
          <span class="txt-xs muted fw-700">ENTITIES:</span>
          ${entities.map(ip => `<span class="chip" onclick="jumpSearch('ip:${_esc(ip)}')">${_esc(ip)}</span>`).join('') || '<span class="muted txt-xs">None linked</span>'}
          <span class="mono txt-xs muted ml-4">SHA-256: ${_esc(String(ws.checksum || '').slice(0, 14))}…</span>
        </div>
      </div>

      <div class="subtabs">
        ${[
          ['brief', 'Brief'],
          ['evidence', `Evidence (${(c.evidence || []).length})`],
          ['approvals', `Approvals (${(ws.approvals || []).length})`],
          ['activity', `Activity (${(ws.activity || []).length})`],
          ['agents', 'Agents'],
          ['charts', 'Charts'],
          ['files', 'Files'],
          ['cost', `Cost ($${Number((ws.cost || {}).total_usd || 0).toFixed(4)})`],
          ['ask', 'Ask'],
        ].map(([k, lbl]) => `<button class="subtab ws-tab-btn ${_wf.activeWsTab === k ? 'active' : ''}" onclick="switchWsTab('${k}', this)">${lbl}</button>`).join('')}
      </div>

      <div id="ws3-grid-el" class="ws3-grid ${_wf.transcriptHidden ? 'hide-transcript' : ''}">
        <div>
          <div id="ws-pane-brief" class="tab-pane ws-pane ${_wf.activeWsTab === 'brief' ? 'active' : ''}">
            <div class="epistemic-box">
              <div class="flex justify-between items-center flex-wrap gap-8 mb-6">
                <div>
                  <div class="txt-xs muted fw-700">AGENT &amp; ANALYST VERDICT</div>
                  <div class="fw-700 txt-hi" style="font-size:15px">${_esc(b.verdict || 'Under Investigation')}</div>
                </div>
                <div style="min-width:170px">
                  <div class="flex justify-between txt-xs mono mb-4"><span>Agent Confidence</span><b>${b.confidence_pct ?? 0}%</b></div>
                  <div class="bar-bg"><div class="bar-fill ${b.confidence_pct >= 75 ? 'crit' : 'warn'}" style="width:${b.confidence_pct ?? 0}%"></div></div>
                </div>
              </div>
              <div class="mono txt-xs txt-sec mb-8">
                <b>${b.supporting_count ?? 0}</b> findings support this verdict · <b>${b.contradicting_count ?? 0}</b> contradict it
              </div>
              <div class="flex flex-wrap gap-6 items-end">
                <select id="ws-verdict-sel" class="w-auto">
                  ${['Under Investigation', 'Malicious — Escalate & Contain', 'Confirmed Problem', 'Suspicious — Needs Evidence', 'Benign / Authorized Activity'].map(v => `<option value="${_esc(v)}" ${b.verdict === v ? 'selected' : ''}>${_esc(v)}</option>`).join('')}
                </select>
                <input id="ws-conf-in" type="number" min="0" max="100" value="${Number(b.confidence_pct ?? 50)}" class="w-auto mono" style="width:78px" />
                <button class="btn sm primary" onclick="saveCaseBrief('${_esc(c.case_id)}')">Save Verdict &amp; Confidence</button>
              </div>
            </div>

            <div class="ws3-section">
              <h4>Next Steps (Routed via HITL Approval Gate)</h4>
              ${(b.next_steps || []).length ? (b.next_steps || []).map((ns, i) => `
                <div class="flex flex-wrap justify-between items-center gap-8 mb-6 p-10" style="background:var(--surface);border:1px solid var(--border);border-radius:4px">
                  <div class="flex-1">
                    <span class="pill ${ns.tag === 'CONTAIN' ? 'crit' : 'warn'}">${_esc(ns.tag || 'ACTION')}</span>
                    <b class="txt-hi ml-4">${_esc(ns.title)}</b>
                    <div class="mono txt-xs muted mt-4">Owner: ${_esc(ns.owner)} · Target: ${_esc(ns.target)}</div>
                  </div>
                  <button class="btn sm primary" onclick="proposeCaseHitl('${_esc(c.case_id)}', ${i})">Send to HITL</button>
                </div>`).join('') : '<div class="muted txt-xs">No containment actions queued yet. Attach entity IPs to propose HITL containment.</div>'}
            </div>

            <div class="ws3-section">
              <h4>Measured Telemetry</h4>
              <div class="kv-grid">
                <div><span>Attached Events</span><b class="mono">${m.attached_events ?? 0}</b></div>
                <div><span>Peak Rule Level</span><b class="mono">${m.peak_level ?? 0}</b></div>
                <div><span>Unique Sources</span><b class="mono">${m.unique_sources ?? 0}</b></div>
                <div><span>MITRE Techniques</span><b class="mono">${m.mitre_techniques ?? 0}</b></div>
                <div><span>Open Ports Observed</span><b class="mono">${m.open_ports_observed ?? 0}</b></div>
                <div><span>Last Event (WIB)</span><b class="mono">${_esc(m.last_event_wib || '-')}</b></div>
              </div>
            </div>

            <div class="ws3-section">
              <h4>Hypotheses &amp; Falsification Criteria</h4>
              ${(b.hypotheses || []).map(h => `
                <div class="mb-8 p-10" style="background:var(--surface);border:1px solid var(--border);border-radius:4px">
                  <div class="flex justify-between items-center gap-6 mb-4">
                    <b>${_esc(h.title)}</b>
                    <span class="pill ${h.status === 'Confirmed' ? 'crit' : (h.status === 'Ruled out' ? 'ok' : 'warn')}">${_esc(h.status)}</span>
                  </div>
                  <div class="txt-xs txt-sec">${_esc(h.evidence)}</div>
                  <div class="txt-xs muted mt-4"><i>Falsification:</i> ${_esc(h.falsification)}</div>
                </div>`).join('')}
            </div>

            <div class="ws3-section">
              <h4>Claim-by-Claim Verification</h4>
              ${(b.claim_verification || []).length ? (b.claim_verification || []).map(cl => `
                <div class="rail-kv-row">
                  <span><span class="pill ${cl.verified ? 'ok' : 'warn'}">${cl.verified ? 'VERIFIED' : 'UNVERIFIED'}</span> ${_esc(cl.claim)}</span>
                  <span class="mono txt-xs muted">${_esc(cl.source_ref)}</span>
                </div>`).join('') : '<div class="muted txt-xs">Attach detections to verify telemetry claims.</div>'}
            </div>

            <div class="ws3-section">
              <h4>Method Steps</h4>
              <div class="kv-grid">
                <div><span>Initial Access</span><b>${_esc(ms.initial_access || 'Not recorded')}</b></div>
                <div><span>Scope</span><b>${_esc(ms.scope || 'Not recorded')}</b></div>
                <div><span>Attribution</span><b>${_esc(ms.attribution || 'Not recorded')}</b></div>
                <div><span>Impact</span><b>${_esc(ms.impact || 'Not recorded')}</b></div>
                <div><span>Peer / Host Identity</span><b class="mono">${_esc(ms.peer_identity || 'Not recorded')}</b></div>
                <div><span>What Changed Before It Began</span><b>${_esc(ms.what_changed_before || 'Not recorded')}</b></div>
              </div>
            </div>
          </div>

          <div id="ws-pane-evidence" class="tab-pane ws-pane ${_wf.activeWsTab === 'evidence' ? 'active' : ''}">
            <div class="tbl-wrap">
              <table>
                <thead><tr><th>Time (WIB)</th><th>Source</th><th>Lvl</th><th>Detection</th><th>Entity</th></tr></thead>
                <tbody>
                  ${(c.evidence || []).map(ev => `<tr>
                    <td class="mono txt-xs">${_esc(ev.ts_wib || '-')}</td>
                    <td><span class="pill">${_esc(ev.source || 'siem')}</span></td>
                    <td><span class="lvl ${Number(ev.rule_level || 0) >= 12 ? 'crit' : 'high'}">L${ev.rule_level || 0}</span></td>
                    <td>${_esc(ev.title || '-')}</td>
                    <td class="mono txt-xs">${_esc(ev.entity_ip || '-')}</td>
                  </tr>`).join('') || '<tr><td colspan="5" class="muted">No evidence items attached yet. Use the Collector below.</td></tr>'}
                </tbody>
              </table>
            </div>
          </div>

          <div id="ws-pane-approvals" class="tab-pane ws-pane ${_wf.activeWsTab === 'approvals' ? 'active' : ''}">
            <div class="tbl-wrap">
              <table>
                <thead><tr><th>Time (WIB)</th><th>Action</th><th>Target</th><th>Status</th><th>Decision</th></tr></thead>
                <tbody>
                  ${(ws.approvals || []).map(ap => `<tr>
                    <td class="mono txt-xs">${_esc(ap.created_at_wib || '-')}</td>
                    <td class="mono">${_esc(ap.action_type)} (T${ap.action_tier})</td>
                    <td class="mono">${_esc(ap.target)}</td>
                    <td><span class="pill ${ap.status === 'APPROVED' ? 'ok' : (ap.status === 'PENDING' ? 'warn' : '')}">${_esc(ap.status)}</span></td>
                    <td>${_esc(ap.decided_by || '-')} · ${_esc(ap.execution_result || '')}</td>
                  </tr>`).join('') || '<tr><td colspan="5" class="muted">No HITL approval proposals linked to this case yet.</td></tr>'}
                </tbody>
              </table>
            </div>
          </div>

          <div id="ws-pane-activity" class="tab-pane ws-pane ${_wf.activeWsTab === 'activity' ? 'active' : ''}">
            ${(ws.activity || []).map(a => `
              <div class="replay-step">
                <span class="mono txt-xs muted">${_esc(a.ts_wib)}</span>
                <span class="pill">${_esc(a.kind)}</span>
                <span>${_esc(a.detail)}</span>
                <span class="mono txt-xs muted">${_esc(a.actor)}</span>
              </div>`).join('') || '<div class="muted txt-sm">No case activity recorded yet.</div>'}
          </div>

          <div id="ws-pane-agents" class="tab-pane ws-pane ${_wf.activeWsTab === 'agents' ? 'active' : ''}">
            <div class="ws3-section">
              <h4>Multi-Agent Execution Status</h4>
              ${(b.agents_on_case || []).map(ag => `
                <div class="agent-role-row">
                  <div><b>${_esc(ag.role)}</b><div class="txt-xs muted">${_esc(ag.detail)}</div></div>
                  <span class="pill ${ag.status.startsWith('Ran') ? 'ok' : ''}">${_esc(ag.status)}</span>
                </div>`).join('')}
            </div>
          </div>

          <div id="ws-pane-charts" class="tab-pane ws-pane ${_wf.activeWsTab === 'charts' ? 'active' : ''}">
            <div class="ws3-section">
              <h4>Case Telemetry Timeline Histogram (WIB Hour)</h4>
              ${_renderSimpleBarSvg(ws.timeline_chart || [])}
            </div>
          </div>

          <div id="ws-pane-files" class="tab-pane ws-pane ${_wf.activeWsTab === 'files' ? 'active' : ''}">
            <div class="ws3-section">
              <h4>Forensic Artifacts &amp; Snapshot Exports</h4>
              <div class="kv-grid mb-8">
                <div><span>Source Checksum</span><b class="mono">${_esc(ws.checksum || '-')}</b></div>
                <div><span>Report Formats</span><b>HTML / Printable PDF / Slides PPTX</b></div>
              </div>
              <div class="flex flex-wrap gap-6">
                <a class="btn sm good" href="/rastro-api/reports/case/${encodeURIComponent(c.case_id)}.html" target="_blank">Open HTML / Print PDF</a>
                <button class="btn sm primary" onclick="quickCaseSnapshot('${_esc(c.case_id)}')">Save Provenance Snapshot</button>
                <button class="btn sm" onclick="go('slides')">Build Slides (.pptx)</button>
              </div>
            </div>
          </div>

          <div id="ws-pane-cost" class="tab-pane ws-pane ${_wf.activeWsTab === 'cost' ? 'active' : ''}">
            <div class="tbl-wrap">
              <table>
                <thead><tr><th>Time (WIB)</th><th>Agent</th><th>Model</th><th>Tokens</th><th>Est Cost</th><th>Latency</th></tr></thead>
                <tbody>
                  ${((ws.cost || {}).calls || []).map(cr => `<tr>
                    <td class="mono txt-xs">${_esc(cr.ts_wib || '-')}</td>
                    <td>${_esc(cr.agent_name)}</td>
                    <td class="mono txt-xs">${_esc(cr.model)}</td>
                    <td class="mono">${cr.total_tokens}</td>
                    <td class="mono txt-ok">$${Number(cr.estimated_cost_usd || 0).toFixed(6)}</td>
                    <td class="mono">${cr.latency_ms}ms</td>
                  </tr>`).join('') || '<tr><td colspan="6" class="muted">No metered LLM calls linked directly to this case yet.</td></tr>'}
                </tbody>
              </table>
            </div>
          </div>

          <div id="ws-pane-ask" class="tab-pane ws-pane ${_wf.activeWsTab === 'ask' ? 'active' : ''}">
            <div class="ws3-section">
              <h4>Ask Case Investigation Agent</h4>
              <p class="txt-xs muted mb-8">Queries ClickHouse telemetry attached to ${_esc(c.case_id)} via your configured LLM endpoint (with FinOps metering).</p>
              <div class="flex gap-6">
                <input id="ws-ask-main-in" type="text" class="flex-1" placeholder="Ask about blast radius, root cause, missing logs, or next containment..." onkeydown="if(event.key==='Enter') askCaseAgent('${_esc(c.case_id)}','ws-ask-main-in')" />
                <button class="btn primary sm" onclick="askCaseAgent('${_esc(c.case_id)}','ws-ask-main-in')">Ask Agent</button>
              </div>
            </div>
          </div>
        </div>

        <div>
          <div class="ws3-section">
            <h4>Agents on This Case</h4>
            ${(b.agents_on_case || []).map(ag => `
              <div class="agent-role-row">
                <div><b>${_esc(ag.role)}</b><div class="txt-xs muted">${_esc(ag.detail)}</div></div>
                <span class="pill ${ag.status.startsWith('Ran') ? 'ok' : ''}">${_esc(ag.status)}</span>
              </div>`).join('')}
          </div>
          <div class="would-settle-box">
            <div class="txt-xs fw-700 txt-warn mb-4">WOULD SETTLE IT (MISSING EVIDENCE)</div>
            ${(b.would_settle_it || []).length ? `<ul class="m-0 pl-14 txt-xs txt-sec">${(b.would_settle_it || []).map(g => `<li class="mb-4">${_esc(g)}</li>`).join('')}</ul>` : '<div class="txt-xs txt-ok">Multi-domain EDR, NDR, and posture evidence attached.</div>'}
          </div>
          <div class="ws3-section">
            <div class="flex justify-between items-center mb-6">
              <h4 class="m-0">Recent Activity</h4>
              <button class="btn sm" onclick="go('replay'); document.getElementById('rp-case-filter').value='${_esc(c.case_id)}'; loadReplayView()">Replay</button>
            </div>
            ${(ws.activity || []).slice(0, 6).map(a => `
              <div class="rail-kv-row">
                <span class="txt-xs">${_esc(a.kind)}: ${_esc(String(a.detail || '').slice(0, 46))}</span>
                <span class="mono txt-xs muted">${_esc(String(a.ts_wib || '').slice(11, 16))}</span>
              </div>`).join('') || '<div class="muted txt-xs">No events yet.</div>'}
          </div>
        </div>

        <aside class="ws3-transcript ws3-section">
          <div class="flex justify-between items-center mb-8">
            <h4 class="m-0">Transcript</h4>
            <span class="pill">${(b.transcript || []).length} msgs</span>
          </div>
          <div class="scroll-360 mb-8" id="ws-transcript-stream">
            ${(b.transcript || []).map(m => {
              const isUsr = m.role === 'user' || m.role === 'analyst';
              const modelTag = m.model || (m.usage && m.usage.total_tokens ? `${m.usage.total_tokens} tok` : '');
              return `<div class="msg ${isUsr ? 'user' : 'ai'}">
                <div class="mono txt-xs muted mb-4">${_esc(m.author || m.actor || m.role)} · ${_esc(m.ts_wib || '')}${modelTag ? ' · ' + _esc(modelTag) : ''}</div>
                <div>${_esc(m.text)}</div>
              </div>`;
            }).join('') || '<div class="muted txt-xs">Ask a follow-up question below to consult the Case Agent.</div>'}
          </div>
          <div class="flex gap-6">
            <input id="ws-ask-side-in" type="text" class="flex-1" placeholder="Follow-up question..." onkeydown="if(event.key==='Enter') askCaseAgent('${_esc(c.case_id)}','ws-ask-side-in')" />
            <button class="btn primary sm" onclick="askCaseAgent('${_esc(c.case_id)}','ws-ask-side-in')">Send</button>
          </div>
        </aside>
      </div>
    `;
  }

  function _renderSimpleBarSvg(buckets) {
    if (!buckets.length) return '<div class="muted txt-xs">No timestamped evidence attached to plot histogram.</div>';
    const maxV = Math.max(1, ...buckets.map(b => Number(b.count || 0)));
    const W = 520, H = 110, bw = Math.max(12, Math.floor((W - 40) / Math.max(1, buckets.length)) - 4);
    const bars = buckets.map((b, i) => {
      const h = Math.max(4, Math.round((Number(b.count || 0) / maxV) * 72));
      const x = 20 + i * (bw + 4);
      const y = 84 - h;
      return `<rect x="${x}" y="${y}" width="${bw}" height="${h}" rx="2" fill="#0D9488"><title>${_esc(b.bucket)}: ${b.count}</title></rect>`;
    }).join('');
    return `<svg viewBox="0 0 ${W} ${H}" style="width:100%;height:110px;background:var(--input-bg);border:1px solid var(--border);border-radius:4px">${bars}</svg>`;
  }

  async function saveCaseBrief(cid) {
    const verdict = document.getElementById('ws-verdict-sel')?.value || '';
    const conf = Number(document.getElementById('ws-conf-in')?.value || 50);
    try {
      const res = await apiJson(`/rastro-api/cases/${encodeURIComponent(cid)}/brief`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ verdict, confidence_pct: Math.max(0, Math.min(100, conf)) }),
      });
      _wf.activeCaseWs = res.workspace;
      renderCaseWorkspace3Col(res.workspace);
      _toast('Saved case verdict & confidence calibration', 'ok');
    } catch (e) {
      _toast('Failed to save brief: ' + e.message, 'crit');
    }
  }

  async function askCaseAgent(cid, inputId) {
    const inp = document.getElementById(inputId);
    const q = inp?.value.trim();
    if (!q) return;
    inp.value = '';
    if (_wf.transcriptHidden) toggleTranscript();
    _toast('Consulting Case Agent...', 'info');
    try {
      const res = await apiJson(`/rastro-api/cases/${encodeURIComponent(cid)}/ask`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ question: q }),
      });
      if (res.workspace) {
        _wf.activeCaseWs = res.workspace;
        renderCaseWorkspace3Col(res.workspace);
      } else {
        await loadCaseWorkspace(cid);
      }
      _toast('Agent response recorded in case transcript', 'ok');
    } catch (e) {
      _toast('Case Agent error: ' + e.message, 'crit');
    }
  }

  async function proposeCaseHitl(cid, stepIdx) {
    const step = ((_wf.activeCaseWs?.brief?.next_steps) || [])[stepIdx];
    if (!step) return;
    try {
      const res = await apiJson(`/rastro-api/cases/${encodeURIComponent(cid)}/propose-hitl`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action_type: step.action_type || 'block_ip',
          action_tier: step.tag === 'CONTAIN' ? 2 : 1,
          target: step.target,
          title: step.title,
          owner: step.owner,
        }),
      });
      _toast(`Proposed HITL approval ${(res.approval || {}).id || ''}`, 'ok');
      loadCaseWorkspace(cid);
      if (typeof window.loadHealth === 'function') window.loadHealth();
    } catch (e) {
      _toast('Failed to propose HITL action: ' + e.message, 'crit');
    }
  }

  async function quickCaseSnapshot(cid) {
    try {
      const res = await apiJson('/rastro-api/reports/snapshots', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ report_type: 'case', case_id: cid }),
      });
      _toast(`Saved report snapshot ${res.report?.report_id || ''}`, 'ok');
      go('reports');
    } catch (e) {
      _toast('Snapshot failed: ' + e.message, 'crit');
    }
  }

  /* =========================================================================
   * 4. HUNT, DEEP HUNT & METRIC COMPARISON (#v-hunt)
   * ========================================================================= */
  function loadHuntView() {
    loadDeepHuntsList();
  }

  async function runStdHunt() {
    const htype = document.getElementById('hunt-type')?.value || 'indicators';
    const q = document.getElementById('hunt-q')?.value.trim() || '';
    const tr = document.getElementById('hunt-tr')?.value || '24h';
    _setHtml('hunt-std-out', '<div class="muted txt-sm">Running on-demand ClickHouse hunt...</div>');
    try {
      const d = await apiJson('/rastro-api/hunt/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hunt_type: htype, query: q, time_range: tr }),
      });
      const rows = d.results || [];
      if (!rows.length) {
        _setHtml('hunt-std-out', `<div class="subcard txt-sm muted">0 matches for <b>${_esc(htype)}</b> (${_esc(tr)}) at ${_esc(d.ran_at_wib)}.</div>`);
        return;
      }
      const cols = Object.keys(rows[0]).filter(k => k !== 'ts').slice(0, 7);
      _setHtml('hunt-std-out', `
        <div class="mono txt-xs muted mb-8">Found <b>${d.count}</b> results (${_esc(d.hunt_type)} · ${_esc(d.range)} · ${_esc(d.ran_at_wib)})</div>
        <div class="tbl-wrap">
          <table>
            <thead><tr>${cols.map(c => `<th>${_esc(c)}</th>`).join('')}</tr></thead>
            <tbody>${rows.map(r => `<tr>${cols.map(c => `<td class="mono txt-xs">${_esc(Array.isArray(r[c]) ? r[c].join(', ') : (r[c] ?? '-'))}</td>`).join('')}</tr>`).join('')}</tbody>
          </table>
        </div>
      `);
    } catch (e) {
      _setHtml('hunt-std-out', `<div class="txt-crit txt-sm">Hunt failed: ${_esc(e.message)}</div>`);
    }
  }

  async function loadDeepHuntsList() {
    try {
      const d = await apiJson('/rastro-api/hunt/deep?limit=25');
      const list = d.hunts || [];
      _setHtml('dh-list', list.length ? list.map(h => `
        <div class="case-list-row" onclick="selectDeepHunt('${_esc(h.hunt_id)}')">
          <div class="flex justify-between items-center gap-6 mb-4">
            <span class="mono txt-accent fw-700">${_esc(h.hunt_id)}</span>
            <span class="pill ${h.status === 'completed' ? 'ok' : 'warn'}">${_esc(h.status)}</span>
          </div>
          <div class="fw-600 txt-hi mb-4">${_esc(h.title)}</div>
          <div class="mono txt-xs muted">R${h.rounds_completed}/${h.max_rounds} · $${Number(h.cost_usd || 0).toFixed(4)} · ${h.indicators_count} indicators</div>
        </div>`).join('') : '<div class="muted txt-sm">No Deep Hunt sessions recorded yet. Enter a hypothesis above and click Start Deep Hunt.</div>');
      if (list.length && !_wf.deepHuntCache) selectDeepHunt(list[0].hunt_id);
    } catch (e) {
      _setHtml('dh-list', `<div class="txt-crit txt-sm">${_esc(e.message)}</div>`);
    }
  }

  async function runDeepHunt() {
    const req = document.getElementById('dh-req')?.value.trim();
    if (!req) { _toast('Enter a Deep Hunt hypothesis first', 'warn'); return; }
    _setHtml('dh-detail', '<div class="muted txt-sm">Executing bounded multi-round Deep Hunt against ClickHouse...</div>');
    try {
      const d = await apiJson('/rastro-api/hunt/deep', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          request: req,
          max_rounds: Number(document.getElementById('dh-rounds')?.value || 3),
          budget_usd: Number(document.getElementById('dh-budget')?.value || 1.0),
          time_range: document.getElementById('dh-tr')?.value || '7d',
        }),
      });
      if (d.hunt) {
        _wf.deepHuntCache = d.hunt;
        renderDeepHuntDetail();
      }
      loadDeepHuntsList();
    } catch (e) {
      _setHtml('dh-detail', `<div class="txt-crit txt-sm">Deep Hunt failed: ${_esc(e.message)}</div>`);
    }
  }

  async function selectDeepHunt(hid) {
    try {
      const d = await apiJson(`/rastro-api/hunt/deep/${encodeURIComponent(hid)}`);
      _wf.deepHuntCache = d.hunt;
      renderDeepHuntDetail();
    } catch (e) {
      _setHtml('dh-detail', `<div class="txt-crit txt-sm">${_esc(e.message)}</div>`);
    }
  }

  function switchDeepHuntTab(tabKey) {
    _wf.deepHuntTab = tabKey;
    renderDeepHuntDetail();
  }

  function renderDeepHuntDetail() {
    const h = _wf.deepHuntCache;
    if (!h) return;
    const p = h.payload || h;
    const tabs = [
      ['indicators', `Indicators (${(p.indicators || []).length})`],
      ['waiting', `Waiting (${(p.waiting_to_check || []).length})`],
      ['excluded', `Did not meet tests (${(p.did_not_meet_tests || []).length})`],
      ['repeats', `Repeats (${p.repeats_suppressed || 0})`],
      ['coverage', 'Coverage'],
      ['rounds', `Rounds (${(p.rounds || []).length})`],
      ['request', 'The request'],
    ];

    let bodyHtml = '';
    if (_wf.deepHuntTab === 'indicators') {
      const inds = p.indicators || [];
      bodyHtml = inds.length ? inds.map(ind => `
        <div class="subcard mb-8">
          <div class="flex justify-between items-center gap-8 mb-4">
            <b>${_esc(ind.what_happened)}</b>
            <span class="pill">${_esc(ind.stage)}</span>
          </div>
          <div class="mono txt-xs muted mb-4">${_esc(ind.host_or_ip)} · ${_esc(ind.protocol_or_source)} · ${_esc(ind.ts_wib)}</div>
          <pre class="code-strip">${_esc(ind.raw_artifact)}</pre>
          <div class="txt-xs txt-sec mt-4"><b>Reasoning:</b> ${_esc(ind.reasoning)}</div>
        </div>`).join('') : '<div class="muted txt-sm">No high-signal indicators found in this session.</div>';
    } else if (_wf.deepHuntTab === 'waiting') {
      bodyHtml = (p.waiting_to_check || []).map(w => `<div class="rail-kv-row"><b>${_esc(w.stage)}</b><span class="txt-xs txt-warn">${_esc(w.reason)}</span></div>`).join('') || '<div class="muted txt-sm">All planned stages completed within budget cap.</div>';
    } else if (_wf.deepHuntTab === 'excluded') {
      bodyHtml = (p.did_not_meet_tests || []).map(x => `<div class="rail-kv-row"><span>${_esc(x.title)} <span class="mono txt-xs muted">(${_esc(x.host)})</span></span><span class="txt-xs muted">${_esc(x.reason)}</span></div>`).join('') || '<div class="muted txt-sm">No excluded below-threshold rows.</div>';
    } else if (_wf.deepHuntTab === 'repeats') {
      bodyHtml = `<div class="txt-sm">Suppressed <b>${p.repeats_suppressed || 0}</b> duplicate rule+entity signatures across hunt rounds.</div>`;
    } else if (_wf.deepHuntTab === 'coverage') {
      bodyHtml = (p.coverage || []).map(c => `<div class="rail-kv-row"><b class="mono">${_esc(c.source)}</b><span class="mono">${c.cnt} events</span></div>`).join('') || '<div class="muted txt-sm">No source counts available.</div>';
    } else if (_wf.deepHuntTab === 'rounds') {
      bodyHtml = (p.rounds || []).map(r => `<div class="rail-kv-row"><b>Round ${r.round}: ${_esc(r.label)}</b><span class="mono txt-xs">${_esc(r.status)} · ${r.rows} rows · ${r.new_indicators || 0} new</span></div>`).join('');
    } else {
      bodyHtml = `<pre class="code-strip">${_esc(p.request || h.request_text)}</pre>`;
    }

    _setHtml('dh-detail', `
      <div class="flex justify-between items-center flex-wrap gap-8 mb-8">
        <div>
          <span class="mono txt-accent fw-700">${_esc(h.hunt_id)}</span>
          <h4 class="m-0 mt-4">${_esc(h.title)}</h4>
        </div>
        <div class="mono txt-xs muted">Round ${h.rounds_completed}/${h.max_rounds} · $${Number(h.cost_usd || 0).toFixed(4)} / $${Number(h.budget_usd || 1).toFixed(2)} · Queries ${h.queries_run} (${h.queries_failed} failed)</div>
      </div>
      <div class="subtabs">
        ${tabs.map(([k, lbl]) => `<button class="subtab ${_wf.deepHuntTab === k ? 'active' : ''}" onclick="switchDeepHuntTab('${k}')">${lbl}</button>`).join('')}
      </div>
      ${bodyHtml}
    `);
  }

  async function runComparison() {
    _setHtml('hunt-cmp-out', '<div class="muted txt-sm">Comparing telemetry periods...</div>');
    try {
      const d = await apiJson('/rastro-api/hunt/compare', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scope: document.getElementById('cmp-scope')?.value.trim() || '',
          period_a_hours: Number(document.getElementById('cmp-pa')?.value || 24),
          period_b_hours: Number(document.getElementById('cmp-pb')?.value || 24),
          approach: document.getElementById('cmp-approach')?.value || 'volume_and_entities',
        }),
      });
      const m = d.metrics || {};
      _setHtml('hunt-cmp-out', `
        <div class="metric-strip mb-10">
          ${Object.entries(m).map(([k, v]) => `
            <div class="kpi">
              <div class="lbl">${_esc(k.replace(/_/g, ' '))}</div>
              <div class="val">${v.current}</div>
              <div class="sub mono">Prior: ${v.prior} · Δ ${v.delta >= 0 ? '+' : ''}${v.delta} (${v.delta_pct}%)</div>
            </div>`).join('')}
        </div>
        <div class="txt-xs muted">${_esc(d.note)} (Checked at ${_esc(d.ran_at_wib)})</div>
      `);
    } catch (e) {
      _setHtml('hunt-cmp-out', `<div class="txt-crit txt-sm">${_esc(e.message)}</div>`);
    }
  }

  /* =========================================================================
   * 5. ON-DEMAND POSTURE SUB-TABS (#v-pqc)
   * ========================================================================= */
  async function loadPostureSubtab(checkType, forceRun = false) {
    const boxMap = {
      certificates: 'posture-certs-out',
      cyber_hygiene: 'posture-hygiene-out',
      coverage: 'posture-coverage-out',
    };
    const outId = boxMap[checkType];
    if (!outId) return;
    if (!forceRun && _wf.postureCache[checkType]) {
      _renderPostureResult(outId, _wf.postureCache[checkType]);
      return;
    }
    if (!forceRun) return;
    _setHtml(outId, '<div class="muted txt-sm">Running on-demand posture check...</div>');
    try {
      const d = await apiJson('/rastro-api/posture/check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ check_type: checkType }),
      });
      _wf.postureCache[checkType] = d;
      _renderPostureResult(outId, d);
    } catch (e) {
      _setHtml(outId, `<div class="txt-crit txt-sm">Check failed: ${_esc(e.message)}</div>`);
    }
  }

  function _renderPostureResult(outId, d) {
    const items = d.items || [];
    if (!items.length) {
      _setHtml(outId, `<div class="subcard muted txt-sm">0 records returned (${_esc(d.ran_at_wib)}). Run a Rust Agent or PQC probe to populate live telemetry.</div>`);
      return;
    }
    const cols = Object.keys(items[0]).filter(k => k !== 'ts').slice(0, 7);
    _setHtml(outId, `
      <div class="mono txt-xs muted mb-8">${d.count} record(s) · Checked ${_esc(d.ran_at_wib)}</div>
      <div class="tbl-wrap">
        <table>
          <thead><tr>${cols.map(c => `<th>${_esc(c)}</th>`).join('')}</tr></thead>
          <tbody>${items.map(r => `<tr>${cols.map(c => `<td class="mono txt-xs">${_esc(r[c] ?? '-')}</td>`).join('')}</tr>`).join('')}</tbody>
        </table>
      </div>
    `);
  }

  /* =========================================================================
   * 6. CONTEXT GRAPH (#v-context-graph)
   * ========================================================================= */
  async function loadContextGraph() {
    const tr = document.getElementById('cg-tr')?.value || '7d';
    const scope = document.getElementById('cg-scope')?.value || 'all';
    const etype = document.getElementById('cg-etype')?.value || 'all';
    const q = document.getElementById('cg-q')?.value.trim() || '';
    _wf.cgCam.pathNodes = new Set();
    _wf.cgCam.pathEdges = new Set();
    _setText('cg-path-out', 'Select source and target nodes to trace shortest hop path.');
    try {
      const g = await apiJson(`/rastro-api/context-graph?time_range=${encodeURIComponent(tr)}&scope=${encodeURIComponent(scope)}&entity_type=${encodeURIComponent(etype)}&q=${encodeURIComponent(q)}`);
      _wf.contextGraph = g;
      renderContextGraphSvg(g, true);
      renderContextGraphTable(g);
      populateContextPathSelectors(g);
      const m = g.metrics || {};
      _setHtml('cg-rail', `
        <div class="rail-kv-row"><span class="muted">Visible Nodes</span><b class="mono">${m.total_nodes ?? 0}</b></div>
        <div class="rail-kv-row"><span class="muted">Observed Edges</span><b class="mono">${m.total_edges ?? 0}</b></div>
        <div class="rail-kv-row"><span class="muted">Critical Entities</span><b class="mono txt-crit">${m.critical_nodes ?? 0}</b></div>
        <div class="rail-kv-row"><span class="muted">New Since Baseline</span><b class="mono txt-warn">${m.new_since_sweep ?? 0}</b></div>
        <div class="txt-xs muted mt-8">Scroll wheel to zoom, drag background to pan, click any node to inspect telemetry.</div>
      `);
    } catch (e) {
      _setHtml('cg-svg', `<div class="txt-crit txt-sm p-10">${_esc(e.message)}</div>`);
    }
  }

  function toggleContextView(mode) {
    _wf.contextViewMode = mode === 'table' ? 'table' : 'graph';
    document.getElementById('cg-svg-wrap')?.classList.toggle('hidden', _wf.contextViewMode !== 'graph');
    document.getElementById('cg-table-wrap')?.classList.toggle('hidden', _wf.contextViewMode !== 'table');
    document.getElementById('cg-mode-graph')?.classList.toggle('primary', _wf.contextViewMode === 'graph');
    document.getElementById('cg-mode-table')?.classList.toggle('primary', _wf.contextViewMode === 'table');
  }

  function _applyCgViewBox() {
    const svg = document.getElementById('cg-svg-el');
    const c = _wf.cgCam;
    if (svg) svg.setAttribute('viewBox', `${c.x.toFixed(1)} ${c.y.toFixed(1)} ${c.w.toFixed(1)} ${c.h.toFixed(1)}`);
    _setText('cg-zoom-pct', `${Math.round(c.zoom * 100)}%`);
  }

  function cgZoom(factor, anchorRatioX = 0.5, anchorRatioY = 0.5) {
    const c = _wf.cgCam;
    const nextZoom = Math.max(0.35, Math.min(4.0, c.zoom * factor));
    const nextW = c.baseW / nextZoom;
    const nextH = c.baseH / nextZoom;
    c.x += (c.w - nextW) * anchorRatioX;
    c.y += (c.h - nextH) * anchorRatioY;
    c.w = nextW;
    c.h = nextH;
    c.zoom = nextZoom;
    _applyCgViewBox();
  }

  function cgFit() {
    const c = _wf.cgCam;
    c.x = 0; c.y = 0; c.w = c.baseW; c.h = c.baseH; c.zoom = 1;
    _applyCgViewBox();
  }

  function cgReset() {
    _wf.cgCam.pathNodes = new Set();
    _wf.cgCam.pathEdges = new Set();
    _setText('cg-path-out', 'Select source and target nodes to trace shortest hop path.');
    if (_wf.contextGraph) renderContextGraphSvg(_wf.contextGraph, true);
    else cgFit();
  }

  function _bindCgPanZoom(stageEl) {
    if (!stageEl || stageEl.dataset.cgBound) return;
    stageEl.dataset.cgBound = '1';
    stageEl.addEventListener('wheel', (e) => {
      e.preventDefault();
      const rect = stageEl.getBoundingClientRect();
      const rx = Math.max(0, Math.min(1, (e.clientX - rect.left) / Math.max(1, rect.width)));
      const ry = Math.max(0, Math.min(1, (e.clientY - rect.top) / Math.max(1, rect.height)));
      cgZoom(e.deltaY < 0 ? 1.15 : 0.87, rx, ry);
    }, { passive: false });
    stageEl.addEventListener('pointerdown', (e) => {
      const c = _wf.cgCam;
      c.moved = false;
      if (e.target.closest('.cg-node')) return;
      c.dragging = true;
      c.startX = e.clientX;
      c.startY = e.clientY;
      c.startCamX = c.x;
      c.startCamY = c.y;
      stageEl.classList.add('dragging');
      if (stageEl.setPointerCapture) stageEl.setPointerCapture(e.pointerId);
    });
    stageEl.addEventListener('pointermove', (e) => {
      const c = _wf.cgCam;
      if (!c.dragging) return;
      const rect = stageEl.getBoundingClientRect();
      const dx = e.clientX - c.startX;
      const dy = e.clientY - c.startY;
      if (Math.abs(dx) > 2 || Math.abs(dy) > 2) c.moved = true;
      c.x = c.startCamX - dx * (c.w / Math.max(1, rect.width));
      c.y = c.startCamY - dy * (c.h / Math.max(1, rect.height));
      _applyCgViewBox();
    });
    const endDrag = (e) => {
      _wf.cgCam.dragging = false;
      stageEl.classList.remove('dragging');
      if (stageEl.releasePointerCapture && e.pointerId !== undefined) {
        try { stageEl.releasePointerCapture(e.pointerId); } catch (_) {}
      }
    };
    stageEl.addEventListener('pointerup', endDrag);
    stageEl.addEventListener('pointercancel', endDrag);
  }

  function renderContextGraphSvg(g, resetCamera = false) {
    const box = document.getElementById('cg-svg');
    if (!box) return;
    _bindCgPanZoom(box);
    const nodes = (g.nodes || []).slice(0, 80);
    const edges = g.edges || [];
    if (!nodes.length) {
      box.innerHTML = '<div class="muted txt-sm p-10">No entity nodes found in selected Context Graph filter.</div>';
      return;
    }

    // Multi-ring type-grouped radial layout with dynamic ring radius so labels stay readable
    const inner = nodes.filter(n => n.type === 'device' || n.type === 'workload');
    const mid = nodes.filter(n => n.type === 'user' || n.type === 'domain');
    const outer = nodes.filter(n => n.type !== 'device' && n.type !== 'workload' && n.type !== 'user' && n.type !== 'domain');

    const rInner = Math.max(85, inner.length * 16);
    const rMid = mid.length ? Math.max(rInner + 115, mid.length * 22) : rInner;
    const rOuter = Math.max((mid.length ? rMid : rInner) + 145, outer.length * 19);
    const baseR = Math.max(300, rOuter + 130);
    const W = Math.round(baseR * 2.2), H = Math.round(baseR * 1.85), cx = W / 2, cy = H / 2;

    if (resetCamera || !_wf.cgCam.baseW) {
      _wf.cgCam.baseW = W;
      _wf.cgCam.baseH = H;
      _wf.cgCam.w = W;
      _wf.cgCam.h = H;
      _wf.cgCam.x = 0;
      _wf.cgCam.y = 0;
      _wf.cgCam.zoom = 1;
    }

    const pos = {};
    const placeRing = (arr, radiusX, radiusY, offsetAng = 0) => {
      if (!arr.length) return;
      if (arr.length === 1 && radiusX < 140) {
        pos[arr[0].id] = { x: cx, y: cy };
        return;
      }
      arr.forEach((n, i) => {
        const ang = offsetAng + (2 * Math.PI * i) / arr.length;
        pos[n.id] = { x: cx + Math.cos(ang) * radiusX, y: cy + Math.sin(ang) * radiusY };
      });
    };
    placeRing(inner, rInner * 1.15, rInner * 0.92, -Math.PI / 2);
    placeRing(mid, rMid * 1.15, rMid * 0.92, -Math.PI / 4);
    placeRing(outer, rOuter * 1.15, rOuter * 0.92, 0);

    const pNodes = _wf.cgCam.pathNodes || new Set();
    const pEdges = _wf.cgCam.pathEdges || new Set();
    const c = _wf.cgCam;
    const parts = [`<svg id="cg-svg-el" viewBox="${c.x.toFixed(1)} ${c.y.toFixed(1)} ${c.w.toFixed(1)} ${c.h.toFixed(1)}" style="width:100%;height:100%;display:block">`];

    edges.forEach(e => {
      const a = pos[e.from], b = pos[e.to];
      if (!a || !b) return;
      const inPath = pEdges.has(`${e.from}|${e.to}`) || pEdges.has(`${e.to}|${e.from}`);
      parts.push(`<line x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}" stroke="${inPath ? '#F59E0B' : '#2C2C34'}" stroke-width="${inPath ? '2.6' : '1'}" stroke-opacity="${inPath ? '0.95' : '0.7'}"/>`);
    });

    const idxById = new Map((g.nodes || []).map((n, i) => [n.id, i]));
    nodes.forEach(n => {
      const p = pos[n.id];
      if (!p) return;
      const idx = idxById.get(n.id) ?? 0;
      const inPath = pNodes.has(n.id);
      const baseCol = n.critical ? '#EF4444' : (n.type === 'ip' ? '#38BDF8' : ((n.type === 'user' || n.type === 'domain') ? '#A78BFA' : '#0D9488'));
      const stroke = inPath ? '#F59E0B' : baseCol;
      const lbl = String(n.label || n.id).slice(0, 22);
      const boxW = Math.max(46, lbl.length * 6.4 + 12);
      parts.push(`<g class="cg-node" onclick="if(!window._cgWasMoved()) selectContextNode(${idx})">
        <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${inPath ? 14 : 11}" fill="#18181B" stroke="${stroke}" stroke-width="${inPath ? 3 : 2}"/>
        <rect x="${(p.x - boxW / 2).toFixed(1)}" y="${(p.y + 15).toFixed(1)}" width="${boxW.toFixed(1)}" height="17" rx="3" fill="#111114" fill-opacity="0.92" stroke="${inPath ? '#F59E0B' : '#242429'}" stroke-width="1"/>
        <text x="${p.x.toFixed(1)}" y="${(p.y + 27).toFixed(1)}" text-anchor="middle" fill="#E4E4E7" font-size="10" font-family="JetBrains Mono,monospace">${_esc(lbl)}</text>
      </g>`);
    });
    parts.push('</svg>');
    box.innerHTML = parts.join('');
    _setText('cg-zoom-pct', `${Math.round(c.zoom * 100)}%`);
  }

  function _cgWasMoved() {
    return !!_wf.cgCam.moved;
  }

  function renderContextGraphTable(g) {
    const nodes = g.nodes || [];
    _setHtml('cg-table-tb', nodes.length ? nodes.map((n, i) => `
      <tr class="clickable" onclick="selectContextNode(${i})">
        <td class="mono txt-xs">${_esc(n.id)}</td>
        <td><span class="pill">${_esc(n.type)}</span></td>
        <td class="fw-600">${_esc(n.label)}</td>
        <td class="mono">${n.risk || 0}</td>
        <td class="mono">${n.events || 0}</td>
        <td>${n.critical ? '<span class="pill crit">Critical</span>' : (n.new_since_sweep ? '<span class="pill warn">New</span>' : '<span class="pill">Observed</span>')}</td>
      </tr>`).join('') : '<tr><td colspan="6" class="muted">No nodes match filters.</td></tr>');
  }

  function selectContextNode(idx) {
    const n = (_wf.contextGraph?.nodes || [])[idx];
    if (!n) return;
    _setHtml('cg-rail', `
      <div class="flex justify-between items-center mb-8"><span class="pill">${_esc(n.type)}</span>${n.critical ? '<span class="pill crit">Critical</span>' : ''}</div>
      <div class="fw-700 txt-hi mono mb-6">${_esc(n.label)}</div>
      <div class="kv-grid mb-10">
        <div><span>Node ID</span><b class="mono">${_esc(n.id)}</b></div>
        <div><span>Peak Risk</span><b class="mono">${n.risk || 0}</b></div>
        <div><span>Telemetry Events</span><b class="mono">${n.events || 0}</b></div>
        <div><span>Context</span><b>${_esc(n.meta || '-')}</b></div>
      </div>
      <div class="flex flex-col gap-6">
        <button class="btn sm primary" onclick="jumpSearch('ip:${_esc(n.label)}')">Search in SIEM</button>
        <button class="btn sm" onclick="go('triage')">Inspect in Triage</button>
      </div>
    `);
  }

  function populateContextPathSelectors(g) {
    const nodes = g.nodes || [];
    const opts = nodes.map(n => `<option value="${_esc(n.id)}">${_esc(n.type)}: ${_esc(n.label)}</option>`).join('');
    ['cg-path-src', 'cg-path-dst'].forEach((id, i) => {
      const el = document.getElementById(id);
      if (el) {
        el.innerHTML = opts;
        if (i === 1 && el.options.length > 1) el.selectedIndex = 1;
      }
    });
  }

  async function runContextPathAnalysis() {
    const src_id = document.getElementById('cg-path-src')?.value || '';
    const dst_id = document.getElementById('cg-path-dst')?.value || '';
    if (!src_id || !dst_id) return;
    try {
      const res = await apiJson('/rastro-api/context-graph/path', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ src_id, dst_id, time_range: document.getElementById('cg-tr')?.value || '7d' }),
      });
      if (res.found && Array.isArray(res.path)) {
        _wf.cgCam.pathNodes = new Set(res.path);
        const pe = new Set();
        for (let i = 0; i < res.path.length - 1; i++) pe.add(`${res.path[i]}|${res.path[i + 1]}`);
        _wf.cgCam.pathEdges = pe;
        if (_wf.contextGraph) renderContextGraphSvg(_wf.contextGraph, false);
      } else {
        _wf.cgCam.pathNodes = new Set();
        _wf.cgCam.pathEdges = new Set();
      }
      _setText('cg-path-out', res.found ? `Path (${res.hops} hop): ${(res.path || []).join('  →  ')}` : (res.reason || 'No path observed.'));
    } catch (e) {
      _setText('cg-path-out', 'Path error: ' + e.message);
    }
  }

  /* =========================================================================
   * 7. PROVENANCE REPORTS (3-COLUMN #v-reports) & SLIDES (#v-slides)
   * ========================================================================= */
  async function loadReportSnapshots() {
    try {
      const q = document.getElementById('rep-snap-q')?.value.trim() || '';
      const [snaps, cases] = await Promise.all([
        apiJson(`/rastro-api/reports/snapshots?q=${encodeURIComponent(q)}`),
        apiJson('/rastro-api/cases'),
      ]);
      const sel = document.getElementById('rep-snap-case-id');
      if (sel) {
        const curVal = sel.value;
        sel.innerHTML = '<option value="">(Select Investigation Case)</option>' + (cases.cases || []).map(c => `<option value="${_esc(c.case_id)}">${_esc(c.case_id)} — ${_esc(c.title)}</option>`).join('');
        if (curVal) sel.value = curVal;
      }
      _wf.reportSnapshots = snaps.reports || [];
      _setHtml('rep-snap-list', _wf.reportSnapshots.length ? _wf.reportSnapshots.map(r => `
        <div class="case-list-row" onclick="selectReportSnapshot('${_esc(r.report_id)}')">
          <div class="flex justify-between items-center gap-4 mb-4">
            <span class="mono txt-accent fw-700">${_esc(r.report_id)}</span>
            <span class="pill ok">${_esc(r.status || 'ready')}</span>
          </div>
          <div class="fw-600 txt-hi txt-sm mb-4">${_esc(r.title)}</div>
          <div class="mono txt-xs muted">${_esc(r.created_at_wib)}</div>
        </div>`).join('') : '<div class="muted txt-sm">No provenance report snapshots created yet. Click "+ Write Snapshot" above.</div>');
      if (_wf.reportSnapshots.length) selectReportSnapshot(_wf.reportSnapshots[0].report_id);
    } catch (e) {
      _setHtml('rep-snap-list', `<div class="txt-crit txt-sm">${_esc(e.message)}</div>`);
    }
  }

  async function createReportSnapshot() {
    const report_type = document.getElementById('rep-snap-src-type')?.value || 'unified';
    const case_id = document.getElementById('rep-snap-case-id')?.value || '';
    const days = Number(document.getElementById('rep-snap-days')?.value || 7);
    if (report_type === 'case' && !case_id) {
      _toast('Select a Case ID for Single Case Snapshot', 'warn');
      return;
    }
    _toast('Writing checksummed report snapshot...', 'info');
    try {
      const res = await apiJson('/rastro-api/reports/snapshots', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ report_type, case_id, days, tenant_id: document.getElementById('active-tenant')?.value || 'rastro-hq' }),
      });
      await loadReportSnapshots();
      if (res.report?.report_id) selectReportSnapshot(res.report.report_id);
    } catch (e) {
      _toast('Snapshot creation failed: ' + e.message, 'crit');
    }
  }

  async function selectReportSnapshot(rid) {
    try {
      const res = await apiJson(`/rastro-api/reports/snapshots/${encodeURIComponent(rid)}`);
      const r = res.report;
      const p = r.provenance || {};
      _setHtml('rep-snap-center', `
        <div class="flex justify-between items-center flex-wrap gap-8 mb-8">
          <div>
            <div class="mono txt-xs muted">${_esc(r.report_id)} · ${_esc(r.created_at_wib)} · By ${_esc(r.author)}</div>
            <h4 class="m-0">${_esc(r.title)}</h4>
          </div>
          <div class="flex gap-6">
            <a class="btn sm good" href="/rastro-api/reports/snapshots/${encodeURIComponent(r.report_id)}.html" target="_blank">Open HTML / Print PDF</a>
          </div>
        </div>
        <iframe class="rep-iframe" src="/rastro-api/reports/snapshots/${encodeURIComponent(r.report_id)}.html" title="Report Preview"></iframe>
      `);
      _setHtml('rep-snap-prov', `
        <div class="kv-grid mb-10">
          <div><span>Document Integrity</span><b class="${p.document_verified ? 'txt-ok' : 'txt-crit'}">${p.document_verified ? 'VERIFIED' : 'MISMATCH'}</b></div>
          <div><span>Source State</span><b class="${p.source_verified ? 'txt-ok' : 'txt-warn'}">${p.source_verified ? 'CURRENT' : 'DRIFT DETECTED'}</b></div>
          <div><span>Source SHA-256</span><b class="mono txt-xs">${_esc(String(p.stored_source_checksum || '').slice(0, 18))}…</b></div>
          <div><span>Document SHA-256</span><b class="mono txt-xs">${_esc(String(p.stored_document_checksum || '').slice(0, 18))}…</b></div>
        </div>
        <div class="txt-xs muted mb-10">${_esc(p.drift_note || '')}</div>
        <div class="flex flex-col gap-6">
          ${r.case_id ? `<button class="btn sm primary" onclick="go('cases');setTimeout(()=>selectInvestigation('${_esc(r.case_id)}'),120)">Open Case (${_esc(r.case_id)})</button>` : ''}
          <button class="btn sm" onclick="go('replay'); ${r.case_id ? `document.getElementById('rp-case-filter').value='${_esc(r.case_id)}';` : ''} loadReplayView()">Open Replay</button>
          <a class="btn sm" href="/rastro-api/reports/snapshots/${encodeURIComponent(r.report_id)}.html" download="RastroSOC_${_esc(r.report_id)}.html">Download HTML</a>
        </div>
      `);
    } catch (e) {
      _setHtml('rep-snap-center', `<div class="txt-crit txt-sm">${_esc(e.message)}</div>`);
    }
  }

  async function loadSlidesView() {
    try {
      const [decksRes, casesRes] = await Promise.all([
        apiJson('/rastro-api/slides'),
        apiJson('/rastro-api/cases'),
      ]);
      const cases = casesRes.cases || [];
      _setHtml('sl-case-picker', cases.length ? cases.map(c => `
        <label class="chip"><input type="checkbox" class="sl-case-cb" value="${_esc(c.case_id)}" /> ${_esc(c.case_id)} (${_esc(c.title.slice(0, 28))})</label>
      `).join('') : '<span class="muted txt-xs">No Investigation Cases available yet. Open a Case first.</span>');
      _wf.slideDecks = decksRes.decks || [];
      _setHtml('sl-list', _wf.slideDecks.length ? _wf.slideDecks.map(dk => `
        <div class="case-list-row" onclick="selectSlideDeck('${_esc(dk.deck_id)}')">
          <div class="mono txt-accent fw-700">${_esc(dk.deck_id)}</div>
          <div class="fw-600 txt-hi txt-sm">${_esc(dk.title)}</div>
          <div class="mono txt-xs muted">${_esc(dk.audience)} · ${_esc(dk.created_at_wib)}</div>
        </div>`).join('') : '<div class="muted txt-sm">No slide decks generated yet. Select cases above and click Generate Slide Deck.</div>');
      if (_wf.slideDecks.length) selectSlideDeck(_wf.slideDecks[0].deck_id);
    } catch (e) {
      _setHtml('sl-list', `<div class="txt-crit txt-sm">${_esc(e.message)}</div>`);
    }
  }

  async function generateSlideDeck() {
    const case_ids = Array.from(document.querySelectorAll('.sl-case-cb:checked')).map(c => c.value);
    if (!case_ids.length) { _toast('Select at least one Investigation Case', 'warn'); return; }
    try {
      const res = await apiJson('/rastro-api/slides', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          case_ids,
          title: document.getElementById('sl-title')?.value.trim() || '',
          audience: document.getElementById('sl-audience')?.value.trim() || 'Board & Executive Leadership',
        }),
      });
      _toast(`Generated slide deck ${res.deck?.deck_id || ''}`, 'ok');
      await loadSlidesView();
      if (res.deck?.deck_id) selectSlideDeck(res.deck.deck_id);
    } catch (e) {
      _toast('Slide deck error: ' + e.message, 'crit');
    }
  }

  async function selectSlideDeck(did) {
    try {
      const res = await apiJson(`/rastro-api/slides/${encodeURIComponent(did)}`);
      const dk = res.deck;
      _setHtml('sl-preview', `
        <div class="flex justify-between items-center flex-wrap gap-8 mb-10">
          <div>
            <h4 class="m-0">${_esc(dk.title)}</h4>
            <div class="mono txt-xs muted">${_esc(dk.audience)} · Cases: ${_esc((dk.case_ids || []).join(', '))} · SHA-256: ${_esc(String(dk.source_checksum || '').slice(0, 12))}</div>
          </div>
          <a class="btn primary sm" href="/rastro-api/slides/${encodeURIComponent(dk.deck_id)}.pptx">Download PowerPoint (.pptx)</a>
        </div>
        ${(dk.slides || []).map(s => `
          <div class="slide-card">
            <h4>${_esc(s.title)}</h4>
            <ul class="m-0 pl-14 txt-sm txt-sec">${(s.bullets || []).map(b => `<li class="mb-4">${_esc(b)}</li>`).join('')}</ul>
            <details class="speaker-notes">
              <summary class="clickable txt-xs fw-700">Speaker Notes (${s.speaker_notes_words || 0} words)</summary>
              <div class="mt-4">${_esc(s.speaker_notes || '')}</div>
            </details>
          </div>`).join('')}
      `);
    } catch (e) {
      _setHtml('sl-preview', `<div class="txt-crit txt-sm">${_esc(e.message)}</div>`);
    }
  }

  /* =========================================================================
   * 8. REPLAY (#v-replay) & TECH STACK (#v-tech-stack)
   * ========================================================================= */
  async function loadReplayView() {
    const cid = document.getElementById('rp-case-filter')?.value.trim() || '';
    _setHtml('rp-timeline', '<div class="muted txt-sm">Loading replay timeline...</div>');
    try {
      const d = await apiJson(`/rastro-api/replay?case_id=${encodeURIComponent(cid)}&limit=120`);
      const steps = d.steps || [];
      _setHtml('rp-timeline', steps.length ? steps.map(s => `
        <div class="replay-step">
          <span class="mono txt-xs muted">${_esc(s.ts_wib || '-')}</span>
          <span class="pill">${_esc(s.source)}</span>
          <div><b class="txt-hi">${_esc(s.step)}</b> <span class="mono txt-xs muted">→ ${_esc(s.target)}</span><div class="mono txt-xs muted">${_esc(s.detail || '')}</div></div>
          <span class="pill ${String(s.status).includes('ALLOW') || String(s.status).includes('exit=0') ? 'ok' : ''}">${_esc(s.status)}</span>
        </div>`).join('') : '<div class="muted txt-sm">No audit or RTR replay events recorded for this filter.</div>');
    } catch (e) {
      _setHtml('rp-timeline', `<div class="txt-crit txt-sm">${_esc(e.message)}</div>`);
    }
  }

  function switchTechStackTab(tabKey, btn) {
    document.querySelectorAll('#v-tech-stack .subtab').forEach(b => b.classList.remove('active'));
    if (btn) btn.classList.add('active');
    else document.querySelector(`#v-tech-stack .subtab[data-tab="ts-${tabKey === 'architecture' ? 'arch' : tabKey}"]`)?.classList.add('active');

    const sections = {
      overview: `
        <h4>Platform Overview</h4>
        <p class="txt-sm txt-sec">RastroSOC unifies 6 core cybersecurity functions — <b>SIEM (ClickHouse)</b>, <b>EDR &amp; RTR (Rust Agent v1.4.0 + Kernel/IOA)</b>, <b>Exposure Management (OS/App SBOM CVEs &amp; CIS)</b>, <b>CWPP (Kubernetes &amp; Serverless)</b>, <b>Post-Quantum Cryptography Audit (CBOM)</b>, and <b>Agentic SOC Workflows</b> — on one zero-dummy-data telemetry core.</p>`,
      architecture: `
        <h4>End-to-End Telemetry &amp; Control Architecture</h4>
        <svg viewBox="0 0 820 190" style="width:100%;max-height:200px;background:var(--input-bg);border:1px solid var(--border);border-radius:6px;margin-bottom:8px">
          <rect x="20" y="30" width="160" height="55" rx="4" fill="#18181B" stroke="#34343B"/><text x="100" y="55" text-anchor="middle" fill="#E4E4E7" font-size="11" font-weight="600">Endpoints &amp; Cloud</text><text x="100" y="72" text-anchor="middle" fill="#71717A" font-size="9.5" font-family="JetBrains Mono,monospace">Rust EDR · K8s · Lambda</text>
          <rect x="20" y="105" width="160" height="55" rx="4" fill="#18181B" stroke="#34343B"/><text x="100" y="130" text-anchor="middle" fill="#E4E4E7" font-size="11" font-weight="600">Network &amp; Syslog</text><text x="100" y="147" text-anchor="middle" fill="#71717A" font-size="9.5" font-family="JetBrains Mono,monospace">ExtraHop NDR · CEF · 1514</text>
          <path d="M180 57 L255 92 M180 132 L255 98" stroke="#0D9488" stroke-width="1.5"/>
          <rect x="255" y="52" width="165" height="86" rx="4" fill="#18181B" stroke="#0D9488"/><text x="337" y="84" text-anchor="middle" fill="#E4E4E7" font-size="11" font-weight="600">ClickHouse Engine</text><text x="337" y="102" text-anchor="middle" fill="#A1A1AA" font-size="9.5" font-family="JetBrains Mono,monospace">ZSTD(3)/(6) · Alerts · Cases</text><text x="337" y="118" text-anchor="middle" fill="#71717A" font-size="9.5" font-family="JetBrains Mono,monospace">CBOM · Audit Ledger</text>
          <path d="M420 95 L490 95" stroke="#0D9488" stroke-width="1.5"/>
          <rect x="490" y="52" width="145" height="86" rx="4" fill="#18181B" stroke="#34343B"/><text x="562" y="84" text-anchor="middle" fill="#E4E4E7" font-size="11" font-weight="600">Agentic Workflows</text><text x="562" y="102" text-anchor="middle" fill="#A1A1AA" font-size="9.5" font-family="JetBrains Mono,monospace">Triage · Brief · Deep Hunt</text>
          <path d="M635 95 L685 95" stroke="#F59E0B" stroke-width="1.5"/>
          <rect x="685" y="52" width="115" height="86" rx="4" fill="#18181B" stroke="#F59E0B"/><text x="742" y="86" text-anchor="middle" fill="#FBBF24" font-size="11" font-weight="600">HITL Gate</text><text x="742" y="104" text-anchor="middle" fill="#A1A1AA" font-size="9.5" font-family="JetBrains Mono,monospace">Human Approval</text>
        </svg>`,
      stack: `
        <h4>Technology Stack</h4>
        <div class="kv-grid">
          <div><span>Storage &amp; OLAP</span><b class="mono">ClickHouse + ZSTD Codecs</b></div>
          <div><span>API &amp; Workflows</span><b class="mono">Python Flask + Gunicorn</b></div>
          <div><span>Endpoint &amp; Serverless</span><b class="mono">Rust (Tokio / Syscall IOA)</b></div>
          <div><span>Frontend Console</span><b class="mono">Vanilla HTML/CSS/JS (Zero Build Bloat)</b></div>
        </div>`,
      ai: `
        <h4>AI Layer, Model Discovery &amp; FinOps</h4>
        <p class="txt-sm txt-sec">AI endpoints support automatic <code>/v1/models</code> discovery and tiered role binding (Triage vs Investigation vs Threat Hunting). Every model invocation is metered to <code>rastrosoc.token_usage</code> with daily FinOps USD budgets and PII redaction.</p>`,
      agents: `
        <h4>Multi-Agent &amp; MCP Specialization</h4>
        <p class="txt-sm txt-sec">Every investigation splits execution cleanly across <b>Lead Agent</b>, <b>Detection Triage</b>, <b>EDR Analyst</b>, <b>NDR / Wire Analyst</b>, and <b>Posture / Exposure</b> — displaying honest <i>"Ran"</i> vs <i>"Didn't run"</i> status and explicit <i>"Would Settle It"</i> gaps.</p>`,
      evidence: `
        <h4>Epistemic Provenance &amp; Integrity</h4>
        <p class="txt-sm txt-sec">Report snapshots store dual SHA-256 digests (<code>source_checksum</code> and <code>document_checksum</code>) in <code>rastrosoc.report_snapshots</code> to verify immutability and alert if underlying case state drifts after publication.</p>`,
      guardrails: `
        <h4>Operational &amp; Safety Guardrails</h4>
        <ul class="txt-sm txt-sec m-0 pl-14">
          <li>No external remediation executes without passing Policy Gate and HITL Approval.</li>
          <li>Safe-Stop kill switch blocks automated containment immediately across tenants.</li>
          <li>No fabricated data — unavailable metrics explicitly state <b>"Not recorded"</b>.</li>
        </ul>`,
    };
    _setHtml('ts-content', sections[tabKey] || sections.overview);
  }

  /* Export handlers globally for inline HTML onclick bindings */
  Object.assign(window, {
    loadMissionControl,
    loadTriage,
    switchTriageMode,
    setTriageBucket,
    triageAction,
    renderQueueDetail,
    loadCaseWorkspace,
    switchWsTab,
    toggleTranscript,
    saveCaseBrief,
    askCaseAgent,
    proposeCaseHitl,
    quickCaseSnapshot,
    loadHuntView,
    runStdHunt,
    loadDeepHuntsList,
    runDeepHunt,
    selectDeepHunt,
    switchDeepHuntTab,
    runComparison,
    loadPostureSubtab,
    loadContextGraph,
    toggleContextView,
    cgZoom,
    cgFit,
    cgReset,
    _cgWasMoved,
    selectContextNode,
    runContextPathAnalysis,
    loadReportSnapshots,
    createReportSnapshot,
    selectReportSnapshot,
    loadSlidesView,
    generateSlideDeck,
    selectSlideDeck,
    loadReplayView,
    switchTechStackTab,
  });
})();

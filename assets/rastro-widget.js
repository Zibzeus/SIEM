(function () {
  if (window.__rastroWidgetLoaded || window.location.pathname.startsWith('/rastro')) return;
  window.__rastroWidgetLoaded = true;

  function scrubTitle() {
    if (document.title && /wazuh/i.test(document.title)) {
      document.title = document.title.replace(/wazuh/gi, 'RastroSOC');
    }
  }
  scrubTitle();
  setInterval(scrubTitle, 1500);

  var style = document.createElement('style');
  style.textContent = [
    '#rastro-back-pill{position:fixed;right:20px;bottom:68px;z-index:99999;background:#08101f;color:#e6eefc;border:1px solid #233860;border-radius:999px;padding:8px 14px;font:600 12px/1 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;text-decoration:none;box-shadow:0 6px 18px rgba(0,0,0,.35)}',
    '#rastro-fab{position:fixed;right:20px;bottom:20px;z-index:99999;background:linear-gradient(135deg,#0F766E,#0d2b52);color:#fff;border:1px solid #3b82f6;border-radius:999px;padding:10px 16px;font:600 13px/1 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;cursor:pointer;box-shadow:0 8px 24px rgba(0,0,0,.35);display:flex;align-items:center;gap:8px}',
    '#rastro-fab img{width:20px;height:20px}',
    '#rastro-drawer{position:fixed;right:20px;bottom:110px;width:430px;max-width:calc(100vw - 32px);max-height:74vh;background:#0b1220;color:#e6eefc;border:1px solid #233355;border-radius:12px;z-index:99999;box-shadow:0 16px 40px rgba(0,0,0,.55);display:none;flex-direction:column;overflow:hidden;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}',
    '#rastro-drawer.open{display:flex}',
    '#rastro-drawer .vh{display:flex;align-items:center;justify-content:space-between;padding:10px 14px;background:#080e1a;border-bottom:1px solid #233355}',
    '#rastro-drawer .vb{padding:12px;overflow-y:auto;font-size:13px}',
    '#rastro-drawer input{width:100%;background:#111a2e;border:1px solid #233355;color:#fff;padding:8px 10px;border-radius:6px;font-size:12px}',
    '#rastro-drawer .vbtn{background:#0F766E;color:#fff;border:1px solid #0D9488;border-radius:6px;padding:7px 11px;font-size:12px;cursor:pointer;text-decoration:none;display:inline-block}',
    '#rastro-drawer .vrow{padding:8px;border:1px solid #233355;border-radius:6px;margin-top:8px;background:#111a2e}'
  ].join('');
  document.head.appendChild(style);

  var back = document.createElement('a');
  back.id = 'rastro-back-pill';
  back.href = '/rastro/';
  back.textContent = '← RastroSOC Console';

  var fab = document.createElement('button');
  fab.id = 'rastro-fab';
  fab.innerHTML = '<img src="/rastro-assets/rastro-mark.png" alt="" /><span>Rastro Search &amp; AI</span>';

  var drawer = document.createElement('div');
  drawer.id = 'rastro-drawer';
  drawer.innerHTML = [
    '<div class="vh">',
    '  <div style="display:flex;align-items:center;gap:8px"><img src="/rastro-assets/rastro-mark.png" style="height:22px"/><b>Rastro Fast Search &amp; AI</b></div>',
    '  <div style="display:flex;gap:6px"><a class="vbtn" href="/rastro/">Console</a><a class="vbtn" style="background:#16223b" href="/rastro/#approvals">Approvals</a><button id="rastro-close" class="vbtn" style="background:#33151b;border-color:#d72626">X</button></div>',
    '</div>',
    '<div class="vb">',
    '  <div style="display:flex;gap:6px"><input id="rastro-wq" placeholder="Simple search: telegram | ip:10.100.22.35 | sev:high" /><button id="rastro-wgo" class="vbtn">Go</button></div>',
    '  <div id="rastro-wres" style="margin-top:8px;color:#91a4c9">Query ClickHouse in milliseconds.</div>',
    '  <hr style="border-color:#233355;margin:12px 0"/>',
    '  <div style="display:flex;gap:6px"><input id="rastro-wai" placeholder="Ask Rastro AI Advisor..." /><button id="rastro-waigo" class="vbtn">Ask</button></div>',
    '  <div id="rastro-wai-out" style="margin-top:8px;white-space:pre-wrap;color:#cbd5e1"></div>',
    '</div>'
  ].join('');

  document.body.appendChild(back);
  document.body.appendChild(fab);
  document.body.appendChild(drawer);

  fab.onclick = function () { drawer.classList.toggle('open'); };
  document.getElementById('rastro-close').onclick = function () { drawer.classList.remove('open'); };
  function esc(s) { return String(s || '').replace(/[&<>]/g, function (c) { return ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]); }); }

  async function doSearch() {
    var q = document.getElementById('rastro-wq').value;
    var out = document.getElementById('rastro-wres');
    out.textContent = 'Querying ClickHouse...';
    var r = await fetch('/rastro-api/search?q=' + encodeURIComponent(q) + '&range=24h&limit=5');
    if (!r.ok) { out.textContent = 'Please sign in first (' + r.status + ')'; return; }
    var d = await r.json();
    out.innerHTML = '<div><b>' + d.total + '</b> alerts in <b>' + d.query_ms + ' ms</b></div>' +
      (d.hits || []).map(function (h) {
        return '<div class="vrow"><b>[L' + h.rule_level + '] ' + esc(h.det_title || h.rule_description) + '</b><div style="color:#91a4c9;font-size:11px">' + esc(h.src_ip || h.src_mac || '-') + ' -&gt; ' + esc(h.dst_ip || h.dst_mac || '-') + '</div></div>';
      }).join('');
  }
  document.getElementById('rastro-wgo').onclick = doSearch;
  document.getElementById('rastro-wq').onkeydown = function (e) { if (e.key === 'Enter') doSearch(); };

  async function doAsk() {
    var msg = document.getElementById('rastro-wai').value.trim();
    if (!msg) return;
    var out = document.getElementById('rastro-wai-out');
    out.textContent = 'Thinking...';
    var r = await fetch('/rastro-api/ai/chat', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({message: msg}) });
    var d = await r.json();
    out.textContent = d.reply || d.error || ('HTTP ' + r.status);
  }
  document.getElementById('rastro-waigo').onclick = doAsk;
  document.getElementById('rastro-wai').onkeydown = function (e) { if (e.key === 'Enter') doAsk(); };
})();

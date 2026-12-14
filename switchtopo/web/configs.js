/* YANT – download of running configurations (show running-config, read on demand).
   One device: buttons in the device card. Several / all: Export ▸ Running configs.
   The server keeps the texts in memory only (max. 15 minutes) – nothing is written to disk. */
"use strict";

const CFG = { mask: true, job: null, poll: null, sel: new Set(), filter: "", status: null };

async function cfgStart(ids, password) {
  const body = { ids, mask: CFG.mask };
  if (password) { body.password = password; body.jump_password = $("pw-jpw").value; }
  const r = await fetch("/api/config/fetch", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const j = await r.json().catch(() => ({}));
  if (r.status === 401) return { needPassword: true };
  if (!r.ok) throw new Error(j.error || "Could not read the configuration");
  if ($("dlg-pw").open) $("dlg-pw").close();
  return j;
}
// start a job (asks for the password if needed) and call onUpdate(status) until it is done
async function cfgRun(ids, onUpdate, password) {
  let st;
  try { st = await cfgStart(ids, password); } catch (e) { onUpdate({ error: e.message }); return; }
  if (st.needPassword) {
    askPassword("Read running config", "Read", (pw) => cfgRun(ids, onUpdate, pw));
    onUpdate({ waiting: true });
    return;
  }
  clearInterval(CFG.poll);
  CFG.job = st.job;
  onUpdate(st);
  if (st.done) return;
  CFG.poll = setInterval(async () => {
    try {
      const r = await fetch(`/api/config/status?job=${st.job}`);
      const j = await r.json();
      if (!r.ok) throw new Error(j.error);
      onUpdate(j);
      if (j.done) clearInterval(CFG.poll);
    } catch (e) { clearInterval(CFG.poll); onUpdate({ error: e.message }); }
  }, 600);
}
const cfgFileUrl = (job, id) => `/api/config/file?job=${encodeURIComponent(job)}&id=${encodeURIComponent(id)}`;
function cfgDownload(url) { const a = document.createElement("a"); a.href = url; a.download = ""; document.body.appendChild(a); a.click(); a.remove(); }
const maskNote = () => CFG.mask ? "" : '<div class="msg warn" style="margin:6px 0 0">⚠ Unmasked: passwords (type 7 can be decrypted), keys and SNMP communities are in the file – handle it like a password list.</div>';

// ---------------------------------------------------------------- device card
function cfgNodeBox(n) {
  if (!n.managed || !n.ip || SHARED) return "";
  return `<div class="cfgbox"><div class="cfg-row"><b>Running config</b>
      <button class="ghost sm" data-cfg="view" data-id="${esc(n.id)}">View</button>
      <button class="ghost sm" data-cfg="dl" data-id="${esc(n.id)}">${IC.dl || ""}Download</button></div>
    <label class="chk" style="margin-top:4px"><input type="checkbox" data-cfg="mask" ${CFG.mask ? "checked" : ""}> Mask secrets (passwords, keys, SNMP communities)</label>
    <div class="cfg-msg muted" id="cfg-msg"></div>${maskNote()}</div>`;
}
document.addEventListener("change", (e) => {
  if (e.target.matches('[data-cfg="mask"]')) { CFG.mask = e.target.checked; if (S.sel) renderSide(); if ($("dlg-cfg").open) cfgDialog(); }
});
document.addEventListener("click", (e) => {
  const b = e.target.closest('#side [data-cfg="view"], #side [data-cfg="dl"]');
  if (!b) return;
  const id = b.dataset.id, mode = b.dataset.cfg;
  const msg = (t, cls) => { const m = $("cfg-msg"); if (m) { m.className = "cfg-msg " + (cls || "muted"); m.textContent = t; } };
  b.disabled = true;
  msg("Reading show running-config …");
  cfgRun([id], async (st) => {
    if (st.waiting) { b.disabled = false; msg(""); return; }
    if (st.error) { b.disabled = false; msg(st.error, "pct-crit"); return; }
    if (!st.done) return;
    b.disabled = false;
    const it = st.items[0];
    if (!it || it.status !== "done") { msg(it ? it.error : "failed", "pct-crit"); return; }
    msg(`${it.lines} lines · ${st.mask ? `${it.masked} secret line(s) masked` : "not masked"} · ${it.seconds} s`);
    if (mode === "dl") return cfgDownload(cfgFileUrl(st.job, id));
    const j = await (await fetch(cfgFileUrl(st.job, id) + "&inline=1")).json();
    $("cfgv-title").textContent = label(byId(id));
    $("cfgv-info").textContent = `${j.name} · ${it.lines} lines · ${st.mask ? "secrets masked" : "NOT masked"}`;
    $("cfgv-text").textContent = j.text;
    $("cfgv-dl").onclick = () => cfgDownload(cfgFileUrl(st.job, id));
    $("dlg-cfgview").showModal();
  });
});
$("cfgv-close").onclick = () => $("dlg-cfgview").close();
$("cfgv-copy").onclick = async () => {
  try { await navigator.clipboard.writeText($("cfgv-text").textContent); $("cfgv-copy").textContent = "Copied ✓"; }
  catch (e) { $("cfgv-copy").textContent = "Copy failed"; }
  setTimeout(() => ($("cfgv-copy").textContent = "Copy"), 1500);
};

// ---------------------------------------------------------------- several / all devices
const cfgNodes = () => S.data.nodes.filter((n) => n.managed && n.ip).sort((a, b) => (label(a) > label(b) ? 1 : -1));
const cfgKind = (n) => (typeof kindOf === "function" ? kindOf(n) : "sw");
function cfgPick(what) {
  const ns = cfgNodes();
  if (what === "all") CFG.sel = new Set(ns.map((n) => n.id));
  else if (what === "none") CFG.sel = new Set();
  else if (what === "l2") CFG.sel = new Set(ns.filter((n) => cfgKind(n) === "sw").map((n) => n.id));
  else if (what === "l3") CFG.sel = new Set(ns.filter((n) => ["l3", "router"].includes(cfgKind(n))).map((n) => n.id));
  else if (what === "failed") CFG.sel = new Set(((CFG.status || {}).items || []).filter((i) => i.status === "error").map((i) => i.id));
  cfgDialog();
}
function cfgDialog() {
  const ns = cfgNodes();
  const st = CFG.status, items = {};
  ((st || {}).items || []).forEach((i) => (items[i.id] = i));
  const f = CFG.filter.toLowerCase();
  const shown = ns.filter((n) => !f || `${label(n)} ${n.ip} ${n.platform || ""}`.toLowerCase().includes(f));
  const cnt = (k) => ns.filter((n) => (k === "l2" ? cfgKind(n) === "sw" : ["l3", "router"].includes(cfgKind(n)))).length;
  const failed = ((st || {}).items || []).filter((i) => i.status === "error").length;
  const stat = (n) => {
    const i = items[n.id];
    if (!i) return "";
    if (i.status === "done") return `<span class="ok">✓ ${i.lines} lines</span> <span class="muted">${i.masked ? `· ${i.masked} masked` : ""}</span>`;
    if (i.status === "reading") return '<span class="muted">⏳ reading …</span>';
    if (i.status === "queued") return '<span class="muted">queued</span>';
    return `<span class="pct-crit" title="${esc(i.error || "")}">⚠ ${esc((i.error || "failed").split(" – ")[0])}</span>`;
  };
  const running = st && !st.done;
  $("cfg-body").innerHTML = `<h3>Download running configs</h3>
    <div class="cfg-quick"><button class="ghost sm" data-pick="all">All (${ns.length})</button>
      <button class="ghost sm" data-pick="l2">Switches L2 (${cnt("l2")})</button>
      <button class="ghost sm" data-pick="l3">L3 switches &amp; routers (${cnt("l3")})</button>
      ${failed ? `<button class="ghost sm" data-pick="failed">Failed (${failed})</button>` : ""}
      <button class="ghost sm" data-pick="none">None</button>
      <input id="cfg-filter" placeholder="Filter: name, IP, model" value="${esc(CFG.filter)}"></div>
    <div class="cfg-list"><table class="t"><tr><th style="width:24px"><input type="checkbox" id="cfg-allbox" ${shown.length && shown.every((n) => CFG.sel.has(n.id)) ? "checked" : ""}></th><th>Device</th><th>IP</th><th>Model</th><th>Status</th></tr>
      ${shown.map((n) => `<tr><td><input type="checkbox" data-pickid="${esc(n.id)}" ${CFG.sel.has(n.id) ? "checked" : ""}></td><td><b>${esc(label(n))}</b></td>
        <td class="mono">${esc(n.ip)}</td><td>${esc(n.platform || "")}</td><td>${stat(n)}</td></tr>`).join("")}</table></div>
    <label class="chk" style="margin-top:8px"><input type="checkbox" data-cfg="mask" ${CFG.mask ? "checked" : ""}> Mask secrets (passwords, keys, SNMP communities)</label>
    ${maskNote()}
    <p class="muted" style="margin:6px 0 0;font-size:11.5px">Reads <span class="mono">show running-config</span> on the selected devices, 8 at a time – needs privilege 15 (or the command authorized in AAA) and shows up in AAA accounting. The configurations stay in memory only (15 minutes) – nothing is stored on disk. ZIP: one <span class="mono">&lt;hostname&gt;_&lt;date&gt;.cfg</span> per device.</p>
    <div class="msg err" id="cfg-err" ${st && st.error ? "" : "hidden"}>${esc((st && st.error) || "")}</div>
    <div class="row-btn"><span class="muted" style="margin-right:auto;align-self:center">${CFG.sel.size} selected</span>
      <button type="button" id="cfg-close">Close</button>
      <button type="button" id="cfg-read" ${running || !CFG.sel.size ? "disabled" : ""}>${running ? "Reading …" : "Read configs"}</button>
      <button type="button" id="cfg-zip" class="primary" ${st && st.ready ? "" : "disabled"}><i data-ic="dl"></i>Download ZIP${st && st.items ? ` · ${st.ready} of ${st.items.length} ready` : ""}</button></div>`;
  $("cfg-body").querySelectorAll("[data-ic]").forEach((x) => (x.innerHTML = IC[x.dataset.ic] || ""));
  const body = $("cfg-body");
  body.querySelectorAll("[data-pick]").forEach((b) => (b.onclick = () => cfgPick(b.dataset.pick)));
  body.querySelectorAll("[data-pickid]").forEach((c) => (c.onchange = () => { c.checked ? CFG.sel.add(c.dataset.pickid) : CFG.sel.delete(c.dataset.pickid); cfgDialog(); }));
  $("cfg-allbox").onchange = (e) => { shown.forEach((n) => (e.target.checked ? CFG.sel.add(n.id) : CFG.sel.delete(n.id))); cfgDialog(); };
  const fi = $("cfg-filter");
  fi.oninput = () => { CFG.filter = fi.value; cfgDialog(); const x = $("cfg-filter"); x.focus(); x.setSelectionRange(x.value.length, x.value.length); };
  $("cfg-close").onclick = () => $("dlg-cfg").close();
  $("cfg-read").onclick = () => {
    CFG.status = { items: [...CFG.sel].map((id) => ({ id, status: "queued" })), done: false, ready: 0 };
    cfgDialog();
    cfgRun([...CFG.sel], (s) => {
      if (s.waiting) { CFG.status = null; cfgDialog(); return; }
      CFG.status = s.error ? Object.assign({}, CFG.status, { error: s.error, done: true }) : s;
      if ($("dlg-cfg").open) cfgDialog();
    });
  };
  $("cfg-zip").onclick = () => CFG.status && CFG.status.job && cfgDownload(`/api/config/zip?job=${CFG.status.job}`);
}
$("btn-cfg").onclick = () => {
  $("menu-export").hidden = true;
  if (!S.data) return;
  if (!CFG.sel.size) cfgPick("all");
  else cfgDialog();
  $("dlg-cfg").showModal();
};

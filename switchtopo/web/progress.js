/* YANT – live progress of a scan / re-scan (thin bar under the header + chip at the bottom left)
   and re-scan of single devices (buttons in the device card, right-click menu in the plan). */
"use strict";

const PRG = { timer: null, open: false, last: null, onDone: [], t0: 0, el0: 0 };
const KIND_TXT = { full: "Scan", quick: "Quick scan", rescan: "Re-scan" };
const mmss = (s) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, "0")}`;

// start polling (after a scan/re-scan was started, or on page load when a job is running)
function prgWatch(onDone) {
  if (onDone) PRG.onDone.push(onDone);
  if (PRG.timer) return;
  $("prg").hidden = false; $("pbar").hidden = false;
  $("prg").classList.remove("err", "ok");
  const tick = async () => {
    let st;
    try { st = await (await fetch("/api/discover/status")).json(); }
    catch (e) { PRG.timer = setTimeout(tick, 2000); return; }
    PRG.last = st;
    if (st.elapsed != null) { PRG.t0 = Date.now(); PRG.el0 = st.elapsed; }
    prgRender(st);
    if (st.running) { PRG.timer = setTimeout(tick, 700); return; }
    PRG.timer = null;
    prgFinish(st);
  };
  tick();
}
function prgRender(st, force) {
  // the list of running devices changes order on every poll: while the pointer is over the panel it is not
  // redrawn, so that "Skip" hits the device the user aims at (redrawn on leaving and after each click)
  if (PRG.hover && st.running && !force) { PRG.pending = st; return; }
  PRG.pending = null;
  const p = st.progress || {};
  const done = p.finished || 0, tot = Math.max(p.submitted || 0, done);
  const pct = st.running ? (tot ? Math.min(96, Math.round((done / tot) * 100)) : 4) : 100;
  $("pbar").firstElementChild.style.width = pct + "%";
  $("pbar").classList.toggle("ind", !!st.running && !tot);
  const el = st.running ? PRG.el0 + (Date.now() - PRG.t0) / 1000 : null;
  const what = KIND_TXT[st.kind] || "Scan", stopping = st.running && p.cancelling;
  if (!st.running || stopping) PRG.ask = false;
  const head = st.running
    ? `<span class="spin"></span><b>${esc(what)}</b><span class="ph">${esc(p.phase || "starting")}</span>`
    : st.cancelled ? `<span class="stp">■</span><b>${esc(what)} cancelled</b>`
    : st.error ? `<span class="x">✕</span><b>${esc(what)} failed</b>`
    : `<span class="okc">✓</span><b>${esc(what)} completed</b>`;
  const cnt = tot ? `${done} / ${tot} devices` : "";
  const act = (p.active || []).slice(0, 4).map((a) =>
    `<div class="pa"><span class="dotp${a.seconds >= 30 ? " slow" : ""}"></span>${esc(a.host)} <span class="${a.seconds >= 30 ? "pct-warn" : "muted"}">${esc(a.cmd || "")}${a.seconds >= 5 ? ` · ${Math.round(a.seconds)} s` : ""}</span>
      ${a.skipping ? '<span class="pskip muted">skipping …</span>' : stopping ? "" : `<button class="ghost sm pskip" data-skip="${esc(a.ip || "")}" title="Stop polling this device – it is shown as 'not polled – skipped'. A running command or login is finished first.">Skip</button>`}</div>`).join("");
  const log = (st.log || []).slice(PRG.open ? -60 : -3);
  const ask = PRG.ask ? `<div class="pask"><b>Stop the ${esc(what.toLowerCase())}?</b>
      <div class="muted">${tot ? `${done} of ${tot} devices polled. ` : ""}${st.kind === "rescan" ? "The devices keep their previous data." : "Nothing is saved – the current data stays unchanged."}</div>
      <div class="row-btn"><button class="sm danger" id="prg-stop-yes">Stop ${esc(what.toLowerCase())}</button><button class="sm" id="prg-stop-no">Keep scanning</button></div></div>` : "";
  $("prg").innerHTML = `<div class="ph1">${head}<span class="grow"></span><span class="muted" id="prg-el">${el != null ? mmss(el) : ""}</span>
      ${st.running ? `<button class="ghost sm pstop" id="prg-stop" ${stopping || PRG.ask ? "disabled" : ""} title="Cancel the ${esc(what.toLowerCase())}">■ ${stopping ? "Stopping …" : "Stop"}</button>` : ""}
      <button class="ghost sm" id="prg-tog" title="${PRG.open ? "Collapse" : "Show the full log"}">${PRG.open ? "▾" : "▸"}</button>
      ${st.running ? "" : '<button class="ghost sm" id="prg-x" title="Close">✕</button>'}</div>
    ${ask}
    ${cnt || st.error ? `<div class="ph2">${esc(cnt)}${st.error ? `<span class="${st.cancelled ? "muted" : "pct-crit"}">${esc(st.error)}</span>` : ""}</div>` : ""}
    ${st.running && act ? `<div class="pact">${act}</div>` : ""}
    <pre class="plog${PRG.open ? " open" : ""}" id="prg-log">${esc(log.join("\n"))}</pre>`;
  $("prg").classList.toggle("err", !st.running && !!st.error && !st.cancelled);
  $("prg").classList.toggle("cxl", !st.running && !!st.cancelled);
  $("prg").classList.toggle("ok", !st.running && !st.error);
  const lg = $("prg-log"); lg.scrollTop = 1e9;
  $("prg-tog").onclick = () => { PRG.open = !PRG.open; prgRender(PRG.last); };
  const x = $("prg-x"); if (x) x.onclick = prgHide;
}
// Stop (with a question in the panel) and Skip per device – the panel is redrawn on every poll: delegated clicks
async function prgPost(url, body) {
  try {
    const r = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
    if (!r.ok && r.status !== 409) { const j = await r.json().catch(() => ({})); alert(j.error || "Request failed"); }
  } catch (e) { alert("Server unreachable"); }
}
$("prg").addEventListener("pointerenter", () => { PRG.hover = true; });
$("prg").addEventListener("pointerleave", () => { PRG.hover = false; if (PRG.pending) prgRender(PRG.pending); });
$("prg").addEventListener("click", async (e) => {
  const b = e.target.closest("button");
  if (!b || b.disabled) return;
  if (b.id === "prg-stop") { PRG.ask = true; return PRG.last && prgRender(PRG.last, true); }
  if (b.id === "prg-stop-no") { PRG.ask = false; return PRG.last && prgRender(PRG.last, true); }
  if (b.id === "prg-stop-yes") {
    PRG.ask = false; b.disabled = true;
    await prgPost("/api/discover/cancel");
    return;
  }
  if (b.dataset.skip) {
    b.disabled = true; b.textContent = "skipping …";
    await prgPost("/api/discover/skip", { ip: b.dataset.skip });
  }
});
function prgHide() { $("prg").hidden = true; $("pbar").hidden = true; }
// update the elapsed time every second between two polls
setInterval(() => {
  const st = PRG.last, e = $("prg-el");
  if (st && st.running && e) e.textContent = mmss(PRG.el0 + (Date.now() - PRG.t0) / 1000);
}, 1000);
async function prgFinish(st) {
  const cbs = PRG.onDone.splice(0);
  if (!st.error) {
    try { await load(st.kind !== "rescan"); } catch (e) { console.error(e); }
    setTimeout(() => { if (!PRG.timer) $("pbar").hidden = true; }, 600);
    if (!PRG.open) setTimeout(() => { if (!PRG.timer && !PRG.open && PRG.last && !PRG.last.error) prgHide(); }, 6000);
  }
  for (const f of cbs) { try { f(st); } catch (e) { console.error(e); } }
}

// ---------------------------------------------------------------- re-scan
const RS_TYPES = new Set(["switch", "router", "unknown", "stp_switch"]);
const canRescan = (n) => !SHARED && !!n && !!n.ip && !String(n.id).startsWith("inf:") && (n.managed || RS_TYPES.has(n.type));
async function rescan(ids, neighbors, password) {
  const body = { ids, neighbors: !!neighbors };
  if (password) { body.password = password; body.jump_password = $("pw-jpw").value; }
  let r, j;
  try {
    r = await fetch("/api/rescan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    j = await r.json().catch(() => ({}));
  } catch (e) { alert("Server unreachable"); return; }
  if (r.status === 401) {
    const n = byId(ids[0]);
    askPassword(`Re-scan ${ids.length > 1 ? ids.length + " devices" : label(n)}${neighbors ? " with neighbours" : ""}`, "Re-scan",
      (pw) => rescan(ids, neighbors, pw));
    return;
  }
  if ($("dlg-pw").open) $("dlg-pw").close();
  if (r.status === 409) { prgWatch(); return; }      // something is running already – show it
  if (!r.ok) { alert(j.error || "Re-scan failed"); return; }
  PRG.open = false;
  prgWatch();
}
function rescanBox(n) {
  if (!canRescan(n)) return "";
  const busy = PRG.last && PRG.last.running;
  const t = n.rescanned_at ? new Date(n.rescanned_at) : null;
  const mark = n.rescan_failed
    ? `<span class="pct-crit">re-scan failed${t ? " " + t.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : ""} – previous data shown</span>`
    : t ? `<span class="rsmark">re-scanned ${t.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</span>` : "";
  return `<div class="rsbox"><div class="cfg-row"><b>Re-scan</b>
      <button class="ghost sm" data-rs="1" data-id="${esc(n.id)}" ${busy ? "disabled" : ""} title="Poll only this device again – all other devices keep their data">${IC.auto || ""}Device</button>
      <button class="ghost sm" data-rs="2" data-id="${esc(n.id)}" ${busy ? "disabled" : ""} title="Poll this device and its direct neighbours again">With neighbours</button></div>
    ${mark ? `<div style="margin-top:3px;font-size:12px">${mark}</div>` : ""}</div>`;
}
document.addEventListener("click", (e) => {
  const b = e.target.closest("#side [data-rs]");
  if (!b) return;
  rescan([b.dataset.id], b.dataset.rs === "2");
});

// ---------------------------------------------------------------- right-click menu on devices
function ctxClose() { const m = $("ctx"); if (m) m.hidden = true; }
$("canvas").addEventListener("contextmenu", (e) => {
  const g = e.target.closest("g.node[data-id]");
  if (!g || !S.data) return;
  e.preventDefault();
  const n = byId(g.dataset.id);
  if (!n) return;
  const rs = canRescan(n), busy = PRG.last && PRG.last.running, cfg = n.managed && n.ip;
  const it = (act, txt, ok, tip) => `<button data-act="${act}" ${ok ? "" : "disabled"} title="${esc(tip || "")}">${txt}</button>`;
  const m = $("ctx");
  m.innerHTML = `<div class="ctx-h">${esc(label(n))}<small>${esc(n.ip || "")}</small></div>
    ${SHARED ? `${it("inv", "Show in inventory", n.managed)}${it("sel", "Show details", true)}` : `
    ${it("rs1", "Re-scan device", rs && !busy, busy ? "A scan is running" : rs ? "" : "Device has no IP address or cannot be polled")}
    ${it("rs2", "Re-scan with neighbours", rs && !busy)}
    ${typeof canSSH === "function" ? `<hr>${it("ssh", "Open SSH", canSSH(n), canSSH(n) ? SSH_TIP : "No IP address or not an SSH device")}` : ""}
    ${typeof noteAble === "function" ? `<hr>${it("note", noteOf(n) ? "Edit note …" : "Add note …", noteAble(n) && !noteLocked(), noteLocked() ? "Not in the Before plan of a comparison" : noteAble(n) ? "" : "Not for this kind of device")}` : ""}
    ${typeof inetAble === "function" && inetAble(n) ? it(inetIs(n) ? "inet:remove" : "inet:set", inetIs(n) ? "Remove internet exit" : "Set as internet exit", true) : ""}
    ${typeof inetFwAble === "function" && (inetFwAble(n) || inetFwIs(n)) && !inetLocked() ? it(inetFwIs(n) ? "inet:fw_remove" : "inet:fw_set", inetFwIs(n) ? "Remove internet firewall" : "Set as internet firewall", true) : ""}
    <hr>${it("cfg", "Running config …", cfg, cfg ? "" : "Only for polled devices")}
    ${it("inv", "Show in inventory", n.managed)}
    ${it("sel", "Show details", true)}
    ${n.type === "switch" ? `<hr><div class="ctx-tier"><span>Tier</span>${[["core", "Core"], ["datacenter", "DC core"], ["datacenter_access", "DC acc."], ["distribution", "Distr."], ["access", "Access"], ["", "Auto"]].map(([v, t]) => {
      const ti = (S.data.tier_info || {})[n.id] || {}, cur = ti.source === "manual" ? ({ 0.5: "datacenter", 0.75: "datacenter_access", 1: "core", 2: "distribution", 3: "access" })[ti.tier] : "";
      return `<button data-act="tier:${v}" class="${cur === v ? "on" : ""}" title="${v ? "Set the tier manually (saved in inventory.yaml)" : "Automatic: " + esc((ti.reasons || []).join(", "))}">${t}</button>`; }).join("")}</div>` : ""}`}`;
  m.hidden = false;
  const wr = m.parentElement.getBoundingClientRect();
  m.style.left = Math.min(e.clientX - wr.left, wr.width - 270) + "px";
  m.style.top = Math.min(e.clientY - wr.top, wr.height - m.offsetHeight - 8) + "px";
  m.onclick = (ev) => {
    const b = ev.target.closest("button[data-act]");
    if (!b || b.disabled) return;
    ctxClose();
    const a = b.dataset.act;
    if (a === "rs1" || a === "rs2") return rescan([n.id], a === "rs2");
    if (a.startsWith("tier:")) return setTier(n, a.slice(5));
    if (a === "ssh") return openSSH(n);
    if (a === "note") return noteDialog(n);
    if (a.startsWith("inet:")) return inetChange(a.slice(5), n.id);
    if (a === "inv") { INV.f = {}; INV.q = label(n); S.sel = n.id; return document.querySelector('#tabs button[data-view="inventory"]').click(); }
    S.sel = n.id;
    if (a === "cfg" && typeof INS !== "undefined") INS.tab = "config";
    render();
    if (a === "cfg") setTimeout(() => { const v = document.querySelector('#side [data-cfg="view"]'); if (v) v.click(); }, 0);
  };
});
document.addEventListener("pointerdown", (e) => { if (!e.target.closest("#ctx")) ctxClose(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") ctxClose(); });
window.addEventListener("blur", ctxClose);

// a job is running when the page is opened (another tab, reload during a scan) -> show it
fetch("/api/discover/status").then((r) => r.json()).then((st) => { if (st.running) prgWatch(); }).catch(() => {});

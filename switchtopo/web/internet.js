/* YANT – internet exit: a cloud at the last device towards the internet (Topology view).
   Dashed = presumed from the default route, solid = confirmed by a traceroute or set by the user (internet.py).
   'Find internet exit' at the top of the sidebar runs the traceroute on a switch and shows it live. */
"use strict";

const INET = { job: null, timer: null };
const INET_W = 106, INET_H = 57;
const INET_IC = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M7 18a4.5 4.5 0 0 1-.5-9 6 6 0 0 1 11.4 1.2A4 4 0 0 1 17.5 18z"/></svg>';
const inetD = () => (S.data && S.data.internet) || { exits: [], starts: [] };
const inetLocked = () => typeof noteLocked === "function" && noteLocked();           // archived plan of a comparison: read only
const inetShown = () => { const v = new Set(visNodes().map((n) => n.id)); return inetD().exits.filter((e) => v.has(e.node) && S.pos[e.node]); };
const inetFw = () => inetD().firewalls || [];                                        // internet firewall(s), see firewalls() in internet.py
const inetSure = () => inetD().exits.some((e) => e.status !== "presumed");

// ---------------------------------------------------------------- hidden devices on the way to the cloud
// A cloud found with 'Find internet exit' or set by hand brings its device and the way to it into the plan, even if
// they are switched off under 'Layers' or grouped – until the cloud is removed. A cloud that is only presumed, without
// any traceroute so far, does not. base: the devices shown anyway. -> Set of the additional device ids
const INET_END = new Set(["phone", "ap", "server"]);        // nothing is reached through them
function inetReveal(base) {
  const D = inetD(), ex = S.view === "topo" ? D.exits.filter((e) => (e.status !== "presumed" || D.trace) && byId(e.node)) : [];
  const fw = S.view === "topo" && D.exits.length ? inetFw().filter((e) => (e.status !== "presumed" || D.trace) && byId(e.node)) : [];
  if (!(ex.length || fw.length) || base.length === S.data.nodes.length) return new Set();
  const c = S._inetRev, key = base.map((n) => n.id).join("\n");
  if (c && c.d === S.data && c.i === S.data.internet && c.key === key) return c.out;
  const vis = new Set(base.map((n) => n.id)), out = new Set(), nb = new Map();
  for (const l of S.data.links.concat(((S.data.analysis.l3 || {}).virtual) || [])) {
    if (l.a === l.b) continue;
    for (const [x, y] of [[l.a, l.b], [l.b, l.a]]) nb.has(x) ? nb.get(x).add(y) : nb.set(x, new Set([y]));
  }
  // shortest way from a device to one that meets 'goal'; among equally short ones rather over devices shown anyway
  const way = (from, goal) => {
    const prev = new Map([[from, null]]);
    for (let row = [from]; row.length;) {
      const hit = row.find((x) => x !== from && goal(x));
      if (hit) { const r = []; for (let x = hit; x; x = prev.get(x)) r.push(x); return r; }
      const next = [];
      for (const x of row.sort((p, q) => vis.has(q) - vis.has(p))) {
        if (x !== from && INET_END.has((byId(x) || {}).type)) continue;
        for (const y of nb.get(x) || []) if (!prev.has(y) && byId(y)) { prev.set(y, x); next.push(y); }
      }
      row = next;
    }
    return [];
  };
  const t = D.trace;
  for (const e of ex) {
    // the way: the devices that answered the traceroute; otherwise from where the default route leaves the network
    const pts = t && t.reached && !t.changed && t.node === e.node && e.via.includes("traceroute")
      ? [t.from, ...t.hops.filter((h) => h.kind === "plan").map((h) => h.node)] : D.start_default ? [D.start] : [];
    const chain = [...pts, e.node].filter((x, i, a) => byId(x) && x !== a[i - 1]);
    const all = new Set(chain);
    for (let i = 1; i < chain.length; i++) way(chain[i - 1], (x) => x === chain[i]).forEach((x) => all.add(x));
    if (![...all].some((x) => x !== e.node && vis.has(x)))          // still on its own: to the nearest device shown
      way(e.node, (x) => vis.has(x) && !INET_END.has(byId(x).type)).forEach((x) => all.add(x));
    all.forEach((x) => { if (!vis.has(x)) out.add(x); });
  }
  for (const e of fw) {                                              // the internet firewall, with its way to the plan
    if (vis.has(e.node)) continue;
    out.add(e.node);
    way(e.node, (x) => (vis.has(x) || (out.has(x) && x !== e.node)) && !INET_END.has(byId(x).type)).forEach((x) => { if (!vis.has(x)) out.add(x); });
  }
  S._inetRev = { d: S.data, i: S.data.internet, key, out };
  return out;
}
const inetRevealed = (id) => !!S._inetRev && S.view === "topo" && S._inetRev.d === S.data && S._inetRev.out.has(id);

// the same rules as check_target() on the server; null = fine, else the reason
function inetCheck(v) {
  const t = v.trim();
  if (!/^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(t) || t.split(".").some((x) => +x > 255)) return "Enter an IPv4 address such as 8.8.8.8 – host names are not possible.";
  const [a, b, c] = t.split(".").map(Number);
  const kind = a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ? "a private address"
    : a === 127 ? "a loopback address" : a === 169 && b === 254 ? "a link-local address"
    : a === 100 && b >= 64 && b <= 127 ? "a provider-internal address" : a >= 224 && a <= 239 ? "a multicast address"
    : a === 0 || a >= 240 || (a === 192 && b === 0 && (c === 0 || c === 2)) || (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) || (a === 203 && b === 0 && c === 113) ? "a reserved address" : "";
  return kind ? `This is ${kind}. Enter a public IPv4 address such as 8.8.8.8.` : null;
}

async function inetPost(path, body) {
  try {
    const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    return { status: r.status, ok: r.ok, j: await r.json().catch(() => ({})) };
  } catch (e) { return { status: 0, ok: false, j: { error: "Server unreachable" } }; }
}
async function inetChange(action, node, more) {
  const r = await inetPost("/api/internet", Object.assign({ action, node }, more));
  if (!r.ok) { alert(r.j.error || "Could not save"); return false; }
  S.data.internet = r.j.internet;
  render();
  return true;
}

// ---------------------------------------------------------------- cloud in the plan
// place set by hand: one for the plan, others for the Blocks / Tree display (altmap.js)
const inetAlt = () => typeof altName === "function" && altName() !== "plan";
const inetPos = (e) => (inetAlt() ? (altSaved(altName()).inet || {})[e.node] : e.pos);
function inetPlace(e, taken) {      // position of the cloud: saved, or the first free place above the device
  const p = S.pos[e.node], z = sizeOf(e.node);
  const own = inetPos(e);
  if (own) return { x: p.x + own.x, y: p.y + own.y, w: INET_W, h: INET_H };
  const mid = p.x + (z.w - INET_W) / 2;
  const hit = (b) => taken.some((q) => b.x < q.x + q.w + 12 && b.x + b.w + 12 > q.x && b.y < q.y + q.h + 12 && b.y + b.h + 12 > q.y);
  for (const dy of [110, 160, 220]) for (const dx of [0, 130, -130, 260, -260]) {
    const b = { x: mid + dx, y: p.y - dy, w: INET_W, h: INET_H };
    if (!hit(b)) return b;
  }
  return { x: mid, y: p.y - 110, w: INET_W, h: INET_H };
}
function inetBoxes() {              // also used by fitView (app.js)
  if (S.view !== "topo" || !S.data) return [];
  const ex = inetShown();
  if (!ex.length) return [];
  const taken = visNodes().filter((n) => S.pos[n.id]).map((n) => { const p = S.pos[n.id], z = sizeOf(n.id); return { x: p.x, y: p.y, w: z.w, h: z.h }; });
  if (inetAlt()) taken.push(...ALT.boxes);
  return ex.map((e) => { const b = inetPlace(e, taken); taken.push(b); return Object.assign(b, { e }); });
}
function inetLine(b) {              // from the cloud to its device
  const p = S.pos[b.e.node], z = sizeOf(b.e.node), top = b.y + b.h / 2 < p.y + z.h / 2;
  return { x1: b.x + b.w / 2, y1: top ? b.y + b.h - 2 : b.y + 8, x2: p.x + z.w / 2, y2: top ? p.y : p.y + z.h };
}
function inetFwDraw() {             // frame and title around the internet firewall, behind the device
  let g = $("inet-fw");
  if (!g) { g = document.createElementNS(SVGNS, "g"); g.id = "inet-fw"; vp.insertBefore(g, $("nodes")); }
  g.innerHTML = "";
  if (S.view !== "topo" || !S.data || !inetD().exits.length || !inetFw().length) return;
  const vis = new Set(visNodes().map((n) => n.id));
  for (const e of inetFw()) {
    const p = S.pos[e.node];
    if (!vis.has(e.node) || !p) continue;
    const z = sizeOf(e.node), cx = p.x + z.w / 2;
    const f = el("g", { class: "inet-f" + (e.status === "presumed" ? " maybe" : ""), "data-n": e.node }, g);
    el("rect", { class: "fr", x: p.x - 10, y: p.y - 10, width: z.w + 20, height: z.h + 20, rx: 14 }, f);
    el("rect", { class: "pl", x: cx - 59, y: p.y - 28, width: 118, height: 20, rx: 10 }, f);
    const t = el("text", { x: cx, y: p.y - 14, "text-anchor": "middle" }, f);
    t.textContent = e.status === "presumed" ? "Internet firewall?" : "Internet firewall";
    f.addEventListener("pointerenter", (ev) => {
      $("tip").innerHTML = `<b>Internet firewall: ${esc(label(byId(e.node)))}</b><div class="inet-tt">${esc(e.title)}${inetVrfs(e).length ? ` · ${esc(inetTable(e))}` : ""}</div>
        <ul class="inet-ul">${e.text.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>${inetLocked() ? "" : '<div class="muted">Click for options</div>'}`;
      $("tip").hidden = false; moveTip(ev);
    });
    f.addEventListener("pointermove", (ev) => { if (!$("tip").hidden) moveTip(ev); });
    f.addEventListener("pointerleave", hideTip);
    f.addEventListener("pointerdown", (ev) => { if (ev.button === 0) ev.stopPropagation(); });
    f.addEventListener("click", (ev) => inetFwMenu(ev, e));
    f.addEventListener("contextmenu", (ev) => { ev.preventDefault(); ev.stopPropagation(); inetFwMenu(ev, e); });
  }
}
function inetDraw() {
  let g = $("inet");
  if (!g) { g = document.createElementNS(SVGNS, "g"); g.id = "inet"; vp.insertBefore(g, $("nodes")); }
  g.innerHTML = "";
  for (const b of inetBoxes()) {
    const e = b.e, sure = e.status !== "presumed";
    const c = el("g", { class: "inet-c" + (sure ? " sure" : ""), "data-inet": e.node }, g);
    const ln = inetLine(b), cx = b.x + b.w / 2;
    el("line", Object.assign({ class: "inet-ln" }, ln), c);
    el("line", Object.assign({ class: "inet-hit" }, ln), c);
    const cl = el("g", { class: "inet-b" }, c);             // the cloud itself, moved while dragging
    el("path", { class: "inet-p", transform: `translate(${b.x},${b.y}) scale(.75)`, d: "M22 76a24 24 0 0 1 4-47 36 36 0 0 1 66-9 28 28 0 0 1 36 25 17 17 0 0 1-4 31z" }, cl);
    const t1 = el("text", { x: cx, y: b.y + 34, "text-anchor": "middle", class: "inet-t" }, cl); t1.textContent = sure ? "Internet" : "Internet?";
    const t2 = el("text", { x: cx, y: b.y + 47, "text-anchor": "middle", class: "inet-s" }, cl);
    t2.textContent = { presumed: "presumed", confirmed: "confirmed", manual: "set by you" }[e.status];
    const vr = inetVrfs(e);
    if (vr.length) {                                       // exit of a VRF (e.g. guests with their own internet line)
      const t3 = el("text", { x: cx, y: b.y + 69, "text-anchor": "middle", class: "inet-v" }, cl);
      t3.textContent = "VRF " + vr.join(" / ");
    }
    c.addEventListener("pointerenter", (ev) => inetTip(ev, e));
    c.addEventListener("pointermove", (ev) => { if (!$("tip").hidden) moveTip(ev); });
    c.addEventListener("pointerleave", hideTip);
    c.addEventListener("pointerdown", (ev) => inetDrag(ev, b, c));
    c.addEventListener("contextmenu", (ev) => { ev.preventDefault(); ev.stopPropagation(); inetMenu(ev, e); });
  }
  inetFwDraw();
}
const INET_VIA = { traceroute: "Traceroute", default_route: "Default route", manual: "Set by you" };
// VRFs of an exit or firewall besides the global table
const inetVrfs = (e) => (e.vrfs || []).filter((v) => v !== "default");
const inetTable = (e) => (e.vrfs && e.vrfs.length ? e.vrfs.map((v) => (v === "default" ? "global table" : "VRF " + v)).join(", ") : "");
function inetTip(ev, e) {
  const rev = S._inetRev && S._inetRev.d === S.data ? S._inetRev.out.size : 0;
  $("tip").innerHTML = `<b>Internet exit: ${esc(label(byId(e.node)))}</b>
    <div class="inet-tt">${esc(e.title)}${inetVrfs(e).length ? ` · ${esc(inetTable(e))}` : ""}</div>
    <div class="inet-via">${["manual", "traceroute", "default_route"].map((v) => `<span class="${e.via.includes(v) ? "on" : ""}">${e.via.includes(v) ? "✓" : "–"} ${INET_VIA[v]}</span>`).join("")}</div>
    <ul class="inet-ul">${e.text.map((t) => `<li>${esc(t)}</li>`).join("")}</ul>
    ${e.status === "presumed" ? '<div class="muted">The default route only shows where the traffic leaves your network, not whether the internet is behind it.</div>' : ""}
    ${inetFw().length ? `<div>Internet firewall: ${inetFw().map((f) => esc(label(byId(f.node))) + (f.status === "presumed" ? " (presumed)" : "")).join(", ")}</div>` : ""}
    ${rev ? `<div class="muted">${rev === 1 ? "1 device that is" : rev + " devices that are"} otherwise hidden ${rev === 1 ? "is" : "are"} shown for the way to the internet, until the cloud is removed.</div>` : ""}
    ${inetLocked() ? (SHARED && inetD().trace ? '<div class="muted">Click for the traceroute</div>' : "") : '<div class="muted">Click for options · drag to move</div>'}`;
  $("tip").hidden = false;
  moveTip(ev);
}
function inetDrag(ev, b, c) {
  if (ev.button !== 0) return;
  ev.stopPropagation();
  ctxClose();
  const w0 = toWorld(ev), from = { x: b.x, y: b.y }, p = S.pos[b.e.node];
  let moved = false;
  c.setPointerCapture(ev.pointerId);
  c.onpointermove = (m) => {
    if (!moved && Math.abs(m.clientX - ev.clientX) + Math.abs(m.clientY - ev.clientY) <= 3) return;
    if (inetLocked()) return;
    if (!moved) { moved = true; hideTip(); }
    const w = toWorld(m);
    const q = { x: Math.round((from.x + w.x - w0.x - p.x) / SNAP) * SNAP, y: Math.round((from.y + w.y - w0.y - p.y) / SNAP) * SNAP };
    if (inetAlt()) { const a = altSaved(altName()); (a.inet = a.inet || {})[b.e.node] = q; } else b.e.pos = q;
    b.x = p.x + q.x; b.y = p.y + q.y;
    c.querySelector(".inet-b").setAttribute("transform", `translate(${b.x - from.x},${b.y - from.y})`);
    const ln = inetLine(b);                                  // the line follows
    c.querySelectorAll("line").forEach((x) => { for (const k in ln) x.setAttribute(k, ln[k]); });
  };
  c.onpointerup = (u) => {
    c.onpointermove = c.onpointerup = c.onpointercancel = null;
    if (moved && inetAlt()) { inetDraw(); altSave(); }
    else if (moved) { inetDraw(); inetPost("/api/internet", { action: "place", node: b.e.node, pos: b.e.pos }); }
    else inetMenu(u, b.e);
  };
  c.onpointercancel = () => { c.onpointermove = c.onpointerup = c.onpointercancel = null; inetDraw(); };
}

// ---------------------------------------------------------------- menu of the cloud
const inetIt = (a, t, tip) => `<button data-act="${a}" title="${esc(tip || "")}">${t}</button>`;
function inetMenuAt(ev, act) {      // shows #ctx at the pointer; act(action) is called with the chosen item
  const m = $("ctx");
  m.hidden = false;
  const wr = m.parentElement.getBoundingClientRect();
  m.style.left = Math.max(4, Math.min(ev.clientX - wr.left, wr.width - 270)) + "px";
  m.style.top = Math.max(4, Math.min(ev.clientY - wr.top, wr.height - m.offsetHeight - 8)) + "px";
  m.onclick = (c) => {
    const b = c.target.closest("button[data-act]");
    if (!b) return;
    ctxClose();
    act(b.dataset.act);
  };
}
function inetFwMenu(ev, e) {
  if (SHARED && inetD().trace) inetResult();       // exported file: only look
  if (inetLocked()) return;
  hideTip();
  $("ctx").innerHTML = `<div class="ctx-h">Internet firewall<small>${esc(e.title)}</small></div>
    ${e.status !== "manual" ? inetIt("fw_set", "Confirm as internet firewall", "You know that this is the one") : ""}
    ${inetIt("pick", "Choose another device …")}
    ${inetD().trace ? inetIt("show", "Show traceroute …") : ""}
    ${inetIt("fw_remove", "Remove")}`;
  inetMenuAt(ev, (a) => (a === "pick" ? inetFwPick() : a === "show" ? inetResult() : inetChange(a, e.node)));
}
function inetMenu(ev, e) {
  if (SHARED && inetD().trace) inetResult();
  if (inetLocked()) return;
  hideTip();
  const m = $("ctx"), D = inetD(), it = inetIt;
  m.innerHTML = `<div class="ctx-h">Internet exit<small>${esc(e.title)}</small></div>
    ${it("check", e.status === "presumed" ? "Check with traceroute …" : "Check again …")}
    ${D.trace ? it("show", "Show traceroute …") : ""}
    <hr>${e.status !== "manual" ? it("set", "Confirm as internet exit", "You know that this is the exit – no traceroute needed") : ""}
    ${it("move", "Move to another device …")}
    ${it("fw", inetFw().length ? "Change internet firewall …" : "Set internet firewall …", "The firewall in front of the internet exit")}
    ${it("remove", "Remove")}
    ${D.changed ? `<hr>${it("auto", "Back to automatic", "Forget the exits and firewalls set, moved or removed by hand")}` : ""}`;
  inetMenuAt(ev, (a) => {
    if (a === "check") inetAsk();
    else if (a === "show") inetResult();
    else if (a === "move") inetMove(e);
    else if (a === "fw") inetFwPick();
    else inetChange(a, e.node);
  });
}
// right-click menu of a device (progress.js)
const inetAble = (n) => !!n && !inetLocked() && (n.managed || ["firewall", "gateway", "router"].includes(n.type));
const inetIs = (n) => inetD().exits.some((e) => e.node === n.id);
// internet firewall: only together with an exit; also devices YANT did not recognise as a firewall
const inetFwAble = (n) => !!n && inetD().exits.length > 0 && (n.managed || ["firewall", "gateway", "router", "switch", "unknown"].includes(n.type)) && n.type !== "wlc" && n.type !== "ap";
const inetFwIs = (n) => inetD().exits.length > 0 && inetFw().some((e) => e.node === n.id);

function inetDlg(html) {
  let d = $("dlg-inet");
  if (!d) {
    d = document.createElement("dialog"); d.id = "dlg-inet"; document.body.appendChild(d);
    d.addEventListener("close", () => inetStop());
  }
  d.innerHTML = html;
  if (!d.open) d.showModal();
  d.querySelectorAll("[data-close]").forEach((b) => (b.onclick = () => d.close()));
  return d;
}
function inetOpts(list, sel) {
  return list.map((n) => `<option value="${esc(n.id)}" ${n.id === sel ? "selected" : ""}>${esc(label(n))}${n.ip ? " · " + esc(n.ip) : ""}</option>`).join("");
}
function inetMove(e) {
  const edge = (n) => (["firewall", "gateway", "router"].includes(n.type) ? 0 : 1);
  const list = S.data.nodes.filter((n) => inetAble(n) && n.id !== e.node).sort((a, b) => edge(a) - edge(b) || label(a).localeCompare(label(b)));
  const d = inetDlg(`<form id="inet-f"><h3>Move internet exit</h3>
    <label>Last device towards the internet<select id="inet-to">${inetOpts(list)}</select></label>
    <div class="row-btn"><span class="grow"></span><button type="button" data-close="1">Cancel</button><button class="primary">Move</button></div></form>`);
  $("inet-f").onsubmit = async (ev) => {
    ev.preventDefault();
    const to = $("inet-to").value;
    if (to && await inetChange("move", e.node, { to })) { d.close(); inetZoom(); }
  };
}

function inetFwPick() {
  const rank = (n) => ["firewall", "gateway", "router"].indexOf(n.type) + 1 || 4, cur = (inetFw()[0] || {}).node;
  const list = S.data.nodes.filter(inetFwAble).sort((a, b) => rank(a) - rank(b) || label(a).localeCompare(label(b)));
  const d = inetDlg(`<form id="inet-f"><h3>Internet firewall</h3>
    <p class="muted inet-p0">The firewall the internet traffic passes. Firewalls are listed first.</p>
    <label>Device<select id="inet-to">${inetOpts(list, cur)}</select></label>
    <div class="row-btn"><span class="grow"></span><button type="button" data-close="1">Cancel</button><button class="primary">Set</button></div></form>`);
  $("inet-f").onsubmit = async (ev) => {
    ev.preventDefault();
    const to = $("inet-to").value;
    if (to && await inetChange("fw_only", to)) { d.close(); inetZoom(); }
  };
}

// ---------------------------------------------------------------- dialog: start, live traceroute, result
function inetAsk(msg) {
  const D = inetD();
  if (!D.starts.length) { alert("No polled device – run a scan first."); return; }
  let last = "";
  try { last = localStorage.getItem("st.inet.target") || ""; } catch (e) {}
  const starts = D.starts.map(byId).filter(Boolean);
  const open = (D.open || []).map((i) => label(byId(i)));
  inetDlg(`<form id="inet-f"><h3>Find internet exit</h3>
    <p class="muted inet-p0">Runs a traceroute on a switch. It changes nothing on the device, but sends test packets to the internet.</p>
    <label>Target <small>(public IPv4 address)</small><input id="inet-ip" autocomplete="off" spellcheck="false" value="${esc(last && !inetCheck(last) ? last : "8.8.8.8")}"></label>
    <div class="inet-err" id="inet-e"></div>
    ${(D.vrfs || []).length ? `<label>Routing table<select id="inet-vrf"><option value="">Global</option>${D.vrfs.map((v) => `<option value="${esc(v.vrf)}">VRF ${esc(v.vrf)}</option>`).join("")}</select></label>` : ""}
    <label>Start on<select id="inet-from">${inetOpts(starts, D.start)}</select></label>
    <div class="muted inet-hint" id="inet-h"></div>
    ${open.length ? `<div class="muted inet-hint">The default route leads to ${esc(open.slice(0, 3).join(", "))}, which was not polled.</div>` : ""}
    ${msg ? `<div class="msg err">${esc(msg)}</div>` : ""}
    <div class="row-btn">${D.changed ? '<button type="button" class="ghost" id="inet-auto" title="Forget the exits and firewalls set, moved or removed by hand">Back to automatic</button>' : ""}<span class="grow"></span>
      <button type="button" data-close="1">Cancel</button><button class="primary" id="inet-go">Start</button></div></form>`);
  const ip = $("inet-ip"), from = $("inet-from"), vs = $("inet-vrf");
  const cur = () => (vs && vs.value ? D.vrfs.find((v) => v.vrf === vs.value) : null);
  const chk = () => { const e = inetCheck(ip.value); $("inet-e").textContent = e || ""; ip.classList.toggle("bad", !!e); $("inet-go").disabled = !!e; return !e; };
  const hint = () => {
    const v = cur();
    $("inet-h").textContent = v && !v.default_route ? `No default route was read in VRF ${v.vrf} (scan option 'Read routing tables').`
      : from.value === (v ? v.start : D.start) && (v || D.start_default) ? "The default route leaves your network here." : "The result applies to the way of this device.";
  };
  if (vs) vs.onchange = () => { const v = cur(); from.innerHTML = inetOpts((v ? v.starts : D.starts).map(byId).filter(Boolean), v ? v.start : D.start); hint(); };
  ip.oninput = chk; from.onchange = hint; chk(); hint();
  if ($("inet-auto")) $("inet-auto").onclick = async () => { if (await inetChange("auto")) $("dlg-inet").close(); };
  $("inet-f").onsubmit = (e) => {
    e.preventDefault();
    if (!chk()) return;
    try { localStorage.setItem("st.inet.target", ip.value.trim()); } catch (x) {}
    inetStart(ip.value.trim(), from.value, null, vs ? vs.value : "");
  };
  ip.focus(); ip.select();
}
async function inetStart(target, from, password, vrf) {
  const body = { target, from };
  if (vrf) body.vrf = vrf;
  if (password) { body.password = password; body.jump_password = $("pw-jpw").value; }
  const go = $("inet-go");
  if (go) go.disabled = true;
  const r = await inetPost("/api/internet/find", body);
  if (go) go.disabled = false;
  if (r.status === 401) return askPassword("Find internet exit", "Start", (pw) => inetStart(target, from, pw, vrf));
  if ($("dlg-pw").open) $("dlg-pw").close();
  if (!r.ok) return inetAsk(r.j.error || "The traceroute could not be started.");
  INET.job = r.j.job;
  inetLive(r.j);
  inetPoll(r.j.job);
}
function inetPoll(job) {
  clearTimeout(INET.timer);
  INET.timer = setTimeout(async () => {
    let st = null;
    try { const r = await fetch("/api/internet/status?job=" + encodeURIComponent(job)); st = await r.json(); if (!r.ok) st = { state: "error", error: st.error, hops: [] }; } catch (e) { /* try again */ }
    if (INET.job !== job) return;
    if (!st) return inetPoll(job);
    inetLive(st);
    if (st.state === "login" || st.state === "running") return inetPoll(job);
    INET.job = null;
    if (st.state !== "done") return;
    await load(false);
    if ($("dlg-inet").open) inetResult();
  }, 350);
}
function inetStop() {      // Stop or dialog closed
  const job = INET.job;
  if (!job) return;
  INET.job = null;
  clearTimeout(INET.timer);
  inetPost("/api/internet/stop", { job });
}
function inetRows(hops, wait) {
  const tag = (h) => h.kind === "plan" ? `<span class="inet-k plan">${esc(byId(h.node) ? label(byId(h.node)) : h.node)}, in the plan</span>`
    : h.kind === "public" ? '<span class="inet-k ext">Public address</span>' : h.kind === "provider" ? '<span class="inet-k">Provider network</span>'
    : h.kind === "own" ? '<span class="inet-k">Own public network, not in the plan</span>' : h.kind === "private" ? '<span class="inet-k">Private address, not in the plan</span>' : '<span class="muted">No answer</span>';
  return `<div class="inet-hops">${hops.map((h) => `<div><span>${h.n}</span><code>${h.ips.length ? h.ips.map(esc).join("<br>") : "*"}</code><span>${tag(h)}</span><small>${h.ms != null ? h.ms + " ms" : ""}${h.flag ? " " + esc(h.flag) : ""}</small></div>`).join("")}
    ${wait ? `<div class="muted"><span>${hops.length ? hops[hops.length - 1].n + 1 : 1}</span><span>Waiting …</span><span></span><small></small></div>` : ""}</div>`;
}
function inetLive(st) {
  const run = st.state === "login" || st.state === "running", n = st.hops.length;
  const pct = !run ? 100 : st.state === "login" ? 3 : Math.max(6, Math.round(100 * n / (st.max_hops || 15)));
  const body = `<div class="inet-bar ${st.state === "error" ? "err" : ""}"><i style="width:${pct}%"></i></div>
    <div class="inet-row muted"><span>${st.state === "login" ? "Logging in …" : st.state === "running" ? `Hop ${n + 1} of at most ${st.max_hops}` : st.state === "done" ? "Done" : st.state === "stopped" ? "Stopped" : "Failed"}</span><span>${st.seconds != null ? st.seconds + " s" : ""}</span></div>
    ${st.state !== "login" ? inetRows(st.hops, st.state === "running") : ""}
    ${st.error ? `<div class="msg err">${esc(st.error)}</div>` : ""}`;
  const old = $("inet-live");
  let d = $("dlg-inet");
  if (run && old && d.open) { old.innerHTML = body; }        // the Stop button stays the same: a click is not lost while polling
  else d = inetDlg(`<h3>Traceroute to ${esc(st.target || "")} <small class="muted">from ${esc(st.from ? label(byId(st.from)) : "")}${st.vrf ? " · VRF " + esc(st.vrf) : ""}</small></h3>
    <div id="inet-live"${run ? ' class="run"' : ""}>${body}</div>
    <div class="row-btn">${st.state === "error" ? `<button type="button" id="inet-back">Back</button>${st.reason === "auth" ? '<button type="button" id="inet-pw">Other password …</button>' : ""}` : ""}<span class="grow"></span>
      <button type="button" data-close="1">${run ? "Stop" : "Close"}</button></div>`);
  if ($("inet-back")) $("inet-back").onclick = () => inetAsk();
  if ($("inet-pw")) $("inet-pw").onclick = () => askPassword("Find internet exit", "Start", (pw) => inetStart(st.target, st.from, pw, st.vrf));
  const h = d.querySelector(".inet-hops"); if (h) h.scrollTop = h.scrollHeight;
}
function inetResult() {
  const D = inetD(), t = D.trace;
  if (!t) return;
  // only the exits and firewalls of the routing table the traceroute ran in (global or a VRF)
  const tv = t.vrf || "default", inT = (e) => !e.vrfs || e.vrfs.includes(tv) || e.status === "manual";
  const exits = D.exits.filter(inT), fws = inetFw().filter(inT);
  const ex = t.node && exits.find((e) => e.node === t.node);
  const nm = (st) => exits.filter((e) => e.status === st).map((e) => label(byId(e.node))).join(", ");
  const pre = nm("presumed"), old = nm("confirmed"), man = nm("manual");
  const lst = (t.either || []).map((i) => esc(label(byId(i)))).join(", ");
  inetDlg(`<h3>Traceroute to ${esc(t.target)} <small class="muted">from ${esc(byId(t.from) ? label(byId(t.from)) : t.from)}${t.vrf && t.vrf !== "default" ? " · VRF " + esc(t.vrf) : ""} · ${esc(String(t.at || "").replace("T", " ").slice(0, 16))}</small></h3>
    ${t.reached && t.changed ? `<div class="inet-res"><b>Out of date: the default route has changed since.</b><div>Check again to confirm the internet exit.</div></div>`
      : t.reached && !t.node ? `<div class="inet-res"><b>Internet reached, but the exit is not clear.</b><div>It is one of these devices: ${lst}. None of them answered. If you know which one, right-click it and choose "Set as internet exit".</div></div>`
      : t.reached ? `<div class="inet-res ok"><b>Internet exit: ${esc(label(byId(t.node)))}</b>${ex ? `<ul class="inet-ul">${ex.text.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : `<div>${man ? `Your choice stays in the plan: ${esc(man)}.` : "You removed this exit from the plan."} "Back to automatic" shows the measured one.</div>`}</div>`
      : `<div class="inet-res"><b>Not confirmed: no public address answered.</b><div>A firewall may block the traceroute, or the internet is only reachable over a proxy.${old ? ` The exit confirmed earlier stays: ${esc(old)}.` : pre ? ` The default route still points to ${esc(pre)} (presumed).` : ""} If you know the exit, right-click the device and choose "Set as internet exit".</div></div>`}
    ${exits.length ? `<div class="inet-fwl"><b>Internet firewall:</b> ${fws.length ? fws.map((e) => `${esc(label(byId(e.node)))} <span class="muted">(${esc(e.title.charAt(0).toLowerCase() + e.title.slice(1))})</span>`).join(", ")
      : `<span class="muted">none seen on the way.${inetLocked() ? "" : " If you know it, set it yourself."}</span>`}${inetLocked() ? "" : ` <button type="button" class="ghost sm" id="inet-fwb">${fws.length ? "Change …" : "Set …"}</button>`}</div>` : ""}
    ${inetRows(t.hops, false)}
    <div class="muted inet-hint">${t.reached ? "Stopped at the first public address. " : ""}Command: <code>${esc(t.command || "")}</code></div>
    <div class="row-btn">${inetLocked() ? "" : '<button type="button" id="inet-again">Check again</button>'}<span class="grow"></span>${D.exits.length ? '<button type="button" id="inet-see">Show in plan</button>' : ""}<button type="button" class="primary" data-close="1">Close</button></div>`);
  if ($("inet-again")) $("inet-again").onclick = () => inetAsk();
  if ($("inet-fwb")) $("inet-fwb").onclick = () => inetFwPick();
  if ($("inet-see")) $("inet-see").onclick = () => { $("dlg-inet").close(); inetZoom(); };
}
function inetZoom() {
  const b = inetBoxes();
  if (!b.length) return;
  const fw = [...document.querySelectorAll("#inet-fw [data-n]")].map((f) => ({ e: { node: f.getAttribute("data-n") } }));
  const R = b.concat(b.concat(fw).map((x) => { const p = S.pos[x.e.node], z = sizeOf(x.e.node); return { x: p.x, y: p.y, w: z.w, h: z.h }; }));
  const x0 = Math.min(...R.map((q) => q.x)) - 160, y0 = Math.min(...R.map((q) => q.y)) - 80;
  const x1 = Math.max(...R.map((q) => q.x + q.w)) + 160, y1 = Math.max(...R.map((q) => q.y + q.h)) + 160;
  const r = svg.getBoundingClientRect(), k = Math.min(r.width / (x1 - x0), r.height / (y1 - y0), 1.2);
  S.t = { k, x: (r.width - (x1 - x0) * k) / 2 - x0 * k, y: (r.height - (y1 - y0) * k) / 2 - y0 * k };
  applyT();
}

// ---------------------------------------------------------------- button: top of the sidebar, or the narrow rail
const inetGo = () => (inetSure() && inetBoxes().length ? inetZoom() : inetAsk());
const inetBtnOn = () => !!S.data && S.view === "topo" && (SHARED ? inetSure() && inetBoxes().length > 0 : !inetLocked());
const inetBtnTip = () => (SHARED ? "Show the internet exit in the plan" : inetSure() ? "Show the internet exit in the plan (click the cloud to check it again)" : "Find the last device towards the internet with a traceroute");
(function inetHooks() {
  const _v = viewAfterRender;
  viewAfterRender = function () { _v(); inetDraw(); };
  const _r = render;
  render = function () { _r(); if (S.view !== "topo") for (const i of ["inet", "inet-fw"]) if ($(i)) $(i).innerHTML = ""; };
  const _b = sideBar;
  sideBar = function () {
    _b();
    const bar = document.querySelector("#side .side-bar");
    if (!bar || $("side-inet") || !inetBtnOn()) return;
    bar.insertAdjacentHTML("afterbegin", `<button class="ghost sm" id="side-inet" title="${inetBtnTip()}">${INET_IC}${inetSure() ? "Internet exit" : "Find internet exit"}</button>`);
    $("side-inet").onclick = inetGo;
  };
  const _a = sideApply;
  sideApply = function () {
    _a();
    const r = $("rail");
    if (!r || LOOK.sideOpen || !inetBtnOn()) return;
    r.insertAdjacentHTML("beforeend", `<button class="rl-open" id="rail-inet" title="${inetBtnTip()}">${INET_IC}</button>`);
    $("rail-inet").onclick = inetGo;
  };
})();

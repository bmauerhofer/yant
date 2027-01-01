/* YANT – web UI: draw.io-style diagram, drag & drop, views Topology / STP / VTP / PoE / Routing / Interface Errors */
"use strict";

const W = 150, SNAP = 10;
let H = 64;   // box height; taller in STP/VTP because of more lines
const ROLE = { root: ["R", "#1D9E75"], designated: ["D", "#378ADD"], alternate: ["A", "#E24B4A"],
  backup: ["B", "#BA7517"], disabled: ["X", "#888780"], master: ["M", "#7F77DD"] };
const FILL = { blue: ["#dae8fc", "#6c8ebf"], green: ["#d5e8d4", "#82b366"], purple: ["#e1d5e7", "#9673a6"],
  orange: ["#ffe6cc", "#d79b00"], red: ["#f8cecc", "#b85450"], gray: ["#f5f5f5", "#666666"],
  yellow: ["#fff2cc", "#d6b656"], cyan: ["#e1f5fe", "#3a8fc4"] };
const ENDPOINT_TYPES = new Set(["unknown"]);     // IP phones (S.phones) and servers / storage (S.servers) have their own toggles
const INFERRED_TYPES = new Set(["unmanaged", "hub", "stp_switch"]);
// seen but not polled: badge text and color per reason
const ACCESS_BADGE = { auth: ["Login ✗", "#E24B4A"], enable: ["Enable ✗", "#E24B4A"], refused: ["SSH ✗", "#D85A30"],
  timeout: ["Timeout", "#888780"], no_ip: ["no IP", "#888780"], out_of_scope: ["Scope", "#B4B2A9"], hop_limit: ["Hop limit", "#B4B2A9"], not_listed: ["not in list", "#B4B2A9"],
  not_crawled: ["not polled", "#B4B2A9"], dns: ["DNS ✗", "#888780"], error: ["Error", "#E24B4A"],
  skipped: ["Skipped", "#888780"], jump: ["Jumphost ✗", "#E24B4A"], hostkey: ["Host key ✗", "#E24B4A"], forwarding: ["Forwarding ✗", "#D85A30"],
  closed: ["Closed", "#D85A30"], kex: ["SSH kex ✗", "#D85A30"], ucs: ["UCS FI", "#B4B2A9"], excluded: ["Excluded", "#B4B2A9"],
  vendor: ["Other vendor", "#B4B2A9"] };
const TYPE_NAME = { switch: "Switch", firewall: "Firewall", gateway: "Gateway", router: "Router", ap: "Access Point",
  phone: "IP phone", unknown: "Unknown", wlc: "Wireless controller", server: "Server / storage" };

const S = { data: null, view: "topo", group: 0, sel: null, pos: {}, t: { x: 0, y: 0, k: 1 },
  ports: true, endpoints: false, phones: false, servers: false, aps: false, inferred: true, l3: true, fhrp: true, loops: true, loopsPot: true, poeSort: "pct", poeAll: false };
const L3_COL = "#7F77DD", L3_WARN = "#E24B4A";
const ERR_COL = { crit: "#E24B4A", warn: "#EF9F27", ok: "#97C459" };
const errRows = () => ((S.data && S.data.analysis.errors) || {}).interfaces || [];
function errRow(node, ifn) { return errRows().find((r) => r.node === node && r.interface === ifn); }
function fmtK(n) { return n >= 1e6 ? (n / 1e6).toFixed(1) + "M" : n >= 1e3 ? (n / 1e3).toFixed(1) + "k" : String(n); }
function errShort(r) {
  const c = r.counters;
  if (c.crc) return `CRC ${fmtK(c.crc)}`;
  if (c.late_collisions) return `Late Coll. ${fmtK(c.late_collisions)}`;
  if (c.collisions) return `Coll. ${fmtK(c.collisions)}`;
  if (c.giants || c.runts) return c.giants ? `Giants ${fmtK(c.giants)}` : `Runts ${fmtK(c.runts)}`;
  if (c.output_drops) return `Drops ${(100 * c.output_drops / (r.packets_out || 1)).toFixed(2)} %`;
  if (c.input_errors) return `In-Err ${fmtK(c.input_errors)}`;
  if (c.input_drops) return `In-Drops ${fmtK(c.input_drops)}`;
  return "Errors";
}
function ifInfo(nodeId, ifn) {
  const n = byId(nodeId), st = (n.ifstats || {})[ifn], is = (n.int_status || {})[ifn];
  if (st) return `${st.status}/${st.protocol}${st.speed ? " · " + st.speed : ""}${st.duplex ? " " + st.duplex : ""}`;
  if (is) return `${is.status} · ${is.speed} ${is.duplex}`;
  return n.managed ? "" : "–";
}
const LOOP_COL = { loop: "#E24B4A", protect: "#D85A30", suspect: "#EF9F27" };
const LOOP_TXT = { loop: "LOOP", protect: "Loop protection", suspect: "Suspected" };
const loopsOf = () => (S.data && S.data.analysis.loops) || { areas: [], nodes: {}, links: {} };
// confirmed loops (red) via toggle "Loops", potential ones (orange/yellow) via "Suspected loops"
const loopLevelOn = (lvl) => (lvl === "loop" ? S.loops : S.loopsPot);
function loopAreasVisible() {
  if (S.view === "vtp" || S.view === "ntp" || S.view === "hardware" || S.view === "poe" || S.view === "errors") return [];
  const g = S.view === "stp" ? grp() : null;
  return loopsOf().areas.filter((a) => loopLevelOn(a.level) &&
    (!g || !a.vlans.length || a.vlans.some((v) => g.vlans.includes(v))));
}
const VPC_COL = "#0F6E56";
const l3Of = (l) => (S.data.analysis.l3 && S.data.analysis.l3.links[l.id]) || null;
const sviOf = (l) => (S.data.analysis.l3 && (S.data.analysis.l3.svi_links || {})[l.id]) || null;

const $ = (id) => document.getElementById(id);
const svg = $("canvas"), vp = $("viewport");
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const SVGNS = "http://www.w3.org/2000/svg";

const SHORT = [["HundredGigE", "Hu"], ["HundredGigabitEthernet", "Hu"], ["FortyGigabitEthernet", "Fo"],
  ["TwentyFiveGigE", "Twe"], ["TwoGigabitEthernet", "Tw"], ["FiveGigabitEthernet", "Fi"],
  ["TenGigabitEthernet", "Te"], ["GigabitEthernet", "Gi"], ["FastEthernet", "Fa"], ["Port-channel", "Po"],
  ["Ethernet", "Eth"], ["Vlan", "Vl"]];
function short(n) { if (!n) return ""; for (const [l, s] of SHORT) if (n.startsWith(l)) return s + n.slice(l.length); return n; }
function fmtAge(s) {
  if (s == null) return "unknown";
  if (s < 60) return `${s} s ago`; if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`; return `${Math.floor(s / 86400)} days ago`;
}
const label = (n) => n.label || n.id;

// ------------------------------------------------------------------ loading
// exported HTML file (share.py, share.js): the map without a server – read only
const SHARED = !!window.YANT_SHARE;
// loading the map (with the busy indicator until it is drawn)
async function load(fit = true) {
  const end = busyStart("Loading network map …");
  try { return await loadMap(fit, end); } finally { end(); }
}
// two loads at the same time (scan done while an archive is opened …): only the newest one is drawn
let LOAD_SEQ = 0;
async function loadMap(fit, bz) {
  const seq = ++LOAD_SEQ;
  const r = await fetch("/api/topology");
  if (bz && r.ok) await busyTrack(r, (p) => bz.set(p * 0.8));          // download: 0–80 %
  if (seq !== LOAD_SEQ) return;
  if (r.status === 500) {
    const j = await r.json().catch(() => ({}));
    S.data = null; $("empty").hidden = false;
    $("empty").innerHTML = `<div><b>The topology could not be displayed.</b><br><span class="pct-crit">${esc(j.error || "Server error")}</span><br>
      <span class="muted">Details in the console window. Please send this message – the scan data is kept.</span></div>`;
    $("side").innerHTML = ""; vp.querySelectorAll("g").forEach((g) => (g.innerHTML = ""));
    return;
  }
  if (!r.ok) {
    S.data = null;
    $("empty").hidden = false;
    $("empty").innerHTML = '<div>No topology yet.<br><button class="primary" id="empty-scan">Set up the first scan</button>' +
      '<br><button class="ghost" id="empty-arc" hidden></button></div>';
    $("empty-scan").onclick = () => openScan();
    if (typeof arcEmpty === "function") arcEmpty();
    $("meta").textContent = ""; updateCountsEmpty();
    if (!load.prompted) { load.prompted = true; openScan(); }
    $("side").innerHTML = ""; vp.querySelectorAll("g").forEach((g) => (g.innerHTML = ""));
    return;
  }
  const data = await r.json();
  if (seq !== LOAD_SEQ) return;
  S.data = data;
  if (typeof EP !== "undefined") { EP.q = ""; EP.hits = []; EP.sel = null; }     // locate.js: hits of the old map
  if (bz) { bz.set(85, "Drawing the network map …"); if (BUSY.shown) await busyPaint(); }
  $("empty").hidden = true;
  S.pos = JSON.parse(JSON.stringify(S.data.positions || {}));
  if (S.group >= groups().length) S.group = 0;
  const nSw = S.data.nodes.filter((n) => n.managed).length;
  $("meta").textContent = `${S.data.source === "demo" ? "Demo · " : ""}Scan ${S.data.generated || ""} · ${nSw} Switches · ${S.data.links.length} Links${S.data.scan_mode === "ips" ? ` · IP list${S.data.sweep ? ` (${S.data.sweep.targets} addr., ${S.data.sweep.ssh} with SSH)` : ""}` : S.data.max_hops != null ? ` · hop limit ${S.data.max_hops}` : ""}`;
  $("meta-dot").classList.toggle("demo", S.data.source === "demo");
  updateCounts();
  render();
  if (fit) fitView();
  if (bz) bz.set(100);
}
const groups = () => (S.data && S.data.analysis.stp.groups) || [];
const grp = () => groups()[S.group];
// id -> node, built once per loaded map (rebuilt when the node list is replaced)
const NODE_IDX = { nodes: null, len: 0, map: null, obj: null };
function nodeIdx() {
  if (NODE_IDX.nodes !== S.data.nodes || NODE_IDX.len !== S.data.nodes.length) {
    NODE_IDX.nodes = S.data.nodes;
    NODE_IDX.len = S.data.nodes.length;
    NODE_IDX.map = new Map(S.data.nodes.map((n) => [n.id, n]));
    NODE_IDX.obj = null;
  }
  return NODE_IDX;
}
const nodesById = () => { const x = nodeIdx(); return x.obj || (x.obj = Object.fromEntries(x.map)); };
// layer "Servers / storage": servers, storage and UCS fabric interconnects (type switch, marked by endpoints.py)
const isServer = (n) => n.type === "server" || !!n.server_side;
function visNodes() {
  const base = S.data.nodes.filter((n) => {
    if (typeof lookHidden === "function" && lookHidden(n)) return false;   // look.js: grouped / without SSH
    if (n.type === "ap") return S.aps;
    if (n.type === "phone") return S.phones;
    if (INFERRED_TYPES.has(n.type)) return S.inferred;
    if (isServer(n)) return S.servers;
    if (ENDPOINT_TYPES.has(n.type)) return S.endpoints;
    return true;
  });
  const more = typeof inetReveal === "function" ? inetReveal(base) : null;     // internet.js: the way to the cloud
  if (!more || !more.size) return base;
  const ids = new Set(base.map((n) => n.id));
  return S.data.nodes.filter((n) => ids.has(n.id) || more.has(n.id));
}
// gateway behind an inferred switch: with the layer 'Inferred devices' off the line goes to the switch port itself
const directLink = (l, ids) => (l.behind && !ids.has(l.behind.node)
  ? { ...l, a: l.behind.switch, a_if: l.behind.port, members: [[l.behind.port, "?"]] } : l);
function visLinks() {
  const ids = new Set(visNodes().map((n) => n.id));
  return S.data.links.map((l) => directLink(l, ids)).filter((l) => ids.has(l.a) && ids.has(l.b) && !mgmtOff(l));
}

// ------------------------------------------------------------------ appearance per view
function nodeLook(n) {
  let color = "blue", dashed = false, sub = n.platform || n.detected_via || "";
  if (n.type === "ap") {
    const a = n.ap || {};
    const line = a.flex ? `FlexConnect · ${a.clients} Clients` : (n.platform || a.model || "Access Point");
    return { color: "cyan", dashed: !!n.inferred, ellipse: true, subs: [line] };
  }
  if (INFERRED_TYPES.has(n.type)) {
    const col = { unmanaged: "gray", hub: "orange", stp_switch: "blue" }[n.type];
    const sub = n.sub || [];
    return { color: col, dashed: true, line2: sub[0] || "", subs: sub.slice(1, 2), ellipse: false };
  }
  if (n.access && !n.managed && S.view !== "stp" && S.view !== "vtp") {
    return { color: "gray", dashed: true, subs: [n.access.text], stroke: (ACCESS_BADGE[n.access.status] || [])[1],
      line2: n.ip || "– no IP –", ellipse: false };
  }
  if (n.type === "firewall" || n.type === "gateway") { color = "red"; dashed = true; sub = (n.vendor || TYPE_NAME[n.type]) + (n.detected_via ? " · detected" : ""); }
  else if (n.source === "routing") {
    color = "gray"; dashed = true;
    sub = `${[...new Set((n.routing_peers || []).map((p) => p.proto))].join("/") || "routing"} neighbor`;
  }
  else if (!n.managed) { color = "gray"; dashed = true; }
  if (S.view === "stp" && grp()) {
    const g = grp(), p = g.priorities[n.id];
    if (p !== undefined) {
      sub = String(p);
      if (n.id === g.root) { color = "green"; sub = `Priority ${p}`; }
      else if (n.id === g.backup && g.backup_configured) { color = "purple"; sub = `Priority ${p}`; }
      else color = "blue";
      if (g.hot[n.id]) { color = "orange"; sub += ` · ${g.hot[n.id].count} TC`; }
    }
    const vi = (S.data.analysis.vlans || {})[n.id];
    if (vi && vi.configured != null) {
      const extra = vi.configured !== vi.stp_active ? ` · ${vi.stp_active} with STP` : "";
      return { color, dashed, subs: [sub, `${vi.configured} VLANs${extra}`], ellipse: false };
    }
  }
  if (S.view === "vtp") {
    const v = S.data.analysis.vtp.nodes[n.id];
    if (v) {
      color = { server: "green", "primary server": "green", client: "blue", transparent: "yellow", off: "gray" }[v.mode] || "gray";
      const MODE = { server: "Server", "primary server": "Primary Server", client: "Client", transparent: "Transparent", off: "Off" };
      const risky = (S.data.analysis.vtp.risky || []).includes(n.id);
      if (risky) color = "orange";
      return { color, dashed, ellipse: false, subs: [
        `${MODE[v.mode] || v.mode || "?"} · ${v.domain || "–"}`,
        `Rev ${v.revision ?? "?"} · VTP v${v.version ?? "?"}${risky ? " ⚠" : ""}`] };
    }
  }
  if (S.view === "ntp" && n.managed) {
    const t = ntpOf(n.id) || { status: "unknown" };
    return { color: NTP[t.status].color, dashed, ellipse: false,
      subs: [t.status === "unknown" ? "no NTP data" : `Source: ${t.source || "none"}`, ntpClock(t)] };
  }
  if (S.view === "hardware" && n.managed) {
    const h = hwOf(n.id);
    if (!h) return { color: "gray", dashed, ellipse: false, subs: ["no hardware data", "scan again to fill it in"] };
    return { color: HW_LV[h.level].color, dashed, ellipse: false, subs: hwSubs(h) };
  }
  const stk = stackOf(n.id);
  if (stk && stk.type === "stack" && S.view === "topo") sub = `Stack · ${stk.members.length} Member`;
  if (n.type === "wlc" && S.view === "topo") {      // C9800: own color, model and number of APs
    color = "purple";
    sub = `${n.platform || "C9800"}${n.wlc && n.wlc.aps != null ? ` · ${n.wlc.aps} APs` : ""}`;
  }
  if (S.view === "errors") {
    const ev = ((S.data.analysis.errors || {}).nodes || {})[n.id];
    if (n.managed) { color = ev ? (ev.level === "crit" ? "red" : "orange") : "green"; sub = ev ? `${ev.count} interface(s) with errors` : "no errors"; }
  }
  return { color, dashed, subs: [sub], ellipse: n.type === "ap" || n.type === "phone" };
}

function el(tag, attrs, parent) {
  const e = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
  if (S._lk && parent && (parent.id === "links" || parent.id === "badges")) {   // which link it belongs to
    e.setAttribute("data-a", S._lk.a); e.setAttribute("data-b", S._lk.b); e.setAttribute("data-l", S._lk.id);
  }
  if (parent) parent.appendChild(e);
  return e;
}

function render() {
  if (!S.data) return;
  H = S.view === "stp" || S.view === "vtp" || S.view === "ntp" || S.view === "hardware" ? 80 : 64;
  const poe = S.view === "poe" || S.view === "inventory" || S.view === "overview";   // pages without the plan
  svg.style.display = poe ? "none" : "";
  $("dash").hidden = !poe;
  $("groupbar").hidden = S.view !== "stp" && S.view !== "vlans";
  $("layers").hidden = S.view === "routing" || poe;
  document.querySelector(".canvas-wrap").classList.toggle("poe", poe);
  document.querySelector(".main").classList.toggle("ov-full", S.view === "overview");   // overview.js: no sidebar
  document.querySelectorAll("#tabs button[data-view]").forEach((x) => x.classList.toggle("on", x.dataset.view === S.view));
  tabGroupsSync();
  if (S.view === "vlans") renderVlanBar(); else renderGroupbar();
  if (S.view === "overview") renderOverview();
  else if (S.view === "inventory") renderInventory();
  else if (poe) renderDash();
  else if (S.view === "routing") renderRouting();
  else { renderNodes(); renderLinks(); viewAfterRender(); }
  renderSide();
  applyT();
}

function renderNodes() {
  const g = $("nodes"); g.innerHTML = "";
  const newSet = new Set(S.data.new_nodes || []);
  for (const n of visNodes()) {
    const p = S.pos[n.id] || { x: 0, y: 0 };
    const L = nodeLook(n), [f, s] = FILL[L.color], as = typeof altSub === "function" ? altSub(n) : null;
    if (as && !L.ellipse) L.subs = [as];         // tile of a block: its uplinks instead of the platform
    const ng = el("g", { class: "node" + (S.sel === n.id ? " sel" : ""), transform: `translate(${p.x},${p.y})`, "data-id": n.id }, g);
    const common = { fill: f, stroke: L.stroke || s, "stroke-width": L.stroke ? 1.6 : 1 };
    if (L.dashed) common["stroke-dasharray"] = "4 2";
    const stk = stackOf(n.id);
    const sz = sizeOf(n.id);
    const rk = rootKind(n.id);
    if (rk) rootGlow(ng, sz, rk);
    if (stk && stk.type === "svl") {   // StackWise Virtual: always expanded, members side by side
      drawSVL(ng, n, stk, L, f, s);
      if (rk) rootLabel(ng, sz, rk, n.id);
      nodeBadges(ng, n, sz, newSet);
      ng.addEventListener("pointerdown", (e) => startDrag(e, n.id, ng));
      continue;
    }
    if (stk && !L.ellipse) {           // access stack: always collapsed, stacked appearance
      const depth = Math.min(stk.members.length - 1, 2);
      const rx = kindOf(n) === "router" ? H / 2 : kindOf(n) === "fw" ? 1 : 6;
      for (let i = depth; i >= 1; i--) el("rect", { x: i * 4, y: i * 4, width: W, height: H, rx, ...common }, ng);
    }
    const K = kindOf(n);
    if (S.view === "topo" && S.fhrp && grpOf(n).length)      // gateway = group of routers: stacked appearance
      for (let i = Math.min(grpOf(n).length - 1, 2); i >= 1; i--) el("rect", { x: i * 4, y: i * 4, width: W, height: H, rx: 1, ...common }, ng);
    if (L.ellipse) el("ellipse", { cx: W / 2, cy: H / 2, rx: W / 2, ry: H / 2, ...common }, ng);
    else kindShape(ng, K, common, f, L.stroke || s);
    const icon = K !== "other" && !L.ellipse;
    if (L.ellipse && K !== "other") kindGlyph(ng, K, 12, H / 2 - 8, 16, "#3a6f96");
    else if (icon) kindGlyph(ng, K, K === "fw" ? 17 : 7, 5, 16);
    const t1 = el("text", { x: W / 2 + (icon ? 8 : 0), y: 17, "text-anchor": "middle", "font-size": 12, "font-weight": "bold", fill: "#000", class: "nm" }, ng);
    const max = icon ? (K === "fw" ? 17 : 19) : 22;
    t1.textContent = label(n).length > max ? label(n).slice(0, max - 1) + "…" : label(n);
    const t2 = el("text", { x: W / 2, y: 34, "text-anchor": "middle", "font-size": 11, fill: "#333", class: "sub" }, ng);
    t2.textContent = L.line2 !== undefined ? L.line2 : (n.ip || (n.ap && n.ap.port ? `on ${short(n.ap.port)}` : ""));
    L.subs.forEach((sub, i) => {
      const t = el("text", { x: W / 2, y: 50 + i * 15, "text-anchor": "middle", "font-size": 11, fill: "#555", class: "sub" }, ng);
      t.textContent = (sub || "").length > 26 ? sub.slice(0, 25) + "…" : (sub || "");
    });
    if (rk) rootLabel(ng, { w: W, h: H + (stk && !L.ellipse ? Math.min(stk.members.length - 1, 2) * 4 : 0) }, rk, n.id);
    nodeBadges(ng, n, sz, newSet);
    if (stk && stk.type === "ha") haMark(ng, stk);
    ng.addEventListener("pointerdown", (e) => startDrag(e, n.id, ng));
  }
}

// presumed members of the VRRP/HSRP/GLBP group behind a virtual gateway address (inference.py)
const grpOf = (n) => (n.gw_group && n.gw_group.members) || [];

// ---- device kind: shape (router = capsule, firewall = brick edges, L3 switch = double frame) + icon
const kindOf = (n) => ((S.data && S.data.analysis.kinds) || {})[n.id] || "other";
function kindShape(ng, K, common, f, s) {
  if (K === "router") return el("rect", { width: W, height: H, rx: H / 2, ...common }, ng);
  if (K === "fw") {
    el("rect", { width: W, height: H, rx: 1, ...common }, ng);
    for (const x0 of [0, W - 11]) {
      const b = el("g", { stroke: s, "stroke-width": 0.9, fill: "none", opacity: 0.85 }, ng);
      el("rect", { x: x0, y: 0, width: 11, height: H, fill: s, "fill-opacity": 0.2, stroke: "none" }, b);
      el("path", { d: `M${x0 === 0 ? 11 : x0},0v${H}` }, b);
      let d = "";
      for (let y = 8, i = 0; y < H; y += 8, i++) d += `M${x0},${y}h11`;
      for (let y = 0, i = 0; y < H; y += 8, i++) d += `M${x0 + (i % 2 ? 4 : 7.5)},${y}v8`;
      el("path", { d }, b);
    }
    return;
  }
  el("rect", { width: W, height: H, rx: 6, ...common }, ng);
  if (K === "l3") el("rect", { x: 3.5, y: 3.5, width: W - 7, height: H - 7, rx: 4, fill: "none", stroke: s, "stroke-width": 1,
    "stroke-dasharray": common["stroke-dasharray"] || null }, ng);
}
function kindGlyph(p, K, x, y, size, col) {
  const g = el("g", { transform: `translate(${x},${y}) scale(${size / 24})`, fill: "none", stroke: col || "#3d3d3a",
    "stroke-width": 1.9, "stroke-linecap": "round", "stroke-linejoin": "round", class: "kind-ic" }, p);
  g.innerHTML = KIND_G[K] || "";
  el("title", {}, g).textContent = KIND_NAME[K] || "";
  return g;
}
function renderKindLegend() {
  const box = $("kind-legend");
  if (!box || !S.data) return;
  const have = new Set(visNodes().map(kindOf));
  const order = ["sw", "l3", "router", "fw", "wlc", "ap", "phone", "unm", "hub"].filter((k) => have.has(k));
  const SHORT = { fw: "Firewall/GW", unm: "Unmanaged", wlc: "WLC" };
  box.innerHTML = order.map((k) => `<span title="${KIND_NAME[k]}"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#3d3d3a" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">${KIND_G[k]}</svg>${SHORT[k] || KIND_NAME[k]}</span>`).join("");
}

// ---- STP view: root bridge and backup root glow and carry a label; VTP view: the same for VTP servers
const ROOT_GLOW = { root: "#1D9E75", backup: "#7F56D9", vtp: "#1D9E75" };
const ROOT_TXT = { root: "Root bridge", backup: "Backup root", vtp: "VTP server" };
const ROOT_TIP = { root: "Root bridge of this VLAN group", backup: "Backup root (second-lowest bridge priority)",
  vtp: "VTP server – VLAN changes are made here" };
const PRIMARY_COL = "#D97706";
function vtpOf(id) { return ((S.data.analysis.vtp || {}).nodes || {})[id]; }
// ---- NTP-Sync view: device colour and status icon from the prefix of 'show clock' (none / '.' / '*')
const NTP = { ok: { color: "green", col: "#1D9E75", ic: "✓", txt: "Synced" },
  lost: { color: "orange", col: "#EF9F27", ic: "!", txt: "Sync lost" },
  never: { color: "red", col: "#E24B4A", ic: "✕", txt: "Never synced" },
  unknown: { color: "gray", col: "#888780", ic: "?", txt: "No data" } };
const NTP_PFX = { ok: "", lost: ".", never: "*", unknown: "" };
function ntpOf(id) { return ((S.data.analysis.ntp || {}).nodes || {})[id]; }
// ---------------------------------------------------------------- Hardware view (hardware.py)
const HW_LV = { ok: { color: "green", col: "#1D9E75", txt: "OK" }, warn: { color: "orange", col: "#EF9F27", txt: "Warning" },
  crit: { color: "red", col: "#E24B4A", txt: "Failed / critical" }, na: { color: "gray", col: "#9c9a92", txt: "Not reported" } };
const HW_PARTS = [["psu", "P", "Power supply"], ["fan", "F", "Fans"], ["temp", "T", "Temperature"], ["mem", "M", "Memory"]];
function hwOf(id) { return ((S.data.analysis.hardware || {}).nodes || {})[id]; }
function hwPartText(h, k) {
  if (k === "psu") { const p = h.psu; return !p ? "not reported" : p.fail.length ? `${p.fail.join(", ")} failed · ${p.ok} OK` : `${p.ok} OK${p.absent ? ` · ${p.absent} slot(s) empty` : ""}`; }
  if (k === "fan") { const f = h.fans; return !f ? "not reported" : f.fail.length ? `${f.fail.join(", ")} failed` : `${f.ok} of ${f.list.length} OK`; }
  if (k === "temp") { const t = h.temp; return !t ? "not reported" : `${t.value != null ? t.value + " °C" : HW_LV[h.status.temp].txt} at ${t.sensor}${t.warn != null ? ` (warning at ${t.warn} °C)` : ""}`; }
  if (k === "mem") { const m = h.mem; return !m ? "not reported" : `${m.pct} % used (${m.pool})`; }
  if (k === "crash") { const c = h.crash; return !c ? "not reported" : c.count ? `${c.count} file(s), latest ${c.last.name}${c.last.date ? " · " + c.last.date.slice(0, 10) : ""}` : "none"; }
  return "";
}
function hwSubs(h) {
  const bad = [];
  if (h.psu && h.psu.fail.length) bad.push(`${h.psu.fail.join(", ")} failed`);
  if (h.fans && h.fans.fail.length) bad.push(`fan ${h.fans.fail.length > 1 ? h.fans.fail.length + "×" : h.fans.fail[0]} failed`);
  if (h.status.temp === "warn" || h.status.temp === "crit") bad.push(`${h.temp.value != null ? h.temp.value + " °C" : "too warm"}`);
  if (h.status.mem !== "ok" && h.status.mem !== "na") bad.push(`memory ${Math.round(h.mem.pct)} %`);
  if (h.status.crash === "warn") bad.push("crash file");
  const facts = [h.temp && h.temp.value != null ? `${h.temp.value} °C` : null, h.mem ? `memory ${Math.round(h.mem.pct)} %` : null].filter(Boolean);
  if (h.level === "na") return ["not reported", facts.join(" · ")];
  if (!bad.length) return ["hardware OK", facts.join(" · ")];
  return [bad[0], bad.slice(1).join(" · ")];      // two short lines: the worst first
}
function hwSide() {
  const A = S.data.analysis.hardware || { nodes: {}, warnings: [], counts: {} }, c = A.counts || {};
  const tile = (k, n, txt) => `<div class="ntp-t ${k}"><b>${n || 0}</b>${txt}</div>`;
  let h = `<div class="ntp-tiles hw-tiles">${tile(c.psu_fail ? "never" : "ok", c.psu_fail, "power supply")}${tile(c.fan_fail ? "never" : "ok", c.fan_fail, "fans")}${tile(c.temp_warn ? "lost" : "ok", c.temp_warn, "too warm")}${tile(c.mem_high ? "lost" : "ok", c.mem_high, "memory")}</div>`;
  const nodes = A.nodes || {};
  if (!Object.keys(nodes).length) h += `<p class="muted">No hardware data in this scan – scan again with this version.</p>`;
  else if (c.no_data) h += `<p class="muted" style="margin:-4px 0 8px">${c.no_data} device(s) report no sensors or memory (gray).</p>`;
  const ws = (A.warnings || []).filter((w) => !S.sel || w.node === S.sel);
  h += ws.map((w) => `<div class="warn${w.level === "crit" ? " crit" : w.level === "info" ? " hw-note" : ""}">${w.level === "crit" ? "✕" : w.level === "info" ? "ℹ" : "⚠"} ${esc(w.text)}</div>`).join("");
  if (!(A.warnings || []).filter((w) => w.level !== "info").length && c.ok) h += `<div class="card"><span class="ok">✓ No hardware problem reported.</span></div>`;
  const x = S.sel && nodes[S.sel];
  if (x) {
    const row = (k, v, st) => `<tr><td>${esc(k)}</td><td><span class="hw-d" style="background:${HW_LV[st || "na"].col}"></span>${esc(v)}</td></tr>`;
    const lst = (arr, f) => (arr || []).map(f).join("");
    h += `<div class="card"><h4>${esc(label(byId(S.sel)))}</h4><table class="t hw-t">
      ${lst((x.psu || {}).list, (p) => row(p.id, p.status, p.state === "fail" ? "crit" : p.state === "absent" ? "na" : p.state === "warn" ? "warn" : "ok"))}
      ${lst((x.fans || {}).list, (f) => row(f.id, f.status, f.state === "fail" ? "crit" : f.state === "warn" ? "warn" : f.state === "absent" ? "na" : "ok"))}
      ${lst((x.temp || {}).list, (t) => row(t.id, (t.value != null ? t.value + " °C" : { ok: "OK", warn: "warning", fail: "critical" }[t.state] || "") + (t.warn != null || t.crit != null ? ` (${[t.warn, t.crit].filter((v) => v != null).join(" / ")} °C)` : ""),
        t.state === "fail" || (t.crit != null && t.value >= t.crit) ? "crit" : t.state === "warn" || (t.warn != null && t.value >= t.warn) ? "warn" : "ok"))}
      ${row("Memory", hwPartText(x, "mem"), x.status.mem)}
      ${row("Crash files", hwPartText(x, "crash"), x.status.crash === "warn" ? "warn" : x.crash ? "ok" : "na")}
      </table></div>`;
  }
  h += `<div class="card"><h4>Legend</h4><div class="legend">${HW_PARTS.map(([, l, nm]) => `<span><b>${l}</b> ${nm}</span>`).join("")}</div>
    <div class="legend" style="margin-top:6px">${sw("green", "OK")}${sw("orange", "Warning")}${sw("red", "Failed / critical")}${sw("gray", "Not reported")}</div>
    <p class="muted" style="margin:6px 0 0">From show environment all, show processes memory and dir crashinfo: (NX-OS: show environment, show system resources, show cores). Memory: warning from 85 %, critical from 95 %.</p></div>`;
  return h;
}
function ntpClock(t) {     // clock as the switch reported it, with its prefix: "*01:12:44 · 01.03.1993"
  if (!t || !t.clock) return "";
  const [d, tm] = t.clock.split("T"), [y, m, dd] = d.split("-");
  return `${NTP_PFX[t.status] || ""}${tm.slice(0, 8)} · ${dd}.${m}.${y}`;
}
function rootKind(id) {
  if (S.view === "vtp") {
    const v = vtpOf(id);
    return v && (v.mode === "server" || v.mode === "primary server") ? "vtp" : null;
  }
  if (S.view !== "stp") return null;
  const g = grp();
  if (!g) return null;
  if (id === g.root) return "root";
  if (id === g.backup && g.backup_configured) return "backup";
  return null;
}
function rootGlow(ng, sz, kind) {
  const c = ROOT_GLOW[kind];
  el("rect", { x: -14, y: -14, width: sz.w + 28, height: sz.h + 28, rx: 16, fill: c, "fill-opacity": 0.12 }, ng);
  el("rect", { x: -7, y: -7, width: sz.w + 14, height: sz.h + 14, rx: 11, fill: c, "fill-opacity": 0.2, stroke: c,
    "stroke-width": 1.5 }, ng);
}
function pill(ng, x, txt, col) {
  const lw = txt.length * 6.6 + 14;
  el("rect", { x, y: -10, width: lw, height: 17, rx: 8.5, fill: col, stroke: "#fff", "stroke-width": 1.5 }, ng);
  const t = el("text", { x: x + lw / 2, y: 2.5, "text-anchor": "middle", "font-size": 10.5, "font-weight": "bold", fill: "#fff" }, ng);
  t.textContent = txt;
  return lw;
}
function rootLabel(ng, sz, kind, id) {
  // top left on the box edge: in the STP view the badges sit top right (stack, vPC) and at the bottom (LOOP …)
  const lw = pill(ng, -6, ROOT_TXT[kind], ROOT_GLOW[kind]);
  let tip = ROOT_TIP[kind];
  if (kind === "vtp" && (vtpOf(id) || {}).primary) {   // VTPv3 primary server: second pill
    pill(ng, -6 + lw + 3, "★ Primary", PRIMARY_COL);
    tip = "VTPv3 primary server – the only switch that can change VLANs in this domain";
  }
  el("title", {}, ng).textContent = tip;
}

// ---- C9800 HA SSO pair: round symbol at the top right – green: standby hot, amber/red: no switchover possible
function haMark(ng, stk) {
  const ha = stk.ha || {}, col = ha.ok ? "#1D9E75" : stk.status === "crit" ? "#E24B4A" : "#EF9F27";
  const g = el("g", { class: "ha-mark", transform: `translate(${W - 2},2)` }, ng);
  el("circle", { r: 9, fill: col, stroke: "#fff", "stroke-width": 1.5 }, g);
  const t = el("text", { y: 4, "text-anchor": "middle", "font-size": 11, "font-weight": "bold", fill: "#fff" }, g);
  t.textContent = ha.ok ? "⇄" : "!";
  el("title", {}, g).textContent = `HA SSO pair · ${ha.mode ? ha.mode.toUpperCase() : "mode ?"} · peer ${ha.peer_state || "?"}` +
    (ha.ok ? " – switchover ready" : " – no stateful switchover possible right now");
}

// ---- stacks / StackWise Virtual: sizes and anchor points
const SVL_PAD = 18, SVL_GAP = 34, SVL_TOP = 26;
const stackOf = (id) => ((S.data && S.data.analysis.stacks) || {})[id];
const STK_NAME = { stack: "Stack", svl: "StackWise Virtual", ha: "HA SSO" };
const isSVL = (id) => (stackOf(id) || {}).type === "svl";
function memberOf(ifn) { const m = /(\d+)\/\d+\/\d+$/.exec(ifn || ""); return m ? +m[1] : null; }
function sizeOf(id) { return isSVL(id) ? { w: 2 * W + SVL_GAP + 2 * SVL_PAD, h: H + SVL_TOP + 12 } : { w: W, h: H }; }
function memberBox(id, num) {
  const p = S.pos[id] || { x: 0, y: 0 };
  return { x: p.x + SVL_PAD + (num - 1) * (W + SVL_GAP), y: p.y + SVL_TOP, w: W, h: H };
}
function anchor(id, ifn) {
  if (isSVL(id)) {
    const m = memberOf(ifn);
    if (m === 1 || m === 2) { const b = memberBox(id, m); return { x: b.x + W / 2, y: b.y + H / 2, w: W, h: H }; }
  }
  const p = S.pos[id] || { x: 0, y: 0 }, s = sizeOf(id);
  return { x: p.x + s.w / 2, y: p.y + s.h / 2, w: s.w, h: s.h };
}
function nodeBadges(ng0, n, sz, newSet) {
  const W_ = sz.w, H_ = sz.h;
  const ng = el("g", { class: "bdg" }, ng0);   // all badges of the node: hidden when zoomed out (new look)
    if (n.access && !n.managed && ACCESS_BADGE[n.access.status]) {
      const [txt, col] = ACCESS_BADGE[n.access.status];
      const bw = txt.length * 6 + 10;
      el("rect", { x: -6, y: -9, width: bw, height: 16, rx: 3, fill: col, class: "bd-acc" }, ng);
      const tb = el("text", { x: -6 + bw / 2, y: 3, "text-anchor": "middle", "font-size": 10, fill: "#fff", "font-weight": "bold" }, ng);
      tb.textContent = txt;
      el("title", {}, ng).textContent = `${n.access.text}: ${n.access.hint}`;
    }
    let ln = S.view === "topo" || S.view === "stp" ? loopsOf().nodes[n.id] : null;
    if (ln && !loopLevelOn(ln.level)) ln = null;
    if (ln) {
      const txt = LOOP_TXT[ln.level], bw = txt.length * 6.4 + 10;
      el("rect", { x: W_ - bw + 6, y: H_ - 8, width: bw, height: 16, rx: 3, fill: LOOP_COL[ln.level] }, ng);
      const tl = el("text", { x: W_ - bw / 2 + 6, y: H_ + 4, "text-anchor": "middle", "font-size": 10, fill: "#fff", "font-weight": "bold" }, ng);
      tl.textContent = txt;
      el("title", {}, ng).textContent = (ln.reasons || []).join("\n");
    }
    const rc = (S.view === "topo" || S.view === "stp") && !ln ? (loopsOf().recent || {})[n.id] : null;
    if (rc && loopLevelOn(rc.level)) {   // recently triggered: pale, dashed badge with age
      const txt = `⏱ ${rc.age_text}`, bw = txt.length * 6 + 12;
      el("rect", { x: -6, y: H_ - 8, width: bw, height: 16, rx: 3, fill: "#fff", stroke: "#EF9F27", "stroke-width": 1.2, "stroke-dasharray": "3 2" }, ng);
      const tr = el("text", { x: -6 + bw / 2, y: H_ + 4, "text-anchor": "middle", "font-size": 10, fill: "#b54708", "font-weight": "bold" }, ng);
      tr.textContent = txt;
      el("title", {}, ng).textContent = `${rc.title} – ${rc.age_text}, no longer active`;
    }
    const fn = S.view === "topo" && S.fhrp ? (fhrpOf().nodes || {})[n.id] : null;
    if (fn) {
      const txt = `${fn.protos.join("/")} A${fn.active}·S${fn.standby}${fn.level === "crit" || fn.level === "warn" ? " ⚠" : ""}`;
      const bw = txt.length * 5.9 + 10, bx = n.gateway_for ? 70 : -6;
      el("rect", { x: bx, y: -9, width: bw, height: 16, rx: 3, fill: FHRP_COL[fn.level] || FHRP_COL.ok,
        class: "bd-soft" + (fn.level === "crit" || fn.level === "warn" ? " lv-bad" : "") }, ng);
      const tf = el("text", { x: bx + bw / 2, y: 3, "text-anchor": "middle", "font-size": 10, fill: "#fff", "font-weight": "bold" }, ng);
      tf.textContent = txt;
      el("title", {}, ng).textContent = `First hop redundancy: Active in ${fn.active}, Standby in ${fn.standby} group(s)` +
        (fn.other ? `, ${fn.other} other (Init/Listen)` : "") + (fn.level && fn.level !== "info" ? " – see notes in the sidebar" : "");
    }
    if (!fn && n.gw_group && S.view === "topo" && S.fhrp) {
      const gg = n.gw_group, k = gg.members.length, txt = `${gg.proto} ${gg.group}${k ? ` · ${k}×` : ""}`, bw = txt.length * 5.9 + 10;
      const bx = n.gateway_for ? 70 : -6;
      el("rect", { x: bx, y: -9, width: bw, height: 16, rx: 3, fill: FHRP_COL.ok, class: "bd-soft" }, ng);
      const tf = el("text", { x: bx + bw / 2, y: 3, "text-anchor": "middle", "font-size": 10, fill: "#fff", "font-weight": "bold" }, ng);
      tf.textContent = txt;
      el("title", {}, ng).textContent = `Virtual gateway address, ${gg.proto} group ${gg.group}` +
        (k ? ` – presumed members: ${gg.members.map((m) => m.ip).join(", ")}` : " – members unknown");
    }
    if (n.gateway_for && S.view === "topo") {
      el("rect", { x: -6, y: -9, width: 72, height: 16, rx: 3, fill: "#475467", class: "bd-soft" }, ng);
      const tg = el("text", { x: 30, y: 3, "text-anchor": "middle", "font-size": 10, fill: "#fff", "font-weight": "bold" }, ng);
      tg.textContent = "Default-GW";
      el("title", {}, ng).textContent = `Default gateway for ${n.gateway_for.join(", ")} (${(n.gateway_ips || []).join(", ")})`;
    }
    if (newSet.has(n.id)) {
      el("rect", { x: W_ - 34, y: -9, width: 34, height: 16, rx: 3, fill: "#d79b00" }, ng);
      const tn = el("text", { x: W_ - 17, y: 3, "text-anchor": "middle", "font-size": 10, fill: "#fff", "font-weight": "bold" }, ng);
      tn.textContent = "NEW";
    }
  const nt = S.view === "ntp" && n.managed ? (ntpOf(n.id) || { status: "unknown" }) : null;
  if (nt) {   // NTP-Sync view: round status icon on the top right corner (replaces the vPC / stack badges there)
    const st = NTP[nt.status];
    el("circle", { cx: W_ - 2, cy: 0, r: 10, fill: st.col, stroke: "#fff", "stroke-width": 1.5 }, ng);
    const t = el("text", { x: W_ - 2, y: 4, "text-anchor": "middle", "font-size": 11, fill: "#fff", "font-weight": "bold" }, ng);
    t.textContent = st.ic;
    el("title", {}, ng).textContent = `NTP: ${st.txt}` + (nt.source ? ` · time source ${nt.source}` : "") +
      (nt.sync_peer ? ` · synced to ${nt.sync_peer}` : "");
    return;
  }
  const hw = S.view === "hardware" && n.managed ? hwOf(n.id) : null;
  if (hw) {   // Hardware view: four status squares on the top edge – power supply, fans, temperature, memory
    HW_PARTS.forEach(([k, l, name], i) => {
      const st = hw.status[k] || "na", x = W_ - 76 + i * 19;
      const r = el("rect", { x, y: -8, width: 17, height: 15, rx: 3, fill: HW_LV[st].col, stroke: "#fff", "stroke-width": 1 }, ng);
      const t = el("text", { x: x + 8.5, y: 3, "text-anchor": "middle", "font-size": 10, fill: "#fff", "font-weight": "bold" }, ng);
      t.textContent = l;
      el("title", {}, r).textContent = `${name}: ${hwPartText(hw, k)}`;
    });
    return;
  }
  const vpn = ((S.data.analysis.vpc || {}).nodes || {})[n.id];
  if (vpn && S.view !== "poe") {
    const txt = `vPC ${vpn.domain} · ${(vpn.role || "?")[0].toUpperCase()}${vpn.status !== "ok" ? " ⚠" : ""}`, bw = txt.length * 6.2 + 10;
    const col = vpn.status === "crit" ? "#E24B4A" : vpn.status === "warn" ? "#EF9F27" : VPC_COL;
    el("rect", { x: W_ - bw + 10, y: -9, width: bw, height: 16, rx: 3, fill: col, class: "bd-soft" + (vpn.status !== "ok" ? " lv-bad" : "") }, ng);
    const t = el("text", { x: W_ - bw / 2 + 10, y: 3, "text-anchor": "middle", "font-size": 10, fill: "#fff", "font-weight": "bold" }, ng);
    t.textContent = txt;
    const dm = ((S.data.analysis.vpc || {}).domains || []).find((d) => d.domain === vpn.domain) || { warnings: [] };
    el("title", {}, ng).textContent = `vPC domain ${vpn.domain} · role ${vpn.role || "?"} · peer ${vpn.peer || "not polled"}` +
      (dm.warnings.length ? "\n⚠ " + dm.warnings.map((w) => w.text).join("\n⚠ ") : "");
  }
  const stk = stackOf(n.id);
  if (stk && stk.type === "stack") {
    const txt = `Stack ${stk.members.length}${stk.status !== "ok" ? " ⚠" : ""}`, bw = txt.length * 6.2 + 10;
    const col = stk.status === "crit" ? "#E24B4A" : stk.status === "warn" ? "#EF9F27" : "#378ADD";
    el("rect", { x: W_ - bw + 10, y: -9, width: bw, height: 16, rx: 3, fill: col, class: "bd-soft" + (stk.status !== "ok" ? " lv-bad" : "") }, ng);
    const t = el("text", { x: W_ - bw / 2 + 10, y: 3, "text-anchor": "middle", "font-size": 10, fill: "#fff", "font-weight": "bold" }, ng);
    t.textContent = txt;
    el("title", {}, ng).textContent = stk.members.map((m) => `${m.num} · ${m.role} · ${m.model || ""} · ${m.state}`).join("\n") +
      (stk.warnings.length ? "\n⚠ " + stk.warnings.map((w) => w.text).join("\n⚠ ") : "");
  }
  const ev = S.view === "errors" ? ((S.data.analysis.errors || {}).nodes || {})[n.id] : null;
  if (ev) {
    const txt = `${ev.count} ⚠`, bw = txt.length * 6.4 + 10;
    el("rect", { x: W_ - bw + 6, y: H_ - 8, width: bw, height: 16, rx: 3, fill: ERR_COL[ev.level] }, ng);
    const t = el("text", { x: W_ - bw / 2 + 6, y: H_ + 4, "text-anchor": "middle", "font-size": 10, fill: "#fff", "font-weight": "bold" }, ng);
    t.textContent = txt;
  }
}

function drawSVL(ng, n, stk, L, f, s) {
  const sz = sizeOf(n.id), sel = S.sel === n.id;
  el("rect", { width: sz.w, height: sz.h, rx: 10, fill: "#fbfdff", stroke: sel ? "#000" : s, "stroke-width": sel ? 2 : 1.2,
    "stroke-dasharray": "6 3" }, ng);
  const K = kindOf(n);
  if (K !== "other") kindGlyph(ng, K, 10, 4.5, 16);
  const t = el("text", { x: K !== "other" ? 31 : 12, y: 17, "font-size": 12, "font-weight": "bold", fill: "#000", class: "nm" }, ng);
  const extra = [n.ip, (L.subs || [])[0]].filter(Boolean).join(" · ");
  t.textContent = `${label(n)}  `;
  const t2 = el("tspan", { "font-weight": "normal", fill: "#555", "font-size": 11 }, t);
  t2.textContent = `${extra} · StackWise Virtual${stk.domain ? " " + stk.domain : ""}`;
  const pos = S.pos[n.id];
  const ROLE_FILL = { Active: FILL.green, Standby: FILL.purple };
  for (const m of stk.members.slice(0, 2)) {
    const b = memberBox(n.id, m.num), x = b.x - pos.x, y = b.y - pos.y;
    const [mf, ms] = S.view === "topo" ? (ROLE_FILL[m.role] || [f, s]) : [f, s];
    el("rect", { x, y, width: W, height: H, rx: 6, fill: mf, stroke: m.state !== "Ready" ? "#E24B4A" : ms }, ng);
    const a = el("text", { x: x + W / 2, y: y + 17, "text-anchor": "middle", "font-size": 11, "font-weight": "bold", fill: "#000" }, ng);
    a.textContent = `Member ${m.num} · ${m.role}`;
    const b2 = el("text", { x: x + W / 2, y: y + 34, "text-anchor": "middle", "font-size": 11, fill: "#333", class: "sub" }, ng);
    b2.textContent = m.model || "";
    const c = el("text", { x: x + W / 2, y: y + 50, "text-anchor": "middle", "font-size": 11, fill: "#555", class: "sub" }, ng);
    c.textContent = m.state !== "Ready" ? `⚠ ${m.state}` : (m.serial || "");
  }
  // SVL and DAD link between the members
  const x1 = SVL_PAD + W, x2 = SVL_PAD + W + SVL_GAP, yc = SVL_TOP + H / 2;
  const nl = Math.max(...Object.values(stk.svl_links || {}).map((v) => v.length), 0);
  el("line", { x1, y1: yc - 8, x2, y2: yc - 8, stroke: "#378ADD", "stroke-width": 5 }, ng);
  const sl = el("text", { x: (x1 + x2) / 2, y: yc - 15, "text-anchor": "middle", "font-size": 9, fill: "#185FA5", "font-weight": "bold" }, ng);
  sl.textContent = `SVL${nl ? " " + nl + "×" : ""}`;
  if ((stk.dad || []).length) {
    el("line", { x1, y1: yc + 12, x2, y2: yc + 12, stroke: "#378ADD", "stroke-width": 1.5, "stroke-dasharray": "3 2" }, ng);
    const dl = el("text", { x: (x1 + x2) / 2, y: yc + 24, "text-anchor": "middle", "font-size": 9, fill: "#185FA5" }, ng);
    dl.textContent = "DAD";
  }
  el("title", {}, ng).textContent = [`StackWise Virtual${stk.domain ? " Domain " + stk.domain : ""}`,
    ...Object.entries(stk.svl_links || {}).map(([k, v]) => `SVL Member ${k}: ${v.map(short).join(", ")}`),
    ...(stk.dad || []).map((d) => `DAD Member ${d.member}: ${short(d.port)} ${d.status}`),
    ...stk.warnings.map((w) => "⚠ " + w.text)].join("\n");
}

function center(id) { const p = S.pos[id] || { x: 0, y: 0 }, s = sizeOf(id); return { x: p.x + s.w / 2, y: p.y + s.h / 2 }; }
function borderPt(c, dx, dy, w = W, h = H) {
  const ax = Math.abs(dx) || 1e-9, ay = Math.abs(dy) || 1e-9;
  const t = Math.min((w / 2) / ax, (h / 2) / ay);
  return { x: c.x + dx * t, y: c.y + dy * t };
}

function renderAreas() {
  const ga = $("areas"), gt = $("areatitles"); ga.innerHTML = ""; gt.innerHTML = "";
  if (S.view === "vlans" || S.view === "uplinks" || S.view === "redundancy") return;      // these views colour the links themselves
  const vis = new Set(visNodes().map((n) => n.id));
  drawVpcStpFrames(ga, gt, vis);
  for (const a of loopAreasVisible()) {
    const ids = a.nodes.filter((id) => vis.has(id) && S.pos[id]);
    if (!ids.length) continue;
    const col = LOOP_COL[a.level], sel = S.loopSel === a.id;
    const g = el("g", { class: "loop-area", "data-area": a.id }, ga);
    for (const id of ids) {   // halo around every affected device
      const p = S.pos[id];
      const sz = sizeOf(id);
      el("rect", { "data-n": id, x: p.x - 12, y: p.y - 12, width: sz.w + 24, height: sz.h + 24, rx: 16, fill: col,
        "fill-opacity": sel ? 0.18 : 0.1, stroke: col, "stroke-width": sel ? 2.5 : 1.5, "stroke-dasharray": "6 4" }, g);
    }
    // title above the topmost device of the area
    const top = ids.slice().sort((x, y) => S.pos[x].y - S.pos[y].y || S.pos[x].x - S.pos[y].x)[0];
    const tp = S.pos[top];
    const title = `${LOOP_TXT[a.level]}: ${a.title}`;
    const tw = title.length * 6.4 + 14;
    const tg = el("g", { class: "loop-area", "data-area": a.id, "data-n": top }, gt);
    const tsz = sizeOf(top);
    el("rect", { x: tp.x + tsz.w / 2 - tw / 2, y: tp.y - 34, width: tw, height: 20, rx: 10, fill: col }, tg);
    const t = el("text", { x: tp.x + tsz.w / 2, y: tp.y - 20, "text-anchor": "middle", "font-size": 11, "font-weight": "bold", fill: "#fff" }, tg);
    t.textContent = title;
    for (const gg of [g, tg]) {
      el("title", {}, gg).textContent = a.evidence.join("\n");
      gg.addEventListener("pointerdown", (e) => e.stopPropagation());
      gg.addEventListener("click", () => { S.sel = null; S.loopSel = S.loopSel === a.id ? null : a.id; render(); });
    }
  }
}

// vPC peer-switch check: frame around the vPC pair with "vPC-Error" / "vPC-Warning" on the top right edge
function drawVpcStpFrames(ga, gt, vis) {
  if (!(S.view === "topo" || S.view === "stp") || (typeof altName === "function" && altName() !== "plan")) return;
  for (const d of (S.data.analysis.vpc || {}).domains || []) {
    const c = d.stp_check;
    if (!c || c.level === "ok") continue;
    const ids = d.peers.filter((id) => vis.has(id) && S.pos[id]);
    if (!ids.length) continue;
    const col = c.level === "crit" ? "#E24B4A" : "#EF9F27";
    const x0 = Math.min(...ids.map((i) => S.pos[i].x)) - 24, y0 = Math.min(...ids.map((i) => S.pos[i].y)) - 24;
    const x1 = Math.max(...ids.map((i) => S.pos[i].x + sizeOf(i).w)) + 24, y1 = Math.max(...ids.map((i) => S.pos[i].y + sizeOf(i).h)) + 24;
    const tip = [`${c.level === "crit" ? "Critical" : "Warning"} – vPC domain ${d.domain}`, c.detail.facts, c.detail.why].join("\n");
    const g = el("g", { class: "vpc-stp-frame" }, ga);
    el("rect", { x: x0, y: y0, width: x1 - x0, height: y1 - y0, rx: 10, fill: "none", stroke: col, "stroke-width": 2.5, "stroke-dasharray": "8 4" }, g);
    el("title", {}, g).textContent = tip;
    const bw = c.label.length * 6.6 + 16, tg = el("g", { class: "vpc-stp-frame" }, gt);
    el("rect", { x: x1 - bw - 12, y: y0 - 10, width: bw, height: 20, rx: 10, fill: col }, tg);
    const t = el("text", { x: x1 - 12 - bw / 2, y: y0 + 4, "text-anchor": "middle", "font-size": 11, "font-weight": "bold", fill: "#fff" }, tg);
    t.textContent = c.label;
    el("title", {}, tg).textContent = tip;
    tg.addEventListener("pointerdown", (e) => e.stopPropagation());
  }
}

function renderLinks() {
  renderAreas();
  const gl = $("links"), gb = $("badges"); gl.innerHTML = ""; gb.innerHTML = "";
  const links = visLinks().filter((l) => l.a !== l.b && !(typeof altHides === "function" && altHides(l)));   // self-loops: arc, see drawSelfLoops
  const pairCount = {}, pairIdx = {};
  for (const l of links) { const k = [l.a, l.b].sort().join("|"); pairCount[k] = (pairCount[k] || 0) + 1; }
  const g = S.view === "stp" ? grp() : null;
  // loop animation: all lines of an area run clockwise around its center
  const loopCenter = {};
  for (const a of loopsOf().areas || []) {
    const pts = a.nodes.filter((id) => S.pos[id]).map((id) => { const p = S.pos[id], z = sizeOf(id); return [p.x + z.w / 2, p.y + z.h / 2]; });
    if (!pts.length) continue;
    const c = { x: pts.reduce((s, q) => s + q[0], 0) / pts.length, y: pts.reduce((s, q) => s + q[1], 0) / pts.length };
    for (const lid of a.links) if (!loopCenter[lid]) loopCenter[lid] = c;
  }
  for (const l of typeof altOrder === "function" ? altOrder(links) : links) {
    if (l.cover) { altCover(gl); continue; }     // Blocks: see altmap.js
    S._lk = l;
    const k = [l.a, l.b].sort().join("|");
    const i = (pairIdx[k] = (pairIdx[k] || 0) + 1) - 1;
    const off = (i - (pairCount[k] - 1) / 2) * (pairCount[k] > 1 ? 32 : 0);
    let a = anchor(l.a, l.a_if), b = anchor(l.b, l.b_if);
    const aw = a.w, ah = a.h, bw = b.w, bh = b.h;
    const dx = b.x - a.x, dy = b.y - a.y, len = Math.hypot(dx, dy) || 1;
    const nx = -dy / len * off, ny = dx / len * off;
    a = { x: a.x + nx, y: a.y + ny }; b = { x: b.x + nx, y: b.y + ny };
    // Tree display (altmap.js): right-angled way instead of the straight line
    const way = typeof altWay === "function" ? altWay(l) : null;
    const pa = way ? way.pts[0] : borderPt(a, dx, dy, aw, ah), pb = way ? way.pts[way.pts.length - 1] : borderPt(b, -dx, -dy, bw, bh);
    const mid = way ? altMid(way.pts) : { x: (pa.x + pb.x) / 2, y: (pa.y + pb.y) / 2 };
    const ln = (o) => (way ? el("path", { d: altPath(way.pts), fill: "none", ...o }, gl) : el("line", { x1: pa.x, y1: pa.y, x2: pb.x, y2: pb.y, ...o }, gl));
    const ra = g && (g.roles[l.a] || {})[l.a_if], rb = g && (g.roles[l.b] || {})[l.b_if];
    const blocked = [ra, rb].some((r) => r && (r.state === "blocking" || r.state === "discarding"));
    const po = l.members.length > 1, warn = (l.warnings || []).length > 0;
    const l3 = l3Of(l);
    let stroke = S.view === "vtp" || S.view === "ntp" || S.view === "hardware" ? "#999" : "#000";
    let width = po ? 3 : 1.3;
    if (blocked) stroke = "#E24B4A";
    if (warn && S.view === "topo") stroke = "#E24B4A";
    if (l3 && S.view === "topo" && S.l3) { stroke = L3_COL; width = po ? 3.5 : 2.6; }
    if (l3 && S.view === "stp") stroke = "#c8c8c8";   // routed: no spanning tree
    const inferredLink = l.inferred;
    if (inferredLink) { stroke = l.protocols && l.protocols.includes("stp") ? "#378ADD" : "#666"; width = 1.3; }
    const line = ln({ stroke, "stroke-width": width, class: "link", "data-lid": l.id });
    if (typeof altCross === "function" && altCross(l)) line.setAttribute("stroke-dasharray", "7 4");
    if (blocked) line.setAttribute("stroke-dasharray", "6 4");
    if (inferredLink) line.setAttribute("stroke-dasharray", "5 3");
    let lp = S.view === "topo" || S.view === "stp" ? loopsOf().links[l.id] : null;
    if (lp && !loopLevelOn(lp)) lp = null;
    const lpShow = lp && (S.view !== "stp" || loopAreasVisible().some((a) => a.links.includes(l.id)));
    if (lpShow) {
      line.setAttribute("stroke", LOOP_COL[lp]);
      line.setAttribute("stroke-width", lp === "loop" ? 3.2 : 2.2);
      if (lp === "loop") {
        line.removeAttribute("stroke-dasharray"); line.setAttribute("class", "link loopflow");
        const c = loopCenter[l.id];
        // cross product < 0: line runs counter-clockwise -> swap end points
        if (c && (pa.x - c.x) * (pb.y - c.y) - (pa.y - c.y) * (pb.x - c.x) < 0) {
          if (way) line.setAttribute("d", altPath(way.pts.slice().reverse()));
          else { line.setAttribute("x1", pb.x); line.setAttribute("y1", pb.y); line.setAttribute("x2", pa.x); line.setAttribute("y2", pa.y); }
        }
      }
    }
    if (S.view === "errors") {
      const e = ((S.data.analysis.errors || {}).links || {})[l.id];
      line.setAttribute("stroke", e ? ERR_COL[e.level] : "#b8b8b8");
      line.setAttribute("stroke-width", e ? (po ? 4 : 3) : (po ? 3 : 1.3));
      line.removeAttribute("stroke-dasharray");
    }
    if (S.selLink === l.id) { line.setAttribute("stroke-width", +line.getAttribute("stroke-width") + 2.5); }
    viewLinkStyle(l, line, pa, pb, po);
    const hit = ln({ stroke: "transparent", "stroke-width": way ? 9 : 14, class: "hit" });
    hit.addEventListener("pointerenter", (e) => showTip(e, l));
    hit.addEventListener("pointermove", moveTip);
    hit.addEventListener("pointerleave", hideTip);
    hit.addEventListener("click", () => { S.selLink = S.selLink === l.id ? null : l.id; S.sel = null; hideTip(); render(); });
    const tip = el("title", {}, line);
    tip.textContent = `${label(byId(l.a))} ${short(l.a_if)} ↔ ${label(byId(l.b))} ${short(l.b_if)}` +
      (po ? `\nMember: ${l.members.map((m) => short(m[0]) + "/" + short(m[1])).join(", ")}` : "") +
      (l3 ? `\nLayer 3: ${l3.label}\n` + l3.ends.map((e) => `${label(byId(e.node))} ${short(e.interface)}: ${e.ip || "?"}${e.prefix != null ? "/" + e.prefix : ""}`).join("\n") +
        (l3.warnings.length ? "\n⚠ " + l3.warnings.join("\n⚠ ") : "") : "") +
      (warn ? "\n⚠ " + l.warnings.join(", ") : "");
    const sv = !l3 && sviOf(l);
    if (sv && S.view === "topo" && S.l3) {   // routing adjacency via SVI on this Layer 2 link
      ln({ stroke: sv.status === "warn" ? L3_WARN : L3_COL, "stroke-width": 2, "stroke-dasharray": "6 4", class: "link", "pointer-events": "none" });
      tip.textContent += `\nRouting via SVI: ${sv.label}\n` + sv.ends.map((e) => `${label(byId(e.node))} ${short(e.interface)}: ${e.ip || "?"}${e.prefix != null ? "/" + e.prefix : ""}`).join("\n") +
        (sv.warnings.length ? "\n⚠ " + sv.warnings.join("\n⚠ ") : "");
      const mx = mid.x, my = mid.y + (po ? 16 : 0);
      sv.tags.forEach((t, i) => l3Badge(gb, mx, my + (i - (sv.tags.length - 1) / 2) * 20,
        (t.warn ? "⚠ " : "") + t.text, t.warn ? L3_WARN : L3_COL, tip.textContent));
    }
    if (l3 && S.view === "topo" && S.l3) {
      let mx = mid.x, my = mid.y;
      const glen = Math.hypot(pb.x - pa.x, pb.y - pa.y);
      if (!way && off !== 0 && glen < 300) {   // short parallel links: label outside next to the line
        const sgn = Math.sign(off), nux = -dy / len, nuy = dx / len;
        const push = 20 + (l3.tags.length - 1) * 10;
        mx += nux * sgn * push; my += nuy * sgn * push;
      }
      l3.tags.forEach((t, i) => l3Badge(gb, mx, my + (i - (l3.tags.length - 1) / 2) * 20,
        (t.warn ? "⚠ " : "") + t.text, t.warn ? L3_WARN : L3_COL, tip.textContent));
    }
    const vpcA = S.data.analysis.vpc || {};
    if ((vpcA.peer_links || []).includes(l.id) && S.view === "topo" && !altPairLink(l)) {
      const dom = (vpcA.nodes || {})[l.a] || {};
      const col = dom.status === "crit" ? "#E24B4A" : dom.status === "warn" ? "#EF9F27" : VPC_COL;
      l3Badge(gb, mid.x, mid.y + 14, `vPC peer-link`, col, `vPC domain ${dom.domain || "?"} · peer-link ${short(l.a_if)}`);
    }
    if (l3 && S.view === "stp") continue;
    if (typeof altLabels === "function" && altLabels(l, way, gb, mid, po)) continue;      // labels of the Tree / Blocks display
    // labels at both ends; for short links offset above/below the line
    const gap = Math.hypot(pb.x - pa.x, pb.y - pa.y);
    const ux = (pb.x - pa.x) / (gap || 1), uy = (pb.y - pa.y) / (gap || 1);
    const short_ = gap < 130;
    const dist = short_ ? gap * 0.3 : Math.min(Math.max(26, gap * 0.22), 70);
    const ends = [[pa, ra, l.a_if, 1, -1], [pb, rb, l.b_if, -1, 1]];
    for (const [p, r, ifn, dir, side] of ends) {
      let q = { x: p.x + ux * dist * dir, y: p.y + uy * dist * dir };
      const qLine = q;   // on the line (the label of a short link is moved off the line)
      if (short_) q = { x: q.x - uy * 13 * side, y: q.y + ux * 13 * side };
      const txt = po ? `${short(ifn)} (${l.members.length}x)` : short(ifn);
      if (S.view === "errors") {
        const me = p === pa ? l.a : l.b, idx = p === pa ? 0 : 1;
        const rows = l.members.map((m) => errRow(me, m[idx])).filter((r) => r && r.level !== "ok");
        if (rows.length) {
          const r = rows.sort((x, y) => (y.level === "crit") - (x.level === "crit"))[0];
          badge(gb, q.x, q.y, `${po ? short(r.interface) + ": " : ""}${errShort(r)}${r.growing ? " ▲" : ""}`, ERR_COL[r.level], "#fff");
        } else if (S.ports && ifn && ifn !== "?") badge(gb, q.x, q.y, txt, "#fff", "#333", true);
        continue;
      }
      // Interface name always neutral; the STP role is a separate colored chip next to it
      const showName = S.ports && ifn && ifn !== "?";
      if (showName) badge(gb, q.x, q.y, txt, "#fff", "#333", true);
      if (S.view === "stp" && r) {
        // role letter on the line, next to the interface name on the side away from the switch
        if (!showName) { roleChip(gb, q.x, q.y, r.role); continue; }
        const w = txt.length * 6.2 + 8, ax = Math.abs(ux), ay = Math.abs(uy);
        const exit = (hw, hh) => Math.min(ax > 1e-6 ? hw / ax : Infinity, ay > 1e-6 ? hh / ay : Infinity);
        const base = short_ ? qLine : q;
        const d = (short_ ? 0 : exit(w / 2, 8)) + exit(8, 8) + 3;
        roleChip(gb, base.x + ux * d * dir, base.y + uy * d * dir, r.role);
      }
    }
  }
  S._lk = null;
  drawSelfLoops(gl, gb);
  drawVirtualL3(gl, gb);
}
// routing adjacency without a direct link (SVI behind other switches, tunnel): dashed purple arc
function drawVirtualL3(gl, gb) {
  if (S.view !== "topo" || !S.l3) return;
  const vis = new Set(visNodes().map((n) => n.id));
  for (const v of (S.data.analysis.l3 || {}).virtual || []) {
    if (!vis.has(v.a) || !vis.has(v.b) || !S.pos[v.a] || !S.pos[v.b]) continue;
    let a = anchor(v.a, ""), b = anchor(v.b, "");
    const dx = b.x - a.x, dy = b.y - a.y, len = Math.hypot(dx, dy) || 1;
    const pa = borderPt(a, dx, dy, a.w, a.h), pb = borderPt(b, -dx, -dy, b.w, b.h);
    const bend = Math.min(60, len * 0.18), nx = -dy / len * bend, ny = dx / len * bend;
    const cx = (pa.x + pb.x) / 2 + nx, cy = (pa.y + pb.y) / 2 + ny;
    const col = v.status === "warn" ? L3_WARN : L3_COL;
    const sel = S.selLink === v.id;
    const path = el("path", { d: `M${pa.x},${pa.y} Q${cx},${cy} ${pb.x},${pb.y}`, fill: "none", stroke: col,
      "stroke-width": sel ? 4 : 2, "stroke-dasharray": "7 5", class: "link" }, gl);
    const txt = `${label(byId(v.a))} ↔ ${label(byId(v.b))} (no direct link)\nRouting: ${v.label}\n` +
      v.ends.map((e) => `${label(byId(e.node))}${e.interface !== "?" ? " " + short(e.interface) : ""}: ${e.ip || "?"}${e.prefix != null ? "/" + e.prefix : ""}`).join("\n") +
      (v.warnings.length ? "\n⚠ " + v.warnings.join("\n⚠ ") : "");
    el("title", {}, path).textContent = txt;
    const hit = el("path", { d: path.getAttribute("d"), fill: "none", stroke: "transparent", "stroke-width": 14, class: "hit" }, gl);
    el("title", {}, hit).textContent = txt;
    hit.addEventListener("click", () => { S.selLink = S.selLink === v.id ? null : v.id; S.sel = null; render(); });
    // point on the curve at t = 0.5
    const mx = 0.25 * pa.x + 0.5 * cx + 0.25 * pb.x, my = 0.25 * pa.y + 0.5 * cy + 0.25 * pb.y;
    v.tags.forEach((t, i) => l3Badge(gb, mx, my + (i - (v.tags.length - 1) / 2) * 20,
      (t.warn ? "⚠ " : "") + t.text, t.warn ? L3_WARN : L3_COL, txt));
  }
}
// self-loop: arc at the switch from port to port (active red, recent orange dashed)
function drawSelfLoops(gl, gb) {
  if (S.view !== "topo" && S.view !== "stp") return;
  const vis = new Set(visNodes().map((n) => n.id));
  for (const sl of loopsOf().self_loops || []) {
    if (!vis.has(sl.node) || !S.pos[sl.node]) continue;
    const active = sl.state === "active";
    if (active ? !S.loops : !S.loopsPot) continue;
    const p = S.pos[sl.node], sz = sizeOf(sl.node);
    // arc on the right side of the switch (normal links run at top/bottom)
    const x = p.x + sz.w, y1 = p.y + sz.h * 0.28, y2 = p.y + sz.h * 0.78, bulge = 70;
    const col = active ? LOOP_COL.loop : LOOP_COL.suspect;
    const d = sl.ports.length > 1
      ? `M${x},${y1} C${x + bulge},${y1 - 22} ${x + bulge},${y2 + 22} ${x},${y2}`
      : `M${x},${y1} C${x + bulge},${y1 - 30} ${x + bulge},${y1 + 40} ${x},${y1 + 12}`;
    const path = el("path", { d, fill: "none", stroke: col, "stroke-width": active ? 3 : 2, "stroke-dasharray": active ? "7 4" : "4 4",
      opacity: active ? 1 : 0.75 }, gl);
    el("title", {}, path).textContent = `${sl.title}${sl.age_text ? " · " + sl.age_text : ""}`;
    if (S.ports) {
      badge(gb, x + 42, y1 - 14, short(sl.ports[0]), "#fff", "#333", true);
      if (sl.ports[1]) badge(gb, x + 42, y2 + 16, short(sl.ports[1]), "#fff", "#333", true);
    }
    const ax = x + bulge * 0.75 + 4, ay = sl.ports.length > 1 ? (y1 + y2) / 2 : y1 + 6;
    const lbl = active ? "Self-loop" : `Self-loop · ${sl.age_text}`;
    const bw = lbl.length * 6.2 + 8;
    badge(gb, ax + bw / 2 - 6, ay, lbl, active ? col : "#fff", active ? "#fff" : "#b54708", !active);
  }
}
const ROLE_TXT = { root: "Root port", designated: "Designated port", alternate: "Alternate port (blocking)",
  backup: "Backup port (blocking)", master: "Master port (MST region boundary)", disabled: "Disabled" };
function roleChip(g, x, y, role) {
  const [letter, col] = ROLE[role] || ["?", "#888780"];
  const c = el("g", {}, g);
  el("rect", { x: x - 8, y: y - 8, width: 16, height: 16, rx: 4, fill: col }, c);
  const t = el("text", { x, y: y + 4, "text-anchor": "middle", "font-size": 10.5, fill: "#fff", "font-weight": "bold" }, c);
  t.textContent = letter;
  el("title", {}, c).textContent = ROLE_TXT[role] || role;
}
function l3Badge(g, x, y, text, bg, title) {
  const w = text.length * 6.1 + 12, cls = "l3b" + (text.startsWith("⚠") ? " warn" : "");
  const r = el("rect", { x: x - w / 2, y: y - 9, width: w, height: 18, rx: 9, fill: bg, class: cls }, g);
  el("title", {}, r).textContent = title;
  const t = el("text", { x, y: y + 4, "text-anchor": "middle", "font-size": 10.5, fill: "#fff", "font-weight": "bold", class: cls }, g);
  t.textContent = text;
}
function byId(id) { return nodeIdx().map.get(id) || { id }; }
function badge(g, x, y, text, bg, fg, outline) {
  const w = text.length * 6.2 + 8, cls = outline ? "plbl" : "ebdg";   // plbl: interface name at the link end
  el("rect", { x: x - w / 2, y: y - 8, width: w, height: 16, rx: 3, fill: bg, stroke: outline ? "#ccc" : "none", class: cls }, g);
  const t = el("text", { x, y: y + 4, "text-anchor": "middle", "font-size": 10.5, fill: fg, "font-weight": outline ? "normal" : "bold", class: cls }, g);
  t.textContent = text;
}

// ------------------------------------------------------------------ group buttons (STP)
function renderGroupbar() {
  const gb = $("groupbar");
  if (S.view !== "stp") return;
  const st = S.data.analysis.stp;
  gb.innerHTML = `<span class="lbl">${st.mode && st.mode.includes("mst") ? "MST instances" : "VLANs"}</span>` +
    groups().map((g, i) => `<button data-g="${i}" class="${i === S.group ? "on" : ""}" title="${g.vlans.length} VLAN(s), Root ${esc(g.root || "external")}">${esc(g.label)}${loopsOf().areas.some((a) => a.level === "loop" && a.vlans.some((v) => g.vlans.includes(v))) ? '<span class="dot" style="color:#E24B4A" title="Loop">●</span>' : g.warnings.length ? '<span class="dot">●</span>' : ""}</button>`).join("") +
    `<span class="grow"></span><span class="lbl">Mode: ${esc(st.mode)}</span>`;
  gb.querySelectorAll("button").forEach((b) => (b.onclick = () => { S.group = +b.dataset.g; render(); }));
}


// ------------------------------------------------------------------ PoE dashboard
const POE_COL = { ok: "#639922", warn: "#EF9F27", crit: "#E24B4A" };
const W1 = (x) => (Math.round(x * 10) / 10).toLocaleString("en-US", { minimumFractionDigits: 1, maximumFractionDigits: 1 });
const W0 = (x) => Math.round(x).toLocaleString("en-US");
function poeBar(pct, status) {
  const th = S.data.analysis.poe.thresholds;
  return `<div class="bar"><i style="width:${Math.min(100, pct)}%;background:${POE_COL[status]}"></i>` +
    `<b style="left:${th.warn}%"></b><b style="left:${th.crit}%"></b></div>`;
}
function renderDash() {
  const P = S.data.analysis.poe, T = P.totals, d = $("dash");
  const stamp = S.data.poe_updated || S.data.generated;
  let h = `<div class="dash-head"><h2>PoE overview</h2><span class="muted">As of ${esc(stamp)}</span><span class="grow"></span>
    <label class="chk">Sort <select id="poe-sort"><option value="pct">by utilization</option><option value="used">by consumption</option><option value="name">by name</option></select></label>
    <button id="poe-refresh" class="primary">Refresh PoE</button></div>`;
  if (!P.switches.length) {
    d.innerHTML = h + `<div class="panel">No PoE-capable switches found.${P.no_poe.length ? " Without PoE: " + esc(P.no_poe.join(", ")) : ""}</div>`;
    bindDash(); return;
  }
  const tStatus = T.pct >= P.thresholds.crit ? "crit" : T.pct >= P.thresholds.warn ? "warn" : "";
  h += `<div class="kpis">
    <div class="kpi"><div class="l">Total PoE budget</div><div class="n">${W0(T.available)} W</div><div class="s">${T.switches} Switches</div></div>
    <div class="kpi ${tStatus}"><div class="l">Consumed</div><div class="n">${W0(T.used)} W</div><div class="s">${W1(T.pct)} % of budget</div></div>
    <div class="kpi"><div class="l">Remaining</div><div class="n">${W0(T.remaining)} W</div><div class="s">total, per switch see below</div></div>
    <div class="kpi"><div class="l">Active PoE ports</div><div class="n">${T.ports_on}</div><div class="s">delivering power</div></div>
    <div class="kpi ${T.problems ? "crit" : ""}"><div class="l">Problems</div><div class="n">${T.problems}</div><div class="s">faulty, power-deny, err-disable</div></div>
  </div>`;
  if (P.warnings.length) h += `<h3>Notes</h3>` + P.warnings.map((w) => `<div class="alert ${w.level}" data-node="${esc(w.node)}">${w.level === "crit" ? "✖" : "⚠"} ${esc(w.text)}</div>`).join("");
  const sws = [...P.switches].sort((a, b) => S.poeSort === "name" ? a.label.localeCompare(b.label) : S.poeSort === "used" ? b.used - a.used : b.worst_pct - a.worst_pct);
  h += `<h3>Utilization per switch <span class="muted" style="font-weight:normal">· marks at ${P.thresholds.warn} % and ${P.thresholds.crit} % · click a switch for the port list</span></h3><div class="swgrid">`;
  for (const w of sws) {
    const stack = w.modules.length > 1;
    h += `<div class="swcard ${S.sel === w.id ? "sel" : ""}" data-node="${esc(w.id)}">
      <div class="top"><span class="name">${esc(w.label)}</span><span class="pct-${w.status}"><b>${W1(w.pct)} %</b></span></div>
      <div class="muted" style="font-size:11px">${esc(w.ip || "")} · ${esc(w.platform || "")}${stack ? ` · Stack (${w.modules.length})` : ""}</div>
      ${stack ? w.modules.map((m) => `<div class="barrow" style="margin-top:6px"><span class="lbl">Member ${esc(m.module)}</span>${poeBar(m.pct, m.status)}<span class="val">${W0(m.used)} / ${W0(m.available)} W</span></div>`).join("")
        : `${poeBar(w.pct, w.status)}<div class="barrow" style="margin-top:4px"><span class="grow"></span><span class="val" style="width:auto">${W1(w.used)} / ${W0(w.available)} W</span></div>`}
      <div class="meta">${w.ports_on} ports active · remaining ${W0(w.remaining)} W (≈ ${w.free_class4} × Class 4)${w.problems ? ` · <span class="pct-crit">${w.problems} problem(s)</span>` : ""}${w.near_max ? ` · ${w.near_max} port(s) near maximum` : ""}</div>
    </div>`;
  }
  h += `</div>`;
  if (P.no_poe.length) h += `<p class="muted" style="margin:8px 0 0">Without PoE: ${esc(P.no_poe.map((id) => label(byId(id))).join(", "))}</p>`;
  const maxType = Math.max(...P.by_type.map((t) => t.watts), 1);
  h += `<div class="two" style="margin-top:14px">
    <div class="panel"><h3 style="margin-top:0">Top consumers</h3><table class="t"><tr><th>Switch</th><th>Port</th><th>Device</th><th style="text-align:right">Watts</th></tr>
      ${P.top.map((p) => `<tr><td>${esc(p.node_label)}</td><td>${esc(short(p.interface))}</td><td>${esc(p.neighbor ? label(byId(p.neighbor)) : p.device || p.type)}</td><td style="text-align:right">${W1(p.power)} <span class="muted">/ ${W0(p.max)}</span></td></tr>`).join("")}</table></div>
    <div class="panel"><h3 style="margin-top:0">Consumption by device type</h3>
      ${P.by_type.map((t) => `<div class="barrow" style="margin:7px 0"><span class="lbl" style="width:130px">${esc(t.type)}</span><div class="bar"><i style="width:${100 * t.watts / maxType}%;background:#378ADD"></i></div><span class="val">${W0(t.watts)} W · ${t.count}×</span></div>`).join("")}
      <p class="muted" style="margin:8px 0 0;font-size:11px">Type from the device field of show power inline or from the CDP/LLDP neighbor.</p></div>
  </div>`;
  h += `<div class="panel" style="margin-top:10px"><h3 style="margin-top:0">History</h3>${historyChart()}</div>`;
  d.innerHTML = h;
  bindDash();
}
function bindDash() {
  const d = $("dash");
  d.querySelectorAll("[data-node]").forEach((e) => (e.onclick = () => { S.sel = S.sel === e.dataset.node ? null : e.dataset.node; render(); }));
  const so = $("poe-sort"); if (so) { so.value = S.poeSort; so.onchange = () => { S.poeSort = so.value; render(); }; }
  const rb = $("poe-refresh"); if (rb) rb.onclick = () => refreshPoe();
}
function historyChart() {
  const hist = S.data.poe_history || [];
  if (hist.length < 2) return `<p class="muted" style="margin:0">The history appears from the second measurement onwards (rescan or <b>Refresh PoE</b>).</p>`;
  const pts = hist.map((x) => {
    const v = Object.values(x.switches);
    return { ts: x.ts, used: v.reduce((a, b) => a + b.used, 0), avail: v.reduce((a, b) => a + b.available, 0) };
  });
  const Wd = 640, Hd = 160, pl = 44, pr = 10, pt = 10, pb = 22;
  const ymax = Math.max(...pts.map((p) => Math.max(p.used, p.avail))) * 1.05 || 1;
  const x = (i) => pl + (Wd - pl - pr) * (i / (pts.length - 1));
  const y = (v) => pt + (Hd - pt - pb) * (1 - v / ymax);
  const line = (k) => pts.map((p, i) => `${x(i).toFixed(1)},${y(p[k]).toFixed(1)}`).join(" ");
  const fmtTs = (t) => (t || "").replace("T", " ").slice(5, 16);
  let g = `<svg class="chart" viewBox="0 0 ${Wd} ${Hd}">`;
  for (const f of [0, 0.5, 1]) g += `<line x1="${pl}" x2="${Wd - pr}" y1="${y(ymax * f / 1.05)}" y2="${y(ymax * f / 1.05)}" stroke="#eee"/><text x="${pl - 6}" y="${y(ymax * f / 1.05) + 4}" text-anchor="end" font-size="10" fill="#888">${W0(ymax * f / 1.05)} W</text>`;
  g += `<polyline points="${line("avail")}" fill="none" stroke="#888" stroke-dasharray="4 3" stroke-width="1.2"/>`;
  g += `<polyline points="${line("used")}" fill="none" stroke="#378ADD" stroke-width="2"/>`;
  g += `<text x="${pl}" y="${Hd - 6}" font-size="10" fill="#888">${esc(fmtTs(pts[0].ts))}</text><text x="${Wd - pr}" y="${Hd - 6}" font-size="10" fill="#888" text-anchor="end">${esc(fmtTs(pts[pts.length - 1].ts))}</text></svg>`;
  g += `<div class="legend" style="margin-top:4px"><span><span class="sw" style="background:#378ADD;border-color:#378ADD"></span>Consumed</span><span><span class="sw" style="border-style:dashed;border-color:#888"></span>Budget</span><span class="muted">${pts.length} measurements</span></div>`;
  return g;
}
async function refreshPoe(password) {
  const b = $("poe-refresh"); if (b) { b.disabled = true; b.textContent = "Refreshing …"; }
  try {
    const body = password ? { password, jump_password: $("pw-jpw").value } : {};
    const r = await fetch("/api/poe/refresh", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const j = await r.json();
    if (r.status === 401) {
      askPassword("Refresh PoE", "Refresh", (pw) => refreshPoe(pw)); return;
    }
    if (!r.ok || j.error) { alert(j.error || "Refresh failed"); return; }
    if (j.errors && j.errors.length) alert("Unreachable:\n" + j.errors.map((e) => `${e.ip}: ${e.error}`).join("\n"));
    if ($("dlg-pw").open) $("dlg-pw").close();
    await load(false);
  } finally { const b2 = $("poe-refresh"); if (b2) { b2.disabled = false; b2.textContent = "Refresh PoE"; } }
}
// password dialog for on-demand jobs (PoE refresh, running config) – the password stays in memory on the server
async function askPassword(title, button, then) {
  let st = {}; try { st = await (await fetch("/api/settings")).json(); } catch (e) {}
  $("pw-jrow").hidden = !((st.jumphost || {}).host);
  $("pw-title").textContent = title; $("pw-go").textContent = button;
  S.pwThen = then;
  $("pw-pw").value = ""; $("pw-jpw").value = ""; $("pw-msg").hidden = true; $("dlg-pw").showModal(); $("pw-pw").focus();
}
$("pw-close").onclick = () => $("dlg-pw").close();
$("pw-form").onsubmit = (e) => {
  e.preventDefault();
  if (!$("pw-pw").value) { $("pw-msg").hidden = false; $("pw-msg").className = "msg err"; $("pw-msg").textContent = "Please enter a password."; return; }
  (S.pwThen || refreshPoe)($("pw-pw").value);
};
function poeSide() {
  const P = S.data.analysis.poe;
  const w = P.switches.find((x) => x.id === S.sel);
  if (!w) {
    return `<div class="card"><h4>PoE</h4><p class="muted" style="margin:0">Click a switch in the dashboard to see all PoE ports.</p></div>
      <div class="card"><h4>Legend</h4><div class="legend"><span><span class="sw" style="background:${POE_COL.ok};border-color:${POE_COL.ok}"></span>below ${P.thresholds.warn} %</span><span><span class="sw" style="background:${POE_COL.warn};border-color:${POE_COL.warn}"></span>from ${P.thresholds.warn} %</span><span><span class="sw" style="background:${POE_COL.crit};border-color:${POE_COL.crit}"></span>from ${P.thresholds.crit} %</span></div>
      <p class="muted" style="margin:8px 0 0">For stacks the member with the highest utilization counts. Thresholds in inventory.yaml (poe: warn_pct / crit_pct).</p></div>`;
  }
  const ports = w.ports.filter((p) => S.poeAll || p.oper === "on" || p.problem);
  let h = `<div class="card"><h4>${esc(w.label)} <small>${esc(w.ip || "")}</small></h4>
    ${kv("Consumed", `${W1(w.used)} W (${W1(w.pct)} %)`)}${kv("Budget", `${W0(w.available)} W`)}${kv("Remaining", `${W0(w.remaining)} W ≈ ${w.free_class4} × Class 4 (30 W)`)}
    ${kv("Active ports", `${w.ports_on} of ${w.ports_total}`)}${kv("Problems", w.problems ? `<span class="pct-crit">${w.problems}</span>` : "none")}
    ${w.modules.length > 1 ? w.modules.map((m) => `<div class="barrow" style="margin-top:6px"><span class="lbl">Member ${esc(m.module)}</span>${poeBar(m.pct, m.status)}<span class="val">${W1(m.pct)} %</span></div>`).join("") : ""}</div>`;
  h += `<div class="card"><h4>PoE ports <label class="chk" style="font-weight:normal;font-size:12px"><input type="checkbox" id="poe-all" ${S.poeAll ? "checked" : ""}> all ports</label></h4>
    <table class="t"><tr><th>Port</th><th>Status</th><th style="text-align:right">W</th><th>Class</th><th>Device</th></tr>
    ${ports.map((p) => `<tr><td>${esc(short(p.interface))}</td><td class="${p.problem ? "pct-crit" : ""}">${esc(p.oper)}</td><td style="text-align:right" class="${p.near_max ? "pct-warn" : ""}">${W1(p.power)}<span class="muted">/${W0(p.max)}</span></td><td>${esc(p.poe_class)}</td><td>${esc(p.neighbor ? label(byId(p.neighbor)) : p.device)}<br><span class="muted">${esc(p.oper === "on" ? p.type : "")}</span></td></tr>`).join("")}</table></div>`;
  return h;
}

// ------------------------------------------------------------------ link tooltip / link details
function linkRows(l) {
  return l.members.map((m) => ({ a: m[0], b: m[1], ia: ifInfo(l.a, m[0]), ib: ifInfo(l.b, m[1]),
    ea: errRow(l.a, m[0]), eb: errRow(l.b, m[1]) }));
}
function showTip(e, l) {
  const po = l.members.length > 1;
  const rows = linkRows(l);
  const err = (r) => (r && r.level !== "ok" ? ` <span style="color:${ERR_COL[r.level]};font-weight:bold">${esc(errShort(r))}</span>` : "");
  $("tip").innerHTML = `<b>${po ? esc(short(l.a_if)) + " · " : ""}${esc(label(byId(l.a)))} ↔ ${esc(label(byId(l.b)))}${po ? " · " + esc(short(l.b_if)) : ""}</b>
    ${po ? `<div class="muted">Port-channel with ${l.members.length} member interfaces</div>` : ""}
    <table>${rows.map((r) => `<tr><td><b>${esc(short(r.a))}</b>${err(r.ea)}</td><td class="muted">${esc(r.ia)}</td><td>↔</td><td><b>${esc(short(r.b))}</b>${err(r.eb)}</td><td class="muted">${esc(r.ib)}</td></tr>`).join("")}</table>
    <div class="muted" style="margin-top:4px;font-size:11px">Click for details</div>`;
  $("tip").hidden = false;
  moveTip(e);
}
function moveTip(e) {
  const r = svg.parentElement.getBoundingClientRect(), t = $("tip");
  let x = e.clientX - r.left + 14, y = e.clientY - r.top + 14;
  if (x + t.offsetWidth > r.width) x = e.clientX - r.left - t.offsetWidth - 14;
  if (y + t.offsetHeight > r.height - 30) y = e.clientY - r.top - t.offsetHeight - 14;
  t.style.left = Math.max(4, x) + "px"; t.style.top = Math.max(4, y) + "px";
}
function hideTip() { $("tip").hidden = true; }
function l3Detail(x) {
  return kv("Layer 3", `<span class="badge" style="background:${x.status === "warn" ? L3_WARN : L3_COL};font-weight:normal">${esc(x.label)}</span>`) +
    x.ends.map((e) => kv(label(byId(e.node)), `${e.interface && e.interface !== "?" ? esc(short(e.interface)) + " · " : ""}${esc(e.ip || "?")}${e.prefix != null ? "/" + e.prefix : ""}`)).join("") +
    x.warnings.map((w) => `<div class="warn" style="margin:6px 0 0">⚠ ${esc(w)}</div>`).join("");
}
function linkCard() {
  const v = ((S.data.analysis.l3 || {}).virtual || []).find((x) => x.id === S.selLink);
  if (v) return `<div class="card" style="border-color:${L3_COL}"><h4>Routing adjacency <small><a href="#" id="cl-link">close</a></small></h4>
    <p class="muted" style="margin:0 0 6px;font-size:12px">No direct link in the diagram – via SVI behind other switches or a tunnel.</p>${l3Detail(v)}</div>`;
  const l = S.data.links.find((x) => x.id === S.selLink);
  if (!l) return "";
  const po = l.members.length > 1;
  const rows = linkRows(l);
  const e = (r) => (r && r.level !== "ok" ? `<br><span style="color:${ERR_COL[r.level]}">${esc(r.issues.join("; "))}</span>` : "");
  let h = `<div class="card" style="border-color:#85b7eb"><h4>${po ? "Port-channel" : "Link"} <small><a href="#" id="cl-link">close</a></small></h4>
    ${[[l.a, l.a_if], [l.b, l.b_if]].map(([n, i]) => kv(label(byId(n)), esc(short(i)) + (po ? ` · ${l.members.length} Member` : (ifInfo(n, i) ? " · " + esc(ifInfo(n, i)) : "")))).join("")}
    ${kv("Detected via", esc((l.protocols || []).join(", ").toUpperCase() || "–"))}`;
  if (po) h += `<table class="t" style="margin-top:6px"><tr><th>${esc(label(byId(l.a)))}</th><th>${esc(label(byId(l.b)))}</th></tr>
    ${rows.map((r) => `<tr><td><b>${esc(short(r.a))}</b><br><span class="muted">${esc(r.ia)}</span>${e(r.ea)}</td><td><b>${esc(short(r.b))}</b><br><span class="muted">${esc(r.ib)}</span>${e(r.eb)}</td></tr>`).join("")}</table>`;
  else h += rows.map((r) => (r.ea || r.eb) ? `<div style="font-size:12px;margin-top:4px">${e(r.ea)}${e(r.eb)}</div>` : "").join("");
  const x = l3Of(l) || sviOf(l);
  if (x) h += l3Detail(x) + (sviOf(l) && !l3Of(l) ? `<p class="muted" style="margin:4px 0 0;font-size:12px">Routing adjacency via SVI – the link itself is Layer 2.</p>` : "");
  return h + "</div>";
}
function errorsSide() {
  const E = S.data.analysis.errors || { interfaces: [], totals: {} }, T = E.totals || {};
  const f = S.errFilter || "all";
  const FIL = { all: "all", crc: "CRC / input errors", drops: "Drops", coll: "Collisions", size: "Runts / giants",
    growing: "increasing since last scan", uplinks: "only links between devices" };
  const match = (r) => { const c = r.counters;
    return f === "all" || (f === "crc" && (c.crc || c.input_errors)) || (f === "drops" && (c.output_drops || c.input_drops)) ||
      (f === "coll" && (c.collisions || c.late_collisions)) || (f === "size" && (c.runts || c.giants)) ||
      (f === "growing" && r.growing) || (f === "uplinks" && r.link); };
  const rows = E.interfaces.filter((r) => r.level !== "ok" || f !== "all").filter(match).filter((r) => !S.sel || r.node === S.sel);
  let h = `<div class="card"><h4>Interface errors <small>${E.prev_ts ? "Δ since " + esc(E.prev_ts.replace("T", " ")) : "Δ from the 2nd scan"}</small></h4>
    <div class="kpi2"><div><div class="n" style="color:${T.crit ? ERR_COL.crit : "inherit"}">${T.interfaces || 0}</div><div class="l">Interfaces with errors (${T.crit || 0} critical)</div></div>
    <div><div class="n ${T.growing ? "up" : ""}">${T.growing || 0}</div><div class="l">increasing since last scan</div></div>
    <div><div class="n">${fmtK(T.crc || 0)}</div><div class="l">CRC total</div></div>
    <div><div class="n">${fmtK(T.output_drops || 0)}</div><div class="l">Output drops total</div></div></div>
    <label class="chk" style="margin-top:8px">Filter <select id="err-filter">${Object.entries(FIL).map(([k, v]) => `<option value="${k}" ${k === f ? "selected" : ""}>${v}</option>`).join("")}</select></label>
    ${S.sel ? `<div class="muted" style="margin-top:4px">only ${esc(label(byId(S.sel)))} · <a href="#" id="clr">all</a></div>` : ""}</div>`;
  h += `<div class="card">${rows.length ? rows.map((r) => `<div class="errrow ${S.selLink && S.selLink === r.link ? "sel" : ""}" data-node="${esc(r.node)}" data-link="${esc(r.link || "")}">
      <span class="dotl" style="background:${ERR_COL[r.level]}"></span><b>${esc(label(byId(r.node)))} ${esc(short(r.interface))}</b>${r.peer ? ` → ${esc(label(byId(r.peer)))} ${esc(r.peer_if && r.peer_if !== "?" ? short(r.peer_if) : "")}` : ""}
      ${r.growing ? ' <span class="up">▲ increasing</span>' : ""}
      <div style="margin:2px 0 0 14px">${r.issues.map(esc).join("<br>")}</div>
      <div class="muted" style="margin-left:14px">${esc([r.speed, r.duplex].filter(Boolean).join(" "))} · counters since ${r.cleared === "never" || !r.cleared ? "reload" : esc(r.cleared)}</div></div>`).join("")
    : '<span class="ok">No interfaces with errors' + (f !== "all" ? " for this filter" : "") + ".</span>"}</div>`;
  h += `<div class="card"><h4>Legend</h4><div class="legend"><span><span class="dotl" style="background:${ERR_COL.crit}"></span>critical (CRC rate, increasing, late collisions)</span>
    <span><span class="dotl" style="background:${ERR_COL.warn}"></span>warning (drops, collisions, runts/giants)</span><span><span class="dotl" style="background:${ERR_COL.ok}"></span>no errors</span></div>
    <p class="muted" style="margin:6px 0 0;font-size:11px">Source: show interfaces. Counters run since the last reload or "clear counters" – what matters is whether they increase (▲).</p></div>`;
  return h;
}

// ------------------------------------------------------------------ sidebar
function kv(k, v) { return `<div class="kv"><span class="k">${esc(k)}</span><span class="v">${v}</span></div>`; }
function ntpSide() {
  const A = S.data.analysis.ntp || { nodes: {}, warnings: [], counts: {} }, c = A.counts || {};
  const tile = (k, txt) => `<div class="ntp-t ${k}"><b>${c[k] || 0}</b>${txt}</div>`;
  let h = `<div class="ntp-tiles">${tile("ok", "synced")}${tile("lost", "lost")}${tile("never", "never")}</div>`;
  if (c.unknown) h += `<p class="muted" style="margin:-4px 0 8px">${c.unknown} device(s) without NTP data – scan again to fill them in.</p>`;
  const ws = (A.warnings || []).filter((w) => !S.sel || w.node === S.sel);
  h += ws.map((w) => `<div class="warn${w.level === "crit" ? " crit" : ""}">${w.level === "crit" ? "✕" : "⚠"} ${esc(w.text)}</div>`).join("");
  if (!(A.warnings || []).length && (c.ok || 0)) h += `<div class="card"><span class="ok">✓ All polled devices are synchronised.</span></div>`;
  h += `<div class="card"><h4>Legend</h4><div class="legend">${sw("green", "✓ Synced")}${sw("orange", "! Sync lost (.)")}${sw("red", "✕ Never synced (*)")}${sw("gray", "? No data")}</div>
    <p class="muted" style="margin:6px 0 0">From the prefix of show clock detail (NX-OS: show ntp peer-status).</p></div>`;
  return h;
}
function glowSw(kind, txt) {
  const c = ROOT_GLOW[kind];
  return `<span><span class="sw" style="background:${kind === "backup" ? FILL.purple[0] : FILL.green[0]};border-color:${c};` +
    `box-shadow:0 0 0 3px ${c}40, 0 0 0 6px ${c}1f"></span>${txt}</span>`;
}
function legendRole() {
  return `<div class="legend">${Object.entries(ROLE_TXT).filter(([r]) => r !== "disabled")
    .map(([r, t]) => `<span><span class="badge" style="background:${ROLE[r][1]}">${ROLE[r][0]}</span> ${t}</span>`).join("")}</div>`;
}
function sw(color, t, dashed) { const [f, s] = FILL[color]; return `<span><span class="sw" style="background:${f};border-color:${s};${dashed ? "border-style:dashed" : ""}"></span>${t}</span>`; }

function renderSide() {
  const side = $("side"), d = S.data, nb = nodesById();
  let h = "";
  // Inspector sidebar (inspector.js, switchable in the layer box): replaces the topology sidebar
  const insp = S.view === "topo" && typeof inspectorSide === "function" && LOOK.side === "inspector";
  if (S.view === "topo" && typeof epCard === "function") h += epCard();      // locate.js: endpoint found by the search
  if (S.selLink) h += linkCard();
  if ((S.view === "topo" && !insp) || S.view === "stp") h += loopCard();
  if (insp) {
    h += inspectorSide();
  } else if (S.view === "topo") {
    const managed = d.nodes.filter((n) => n.managed).length;
    h += `<div class="card"><h4>Overview <small>${esc(d.source === "demo" ? "demo data" : "SSH scan")}</small></h4>
      ${kv("Scan", esc(d.generated))}${kv("Switches (polled)", managed)}
      ${kv("Other devices", d.nodes.length - managed)}${kv("Links", d.links.length)}
      ${d.scan_mode === "ips" ? kv("IP list", `${esc((d.targets || []).join(", "))}${d.sweep ? `<br><span class="muted">${d.sweep.targets.toLocaleString()} address(es) · ${d.sweep.ssh} answered on port 22 (${d.sweep.seconds} s)</span>` : ""}`)
        : kv("Seeds", esc((d.seeds || []).join(", ")))}
      ${d.max_hops != null ? kv("Hop limit", `<span class="pct-warn" title="Switches further away were not polled – the diagram may be incomplete or inaccurate.">${d.max_hops} hop(s) from the seed – diagram may be incomplete</span>`) : ""}
      ${(d.scope || []).length ? kv("Scope", esc(d.scope.join(", "))) : ""}
      ${d.timing ? kv("Scan duration", `${fmtDur(d.timing.total)}${d.timing.mode === "quick" ? " · quick scan" : ""} <span class="muted">· ${d.timing.commands_run} commands, ${d.timing.commands_skipped} skipped</span>`) : ""}</div>`;
    h += timingCard();
    const lw = d.analysis.link_warnings;
    if (lw.length) h += lw.map((w) => `<div class="warn">${esc(label(nb[w.a] || { id: w.a }))} ↔ ${esc(label(nb[w.b] || { id: w.b }))}: ${esc(w.text)}</div>`).join("");
    const planIps = new Set(d.nodes.filter((n) => n.access).map((n) => n.ip));
    const errs = (d.errors || []).filter((e) => !planIps.has(e.ip));
    if (errs.length) h += `<div class="card"><h4>Scan errors</h4>${errs.map((e) => kv(e.ip, esc(e.error))).join("")}</div>`;
    if ((d.new_nodes || []).length) h += `<div class="warn">${d.new_nodes.length} new device(s) placed automatically since the last scan. <button id="ack-new">Clear marker</button></div>`;
    h += accessCard();
    h += vpcCard();
    h += stackCard();
    h += l3Card();
    h += fhrpCard();
    h += inferredCard();
    h += nodeCard();
    h += `<div class="card"><h4>Legend</h4><div class="legend">${sw("blue", "Switch (polled)")}${sw("gray", "seen, not polled", true)}${sw("red", "Firewall/gateway (detected)", true)}<span><span style="display:inline-block;width:18px;height:3px;background:${L3_COL};vertical-align:3px;margin-right:3px"></span>Layer 3 link</span><span><span style="display:inline-block;width:18px;border-top:2px dashed ${L3_COL};vertical-align:3px;margin-right:3px"></span>routing via SVI / no direct link</span><span><span class="badge" style="background:${L3_WARN}">⚠</span> adjacency problem</span>
      <span><span class="sw" style="background:${FILL.cyan[0]};border-color:${FILL.cyan[1]};border-radius:50%"></span>AP</span>
      <span><span class="badge" style="background:#E24B4A">Login ✗</span> seen, login failed</span>
      <span><span class="badge" style="background:${VPC_COL}">vPC 10 · P</span> vPC domain, P/S = primary/secondary</span>
      ${sw("gray", "inferred switch", true)}${sw("orange", "suspected hub", true)}
      <span><span style="display:inline-block;width:18px;border-top:1.5px dashed #666;vertical-align:3px;margin-right:3px"></span>inferred link</span></div>
      <p class="muted" style="margin:8px 0 0">Move devices: drag · pan: drag the background · zoom: mouse wheel</p></div>`;
  } else if (S.view === "stp") {
    const g = grp();
    if (!g) { side.innerHTML = '<div class="card">No STP data.</div>'; return; }
    const last = g.events[0];
    h += (d.analysis.stp.warnings || []).map((w) => `<div class="warn">${esc(w)}</div>`).join("");
    h += g.warnings.map((w) => `<div class="warn">⚠ ${esc(w)}</div>`).join("");
    h += stpFhrpWarnings(g).map((w) => `<div class="warn">⚠ ${esc(w.text)}</div>`).join("");
    h += `<div class="card"><h4>VLAN ${esc(g.label)} <small>${g.vlans.length} VLAN(s)</small></h4>
      ${kv("Root Bridge", g.root ? `${esc(label(nb[g.root]))} (${g.priorities[g.root]})` : `external · ${esc(g.root_mac)}`)}
      ${kv("Backup Root", g.backup ? `${esc(label(nb[g.backup]))} (${g.priorities[g.backup]})${g.backup_configured ? "" : " – not configured"}` : "–")}
      ${kv("Last topology change", last ? `${fmtAge(last.age)} · ${esc(label(nb[last.node]))} ${esc(short(last.from))}` : "–")}
      ${kv("Mode", d.analysis.stp.mode_consistent ? `<span class="ok">${esc(d.analysis.stp.mode)} (consistent)</span>` : "mixed")}
      ${stpFhrpRow(g)}</div>`;
    const rows = [];
    for (const [nid, ports] of Object.entries(g.roles)) {
      if (S.sel && S.sel !== nid) continue;
      for (const [ifn, r] of Object.entries(ports)) {
        const l = d.links.find((x) => (x.a === nid && x.a_if === ifn) || (x.b === nid && x.b_if === ifn));
        const peer = l ? (l.a === nid ? `${label(nb[l.b] || { id: l.b })} ${short(l.b_if)}` : `${label(nb[l.a] || { id: l.a })} ${short(l.a_if)}`) : "";
        const [letter, col] = ROLE[r.role] || ["?", "#888"];
        rows.push(`<tr><td>${esc(label(nb[nid]))}</td><td>${esc(short(ifn))} → ${esc(peer)}</td><td><span class="badge" style="background:${col}">${letter}</span></td><td>${esc(r.state === "forwarding" ? "FWD" : r.state === "blocking" || r.state === "discarding" ? "BLK" : r.state)}</td><td>${r.cost ?? ""}</td></tr>`);
      }
    }
    h += `<div class="card"><h4>Port roles <small>${S.sel ? esc(label(nb[S.sel])) + " · <a href='#' id='clr'>all</a>" : "click a switch to filter"}</small></h4>
      <table class="t"><tr><th>Switch</th><th>Port → neighbor</th><th>Role</th><th>State</th><th>Cost</th></tr>${rows.join("")}</table></div>`;
    const VI = d.analysis.vlans || {};
    const vrows = Object.entries(VI).filter(([id]) => !S.sel || id === S.sel);
    if (vrows.length) h += `<div class="card"><h4>VLANs per switch <small>configured / with STP instance</small></h4>
      <table class="t"><tr><th>Switch</th><th style="text-align:right">configured</th><th style="text-align:right">with STP</th><th>without STP</th></tr>
      ${vrows.map(([id, v]) => `<tr><td>${esc(label(nb[id] || { id }))}</td><td style="text-align:right">${v.configured ?? "?"}</td><td style="text-align:right">${v.stp_active}</td><td>${esc(v.without_stp || (v.without_stp === null ? "?" : "–"))}</td></tr>`).join("")}</table>
      <p class="muted" style="margin:6px 0 0">From show vlan brief, excluding 1002–1005. In PVST+ a VLAN without an active port has no STP instance.</p></div>`;
    const ev = g.events.filter((e) => !S.sel || e.node === S.sel).slice(0, 15);
    h += `<div class="card"><h4>Recent topology changes</h4><table class="t"><tr><th>When</th><th>Switch</th><th>VLAN</th><th>Count</th><th>From port</th></tr>
      ${ev.map((e) => `<tr><td>${fmtAge(e.age)}</td><td>${esc(label(nb[e.node]))}</td><td>${esc(e.vlan)}</td><td>${e.count}</td><td>${esc(short(e.from))}</td></tr>`).join("")}</table>
      <p class="muted" style="margin:6px 0 0">Per switch and VLAN: counter and time of the last change (show spanning-tree detail).</p></div>`;
    const logs = g.logs.filter((e) => !S.sel || e.node === S.sel);
    if (logs.length) h += `<div class="card"><h4>Syslog (%SPANTREE)</h4><table class="t">${logs.slice(-15).reverse().map((e) => `<tr><td>${esc(e.timestamp)}</td><td>${esc(label(nb[e.node]))}</td><td>${esc(e.mnemonic)}: ${esc(e.message)}</td></tr>`).join("")}</table></div>`;
    h += nodeCard();
    h += `<div class="card"><h4>Legend</h4>${legendRole()}<div class="legend" style="margin-top:8px">${glowSw("root", "Root bridge")}${glowSw("backup", "Backup root")}${sw("orange", "many topology changes")}</div></div>`;
  } else if (S.view === "overview") {
    // the overview has no sidebar (full width)
  } else if (S.view === "poe") {
    h += poeSide();
  } else if (S.view === "ntp") {
    h += ntpSide();
    h += nodeCard();
  } else if (S.view === "hardware") {
    h += hwSide();
    h += nodeCard();
  } else if (S.view === "errors") {
    h += errorsSide();
    h += nodeCard();
  } else if (S.view === "vlans") {
    h += vlanSide();
  } else if (S.view === "uplinks") {
    h += uplinkSide();
  } else if (S.view === "redundancy") {
    h += redundancySide();
  } else if (S.view === "inventory") {
    h += inventorySide();
  } else if (S.view === "routing") {
    h += routingSide();
    h += nodeCard();
    h += `<div class="card"><h4>Legend</h4><div class="legend">
      <span><span class="k-line" style="display:inline-block;width:18px;height:3px;background:#1D9E75;vertical-align:3px;margin-right:3px"></span>OSPF</span>
      <span><span class="k-line" style="display:inline-block;width:18px;height:3px;background:#D85A30;vertical-align:3px;margin-right:3px"></span>EIGRP</span>
      <span><span class="k-line" style="display:inline-block;width:18px;height:3px;background:#378ADD;vertical-align:3px;margin-right:3px"></span>BGP</span>
      <span><span class="k-line" style="display:inline-block;width:18px;height:3px;background:#888780;vertical-align:3px;margin-right:3px"></span>static / connected / not in protocol</span>
      <span><span style="display:inline-block;width:18px;border-top:2px dashed #888780;vertical-align:3px;margin-right:3px"></span>static route → next hop</span>
      <span><span style="display:inline-block;width:18px;border-top:3px dashed #444441;vertical-align:3px;margin-right:3px"></span>default route</span>
      <span><span style="display:inline-block;width:18px;border-top:2px dotted #888780;vertical-align:3px;margin-right:3px"></span>floating static</span>
      <span><span class="sw" style="background:#EEEDFE;border-color:#534AB7"></span>border router (ABR/ASBR)</span>
      <span><span class="sw" style="background:#EAF3DE;border-color:#3B6D11"></span>origin</span>
      <span><span class="sw" style="background:#fff;border-color:#EF9F27;border-width:2px"></span>traced network</span>
      <span><span class="sw" style="background:#fff;border-color:#E24B4A"></span>not announced</span>
      ${sw("gray", "not polled", true)}</div></div>`;
  } else {
    const v = d.analysis.vtp;
    h += v.warnings.map((w) => `<div class="warn">⚠ ${esc(w)}</div>`).join("");
    const VI = d.analysis.vlans || {};
    h += `<div class="card"><h4>VTP</h4><table class="t"><tr><th>Switch</th><th>Mode</th><th>Domain</th><th style="text-align:right">Config rev.</th><th>Version</th><th style="text-align:right">VLANs</th></tr>
      ${Object.entries(v.nodes).filter(([id]) => !S.sel || id === S.sel).map(([id, x]) => `<tr${(v.risky || []).includes(id) ? ' style="background:#fff7e6"' : ""}><td>${esc(label(nb[id]))}</td><td>${esc((x.mode || "").replace(/^./, (c) => c.toUpperCase()))}${x.primary && x.mode !== "primary server" ? " (primary)" : ""}</td><td>${esc(x.domain)}</td><td style="text-align:right">${x.revision ?? ""}</td><td>v${esc(x.version)}</td><td style="text-align:right">${VI[id] && VI[id].configured != null ? VI[id].configured : ""}</td></tr>`).join("")}</table>
      ${S.sel && v.nodes[S.sel] ? `${kv("Last modified by", esc(v.nodes[S.sel].last_modified_by || "–"))}${kv("at", esc(v.nodes[S.sel].last_modified_at || "–"))}${v.nodes[S.sel].primary_id ? kv("Primary server", esc(v.nodes[S.sel].primary_id + (v.nodes[S.sel].primary_description ? ` (${v.nodes[S.sel].primary_description})` : ""))) : ""}${kv("Pruning", esc(v.nodes[S.sel].pruning || "–"))}` : ""}</div>`;
    h += nodeCard();
    h += `<div class="card"><h4>Legend</h4><div class="legend">${glowSw("vtp", "VTP server")}<span><span class="pillsw" style="background:${PRIMARY_COL}">★ Primary</span>VTPv3 primary server</span>${sw("blue", "Client")}${sw("yellow", "Transparent")}${sw("orange", "revision higher than server")}${sw("gray", "Off / unknown")}</div></div>`;
  }
  side.innerHTML = h;
  if (typeof epBind === "function") epBind(side);
  if (S.view === "routing") bindRouting(side);
  bindViews(side);
  const a = $("ack-new"); if (a) a.onclick = () => { S.data.new_nodes = []; savePositions(true); render(); };
  side.querySelectorAll("tr.pick, a.pick").forEach((r) => (r.onclick = (e) => { e.preventDefault(); S.sel = r.dataset.node; render(); }));
  const cl = $("cl-link"); if (cl) cl.onclick = (e) => { e.preventDefault(); S.selLink = null; render(); };
  const ef = $("err-filter"); if (ef) ef.onchange = () => { S.errFilter = ef.value; renderSide(); };
  side.querySelectorAll(".errrow").forEach((r) => (r.onclick = () => {
    S.selLink = r.dataset.link || null; render();
    zoomTo([r.dataset.node, ...(r.dataset.link ? (() => { const l = S.data.links.find((x) => x.id === r.dataset.link); return l ? [l.a, l.b] : []; })() : [])]);
  }));
  bindFhrp(side);
  const tmt = $("tm-toggle"); if (tmt) tmt.onclick = () => { S.timingOpen = !S.timingOpen; render(); };
  side.querySelectorAll(".pick-hist").forEach((r) => (r.onclick = (e) => {
    if (e.target.closest(".ack")) return;
    S.loopSel = S.loopSel === r.dataset.key ? null : r.dataset.key;
    const x = (loopsOf().history || []).find((y) => y.key === r.dataset.key);
    render();
    if (x && S.loopSel) zoomTo(x.nodes);
  }));
  side.querySelectorAll(".ack[data-key]").forEach((b) => (b.onclick = (e) => { e.stopPropagation(); ackLoop(b.dataset.key, false); }));
  side.querySelectorAll(".ack[data-unack]").forEach((b) => (b.onclick = (e) => { e.stopPropagation(); ackLoop(b.dataset.unack, true); }));
  const ht = $("hist-toggle"); if (ht) ht.onclick = () => { S.histOpen = !S.histOpen; render(); };
  const rmt = $("roam-toggle"); if (rmt) rmt.onclick = () => { S.roamOpen = !S.roamOpen; renderSide(); };
  side.querySelectorAll(".pick-area").forEach((r) => (r.onclick = () => {
    S.loopSel = S.loopSel === r.dataset.area ? null : r.dataset.area;
    const a = loopsOf().areas.find((x) => x.id === r.dataset.area);
    render();
    if (a && S.loopSel) zoomTo(a.nodes);
  }));
  const ls_ = $("lip-sel");
  if (ls_) {
    const m = $("lip-msg"), other = $("lip-other");
    const show = (t, k) => { m.hidden = false; m.className = "msg " + k; m.textContent = t; };
    const val = () => (ls_.value === "__other" ? other.value.trim() : ls_.value);
    ls_.onchange = () => { other.hidden = ls_.value !== "__other"; if (!other.hidden) other.focus(); m.hidden = true; };
    $("lip-save").onclick = async () => {
      if (ls_.value === "__other" && !/^\d{1,3}(\.\d{1,3}){3}$/.test(val())) return show("Please enter a valid IPv4 address.", "err");
      const r = await fetch("/api/device-ip", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ hostname: ls_.dataset.host, ip: val() }) });
      const j = await r.json();
      if (!r.ok) return show(j.error || "Error", "err");
      S.data.fixed_ips = j.fixed_ips;
      render();
      const m2 = $("lip-msg");
      if (m2) { m2.hidden = false; m2.className = "msg ok"; m2.textContent = val() ? `✓ Saved – the next scan and a re-scan (Re-scan ▸ Device) log in via ${val()} first, also in IP list mode and beyond the hop limit.` : "✓ Automatic again – the entry was removed."; }
    };
    $("lip-test").onclick = async () => {
      const ip = val() || (byId(ls_.dataset.host) || {}).ip;
      if (!ip || !/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return show("Please choose or enter an IP address.", "err");
      show(`Logging in via ${ip} …`, "info");
      const r = await fetch("/api/device-ip/test", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ hostname: ls_.dataset.host, ip }) });
      const j = await r.json();
      if (!j.ok) return show(j.error || "Login failed", "err");
      if (j.match) show(`✓ Login via ${ip} works – it is ${j.hostname}.`, "ok");
      else show(`Login via ${ip} works, but the device is ${j.hostname} – not ${ls_.dataset.host}.`, "warn");
    };
  }
  const rt = $("rt-go");
  if (rt) rt.onclick = async () => {
    const m = $("rt-msg");
    const show = (t, k) => { m.hidden = false; m.className = "msg " + k; m.textContent = t; };
    if (!$("rt-user").value.trim() || !$("rt-pw").value) return show("Please enter username and password.", "err");
    rt.disabled = true; show("Scan running …", "info");
    const r = await fetch("/api/discover", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ extra: { ip: rt.dataset.ip, username: $("rt-user").value.trim(), password: $("rt-pw").value, enable: $("rt-en").value } }) });
    const j = await r.json();
    if (!r.ok) { rt.disabled = false; show(j.error || "Error", "err"); if (j.need_scan) openScan(); return; }
    const ip = rt.dataset.ip;
    prgWatch((st) => {
      const n2 = S.data.nodes.find((x) => x.ip === ip);
      if (n2 && n2.managed) { S.sel = n2.id; render(); }
      else { const m2 = $("rt-msg"); if (m2) { m2.hidden = false; m2.className = "msg err"; m2.textContent = "Login still failing: " + ((n2 && n2.access && n2.access.detail) || st.error || "unknown"); } }
    });
  };
  const ov = $("ov-sel");
  if (ov) ov.onchange = async () => {
    await fetch("/api/override", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id: ov.dataset.id, kind: ov.value }) });
    if (ov.value === "ignore" || ov.value === "server") S.sel = null;
    await load(false);
  };
  const gs = $("grp-sel");
  if (gs) gs.onchange = async () => {
    await fetch("/api/override", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id: gs.dataset.id, kind: gs.value }) });
    await load(false);
  };
  const pa = $("poe-all"); if (pa) pa.onchange = () => { S.poeAll = pa.checked; renderSide(); };
  const c = $("clr"); if (c) c.onclick = (e) => { e.preventDefault(); S.sel = null; render(); };
}

function l3Card() {
  const L = S.data.analysis.l3;
  if (!L) return "";
  const nb = nodesById();
  const on = (a, b) => !S.sel || a === S.sel || b === S.sel;
  // physical routed links, adjacencies via SVI on a Layer 2 link, adjacencies without a direct link
  const rows = [
    ...S.data.links.filter((l) => L.links[l.id] && on(l.a, l.b)).map((l) => [l.id, L.links[l.id], ""]),
    ...S.data.links.filter((l) => (L.svi_links || {})[l.id] && on(l.a, l.b)).map((l) => [l.id, L.svi_links[l.id], "via SVI"]),
    ...(L.virtual || []).filter((v) => on(v.a, v.b)).map((v) => [v.id, v, "no direct link"]),
  ];
  if (!rows.length) return "";
  const ids = new Set(rows.map((r) => r[0]));
  let h = L.warnings.filter((w) => ids.has(w.link)).map((w) => `<div class="warn">⚠ ${esc(w.text)}</div>`).join("");
  h += `<div class="card"><h4>Layer 3 / Routing <small>${esc(Object.entries(L.counts).map(([k, v]) => `${k} ${v}×`).join(" · "))}</small></h4>
    <table class="t"><tr><th>Link</th><th>Protocol</th></tr>
    ${rows.map(([, x, kind]) => `<tr><td>${x.ends.map((e) => `${esc(label(nb[e.node] || { id: e.node }))}${e.interface && e.interface !== "?" ? " " + esc(short(e.interface)) : ""}<br><span class="muted">${esc(e.ip || "?")}${e.prefix != null ? "/" + e.prefix : ""}</span>`).join("<br>")}</td>
      <td><span class="badge" style="background:${x.status === "warn" ? L3_WARN : L3_COL};font-weight:normal">${esc(x.label)}</span>${kind ? `<br><small class="muted">${kind}</small>` : ""}</td></tr>`).join("")}</table></div>`;
  return h;
}

// routing neighbours of the selected device (all protocols, also those without a link in the diagram)
function routingNbCard(n) {
  const A = ((S.data.analysis.l3 || {}).adjacencies || {})[n.id] || [];
  if (!A.length) return "";
  const nb = nodesById();
  const rows = A.map((e) => {
    const peer = e.peer ? esc(label(nb[e.peer] || { id: e.peer })) : `<span class="muted">not in the diagram</span>`;
    const where = e.remote ? `<span class="muted">${esc(short(e.peer_interface || ""))} on</span> ${peer}` : esc(short(e.interface || "?"));
    const who = e.remote ? "" : `${peer}<br>`;
    const st = e.state || "";
    return `<tr><td>${esc(e.proto)}</td><td>${where}</td><td>${who}<span class="muted">${esc(e.neighbor && e.neighbor !== e.address ? e.neighbor + " · " : "")}${esc(e.address || "")}</span></td>
      <td><span class="badge" style="background:${e.ok ? "#1D9E75" : L3_WARN};font-weight:normal">${esc(st || "?")}</span></td></tr>`;
  }).join("");
  const remote = A.some((e) => e.remote);
  return `<h5 style="margin:10px 0 4px">Routing neighbors${remote ? " <small>(seen by the polled side)</small>" : ""}</h5>
    <table class="t"><tr><th>Proto</th><th>${remote ? "Via" : "Interface"}</th><th>Neighbor</th><th>State</th></tr>${rows}</table>`;
}

function loopCard() {
  if (!S.loops && !S.loopsPot) return "";
  const L = loopsOf();
  const A = loopAreasVisible();
  const H = (L.history || []).filter((h) => loopLevelOn(h.level));
  const recent = H.filter((h) => h.state === "recent" && !h.acked);
  const older = H.filter((h) => h.state === "resolved" || h.acked);
  const sus = S.loopsPot ? Object.entries(L.nodes || {}).filter(([, v]) => v.level === "suspect") : [];
  const roam = L.roaming || [];
  // can get long (one entry per roaming client) – collapsed by default
  const roamSws = [...new Set(roam.map((r) => label(byId(r.switch) || { id: r.switch })))];
  const roamHtml = roam.length ? `<div class="old" id="roam-toggle" title="MAC moves between ports towards access points – clients roaming, not a loop"><span class="chev ${S.roamOpen ? "open" : ""}">▸</span><span style="flex:1"><span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#97C459;margin-right:4px"></span>Wireless roaming, not a loop · ${roam.length}</span><span class="sws">${esc(roamSws.slice(0, 3).join(", "))}${roamSws.length > 3 ? " …" : ""}</span></div>` +
    (S.roamOpen ? roam.map((r) => `<div class="it"><span class="dot" style="background:#97C459"></span><div class="t"><small style="margin:0">${esc(r.text)}</small></div></div>`).join("") : "") : "";
  const win = L.window_hours || 24;
  const newTag = (x) => (x.new ? ' <span class="new">NEW</span>' : "");
  if (!A.length && !recent.length && !older.length && !sus.length) {
    return S.view === "topo" ? `<div class="card lc"><h4>Loops &amp; loop protection</h4><span class="ok">No indication of loops found.</span>${roamHtml}</div>` : "";
  }
  let h = `<div class="card lc ${A.some((a) => a.level === "loop") ? "loop" : ""}"><h4>Loops &amp; loop protection <small>window: ${win} h</small></h4><div class="sumrow">`;
  if (A.length) h += `<span class="pill red">${A.length} active</span>`;
  if (recent.length) h += `<span class="pill amb">${recent.length} recent</span>`;
  if (older.length) h += `<span class="pill gray">${older.length} resolved</span>`;
  h += "</div>";
  if (A.length) {
    h += `<h5><span class="dot" style="background:${LOOP_COL.loop}"></span>Active · now</h5>`;
    for (const a of A) {
      const open = S.loopSel === a.id;
      h += `<div class="it pick-area" data-area="${a.id}"><span class="dot" style="background:${LOOP_COL[a.level]}"></span><div class="t">
        <b>${esc(a.title)}</b>${newTag(a)}<small>${esc(a.nodes.map((id) => label(byId(id))).join(", "))}</small>
        ${open ? `<ul>${a.evidence.map((e) => `<li>${esc(e)}</li>`).join("")}</ul>` : `<small class="more">${a.evidence.length} piece(s) of evidence – click</small>`}</div></div>`;
    }
  }
  if (recent.length) {
    h += `<h5><span class="dot" style="background:${LOOP_COL.suspect}"></span>Recent · last ${win} h</h5>`;
    for (const r of recent) {
      const open = S.loopSel === r.key;
      h += `<div class="it pick-hist" data-key="${esc(r.key)}"><span class="dot hollow"></span><div class="t">
        <b>${esc(r.title)}</b>${newTag(r)}<small>${esc(r.age_text)}${r.level === "protect" ? " · no longer active" : ""}</small>
        ${open ? `<ul>${r.evidence.map((e) => `<li>${esc(e)}</li>`).join("")}</ul>` : ""}</div>
        <button class="ack" data-key="${esc(r.key)}" title="Hide until something happens again on the same port">Acknowledge</button></div>`;
    }
  }
  if (sus.length) {
    h += `<h5><span class="dot" style="background:#FAC775"></span>Suspicion without further evidence</h5>` +
      sus.map(([id, v]) => `<div class="it"><span class="dot" style="background:#FAC775"></span><div class="t"><small style="margin:0">${esc(v.reasons.join(" · "))}</small></div></div>`).join("");
  }
  if (older.length) {
    const sws = [...new Set(older.map((o) => o.switch).filter(Boolean))];
    h += `<div class="old" id="hist-toggle"><span class="chev ${S.histOpen ? "open" : ""}">▸</span><span style="flex:1">${older.length} older event${older.length > 1 ? "s" : ""} · resolved</span><span class="sws">${esc(sws.slice(0, 3).join(", "))}${sws.length > 3 ? " …" : ""}</span></div>`;
    if (S.histOpen) {
      h += older.map((o) => `<div class="it dim pick-hist" data-key="${esc(o.key)}"><span class="dot" style="background:#d0d5dd"></span><div class="t">
        <b>${esc(o.title)}</b><small>${esc(o.age_text)}${o.acked ? " · acknowledged" : ""}</small>
        ${S.loopSel === o.key ? `<ul>${o.evidence.map((e) => `<li>${esc(e)}</li>`).join("")}</ul>` : ""}</div>
        ${o.acked ? `<button class="ack" data-unack="${esc(o.key)}" title="Undo acknowledgement">Restore</button>` : ""}</div>`).join("");
    }
  }
  h += roamHtml;
  if (!L.has_prev && (A.length || recent.length)) h += `<p class="muted note">"NEW" appears from the next scan on for events that were not present in the previous scan.</p>`;
  return h + "</div>";
}
async function ackLoop(key, unack) {
  const h = (loopsOf().history || []).find((x) => x.key === key);
  await fetch("/api/loop-ack", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ key, events: unack ? [] : (h ? h.events : []) }) });
  await load(false);
}

function zoomTo(ids) {
  const P = ids.map((i) => S.pos[i]).filter(Boolean);
  if (!P.length) return;
  const x0 = Math.min(...P.map((p) => p.x)) - 80, y0 = Math.min(...P.map((p) => p.y)) - 80;
  const x1 = Math.max(...ids.filter((i) => S.pos[i]).map((i) => S.pos[i].x + sizeOf(i).w)) + 80;
  const y1 = Math.max(...ids.filter((i) => S.pos[i]).map((i) => S.pos[i].y + sizeOf(i).h)) + 80;
  const r = svg.getBoundingClientRect();
  const k = Math.min(r.width / (x1 - x0), r.height / (y1 - y0), 1.6);
  S.t = { k, x: (r.width - (x1 - x0) * k) / 2 - x0 * k, y: (r.height - (y1 - y0) * k) / 2 - y0 * k };
  applyT();
}

function vpcCard() {
  const D = (S.data.analysis.vpc || {}).domains || [];
  if (!D.length) return "";
  const dot = (s) => `<span class="dotl" style="background:${s === "ok" ? "#97C459" : s === "crit" ? "#E24B4A" : "#EF9F27"}"></span>`;
  return `<div class="card"><h4>vPC <small>${D.length} domain(s) · Nexus</small></h4>` + D.map((d) => {
    const peers = d.peers.map((p) => `<a href="#" class="pick" data-node="${esc(p)}">${esc(label(byId(p)))}</a> <span class="muted">${esc(d.roles[p] || "?")}</span>`).join(" · ");
    const bad = d.vpcs.filter((v) => !v.ok);
    return `<div style="margin-bottom:8px">${dot(d.status)} <b>Domain ${esc(d.domain)}</b> · ${peers}
      <table class="t" style="margin-top:4px">
        <tr><td>Peer-link</td><td>${d.peers.map((p) => { const pl = d.peer_link[p]; return pl ? `${esc(short(pl.port))} <span class="${pl.status === "up" ? "ok" : "up"}">${esc(pl.status)}</span>` : '<span class="up">–</span>'; }).join(" / ")}</td></tr>
        <tr><td>Peer-keepalive</td><td>${d.peers.map((p) => { const k = d.keepalive[p] || "?"; return `<span class="${/^peer is alive/i.test(k) ? "ok" : "up"}">${esc(k)}</span>`; }).join(" / ")}</td></tr>
        <tr><td>vPCs</td><td>${d.vpcs.length - bad.length} of ${d.vpcs.length} up${bad.length ? " · " + bad.map((v) => `<span class="up">vPC ${v.id} (${esc(short(v.port))})</span>`).join(", ") : ""}</td></tr>
      </table>${vpcStpTable(d)}
      ${d.warnings.filter((w) => !w.detail).map((w) => `<div style="color:${w.level === "crit" ? "#a32d2d" : "#854f0b"};margin-top:3px">${w.level === "crit" ? "✖" : "⚠"} ${esc(w.text)}</div>`).join("")}</div>`;
  }).join("") + `</div>`;
}

// vPC peer-switch check (same STP priority on both peers, root for all VLANs / MST instances): table per peer
function vpcStpTable(d) {
  const c = d.stp_check;
  if (!c) return "";
  const P = d.peers, r = (k, f) => P.map((p) => `<td>${f((c.rows[p] || {})[k], p)}</td>`).join("");
  const bad = c.level !== "ok", diff = !!c.diff;
  const hi = P.slice().sort((x, y) => (parseInt((c.rows[y] || {}).priority, 10) || 0) - (parseInt((c.rows[x] || {}).priority, 10) || 0))[0];   // the higher (worse) priority
  const box = bad ? `<div class="vpc-stp ${c.level}">${c.level === "crit" ? "✖" : "⚠"} ${esc(c.detail.why)}</div>
    <div class="muted" style="font-size:11px;margin-top:2px">Source: <a href="${esc(c.detail.url)}" target="_blank" rel="noopener">${esc(c.detail.source)}</a></div>` : "";
  return `<table class="t" style="margin-top:6px"><tr class="muted"><td>STP check</td>${P.map((p) => `<td>${esc(label(byId(p)))}</td>`).join("")}</tr>
    <tr><td>peer-switch</td>${r("peer_switch", (v) => esc(v === "enabled (operational)" ? "operational" : v || "?"))}</tr>
    <tr><td>STP mode</td>${r("mode", (v) => esc(v === "mst" ? "MST" : v || "?"))}</tr>
    <tr><td>Priority${diff ? ` <span class="muted">${esc(c.diff)}</span>` : ""}</td>${r("priority", (v, p) => diff && p === hi ? `<span class="up">${esc(v)}</span>` : esc(v))}</tr>
    <tr><td>Root for all ${(byId(P[0]).stp || {}).mode === "mst" ? "instances" : "VLANs"}</td><td colspan="${P.length}">${c.root_all == null ? "?" : c.root_all ? '<span class="ok">yes (pair)</span>' : `<span class="up">no: ${esc(c.not_root)}</span>`}</td></tr></table>${box}`;
}

function stackCard() {
  const St = Object.entries(S.data.analysis.stacks || {});
  if (!St.length) return "";
  return `<div class="card"><h4>Stacks <small>${St.length} · StackWise / StackWise Virtual</small></h4><table class="t">
    ${St.map(([id, x]) => `<tr class="pick" data-node="${esc(id)}" style="cursor:pointer"><td><span class="dotl" style="background:${x.status === "ok" ? "#97C459" : x.status === "crit" ? "#E24B4A" : "#EF9F27"}"></span></td>
      <td><b>${esc(label(byId(id)))}</b> <span class="muted">${STK_NAME[x.type] || "Stack"} · ${x.members.length} ${x.type === "ha" ? "chassis" : "Member"} · ${esc(x.members.map((m) => m.role[0]).join("/"))}</span>
      ${x.warnings.map((w) => `<br><span style="color:${w.level === "crit" ? "#a32d2d" : "#854f0b"}">⚠ ${esc(w.text)}</span>`).join("")}</td></tr>`).join("")}</table></div>`;
}

function accessCard() {
  const L = S.data.nodes.filter((n) => n.access && !n.managed);
  if (!L.length) return "";
  const order = ["jump", "hostkey", "forwarding", "auth", "enable", "refused", "closed", "algo", "kex", "timeout", "no_ip", "dns", "error", "out_of_scope", "hop_limit", "not_listed", "excluded", "ucs", "not_crawled"];
  L.sort((a, b) => order.indexOf(a.access.status) - order.indexOf(b.access.status));
  return `<div class="card"><h4>Seen but not polled <small>${L.length} device(s)</small></h4><table class="t">
    ${L.map((n) => { const [t, c] = ACCESS_BADGE[n.access.status] || ["?", "#888"];
      return `<tr class="pick" data-node="${esc(n.id)}" style="cursor:pointer"><td><span class="badge" style="background:${c}">${esc(t)}</span></td>
      <td><b>${esc(label(n))}</b> <span class="muted">${esc(n.ip || "no IP")}</span><br><span class="muted">${esc(n.access.text)} · seen by ${esc((n.access.seen_by || []).map((x) => { const [sw, ...p] = x.split(" "); return sw + " " + short(p.join(" ")); }).join(", "))}</span></td></tr>`; }).join("")}
    </table><p class="muted" style="margin:8px 0 0">Click a device for the cause and – for login failures – a retry with other credentials.</p></div>`;
}

const KIND_ICON = { ap: "📶", unmanaged: "?", hub: "⚠", stp_switch: "?", stp_link: "↔", server: "🖥", half_duplex: "⚠", ignore: "–" };
function inferredCard() {
  const F = (S.data.inference || {}).findings || [];
  if (!F.length) return "";
  const shown = F.filter((f) => f.node && !["server", "ignore", "half_duplex"].includes(f.kind));
  const other = F.filter((f) => !shown.includes(f));
  let h = `<div class="card"><h4>Detected without CDP/LLDP <small>${shown.length} in the diagram</small></h4><table class="t">`;
  h += shown.map((f) => `<tr class="pick" data-node="${esc(f.node)}" style="cursor:pointer"><td>${KIND_ICON[f.kind] || ""}</td><td><b>${esc(f.title)}</b>${f.manual ? ' <span class="muted">(manual)</span>' : ""}<br><span class="muted">${esc(label(byId(f.switch)))} ${esc(short(f.port))} · ${esc(f.evidence[0] || "")}</span></td></tr>`).join("");
  h += "</table>";
  if (other.length) h += `<p class="muted" style="margin:8px 0 4px">Not in the diagram:</p><table class="t">` +
    other.map((f) => `<tr><td>${KIND_ICON[f.kind] || ""}</td><td>${esc(f.title)} · ${esc(label(byId(f.switch)))} ${esc(short(f.port))}<br><span class="muted">${esc(f.evidence.join(" · "))}</span></td></tr>`).join("") + "</table>";
  h += `<p class="muted" style="margin:8px 0 0">Inferred from MAC address table, duplex/collisions, STP, PoE and WLC. Click a device for evidence and correction.</p></div>`;
  return h;
}

// device card of a virtual gateway address: group, presumed members, correction
function gwGroupBox(n) {
  const gg = n.gw_group, act = gg.proto === "VRRP" ? "Master" : "Active";
  let h = kv(`${gg.proto} group`, `${gg.group}${gg.vlan != null ? ` · VLAN ${gg.vlan}` : ""} <span class="muted">(virtual address)</span>`);
  if (gg.members.length) {
    h += `<div style="margin-top:8px"><b>Presumed members</b> <span class="muted">· ${esc(label(byId(gg.switch)))} ${esc(short(gg.port))}</span></div>
      <table class="t"><tr><th>IP</th><th>MAC</th><th>Vendor</th></tr>${gg.members.map((m) =>
        `<tr><td>${esc(m.ip)}</td><td>${esc(m.mac)}</td><td>${esc(m.vendor || "–")}</td></tr>`).join("")}</table>` +
      kv(act, '<span class="muted">unknown – no member was polled</span>');
  } else h += kv("Members", `<span class="muted">${gg.rejected ? "presumed members rejected" : "unknown"}</span>`);
  if ((gg.members.length || gg.rejected) && !SHARED) {
    h += `<div style="margin:6px 0"><label class="chk">Correction: <select id="grp-sel" data-id="grp:${esc(n.id)}">
      <option value="auto">show presumed members</option>
      <option value="ignore" ${gg.rejected ? "selected" : ""}>these are not the members</option></select></label></div>`;
  }
  return h;
}

// fixed login IP per device (inventory.yaml 'devices'), chosen in the device card
function loginIpBox(n, fixedIp) {
  const sw = n.type === "switch" || n.type === "router";
  if (!sw || SHARED || (!n.managed && !n.access)) return "";
  const opts = [];
  const add = (ip, note) => { if (ip && !opts.some((o) => o.ip === ip)) opts.push({ ip, note }); };
  if (fixedIp) add(fixedIp, "fixed");
  for (const ip of n.suggested_ips || []) add(ip, "default gateway");
  for (const ip of n.routing_ips || []) add(ip, "routing neighbor");
  add(n.ip, n.managed ? "current" : "CDP/LLDP");
  for (const ip of n.ips || []) add(ip, "");
  for (const ip of n.gateway_ips || []) add(ip, "default gateway");
  const sel = fixedIp || "";
  return `<div class="lip"><b>Login IP</b> <small class="muted">for the next scan</small>
    <div class="lip-row"><select id="lip-sel" data-host="${esc(n.id)}">
      <option value="" ${sel ? "" : "selected"}>Automatic${n.ip ? " (" + esc(n.ip) + ")" : ""}</option>
      ${opts.map((o) => `<option value="${esc(o.ip)}" ${o.ip === sel ? "selected" : ""}>${esc(o.ip)}${o.note ? " – " + esc(o.note) : ""}</option>`).join("")}
      <option value="__other">Other IP …</option></select>
      <input id="lip-other" placeholder="IP address" autocomplete="off" hidden></div>
    <div class="lip-row"><button id="lip-test">Test login</button><button id="lip-save" class="primary">Save</button></div>
    <div id="lip-msg" class="msg" hidden></div>
    <p class="muted" style="margin:4px 0 0">Stored in inventory.yaml (devices). The IP is tried first – also outside the scope.
      "Automatic" removes the entry.</p></div>`;
}

// IPv6 in use? (only detected, YANT evaluates IPv4) – FE80:: addresses alone do not count
function ipv6Box(n) {
  const mut = (t) => kv("IPv6", `<span class="muted">${t}</span>`);
  if (!n.managed) return n.access ? mut("not polled") : "";
  const v = n.ipv6;
  if (!v) return mut("not read yet – scan again");
  if (!v.ok) return mut("not reported by the device");
  const ifs = v.interfaces || [], up = ifs.filter((i) => i.up).length, ll = v.link_local || 0;
  const num = (c) => `${c} interface${c === 1 ? "" : "s"}`;
  if (!ifs.length) return mut(ll ? `link-local only (${num(ll)})` : "not in use");
  const rows = ifs.map((i) => `<tr><td>${esc(short(i.name))}${i.up ? "" : ' <span class="muted">down</span>'}</td><td>${i.ips.map(esc).join("<br>")}</td></tr>`).join("");
  return kv("IPv6", `<span class="v6chip">${up ? `active on ${num(up)}` : "configured, interfaces down"}</span>
      <details class="v6" ${ifs.length <= 6 ? "open" : ""}><summary>Addresses</summary><table class="t">${rows}</table></details>
      ${ll ? `<span class="muted">link-local only: ${num(ll)}</span>` : ""}`);
}
function nodeCard(part = "all") {
  // part: "all" (classic sidebar) or one tab of the inspector: "overview", "ports", "l3", "config" (without card frame)
  if (!S.sel) return "";
  const n = byId(S.sel), d = S.data, P = (x) => part === "all" || part === x;
  let h = part === "all" ? `<div class="card"><h4>${esc(label(n))} <small>${esc(TYPE_NAME[n.type] || n.type || "")}</small></h4>` : "";
  if (part === "ports" || part === "l3" || part === "config") return nodeCardPart(n, part, d);
  const fixedIp = (d.fixed_ips || {})[String(n.id).toLowerCase()];
  const ipTxt = [esc(n.ip || "–") + (n.managed ? ' <span class="muted">· Login</span>' : "") +
    (fixedIp && fixedIp === n.ip ? ' <span class="badge" style="background:#475467">fixed</span>' : "")];
  if (n.login_via_gateway) ipTxt.push('<span class="muted">polled via the default gateway IP – CDP/LLDP only reported another address</span>');
  if ((n.ips || []).length) ipTxt.push(`<span class="muted">other: ${esc(n.ips.slice(0, 8).join(", "))}${n.ips.length > 8 ? ` (+${n.ips.length - 8})` : ""}</span>`);
  if ((n.tried_ips || []).filter((x) => x !== n.ip).length) ipTxt.push(`<span class="muted">tried first: ${esc(n.tried_ips.filter((x) => x !== n.ip).join(", "))} – unreachable</span>`);
  h += kv("IP", ipTxt.join("<br>")) + ipv6Box(n) + kv("Platform", esc(n.platform || "–"));
  if (P("l3")) h += routingNodeExtra(n);
  if (n.version) h += kv("Software", esc((n.os === "nxos" ? "NX-OS " : "") + n.version) +
    (n.driver ? ` <span class="muted">· driver ${esc(n.driver)}</span>` : ""));
  const vpn = ((S.data.analysis.vpc || {}).nodes || {})[n.id];
  if (vpn) {
    const dm = (S.data.analysis.vpc.domains || []).find((x) => x.domain === vpn.domain) || { vpcs: [], warnings: [] };
    h += kv("vPC", `Domain ${esc(vpn.domain)} · ${esc(vpn.role || "?")} · peer ${esc(vpn.peer || "not polled")}<br>` +
      dm.vpcs.map((v) => { const x = v.peers[n.id]; return x ? `<span class="${x.status === "up" && x.consistency === "success" ? "" : "up"}">vPC ${v.id} ${esc(short(v.port))} ${esc(x.status)}</span>` : ""; }).filter(Boolean).join(" · ") +
      dm.warnings.map((w) => `<br><span style="color:${w.level === "crit" ? "#a32d2d" : "#854f0b"}">⚠ ${esc(w.text)}</span>`).join(""));
  }
  if (n.serial) h += kv("Serial number", esc(n.serial));
  if (n.gateway_for) h += kv("Default gateway", `for ${esc(n.gateway_for.join(", "))}${n.gateway_ips ? ` <span class="muted">(${esc(n.gateway_ips.join(", "))})</span>` : ""}`);
  const fs = P("l3") ? fhrpOf().groups.filter((g) => g.members.some((m) => m.node === n.id)) : [];
  for (const pr of new Set(fs.map((g) => g.proto))) {
    const by = (st) => fs.filter((g) => g.proto === pr && g.members.find((m) => m.node === n.id).state === st).map((g) => g.vlan ?? g.interface);
    const a = by("active"), b = by("standby");
    h += kv(pr, [a.length ? `Active: VLAN ${a.join(", ")}` : "", b.length ? `Standby: VLAN ${b.join(", ")}` : ""].filter(Boolean).join("<br>") || "–");
  }
  if (n.gw_group) h += gwGroupBox(n);
  if (n.uptime) h += kv("Uptime", esc(n.uptime));
  if (n.mac) h += kv("MAC", esc(n.mac));
  if (n.vendor) h += kv("Vendor", esc(n.vendor));
  if (n.detected_via) h += kv("Detected via", esc(n.detected_via));
  if (n.note) h += kv("Note", esc(n.note));
  if (n.stp && n.stp.mode && n.stp.mode !== "unknown") h += kv("STP mode", esc(n.stp.mode));
  if (n.lldp_off) h += kv("LLDP", '<span style="color:#185FA5">off – devices of other vendors are not visible here</span>');
  const stk = stackOf(n.id);
  if (stk) {
    h += `<div style="margin-top:8px"><b>${stk.type === "svl" ? "StackWise Virtual" + (stk.domain ? " · Domain " + stk.domain : "")
      : stk.type === "ha" ? "HA SSO · " + stk.members.length + " chassis" : "Stack · " + stk.members.length + " Member"}</b>
      ${stk.ring_ok === false ? ' <span class="up">ring open</span>' : stk.ring_ok ? ' <span class="ok">ring closed</span>' : ""}</div>
      <table class="t"><tr><th>No.</th><th>Role</th><th>Prio</th><th>Model</th><th>Serial</th><th>State</th></tr>
      ${stk.members.map((m) => `<tr><td>${m.num}</td><td>${esc(m.role)}</td><td>${m.priority ?? ""}</td><td>${esc(m.model || "")}</td><td>${esc(m.serial || "")}</td><td class="${m.state !== "Ready" ? "up" : ""}">${esc(m.state)}</td></tr>`).join("")}</table>`;
    if (stk.type === "ha") {
      const ha = stk.ha || {};
      h += kv("Redundancy", `${esc((ha.mode || "?").toUpperCase())} · peer <span class="${ha.ok ? "ok" : "up"}">${esc(ha.peer_state || "?")}</span>`);
    }
    const up = Object.entries(stk.uplinks || {});
    if (up.length) h += kv("Uplinks per member", esc(up.map(([k, v]) => `${k}: ${v.map(short).join(", ")}`).join(" · ")));
    if (stk.type === "svl") {
      h += kv("SVL links", esc(Object.entries(stk.svl_links || {}).map(([k, v]) => `${k}: ${v.map(short).join(", ")}`).join(" · ") || "–"));
      h += kv("Dual-active detection", esc((stk.dad || []).map((d) => `${d.member}: ${short(d.port)} ${d.status}`).join(" · ") || "not configured"));
    }
    h += stk.warnings.map((w) => `<div class="warn" style="margin:6px 0 0">${w.level === "crit" ? "✖" : "⚠"} ${esc(w.text)}</div>`).join("");
  }
  if (n.ap) {
    const a = n.ap;
    h += kv("Mode", a.flex ? `FlexConnect (local switching) · ${a.clients} wireless clients on the port` : "Local mode / no client MACs on the port");
    if (a.switch) h += kv("Connected to", `${esc(label(byId(a.switch)))} ${esc(short(a.port))}`);
    if (a.sources) h += kv("Sources", esc(a.sources.join(", ")));
    if (a.wlc_state) h += kv("WLC state", esc(a.wlc_state));
  }
  if (n.access && !n.managed) {
    const [t, c] = ACCESS_BADGE[n.access.status] || ["?", "#888"];
    h += kv("Status", `<span class="badge" style="background:${c}">${esc(t)}</span> ${esc(n.access.text)}`);
    h += kv("Possible cause", esc(n.access.hint));
    if (n.access.detail) h += kv("Message", `<span class="muted">${esc(n.access.detail)}</span>`);
    if ((n.access.seen_by || []).length) h += kv("Seen by", esc(n.access.seen_by.join(", ")));
    if (["auth", "enable"].includes(n.access.status) && n.ip && !SHARED) {
      h += `<div style="margin-top:10px;padding-top:8px;border-top:1px solid #eee"><b>Try other credentials</b>
        <div class="grid2" style="margin:6px 0">
          <label>Username <input id="rt-user" autocomplete="off"></label>
          <label>Password <input id="rt-pw" type="password" autocomplete="off"></label>
          <label class="full">Enable secret <small>(optional)</small> <input id="rt-en" type="password" autocomplete="off"></label>
        </div>
        <div id="rt-msg" class="msg" hidden></div>
        <button id="rt-go" class="primary" data-ip="${esc(n.ip)}">Retry</button>
        <p class="muted" style="margin:6px 0 0">Applies to ${esc(n.ip)} only. The network is rescanned with the existing credentials;
        these credentials are kept in memory only until YANT is stopped.</p></div>`;
    }
  }
  if (n.gateway_assumed) h += kv("Default gateway", `<span class="muted">${esc(n.gateway_assumed)}</span>`);
  if (n.router_id && P("l3")) h += kv("Router ID", esc(n.router_id));
  h += loginIpBox(n, fixedIp);
  if (P("l3")) h += routingNbCard(n);
  if (n.evidence && n.evidence.length) {
    h += `<div style="margin-top:8px"><b>Evidence</b><ul style="margin:4px 0 0 16px;padding:0">${n.evidence.map((e) => `<li>${esc(e)}</li>`).join("")}</ul></div>`;
  }
  if (n.inferred && String(n.id).startsWith("inf:") && !SHARED) {
    const T = (S.data.inference || {}).override_types || {};
    h += `<div style="margin-top:8px"><label class="chk">Correction: <select id="ov-sel" data-id="${esc(n.id)}">
      <option value="auto">automatic (${esc(n.label)})</option>
      ${Object.entries(T).map(([k, v]) => `<option value="${k}" ${n.override === k ? "selected" : ""}>${esc(v)}</option>`).join("")}</select></label></div>`;
  }
  if (part !== "all") return h;
  if (typeof rescanBox === "function") h += rescanBox(n);
  if (typeof cfgNodeBox === "function") h += cfgNodeBox(n);
  const ls = d.links.filter((l) => l.a === n.id || l.b === n.id);
  if (ls.length) {
    h += `<table class="t" style="margin-top:6px"><tr><th>Local</th><th>Neighbor</th><th>Port</th></tr>` +
      ls.map((l) => { const me = l.a === n.id; return `<tr><td>${esc(short(me ? l.a_if : l.b_if))}</td><td>${esc(label(byId(me ? l.b : l.a)))}</td><td>${esc(short(me ? l.b_if : l.a_if))}</td></tr>`; }).join("") + "</table>";
  }
  return h + "</div>";
}

// ------------------------------------------------------------------ Pan / Zoom / Drag
function applyT() { vp.setAttribute("transform", `translate(${S.t.x},${S.t.y}) scale(${S.t.k})`); }
function toWorld(e) { const r = svg.getBoundingClientRect(); return { x: (e.clientX - r.left - S.t.x) / S.t.k, y: (e.clientY - r.top - S.t.y) / S.t.k }; }
function fitView() {
  if (S.view === "poe" || S.view === "overview") return;
  if (S.view === "routing") return fitRouting();
  const ids = visNodes().map((n) => n.id).filter((id) => S.pos[id]);
  if (!ids.length) return;
  const ib = (typeof inetBoxes === "function" ? inetBoxes() : []).concat(typeof ALT !== "undefined" && altName() === "blocks" ? ALT.boxes : []);   // the internet cloud and the frames of the blocks belong to the plan
  const xs = ids.map((i) => S.pos[i].x).concat(ib.map((b) => b.x)), ys = ids.map((i) => S.pos[i].y).concat(ib.map((b) => b.y));
  const x0 = Math.min(...xs) - 40, y0 = Math.min(...ys) - 40;
  const x1 = Math.max(...ids.map((i) => S.pos[i].x + sizeOf(i).w), ...ib.map((b) => b.x + b.w)) + 40, y1 = Math.max(...ids.map((i) => S.pos[i].y + sizeOf(i).h), ...ib.map((b) => b.y + b.h)) + 40;
  const r = svg.getBoundingClientRect();
  const k = Math.min(r.width / (x1 - x0), r.height / (y1 - y0), 1.5);
  S.t = { k, x: (r.width - (x1 - x0) * k) / 2 - x0 * k, y: (r.height - (y1 - y0) * k) / 2 - y0 * k };
  applyT();
}
function zoom(f, cx, cy) {
  const r = svg.getBoundingClientRect();
  cx = cx ?? r.width / 2; cy = cy ?? r.height / 2;
  const k = Math.max(0.15, Math.min(3, S.t.k * f));
  S.t.x = cx - (cx - S.t.x) * (k / S.t.k); S.t.y = cy - (cy - S.t.y) * (k / S.t.k); S.t.k = k; applyT();
}
svg.addEventListener("wheel", (e) => { e.preventDefault(); const r = svg.getBoundingClientRect(); zoom(e.deltaY < 0 ? 1.12 : 1 / 1.12, e.clientX - r.left, e.clientY - r.top); }, { passive: false });

// the plan only – the sidebar stays as it is (e.g. a note being written)
function redrawPlan() {
  renderNodes(); renderLinks(); viewAfterRender();
  if (typeof lookAfterRender === "function") lookAfterRender();
  if (typeof cmpDraw === "function") cmpDraw(true);
}
let drag = null;
function startDrag(e, id, g) {
  if (typeof altStartDrag === "function" && altStartDrag(e, id, g)) return;      // Blocks / Tree: own rules (altmap.js)
  e.stopPropagation();
  g.setPointerCapture(e.pointerId);
  const w = toWorld(e);
  drag = { id, g, ox: w.x - S.pos[id].x, oy: w.y - S.pos[id].y, sx: e.clientX, sy: e.clientY, moved: false, from: { ...S.pos[id] } };
  g.onpointermove = (ev) => {
    if (!drag) return;
    if (Math.abs(ev.clientX - drag.sx) + Math.abs(ev.clientY - drag.sy) > 3) drag.moved = true;
    if (!drag.moved) return;
    const p = toWorld(ev);
    S.pos[id] = { x: Math.round((p.x - drag.ox) / SNAP) * SNAP, y: Math.round((p.y - drag.oy) / SNAP) * SNAP };
    g.setAttribute("transform", `translate(${S.pos[id].x},${S.pos[id].y})`);
    renderLinks();
    viewAfterRender();                                        // labels of the view and compare marks follow the device
    if (typeof cmpDraw === "function") cmpDraw(true);
  };
  g.onpointerup = (ev) => {
    g.onpointermove = g.onpointerup = null;
    // into another tier band: look.js snaps the device into the row and saves the tier (Alt: free)
    if (drag && drag.moved) {
      if (!(typeof bandDrop === "function" && bandDrop(id, ev, drag.from))) {
        savePositions(false);
        redrawPlan();     // bands, chips, labels and marks at the new place
      }
    }
    else { S.sel = S.sel === id ? null : id; render(); }
    drag = null;
  };
}
let pan = null;
svg.addEventListener("pointerdown", (e) => {
  if (e.target.closest(".node") || e.target.classList.contains("hit")) return;
  pan = { x: e.clientX, y: e.clientY, tx: S.t.x, ty: S.t.y, moved: false };
  svg.classList.add("panning"); svg.setPointerCapture(e.pointerId);
});
svg.addEventListener("pointermove", (e) => {
  if (!pan) return;
  if (Math.abs(e.clientX - pan.x) + Math.abs(e.clientY - pan.y) > 3) pan.moved = true;
  S.t.x = pan.tx + e.clientX - pan.x; S.t.y = pan.ty + e.clientY - pan.y; applyT();
});
svg.addEventListener("pointerup", () => {
  if (pan && !pan.moved && (S.sel || S.selLink)) { S.sel = null; S.selLink = null; render(); }
  pan = null; svg.classList.remove("panning");
});

let saveTimer = null;
function savePositions(ack) {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => fetch("/api/layout", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ positions: S.planPos || S.pos, ack_new: ack }) }), 300);
}

// ------------------------------------------------------------------ view groups (Layer 2, Health): a button with a menu
// The group shows the active view of it and the sum of its counters; the menu is placed with position: fixed because
// the tab bar scrolls sideways (overflow) and would cut it off.
function tabGroupsSync() {
  document.querySelectorAll("#tabs .tgrp").forEach((g) => {
    const on = g.querySelector(".tg-menu button.on"), tg = g.querySelector(".tg");
    tg.classList.toggle("act", !!on);
    tg.querySelector(".tg-cur").textContent = on ? [...on.childNodes].filter((x) => x.nodeType === 3).map((x) => x.textContent).join("").trim() : "";
    let n = 0, red = false;
    g.querySelectorAll(".tg-menu .nb").forEach((x) => { if (!x.hidden) { n += +x.textContent || 0; red = red || x.classList.contains("red"); } });
    const nb = tg.querySelector(".nb");
    nb.textContent = n ? String(n) : ""; nb.className = "nb " + (red ? "red" : "amb"); nb.hidden = !n;
  });
}
function tabMenuClose() { document.querySelectorAll("#tabs .tg-menu").forEach((m) => { m.hidden = true; }); document.querySelectorAll("#tabs .tg.open").forEach((b) => b.classList.remove("open")); }
document.querySelectorAll("#tabs .tg").forEach((b) => (b.onclick = (e) => {
  e.stopPropagation();
  const m = b.parentElement.querySelector(".tg-menu"), was = !m.hidden;
  tabMenuClose();
  if (was) return;
  const r = b.getBoundingClientRect();
  m.style.left = Math.max(4, Math.min(r.left, window.innerWidth - 230)) + "px";
  m.style.top = (r.bottom - 2) + "px";
  m.hidden = false; b.classList.add("open");
}));
document.addEventListener("pointerdown", (e) => { if (!e.target.closest(".tgrp")) tabMenuClose(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") tabMenuClose(); });
window.addEventListener("resize", tabMenuClose);
$("tabs").addEventListener("scroll", tabMenuClose);

// ------------------------------------------------------------------ buttons
document.querySelectorAll("#tabs button[data-view]").forEach((b) => (b.onclick = () => {
  tabMenuClose();
  const was = S.view; S.view = b.dataset.view; render();
  if ((was === "routing") !== (S.view === "routing")) fitView();
}));
// narrow windows: the tabs scroll sideways – also with the mouse wheel
$("tabs").addEventListener("wheel", (e) => {
  const t = $("tabs");
  if (t.scrollWidth <= t.clientWidth || Math.abs(e.deltaX) > Math.abs(e.deltaY)) return;
  t.scrollLeft += e.deltaY; e.preventDefault();
}, { passive: false });
$("btn-fit").onclick = () => fitView();
$("btn-zoomin").onclick = () => zoom(1.2);
$("btn-zoomout").onclick = () => zoom(1 / 1.2);
$("chk-ports").onchange = (e) => { S.ports = e.target.checked; render(); };
$("chk-endpoints").onchange = (e) => { S.endpoints = e.target.checked; render(); };
$("chk-servers").onchange = (e) => { S.servers = e.target.checked; render(); };
$("chk-phones").onchange = (e) => { S.phones = e.target.checked; render(); };
$("chk-loops").onchange = (e) => { S.loops = e.target.checked; render(); };
$("chk-loopspot").onchange = (e) => { S.loopsPot = e.target.checked; render(); };
$("chk-aps").onchange = (e) => { S.aps = e.target.checked; render(); };
$("chk-inferred").onchange = (e) => { S.inferred = e.target.checked; render(); };
$("chk-l3").onchange = (e) => { S.l3 = e.target.checked; render(); };
$("chk-fhrp").onchange = (e) => { S.fhrp = e.target.checked; render(); };
$("btn-auto").onclick = async () => {
  if (!S.data || !confirm("Re-arrange all positions automatically? Your own adjustments will be lost.")) return;
  const r = await fetch("/api/layout/auto", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  if (r.ok) { S.pos = (await r.json()).positions; S.data.new_nodes = []; render(); fitView(); }
};

let expKind = "drawio";
function openExport(kind) {
  if (!S.data) return;
  expKind = kind;
  $("exp-title").textContent = kind === "drawio" ? "Export for draw.io" : "Export for Cisco CML";
  $("exp-icons-row").hidden = kind !== "drawio";
  $("exp-endpoints").checked = S.endpoints || S.phones || S.servers;
  $("exp-aps").checked = S.aps;
  $("exp-inferred").checked = S.inferred;
  $("exp-loops").checked = S.loops;
  $("exp-loopspot").checked = S.loopsPot;
  $("exp-loops-row").hidden = $("exp-loopspot-row").hidden = kind !== "drawio";
  $("exp-hint").textContent = kind === "drawio"
    ? "Pages: Topology, STP per VLAN group, VTP, Interface Errors. Positions as in the diagram. Open in draw.io via File → Open."
    : "CML lab as YAML with startup configuration (hostname, VLANs, VTP, STP, trunks, port-channels). Import in CML via Labs → Import. Node definitions and lab version in inventory.yaml (section cml).";
  $("dlg-export").showModal();
}
$("btn-drawio").onclick = () => { $("menu-export").hidden = true; busyRun("Exporting to draw.io …", exportDrawio); };   // export.js: the view as shown
$("btn-eplist").onclick = () => { $("menu-export").hidden = true; epExport(); };      // locate.js
$("btn-crt").onclick = () => { $("menu-export").hidden = true; openSecureCRT(); };      // securecrt.js
$("btn-html").onclick = () => { $("menu-export").hidden = true; exportHtml(); };      // export.js: share.py builds it
$("btn-report").onclick = () => { $("menu-export").hidden = true; busyRun("Building the report …", openReport); };    // report.js
$("btn-export").onclick = (e) => { e.stopPropagation(); $("menu-export").hidden = !$("menu-export").hidden; };
document.addEventListener("click", (e) => {
  if (!e.target.closest(".menu-wrap")) $("menu-export").hidden = true;
  if (!e.target.closest("#search")) $("q-res").hidden = true;
});
$("exp-go").onclick = () => {
  const q = `?endpoints=${$("exp-endpoints").checked ? 1 : 0}&aps=${$("exp-aps").checked ? 1 : 0}` +
    `&inferred=${$("exp-inferred").checked ? 1 : 0}&icons=${$("exp-icons").checked ? 1 : 0}` +
    `&loops=${$("exp-loops").checked ? 1 : 0}&loopspot=${$("exp-loopspot").checked ? 1 : 0}`;
  window.location.href = `/api/export/${expKind}${q}`;
};

// ------------------------------------------------------------------ scan dialog (hostname + credentials)
let SET = {};
function msg(text, kind) { const m = $("scan-msg"); m.hidden = !text; m.className = "msg " + (kind || "info"); m.textContent = text || ""; }
let JTRUST = "";   // host key fingerprint of the jumphost confirmed by the user (sent along until saved)
const smode = () => (document.querySelector('input[name="f-smode"]:checked') || {}).value || "cdp";
function formBody() {
  return { scan_mode: smode(), targets: $("f-targets").value, target_neighbors: $("f-tnb").checked,
    seeds: $("f-seeds").value, username: $("f-user").value.trim(), password: $("f-pw").value,
    enable: $("f-en").value, scope: $("f-scope").value, skip_hosts: $("f-skip").value, max_hops: $("f-hops").value.trim(), read_routing: $("f-routing").checked, wlc: $("f-wlc").value, save: $("f-save").checked,
    jump_host: $("f-jhost").value.trim(), jump_user: $("f-juser").value.trim(), jump_password: $("f-jpw").value,
    jump_trust: JTRUST, workers: WK, login_protection: LP,
    mode: S.data && !$("f-mode-wrap").hidden ? (document.querySelector('input[name="f-mode"]:checked') || {}).value || "full" : "full" };
}
["f-jhost", "f-juser"].forEach((id) => $(id).addEventListener("input", () => { JTRUST = ""; $("f-jtrust-box").hidden = true; }));

// sections of the scan dialog: a one-line summary while closed
const clip = (s, n = 48) => { s = String(s || "").trim(); return s.length > n ? s.slice(0, n - 1) + "…" : s; };
const skipN = () => $("f-skip").value.split(/[\s,;]+/).filter(Boolean).length;
function refreshSums() {
  const ips = smode() === "ips", sc = $("f-scope").value.trim(), h = $("f-hops").value.trim();
  const jh = $("f-jhost").value.trim(), ju = $("f-juser").value.trim(), wlc = $("f-wlc").value.trim();
  $("acc-scope-sum").textContent = [ips ? ($("f-tnb").checked ? "List + CDP/LLDP neighbours (1 hop)" : "Only the listed addresses")
    : `${sc ? clip(sc, 30) : "All networks"} · ${h !== "" ? "max. " + h + " hops" : "no hop limit"}`, skipN() && `${skipN()} name pattern(s) excluded`, `${WK} parallel SSH-Sessions`, `login protection ${LP}`].filter(Boolean).join(" · ");
  $("acc-data-sum").textContent = [$("f-routing").checked && "Routing tables", wlc && "WLC " + clip(wlc, 24)].filter(Boolean).join(" · ") || "Basic data";
  $("acc-conn-sum").textContent = jh ? `${ju ? ju + "@" : ""}${clip(jh, 32)}` : "None – direct connection";
}
function revealField(id) {
  const el = $(id);
  const d = el.closest("details"); if (d) d.open = true;
  el.focus();
}
["input", "change"].forEach((ev) => $("scan-form").addEventListener(ev, refreshSums));

// scan speed = parallel SSH sessions (inventory.yaml 'workers'); presets plus a custom value 1–32
const SPEED = { 4: "Gentle: for slow WAN links or a strict TACACS/RADIUS server.", 8: "Good default for most networks.",
  16: "Faster for large access layers; watch AAA load. Via a jumphost or a slow AAA server, 8 is the safer option." };
let WK = 8, WK_MAX = 32;
function workersHint(n) {
  if (n > 16) return ["Many logins at once: load on TACACS/ISE, possible IPS alarms, and more failed logins before the " +
    "scan stops if some switches use other credentials.", "warn crit"];
  if (n > 12) return [SPEED[16], "warn"];
  return [SPEED[n] || (n < 4 ? "Very gentle: the scan takes noticeably longer." : "Custom value."), ""];
}
function setWorkers(n, custom) {
  WK = Math.max(1, Math.min(WK_MAX, Math.round(+n) || 8));
  const preset = !custom && SPEED[WK];
  document.querySelectorAll("#f-speed button").forEach((b) => b.classList.toggle("on", preset ? +b.dataset.n === WK : b.dataset.n === "0"));
  $("f-workers").hidden = !!preset;
  if (!preset && +$("f-workers").value !== WK) $("f-workers").value = WK;
  const [t, w] = workersHint(WK);
  $("f-speed-hint").textContent = t; $("f-speed-hint").className = ("muted " + w).trim();
  refreshSums();
}
const LP_LEVELS = ["strict", "normal", "off"];
let LP = "normal";
function setLP(k) {
  LP = LP_LEVELS.includes(k) ? k : "normal";
  document.querySelectorAll("#f-lp button").forEach((b) => b.classList.toggle("on", b.dataset.k === LP));
  document.querySelectorAll(".lp-opt").forEach((o) => o.classList.toggle("on", o.dataset.k === LP));
  refreshSums();
}
document.querySelectorAll("#f-lp button").forEach((b) => b.addEventListener("click", () => { if (!b.disabled) setLP(b.dataset.k); }));
document.querySelectorAll("#f-speed button").forEach((b) => (b.onclick = () => {
  const n = +b.dataset.n;
  if (n) setWorkers(n);
  else { setWorkers(+$("f-workers").value || WK, true); $("f-workers").focus(); $("f-workers").select(); }
}));
$("f-workers").addEventListener("input", () => { const v = $("f-workers").value.trim(); if (v) setWorkers(v, true); });
$("f-workers").addEventListener("change", () => setWorkers($("f-workers").value || WK, true));
function showHostKey(hk) {
  $("f-jtrust-box").hidden = false;
  $("f-jtrust").hidden = !!hk.changed;
  $("f-jtrust-text").innerHTML = hk.changed
    ? `<b>The host key of ${esc(hk.host)} has changed!</b><br><span class="fp">${esc(hk.fingerprint)}</span><br>` +
      `The connection was refused (possible man-in-the-middle). If the key was changed on purpose, remove the old entry ` +
      `from data/known_hosts (or ~/.ssh/known_hosts).`
    : `Unknown host key of the jumphost <b>${esc(hk.host)}</b>:<br><span class="fp">${esc(hk.fingerprint)}</span><br>` +
      `Compare it with the jumphost (e.g. <code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code>) before trusting it. ` +
      `It is then stored in data/known_hosts.`;
  // after trusting: repeat what was clicked – Test connection or Start scan
  $("f-jtrust").onclick = () => {
    JTRUST = hk.fingerprint; $("f-jtrust-box").hidden = true;
    if (hk.then === "scan") $("scan-form").requestSubmit(); else $("scan-test").click();
  };
}
// scope entries as in scope.py: 198.51.100.0/24, 198.51.100.1-35, 198.51.100.1-198.51.100.35, 198.51.100.32, !…
const scopeEntries = (v) => String(v || "").replace(/!\s+/g, "!").replace(/\s*-\s*/g, "-").split(/[,;\s]+/).filter(Boolean);
function scopeOk(x) {
  const ip = (a) => /^\d{1,3}(\.\d{1,3}){3}$/.test(a) && a.split(".").every((o) => +o <= 255);
  const num = (a) => a.split(".").reduce((n, o) => n * 256 + +o, 0);
  const e = x.replace(/^!/, "");
  let m;
  if ((m = e.match(/^(.+)\/(\d{1,2})$/))) return ip(m[1]) && +m[2] <= 32;
  if ((m = e.match(/^(.+)-(\d{1,3})$/)) && ip(m[1])) return +m[2] <= 255 && +m[2] >= +m[1].split(".")[3];
  if ((m = e.match(/^(.+)-(.+)$/))) return ip(m[1]) && ip(m[2]) && num(m[2]) >= num(m[1]);
  return ip(e);
}
// IP list: count the addresses like scope.expand() (exclusions removed, network/broadcast left out)
const T_LIMIT = 4096;
function ipNum(a) { return a.split(".").reduce((n, o) => n * 256 + +o, 0); }
function ipStr(n) { return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join("."); }
function entryRange(e) {
  let m;
  if ((m = e.match(/^(.+)\/(\d{1,2})$/))) {
    const p = +m[2], size = 2 ** (32 - p), base = Math.floor(ipNum(m[1]) / size) * size;
    return size > 2 ? [base + 1, base + size - 2] : [base, base + size - 1];
  }
  if ((m = e.match(/^(.+)-(\d{1,3})$/)) && !m[1].includes("-") && /^\d{1,3}(\.\d{1,3}){3}$/.test(m[1])) {
    const a = ipNum(m[1]); return [a, a - (a & 255) + +m[2]];
  }
  if ((m = e.match(/^(.+)-(.+)$/))) return [ipNum(m[1]), ipNum(m[2])];
  const a = ipNum(e); return [a, a];
}
function targetInfo(v) {
  const ents = scopeEntries(v), bad = ents.filter((x) => !scopeOk(x));
  if (bad.length) return { bad };
  const inc = ents.filter((x) => !x.startsWith("!")).map((x) => ({ e: x, r: entryRange(x) }));
  const exc = ents.filter((x) => x.startsWith("!")).map((x) => ({ e: x, r: entryRange(x.slice(1)) }));
  const seen = new Set();
  let over = false;
  for (const { r } of inc) {
    if (r[1] - r[0] + 1 > T_LIMIT) { over = true; break; }
    for (let a = r[0]; a <= r[1]; a++) if (!exc.some((x) => a >= x.r[0] && a <= x.r[1])) seen.add(a);
    if (seen.size > T_LIMIT) { over = true; break; }
  }
  const excCount = exc.map(({ e, r }) => {
    let n = 0;
    for (const { r: ri } of inc) n += Math.max(0, Math.min(r[1], ri[1]) - Math.max(r[0], ri[0]) + 1);
    return { e, n };
  });
  return { inc: inc.map(({ e, r }) => ({ e, n: r[1] - r[0] + 1 })), exc: excCount, total: over ? null : seen.size, over };
}
function renderTargets() {
  const box = $("f-tprev"), v = $("f-targets").value;
  if (!v.trim()) { box.innerHTML = '<span class="muted">e.g. 198.51.100.0/24, 192.0.2.1-35, 203.0.113.5 – exclusions with a leading !</span>'; return; }
  const t = targetInfo(v);
  if (t.bad) { box.innerHTML = `<span class="tchip bad">${esc(t.bad[0])} – invalid</span><span class="muted">allowed: 198.51.100.0/24, 198.51.100.1-35, 198.51.100.1-198.51.100.35, 198.51.100.32, !…</span>`; return; }
  const sec = t.total == null ? 0 : Math.ceil(t.total / 64);
  box.innerHTML = t.inc.map((x) => `<span class="tchip">${esc(x.e)} <b>${x.n.toLocaleString()}</b></span>`).join("") +
    t.exc.map((x) => `<span class="tchip ex">${esc(x.e)} <b>−${x.n.toLocaleString()}</b></span>`).join("") +
    `<span class="grow"></span>` + (t.over ? `<span class="pct-crit">more than ${T_LIMIT.toLocaleString()} addresses – please split the scan</span>`
      : `<span><b>${t.total.toLocaleString()} address${t.total === 1 ? "" : "es"}</b> · port check ≈ ${sec < 60 ? sec + " s" : Math.ceil(sec / 60) + " min"}</span>`);
}
$("f-targets").addEventListener("input", () => { $("f-targets").classList.remove("bad"); msg(""); renderTargets(); });
function applyScanMode() {
  const m = smode();
  document.querySelectorAll("#dlg-scan .sm-cdp").forEach((x) => (x.hidden = m !== "cdp"));
  document.querySelectorAll("#dlg-scan .sm-ips").forEach((x) => (x.hidden = m !== "ips"));
  $("mc-cdp").classList.toggle("on", m === "cdp"); $("mc-ips").classList.toggle("on", m === "ips");
  if (m === "ips") renderTargets();
  msg("");
  refreshSums();
}
document.querySelectorAll('input[name="f-smode"]').forEach((r) => (r.onchange = () => { applyScanMode(); (smode() === "ips" ? $("f-targets") : $("f-seeds")).focus(); }));
function validate() {
  const ips = smode() === "ips";
  const need = ips ? [["f-targets", "Please enter the networks, ranges or IP addresses to scan."]]
    : [["f-seeds", "Please enter the hostname or IP of the seed switch."]];
  if (!SET.demo) {
    need.push(["f-user", "Please enter a username."]);
    if (!SET.password_from_env) need.push(["f-pw", "Please enter a password."]);
  }
  for (const [id] of need) $(id).classList.remove("bad");
  for (const [id, text] of need) if (!$(id).value.trim()) { revealField(id); $(id).classList.add("bad"); $(id).focus(); msg(text, "err"); return false; }
  if (ips) {
    const t = targetInfo($("f-targets").value);
    if (t.bad || t.over || !t.total) revealField("f-targets");
    if (t.bad) { $("f-targets").classList.add("bad"); msg(`Invalid entry: ${t.bad[0]} – e.g. 198.51.100.0/24, 198.51.100.1-35, 198.51.100.32, !198.51.99.0/24`, "err"); return false; }
    if (t.over) { $("f-targets").classList.add("bad"); msg(`More than ${T_LIMIT} addresses – please split the scan.`, "err"); return false; }
    if (!t.total) { $("f-targets").classList.add("bad"); msg("The list contains no address (everything excluded?).", "err"); return false; }
    msg("");
    return true;
  }
  const badSkip = $("f-skip").value.split(/[\s,;]+/).filter((x) => x && !/^[A-Za-z0-9_.*?\-\[\]!]+$/.test(x));
  if (badSkip.length) { revealField("f-skip"); $("f-skip").classList.add("bad"); msg(`Do not log in to: '${badSkip[0]}' is not a host name pattern (letters, digits, - _ . and * ?).`, "err"); return false; }
  $("f-skip").classList.remove("bad");
  const bad = scopeEntries($("f-scope").value).filter((x) => !scopeOk(x));
  if (bad.length) { revealField("f-scope"); $("f-scope").classList.add("bad"); msg(`Invalid entry: ${bad[0]} – e.g. 198.51.100.0/24, 198.51.100.1-35, 198.51.100.32, !198.51.99.0/24`, "err"); return false; }
  $("f-scope").classList.remove("bad");
  const hops = $("f-hops").value.trim();
  if (hops && !/^\d{1,2}$/.test(hops)) { revealField("f-hops"); $("f-hops").classList.add("bad"); msg("Max. hops: a number from 0 to 99 (empty = no limit)", "err"); return false; }
  $("f-hops").classList.remove("bad");
  msg("");
  return true;
}
["f-seeds", "f-user", "f-pw", "f-scope", "f-skip", "f-hops"].forEach((id) => $(id).addEventListener("input", () => { $(id).classList.remove("bad"); msg(""); }));
function setBusy(b) {
  ["f-seeds", "f-user", "f-pw", "f-en", "f-wlc", "f-scope", "f-skip", "f-hops", "f-routing", "f-save", "f-jhost", "f-juser", "f-jpw",
   "f-targets", "f-tnb", "f-workers", "scan-test", "scan-start"].forEach((id) => ($(id).disabled = b));
  document.querySelectorAll("#f-speed button, #f-lp button").forEach((x) => (x.disabled = b));
  document.querySelectorAll('input[name="f-smode"]').forEach((r) => (r.disabled = b));
}
async function openScan() {
  try { SET = await (await fetch("/api/settings")).json(); } catch (e) { SET = {}; }
  $("f-seeds").value = (SET.seeds || []).join(", ");
  $("f-scope").value = (SET.scope || []).join(", ");
  $("f-skip").value = (SET.skip_hosts || []).join(", ");
  $("f-hops").value = SET.max_depth == null ? "" : SET.max_depth;
  $("f-targets").value = (SET.targets || []).join(", ");
  $("f-tnb").checked = !!SET.target_neighbors;
  const mr = document.querySelector(`input[name="f-smode"][value="${SET.scan_mode === "ips" ? "ips" : "cdp"}"]`); if (mr) mr.checked = true;
  applyScanMode();
  $("f-routing").checked = !!SET.read_routing;
  $("f-wlc").value = SET.wlc || "";
  $("f-user").value = SET.username || "";
  const J = SET.jumphost || {};
  $("f-jhost").value = J.host || ""; $("f-juser").value = J.username || "";
  $("f-jpw").value = ""; $("f-jpw").placeholder = J.password_from_env ? "from environment variable" : "";
  $("f-jtrust-box").hidden = true; JTRUST = "";
  $("acc-conn").hidden = !!SET.demo;               // no jumphost in demo mode
  const w = Math.round(+SET.workers) || 8;
  WK_MAX = Math.max(32, w);                       // a higher value from inventory.yaml stays selectable
  $("f-workers").max = WK_MAX;
  setWorkers(w, !SPEED[w]);
  setLP(SET.login_protection || "normal");
  $("f-pw").value = ""; $("f-en").value = "";
  $("f-pw").placeholder = SET.demo ? "not needed in demo mode" : SET.password_from_env ? "from environment variable" : "";
  document.querySelectorAll("#dlg-scan details.acc").forEach((d) => (d.open = false));
  refreshSums();
  $("scan-hint").textContent = SET.demo
    ? "Demo mode: simulated outputs are loaded. Username and password are not required."
    : "Only show commands are executed via SSH – nothing is configured.";
  $("scan-log").textContent = ""; msg(""); setBusy(false);
  // Paramiko 5: older switches (SHA-1 only) cannot be scanned – say so before the scan, not only per device after it
  $("scan-pmk").hidden = true;
  if (!SET.demo && typeof aboutFetch === "function") aboutFetch().then((a) => {
    if (!a.paramiko_too_new) return;
    $("scan-pmk").innerHTML = `<b>Paramiko ${esc(a.paramiko)} installed</b> – older switches (2960/2960X, IOS 15.x) cannot be scanned: they only offer SHA-1 SSH algorithms. Run <code>pip install "paramiko&lt;5"</code> and restart YANT.`;
    $("scan-pmk").hidden = false;
  }).catch(() => {});
  // quick scan only if there is already a scan
  $("f-mode-wrap").hidden = !(S.data && S.data.nodes.some((n) => n.managed));
  const q = document.querySelector('input[name="f-mode"][value="quick"]'); if (q) q.checked = true;
  $("dlg-scan").showModal();
  const ipm = smode() === "ips";
  (ipm ? $("f-targets") : $("f-seeds")).value.trim() ? $(SET.demo ? "scan-start" : $("f-user").value ? "f-pw" : "f-user").focus()
    : (ipm ? $("f-targets") : $("f-seeds")).focus();
}
$("btn-scan").onclick = openScan;
$("scan-close").onclick = () => $("dlg-scan").close();
$("scan-test").onclick = async () => {
  if (!validate()) return;
  setBusy(true); msg("Connecting …", "info");
  try {
    const r = await (await fetch("/api/test-login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(formBody()) })).json();
    if (r.ok) msg(`✓ Login to ${r.hostname} (${r.ip})${r.jumphost ? " via jumphost " + r.jumphost : ""} successful · ` +
      `${r.os || ""} · ${r.model || "model unknown"} · ${r.version || ""} · ${r.cdp_neighbors} CDP neighbors`, "ok");
    else {
      msg(r.error || "Login failed", "err");
      if (r.hostkey) showHostKey(r.hostkey);
    }
  } catch (e) { msg("Server unreachable", "err"); }
  setBusy(false);
};
$("scan-form").onsubmit = async (e) => {
  e.preventDefault();
  if (!validate()) return;
  setBusy(true); msg("Scan running …", "info");
  const r = await fetch("/api/discover", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(formBody()) });
  const j = await r.json();
  if (!r.ok && r.status !== 409) {
    msg(j.error || "Error", "err"); setBusy(false);
    if (j.hostkey) showHostKey(Object.assign({ then: "scan" }, j.hostkey));     // unknown jumphost key: ask first
    return;
  }
  $("f-pw").value = ""; $("f-en").value = ""; $("f-jpw").value = "";
  // the dialog closes – the progress continues in the chip at the bottom left, the plan stays usable
  setBusy(false); msg("", "info"); $("dlg-scan").close();
  prgWatch((st) => {
    const m = st.error && /jumphost (\S+): unknown host key \S+ (SHA256:[A-Za-z0-9+/]+)/.exec(st.error);
    if (m) { openScan(); msg(st.error, "err"); showHostKey({ host: m[1], fingerprint: m[2] }); }
  });
};

window.addEventListener("resize", () => S.data && applyT());
// after all scripts: they add their parts (cloud, Blocks / Tree …) to render()
if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", () => load(), { once: true }); else load();


// ------------------------------------------------------------------ header bar, layers panel, search
document.querySelectorAll("[data-ic]").forEach((el) => (el.innerHTML = IC[el.dataset.ic] || ""));

// empty plan (first start, after archiving): no counters left over from the previous network map
function updateCountsEmpty() {
  document.querySelectorAll("#tabs .nb").forEach((x) => { x.textContent = ""; x.hidden = true; });
  document.querySelectorAll("#layers .nb").forEach((x) => { x.textContent = ""; });
  $("lk-ep-note").hidden = true;
  tabGroupsSync();
}
function setNb(id, n, cls) { const el = $(id); el.textContent = n ? String(n) : ""; el.className = "nb " + cls; el.hidden = !n; }
function updateCounts() {
  const d = S.data, a = d.analysis, cnt = (f) => d.nodes.filter(f).length;
  const lp = a.loops.areas || [];
  $("cnt-l3").textContent = (Object.keys((a.l3 || {}).links || {}).length + Object.keys((a.l3 || {}).svi_links || {}).length +
    ((a.l3 || {}).virtual || []).length) || "";
  $("cnt-aps").textContent = cnt((n) => n.type === "ap") || "";
  $("cnt-inf").textContent = cnt((n) => INFERRED_TYPES.has(n.type)) || "";
  $("cnt-dev").textContent = cnt((n) => ENDPOINT_TYPES.has(n.type)) || "";
  $("cnt-srv").textContent = cnt(isServer) || "";
  const ep = S.data.endpoints, note = $("lk-ep-note");      // end devices left out (endpoints.py)
  note.hidden = !(ep && ep.count);
  if (ep && ep.count) {
    note.textContent = `${ep.count} end devices (PCs, printers, cameras …) are left out` +
      (ep.ports && ep.ports.length ? ` · ${ep.ports.length} ports with several of them shown as unmanaged switch` : "");
    note.title = "Recognised by what they report via LLDP/CDP (capability 'Station' or none, few MACs on the port). " +
      "Keep one: add it under 'devices:' in inventory.yaml. All of them: 'endpoints: {filter: false}'.\n\n" +
      ep.names.slice(0, 40).join(", ") + (ep.names.length > 40 ? " …" : "");
  }
  $("cnt-phones").textContent = cnt((n) => n.type === "phone") || "";
  $("cnt-loops").textContent = lp.filter((x) => x.level === "loop").length || "";
  $("cnt-pot").textContent = lp.filter((x) => x.level !== "loop").length || "";
  // notes per view as counters on the tabs
  const nLoop = lp.filter((x) => x.level === "loop").length;
  const fc = (a.fhrp || {}).counts || {};
  const vc = (a.vpc || {}).counts || {};
  setNb("nb-topo", nLoop + (fc.crit || 0) + (fc.warn || 0) + (vc.crit || 0) + (vc.warn || 0), nLoop || fc.crit || vc.crit ? "red" : "amb");
  $("cnt-fhrp").textContent = ((a.fhrp || {}).groups || []).length || "";
  const stpW = (a.stp.warnings || []).length + groups().reduce((s, g) => s + (g.warnings || []).length + stpFhrpWarnings(g).length, 0);
  setNb("nb-stp", stpW, "amb");
  setNb("nb-vtp", (a.vtp.warnings || []).length, "amb");
  const ntc = (a.ntp || {}).counts || {};
  setNb("nb-ntp", (ntc.never || 0) + (ntc.lost || 0), ntc.never ? "red" : "amb");
  const hwW = ((a.hardware || {}).warnings || []).filter((w) => w.level !== "info");
  setNb("nb-hardware", hwW.length, hwW.some((w) => w.level === "crit") ? "red" : "amb");
  const pw = (a.poe.warnings || []);
  setNb("nb-poe", pw.length, pw.some((w) => w.level === "crit") ? "red" : "amb");
  const et = (a.errors || {}).totals || {};
  setNb("nb-errors", et.interfaces, et.crit ? "red" : "amb");
  const rA = a.routing || { domains: [] };
  const notAnn = rA.domains.reduce((n, d) => n + d.segments.filter((x) => x.announced === false).length, 0);
  const stc = (rA.statics || {}).counts || {};
  setNb("nb-routing", notAnn + (rA.rib_skipped || []).length + (stc.warn || 0) + (stc.crit || 0), stc.crit ? "red" : "amb");
  const tc = (a.trunks || {}).counts || {};
  setNb("nb-vlans", (tc.crit || 0) + (tc.warn || 0), tc.crit ? "red" : "amb");
  const uc = (a.uplinks || {}).counts || {};
  setNb("nb-uplinks", uc.warn || 0, "amb");
  const inv = ((a.inventory || {}).rows || []);
  const nc = inv.filter((r) => r.crash).length, no = inv.filter((r) => r.odd_version).length;
  setNb("nb-inventory", nc + no, nc ? "red" : "amb");
  const rc = (a.redundancy || {}).counts || {};
  setNb("nb-redundancy", (rc.crit || 0) + (rc.warn || 0), rc.crit ? "red" : "amb");
  tabGroupsSync();
  updateLayerCount();
}
function updateLayerCount() {
  const boxes = [...document.querySelectorAll("#layers input[type=checkbox]")];
  $("layers-cnt").textContent = `${boxes.filter((b) => b.checked).length}/${boxes.length}`;
}
document.querySelectorAll("#layers input[type=checkbox]").forEach((b) => b.addEventListener("change", updateLayerCount));
(function () {
  let c = false; try { c = localStorage.getItem("st.layers.collapsed") === "1"; } catch (e) {}
  $("layers").classList.toggle("collapsed", c);
  $("layers-hd").onclick = () => {
    const v = $("layers").classList.toggle("collapsed");
    try { localStorage.setItem("st.layers.collapsed", v ? "1" : "0"); } catch (e) {}
  };
})();

// search: devices (name, IP, platform, serial number) and ports (interfaces on links)
const TYPE_LBL = { switch: "Switch", router: "Router", firewall: "Firewall", gateway: "Gateway", ap: "AP", phone: "IP phone", wlc: "WLC",
  unmanaged: "Unmanaged", hub: "Hub", stp_switch: "Switch without CDP" };
function searchHits(q) {
  q = q.trim().toLowerCase();
  if (!q || !S.data) return [];
  const has = (v) => v && String(v).toLowerCase().includes(q), out = [];
  for (const n of S.data.nodes) {
    const inf = String(n.id).startsWith("inf:");   // inferred devices: inf:<switch>:<port>
    const at = inf ? String(n.id).split(":").slice(1) : null;
    const f = [label(n), inf ? null : n.hostname, n.ip, ...(n.ips || []), n.platform, n.serial].find(has);
    const sub = inf ? `on ${at[0]} ${at.slice(1).join(":")}${n.platform ? " · " + n.platform : ""}` : [n.ip, n.platform].filter(Boolean).join(" · ");
    if (f) out.push({ kind: "node", id: n.id, title: label(n), sub, ty: TYPE_LBL[n.type] || n.type, rank: has(label(n)) ? 0 : 1 });
    const gm = f ? null : grpOf(n).find((m) => has(m.ip));
    if (gm) out.push({ kind: "node", id: n.id, title: label(n), sub: `${gm.ip} · presumed ${n.gw_group.proto} member`, ty: TYPE_LBL[n.type] || n.type, rank: 1 });
  }
  for (const l of S.data.links) {
    for (const [me, ifn, peer, pif] of [[l.a, l.a_if, l.b, l.b_if], [l.b, l.b_if, l.a, l.a_if]]) {
      if (has(ifn) || has(short(ifn)) || l.members && l.members.some((m) => has(short(me === l.a ? m[0] : m[1]))))
        out.push({ kind: "link", id: l.id, node: me, title: `${label(byId(me))} ${short(ifn)}`, sub: `→ ${label(byId(peer))} ${short(pif)}`, ty: "Port", rank: 2 });
    }
  }
  for (const g of fhrpOf().groups) {
    if (g.vips.some(has)) out.push({ kind: "fhrp", id: g.key, nodes: g.members.map((m) => m.node), title: `${g.vips.join(", ")} (virtual)`,
      sub: `${g.proto} ${g.vlan != null ? "VLAN " + g.vlan : g.interface} · Active ${g.active.join(", ") || "–"}`, ty: g.proto, rank: 1 });
  }
  return out.sort((a, b) => a.rank - b.rank || a.title.localeCompare(b.title)).slice(0, 12);
}
const mark = (t, q) => { const i = t.toLowerCase().indexOf(q.trim().toLowerCase()); return i < 0 || !q.trim() ? esc(t) : esc(t.slice(0, i)) + "<mark>" + esc(t.slice(i, i + q.trim().length)) + "</mark>" + esc(t.slice(i + q.trim().length)); };
let qHits = [], qIdx = 0;
// what the endpoint search gets of the text in the field (palette.js: only the address after "locate")
const epArgOf = (q) => (typeof palEpArg === "function" ? palEpArg(q) : String(q || "").trim());
function renderHits() {
  const q = $("q").value, box = $("q-res");
  qHits = searchHits(q).concat(typeof epHits === "function" ? epHits(q) : []);   // locate.js: endpoints
  if (!q.trim()) { box.hidden = true; return; }
  qIdx = Math.min(qIdx, Math.max(0, qHits.length - 1));
  const firstEp = qHits.findIndex((h) => h.kind === "ep");
  box.innerHTML = qHits.length ? qHits.map((h, i) => `${i === firstEp ? `<div class="qsec">Endpoints <small>${EP.total}</small></div>` : ""}<button data-i="${i}" class="${i === qIdx ? "on" : ""}"><span class="t"><b>${h.kind === "ep" ? esc(h.title) : mark(h.title, q)}</b><small>${h.kind === "ep" ? esc(h.sub) : mark(h.sub, q)}</small></span><span class="ty">${esc(h.ty)}</span></button>`).join("") + (firstEp >= 0 ? epMore() : "")
    : `<div class="none">${typeof epWorth === "function" && epWorth(epArgOf(q)) && EP.q !== epArgOf(q) ? "Searching …" : "No matches"}</div>`;
  box.hidden = false;
  box.querySelectorAll("button").forEach((b) => (b.onclick = () => pickHit(qHits[+b.dataset.i])));
}
function pickHit(h) {
  if (!h) return;
  $("q-res").hidden = true; $("q").blur();
  if (h.kind === "ep") return epPick(h);
  if (S.view === "poe" || S.view === "overview") S.view = "topo";
  if (h.kind === "fhrp") {
    if (!S.fhrp) $("chk-fhrp").click();
    S.view = "topo"; S.fhrpSel = h.id; S.sel = null; render(); zoomTo(h.nodes); return;
  }
  const n = byId(h.node || h.id);
  // show hidden devices via their toggle
  if (n.type === "ap" && !S.aps) $("chk-aps").click();
  if (INFERRED_TYPES.has(n.type) && !S.inferred) $("chk-inferred").click();
  if (ENDPOINT_TYPES.has(n.type) && !S.endpoints) $("chk-endpoints").click();
  if (isServer(n) && !S.servers) $("chk-servers").click();
  if (n.type === "phone" && !S.phones) $("chk-phones").click();
  if (typeof noSsh === "function" && noSsh(n) && !LOOK.showNoSsh) $("chk-nossh").click();
  if (h.kind === "link") { const l = S.data.links.find((x) => x.id === h.id); S.selLink = h.id; S.sel = null; render(); zoomTo([l.a, l.b]); }
  else { S.sel = h.id; S.selLink = null; render(); zoomTo([h.id]); }
}
$("q").addEventListener("input", () => { qIdx = 0; if (typeof epQuery === "function") epQuery($("q").value); renderHits(); });
$("q").addEventListener("focus", renderHits);
$("q").addEventListener("keydown", (e) => {
  if (e.key === "ArrowDown") { qIdx = Math.min(qIdx + 1, qHits.length - 1); renderHits(); e.preventDefault(); }
  else if (e.key === "ArrowUp") { qIdx = Math.max(qIdx - 1, 0); renderHits(); e.preventDefault(); }
  else if (e.key === "Enter") pickHit(qHits[qIdx]);
  else if (e.key === "Escape") { $("q").value = ""; $("q-res").hidden = true; $("q").blur(); }
});
document.addEventListener("keydown", (e) => {
  if (e.key === "/" && !e.target.closest("input, textarea, select, dialog")) { e.preventDefault(); $("q").focus(); $("q").select(); }
});


// ------------------------------------------------------------------ first hop redundancy (HSRP/VRRP/GLBP)
const FHRP_COL = { ok: "#0E9384", info: "#0E9384", warn: "#DC6803", crit: "#D92D20" };
function fhrpOf() { return (S.data && S.data.analysis.fhrp) || { groups: [], warnings: [], nodes: {}, counts: {} }; }
function fhrpCard() {
  const F = fhrpOf();
  if (!S.fhrp || !F.groups.length) return "";
  const nb = nodesById(), L = (id) => esc(label(nb[id] || { id }));
  const sel = S.sel && F.nodes[S.sel] ? S.sel : null;
  const gs = F.groups.filter((g) => !sel || g.members.some((m) => m.node === sel) || g.root === sel);
  const ws = F.warnings.filter((w) => gs.some((g) => g.key === w.group));
  const protos = [...new Set(F.groups.map((g) => g.proto))].join("/");
  let h = `<div class="card fh"><h4>First hop redundancy <small>${esc(protos)} · ${gs.length} group(s)${sel ? " · " + L(sel) : ""}</small></h4>`;
  const c = { crit: ws.filter((w) => w.level === "crit").length, warn: ws.filter((w) => w.level === "warn").length };
  if (!c.crit && !c.warn) h += `<div class="ok" style="margin-bottom:6px">No issues found.</div>`;
  const shownW = S.fhrpAllW ? ws : ws.filter((w) => w.level !== "info");
  h += shownW.map((w) => `<div class="w ${w.level}">${esc(w.text)}</div>`).join("");
  const nInfo = ws.filter((w) => w.level === "info").length;
  if (nInfo && !S.fhrpAllW) h += `<div class="more" id="fhrp-allw">+ show ${nInfo} note(s)</div>`;
  const rows = S.fhrpAll ? gs : gs.slice(0, 10);
  h += `<table class="t" style="margin-top:8px"><tr><th>VLAN · virtual IP</th><th>Active</th><th>Standby</th></tr>`;
  h += rows.map((g) => {
    const pr = (id) => { const m = g.members.find((x) => x.node === id); return m && m.priority != null ? ` <span class="muted">${m.priority}${m.preempt ? " P" : ""}</span>` : ""; };
    const other = g.members.filter((m) => m.state !== "active" && m.state !== "standby");
    const nm = (x) => `<span style="white-space:nowrap">${L(x)}${pr(x)}</span>`;
    return `<tr class="pick-fhrp ${S.fhrpSel === g.key ? "on" : ""}" data-key="${esc(g.key)}">
      <td style="white-space:nowrap">${g.level && g.level !== "info" ? `<span class="lvl" style="background:${FHRP_COL[g.level]}"></span>` : ""}<b>${esc(g.vlan ?? g.interface)}</b>${g.group !== g.vlan ? ` <span class="muted">grp ${g.group}</span>` : ""}<br><span class="muted">${esc(g.vips.join(", "))}</span></td>
      <td>${g.active.length ? g.active.map(nm).join("<br>") : '<span class="muted">–</span>'}</td>
      <td>${g.standby.map(nm).join("<br>")}${other.map((m) => `${g.standby.length ? "<br>" : ""}<span class="muted" style="white-space:nowrap">${L(m.node)} ${esc(m.state)}</span>`).join("")}${!g.standby.length && !other.length ? '<span class="muted">–</span>' : ""}</td></tr>`;
  }).join("");
  h += "</table>";
  if (gs.length > rows.length) h += `<div class="more" id="fhrp-all">Show all ${gs.length} groups</div>`;
  h += `<p class="muted" style="margin:6px 0 0;font-size:11px">Number after the name: priority, P = preempt</p></div>`;
  return h;
}
function bindFhrp(side) {
  side.querySelectorAll(".pick-fhrp").forEach((r) => (r.onclick = () => {
    const g = fhrpOf().groups.find((x) => x.key === r.dataset.key);
    S.fhrpSel = S.fhrpSel === g.key ? null : g.key;
    render();
    if (S.fhrpSel) zoomTo([...new Set([...g.members.map((m) => m.node), ...(g.root ? [g.root] : [])])]);
  }));
  const a = $("fhrp-all"); if (a) a.onclick = () => { S.fhrpAll = true; render(); };
  const w = $("fhrp-allw"); if (w) w.onclick = () => { S.fhrpAllW = true; render(); };
}

function stpFhrpRow(g) {
  const fs = fhrpOf().groups.filter((x) => x.vlan != null && g.vlans.includes(x.vlan) && x.active.length);
  if (!fs.length) return "";
  const by = {};
  for (const x of fs) for (const a of x.active) (by[a] = by[a] || []).push(x.vlan);
  const nb = nodesById();
  const txt = Object.entries(by).map(([id, vs]) => {
    const ok = id === g.root;
    return `<span style="color:${ok ? "#067647" : "#b54708"}">${esc(label(nb[id] || { id }))}</span> <span class="muted">VLAN ${esc(vs.join(", "))}</span>${ok ? "" : " ⚠"}`;
  }).join("<br>");
  return kv(`${fs[0].proto} Active`, txt);
}

function stpFhrpWarnings(g) {
  const keys = new Set(fhrpOf().groups.filter((x) => x.vlan != null && g.vlans.includes(x.vlan)).map((x) => x.key));
  return fhrpOf().warnings.filter((w) => keys.has(w.group) && w.text.includes("STP root"));
}

// ------------------------------------------------------------------ scan timing
function fmtDur(sec) {
  if (sec == null) return "–";
  if (sec < 10) return `${sec.toFixed(1)} s`;
  if (sec < 60) return `${Math.round(sec)} s`;
  return `${Math.floor(sec / 60)}:${String(Math.round(sec % 60)).padStart(2, "0")} min`;
}
function timingCard() {
  const t = S.data.timing;
  if (!t || !t.slowest_devices || !t.slowest_devices.length) return "";
  let h = `<div class="card tm"><h4 id="tm-toggle" style="cursor:pointer">Scan timing <small>${S.timingOpen ? "▾" : "▸"} ${fmtDur(t.total)} · ${t.workers} parallel</small></h4>`;
  if (!S.timingOpen) return h + `<p class="muted" style="margin:0;font-size:12px">Where the scan spends its time – click for details.</p></div>`;
  const max = Math.max(...t.slowest_devices.map((x) => x.seconds || 0), 0.001);
  h += `<h5 class="tmh">Slowest devices</h5><table class="t">` + t.slowest_devices.map((x) => `<tr><td>${esc(x.device)}</td>
    <td style="width:45%"><div class="bar"><span style="width:${Math.round(100 * (x.seconds || 0) / max)}%"></span></div></td>
    <td style="white-space:nowrap">${fmtDur(x.seconds)}<br><span class="muted">Login ${fmtDur(x.login)}</span></td></tr>`).join("") + "</table>";
  h += `<h5 class="tmh">Slowest commands</h5><table class="t">` + t.slowest_commands.map((x) => `<tr><td>${esc(x.device)}<br><span class="muted">${esc(x.command)}</span></td><td style="white-space:nowrap">${fmtDur(x.seconds)}</td></tr>`).join("") + "</table>";
  const sk = {};
  for (const [dev, v] of Object.entries(t.devices || {})) for (const k of v.skipped || []) (sk[k] = sk[k] || []).push(dev);
  if (Object.keys(sk).length) {
    h += `<h5 class="tmh">Skipped (no result)</h5><p class="muted" style="margin:0;font-size:12px">` +
      Object.entries(sk).map(([k, devs]) => `<span title="${esc(devs.join(", "))}">${esc((t.names || {})[k] || k)} <b>${devs.length}×</b></span>`).join("<br>") + "</p>";
  }
  return h + "</div>";
}

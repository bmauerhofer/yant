/* YANT – Routing view
   level "map":    routing domains (OSPF area, EIGRP AS, BGP AS, IS-IS) as blocks, border routers (ABR/ASBR) between them
   level "domain": one domain opened – routers and networks (shared segments as pills, /30 transfer nets on the lines)
   level "trace":  where a network comes from – tree from the origin along the next hops (needs routing tables)
   level "static": static routes – arrows from the router to the next hop (always read, independent of the scan option) */
"use strict";

const RT = { level: "map", domain: null, trace: null, q: "", vrf: "default", table: null, tableFilter: "", stEdge: null, stPfx: null,
  path: null, src: "", dst: "" };
const PATH_COL = "#185FA5", DEF_COL = "#BA7517";
const PCOL = { ospf: "#1D9E75", eigrp: "#D85A30", bgp: "#378ADD", isis: "#BA7517", static: "#888780",
  connected: "#888780", rip: "#888780" };
const DFILL = { ospf: ["#E1F5EE", "#0F6E56"], eigrp: ["#FAECE7", "#993C1D"], bgp: ["#E6F1FB", "#185FA5"],
  isis: ["#FAEEDA", "#854F0B"] };
const TRACE_COL = "#EF9F27", BORDER_COL = "#7F77DD";
const rtA = () => (S.data && S.data.analysis.routing) || { domains: [], borders: [], rib_nodes: [], vrfs: ["default"] };
const stA = () => rtA().statics || { routes: [], targets: {}, issues: [], polled: [], nodes: [], counts: {} };
const ST_COL = { crit: "#E24B4A", warn: "#EF9F27" };
const isNode = (id) => !!(S.data && S.data.nodes.some((x) => x.id === id));
const domById = (id) => rtA().domains.find((d) => d.id === id);
const tw = (t, px = 6.6) => String(t).length * px;

function rClear() {
  ["areas", "links", "nodes", "badges", "areatitles"].forEach((g) => ($(g).innerHTML = ""));
}

function renderRouting() {
  rClear();
  $("canvas").classList.remove("rt-path");
  const A = rtA();
  if (RT.level === "trace" && RT.trace) return drawTrace(RT.trace);
  if (RT.level === "domain" && domById(RT.domain)) return drawDomain(domById(RT.domain));
  if (RT.level === "static" || (!A.domains.length && stA().routes.length)) { RT.level = "static"; return drawStatic(stA()); }
  RT.level = "map";
  if (!A.domains.length) {
    const t = el("text", { x: 0, y: 0, "font-size": 14, fill: "#666" }, $("nodes"));
    t.textContent = "No routing protocols and no static routes found – only connected networks.";
    return;
  }
  drawMap(A);
}

// ---------------------------------------------------------------- level A: domain map
function tracedNodes() {
  if (!RT.trace || !RT.trace.prefix) return new Set();
  return new Set(RT.trace.nodes.map((n) => n.id));
}
function drawMap(A) {
  const backbone = A.domains.find((d) => !d.external && d.id === "ospf:0") || A.domains.find((d) => !d.external);
  const ext = A.domains.filter((d) => d.external);
  const rest = A.domains.filter((d) => !d.external && d !== backbone);
  const DW = 260, DH = 104, EW = 200, EH = 58, CW = 200, CH = 50;
  const pos = {};
  const row = (items, y, w, gap) => {
    const tot = items.length * w + (items.length - 1) * gap;
    items.forEach((d, i) => (pos[d.id] = { x: -tot / 2 + i * (w + gap), y, w: d.external ? EW : DW, h: d.external ? EH : DH }));
  };
  const Y = { ext: 0, c1: 120, bb: 230, c3: 460, rest: 600 };
  row(ext, Y.ext, EW, 60);
  if (backbone) row([backbone], Y.bb, DW, 0);
  // other domains: rows of four
  for (let i = 0; i < rest.length; i += 4) row(rest.slice(i, i + 4), Y.rest + (i / 4) * 170, DW, 70);
  // domains moved by hand (saved) win over the automatic arrangement – before anything is drawn
  const RP = rtPos();
  for (const d of A.domains) if (pos[d.id] && RP["d:" + d.id]) Object.assign(pos[d.id], RP["d:" + d.id]);
  // border routers: above the backbone if they only connect it with external domains, otherwise below
  const chips = [];
  for (const b of A.borders) {
    const others = b.domains.filter((x) => !backbone || x !== backbone.id);
    const onlyExt = others.length && others.every((x) => (domById(x) || {}).external);
    const touchesBB = backbone && b.domains.includes(backbone.id);
    const y = touchesBB ? (onlyExt ? Y.c1 : Y.c3) : (Y.rest - 110);
    const xs = others.filter((x) => pos[x]).map((x) => pos[x].x + pos[x].w / 2);
    const bbx = backbone && pos[backbone.id] ? pos[backbone.id].x + pos[backbone.id].w / 2 : 0;
    chips.push({ b, y, x: (xs.length ? xs.reduce((a, c) => a + c, 0) / xs.length : bbx) - CW / 2 });
  }
  // spread chips of one row
  for (const y of [...new Set(chips.map((c) => c.y))]) {
    const rowc = chips.filter((c) => c.y === y).sort((a, b) => a.x - b.x || (a.b.node > b.b.node ? 1 : -1));
    const want = rowc.length ? rowc.reduce((a, c) => a + c.x + CW / 2, 0) / rowc.length : 0;
    for (let i = 1; i < rowc.length; i++) if (rowc[i].x < rowc[i - 1].x + CW + 24) rowc[i].x = rowc[i - 1].x + CW + 24;
    const mid = rowc.length ? (rowc[0].x + rowc[rowc.length - 1].x + CW) / 2 : 0;
    rowc.forEach((c) => (c.x += want - mid));
  }
  for (const c of chips) if (RP["c:" + c.b.node]) Object.assign(c, RP["c:" + c.b.node]);
  const traced = tracedNodes();
  // domains the traced network passes: protocol of the route on a router of that domain
  const gl = $("links"), gn = $("nodes");
  const KIND = { O: "ospf", D: "eigrp", B: "bgp", i: "isis" };
  const hotDom = new Set();
  const redistKinds = {};
  if (RT.trace && RT.trace.prefix) {
    for (const n of RT.trace.nodes) {
      const k = n.proto;
      for (const d of A.domains) if (d.kind === k && d.routers.includes(n.id) && !d.external) hotDom.add(d.id);
      if (n.redistribution) redistKinds[n.id] = new Set(n.redistribution.split("→").map((x) => KIND[x.trim()[0]]).filter(Boolean));
    }
  }
  // packet path: hops inside the domains (small boxes), hops outside every domain (row below)
  const PI = pathLayout(A, pos, chips, CW, CH);
  // redistribution: arrows source domain -> border router -> target domain (direction of the routes)
  ensureArrow();
  const flowDom = {};
  for (const c of chips) {
    const flows = redistFlows(c.b);
    flows.forEach((f, k) => {
      const into = pos[f.into], from = f.from && pos[f.from];
      if (!into) return;
      (flowDom[c.b.node] = flowDom[c.b.node] || new Set()).add(f.into);
      if (from) flowDom[c.b.node].add(f.from);
      const cx = c.x + CW / 2 + (k - (flows.length - 1) / 2) * 34;     // several flows: side by side
      const end = (p, top) => ({ x: Math.max(p.x + 20, Math.min(p.x + p.w - 20, cx)), y: top ? p.y : p.y + p.h });
      const col = PCOL[(f.fromKind || "static")] || "#888780";
      if (from) {
        const a = end(from, from.y > c.y);
        el("line", { x1: a.x, y1: a.y, x2: cx - 12, y2: from.y > c.y ? c.y + CH : c.y, stroke: col, "stroke-width": 2.4, class: "rflow" }, gl);
      }
      const b = end(into, into.y > c.y);
      el("line", { x1: cx + 12, y1: into.y > c.y ? c.y + CH : c.y, x2: b.x, y2: b.y, stroke: col, "stroke-width": 2.4,
        "marker-end": "url(#rt-arrow)", class: "rflow" }, gl);
      const y0 = into.y > c.y ? c.y + CH : c.y;
      const lx = cx + 12 + (b.x - cx - 12) * 0.35 + 6, ly = y0 + (b.y - y0) * (0.3 + k * 0.22);
      const t = `${f.fromLabel} → ${f.intoLabel}${f.rm ? " · " + f.rm : ""}`;
      const lg = el("g", { class: "rflow" }, $("badges"));
      el("rect", { x: lx - 4, y: ly - 10, width: tw(t, 6.2) + 8, height: 18, rx: 4, fill: "#fff", stroke: col, "stroke-width": 0.8 }, lg);
      txt(lg, lx, ly + 3, t, { fill: col, "font-size": 11, "font-weight": "bold" });
      el("title", {}, lg).textContent = `${label(byId(c.b.node))}: redistribute ${f.raw.from} into ${f.raw.into}${f.rm ? " route-map " + f.rm : ""}`;
    });
  }
  // membership lines chip -> domains (without a redistribution arrow)
  for (const c of chips) {
    for (const did of c.b.domains) {
      const p = pos[did];
      if (!p || (flowDom[c.b.node] && flowDom[c.b.node].has(did))) continue;
      const cx = c.x + CW / 2, cy = c.y + CH / 2;
      const ty = p.y + (p.y > c.y ? 0 : p.h), tx = Math.max(p.x + 20, Math.min(p.x + p.w - 20, cx));
      const dk = (domById(did) || {}).kind;
      const hot = !!(redistKinds[c.b.node] && (redistKinds[c.b.node].has(dk) || hotDom.has(did)) && (hotDom.has(did) || redistKinds[c.b.node].has(dk)));
      el("line", { x1: cx, y1: p.y > c.y ? c.y + CH : c.y, x2: tx, y2: ty, stroke: hot ? TRACE_COL : "#9a9a9a",
        "stroke-width": hot ? 3 : 1.4 }, gl);
    }
  }
  for (const d of A.domains) {
    const p = pos[d.id];
    if (!p) continue;
    const [f, s] = DFILL[d.kind] || ["#f5f5f5", "#666"];
    const hot = hotDom.has(d.id);
    const inner = PI.inner[d.id] || [];
    const g = el("g", { class: "node rnode" + (PI.onDom.has(d.id) ? " onpath" : ""), transform: `translate(${p.x},${p.y})` }, gn);
    el("rect", { width: p.w, height: p.h, rx: 12, fill: d.external ? "#fff" : f, stroke: hot ? TRACE_COL : s,
      "stroke-width": hot ? 3 : 1.2, "stroke-dasharray": d.external ? "6 4" : null }, g);
    txt(g, p.w / 2, 24, d.label, { "font-weight": "bold", "font-size": 13, anchor: "middle", fill: s });
    const managed = d.routers.filter((r) => byId(r).managed).length;
    txt(g, p.w / 2, 43, d.external ? "external" : `${d.routers.length} router${d.routers.length === 1 ? "" : "s"}${managed < d.routers.length ? ` (${d.routers.length - managed} not polled)` : ""} · ${d.prefixes} nets`,
      { anchor: "middle", fill: "#555" });
    if (!d.external && !inner.length) {
      const names = d.routers.slice(0, 3).map((r) => label(byId(r))).join(", ") + (d.routers.length > 3 ? ` +${d.routers.length - 3}` : "");
      txt(g, p.w / 2, 63, names.length > 40 ? names.slice(0, 38) + "…" : names, { anchor: "middle", fill: "#777", "font-size": 11 });
      txt(g, p.w / 2, 88, "▸ open", { anchor: "middle", fill: s, "font-size": 11 });
    }
    el("title", {}, g).textContent = `${d.label}\n${d.routers.map((r) => label(byId(r))).join("\n")}`;
    rtCounter(g, p.w, rtFindings(d.routers).filter((f) => f.area === "Routing" && new RegExp(`\\b${d.kind}\\b`, "i").test(f.text)));
    rtDraggable(g, "d:" + d.id, p);
    g.addEventListener("click", () => { if (rtDragged()) return; if (!d.external) { RT.level = "domain"; RT.domain = d.id; S.sel = null; render(); fitRouting(); } });
  }
  // static routes: one block below everything
  const ST = stA();
  if (ST.routes.length) {
    const ys = Object.values(pos).map((p) => p.y + p.h).concat(chips.map((c) => c.y + CH));
    const w = 300, h = 70, sp = Object.assign({ x: -w / 2, y: Math.max(...ys) + 70 }, RP["s:static"]);
    const g = el("g", { class: "node rnode", transform: `translate(${sp.x},${sp.y})` }, gn);
    const lvl = ST.counts.crit ? "crit" : ST.counts.warn ? "warn" : null;
    el("rect", { width: w, height: h, rx: 12, fill: "#F1EFE8", stroke: lvl ? ST_COL[lvl] : "#5F5E5A", "stroke-width": lvl ? 2 : 1.2, "stroke-dasharray": "6 4" }, g);
    txt(g, w / 2, 24, "Static routes", { anchor: "middle", "font-weight": "bold", "font-size": 13, fill: "#444441" });
    const dflt = ST.routes.filter((r) => r.default && !r.floating).length;
    txt(g, w / 2, 43, `${ST.routes.length} on ${ST.nodes.length} router${ST.nodes.length === 1 ? "" : "s"}${dflt ? ` · ${dflt}× default route` : ""}`, { anchor: "middle", fill: "#555" });
    txt(g, w / 2, 61, (lvl ? `⚠ ${(ST.counts.crit || 0) + (ST.counts.warn || 0)} problem(s) · ` : "") + "▸ open", { anchor: "middle", fill: lvl ? (lvl === "crit" ? "#A32D2D" : "#854F0B") : "#5F5E5A", "font-size": 11 });
    rtDraggable(g, "s:static", sp);
    g.addEventListener("click", () => { if (rtDragged()) return; RT.level = "static"; S.sel = null; render(); fitRouting(); });
  }
  for (const c of chips) {
    const n = byId(c.b.node);
    const hotN = RT.trace && RT.trace.nodes.find((x) => x.id === c.b.node && x.redistribution);
    const g = el("g", { class: "node rnode" + (S.sel === n.id ? " sel" : "") + (PI.onNode.has(n.id) ? " onpath" : ""), transform: `translate(${c.x},${c.y})` }, gn);
    el("rect", { width: CW, height: CH, rx: 8, fill: "#EEEDFE", stroke: hotN ? TRACE_COL : "#534AB7",
      "stroke-width": hotN ? 3 : 1.2, "stroke-dasharray": n.managed ? null : "4 3" }, g);
    txt(g, CW / 2, 20, label(n), { anchor: "middle", "font-weight": "bold", fill: "#3C3489" });
    const red = c.b.redistribute.map((r) => `${short3(r.from)}→${short3(r.into)}`);
    const sub = (c.b.roles.join("/") || "border") + (red.length ? " · " + [...new Set(red)].slice(0, 2).join(", ") + (red.length > 2 ? " …" : "") : "");
    txt(g, CW / 2, 37, sub.length > 34 ? sub.slice(0, 33) + "…" : sub, { anchor: "middle", fill: "#534AB7", "font-size": 10.5 });
    el("title", {}, g).textContent = `${label(n)} – ${c.b.roles.join(", ") || "router in several domains"}\n` +
      c.b.redistribute.map((r) => `redistribute ${r.from} into ${r.into}${r.route_map ? " route-map " + r.route_map : ""}`).join("\n") +
      (c.b.external_lsas ? `\n${c.b.external_lsas} external OSPF LSAs originated` : "");
    rtCounter(g, CW, rtFindings([c.b.node]));
    rtDraggable(g, "c:" + c.b.node, c);
    g.addEventListener("click", (e) => { e.stopPropagation(); if (rtDragged()) return; S.sel = S.sel === n.id ? null : n.id; render(); });
  }
  drawDefaultRoute(A, pos, chips, CW, CH);
  drawPath(PI, gn);
  rtTop(gn);
}
const short3 = (p) => ({ connected: "C", static: "S", ospf: "OSPF", eigrp: "EIGRP", bgp: "BGP", isis: "IS-IS", rip: "RIP" }[String(p).split(" ")[0]] || p);

function txt(g, x, y, t, o = {}) {
  const e = el("text", { x, y, "font-size": o["font-size"] || 12, "font-weight": o["font-weight"] || null,
    "text-anchor": o.anchor || "start", fill: o.fill || "#222" }, g);
  e.textContent = t;
  return e;
}

// ---------------------------------------------------------------- level B: one domain
function drawDomain(d) {
  const gl = $("links"), gn = $("nodes"), gb = $("badges");
  const RW = 170, RH = 54;
  const traced = RT.trace && RT.trace.prefix ? Object.fromEntries(RT.trace.nodes.map((n) => [n.id, n])) : {};
  // layout: rows from the vertical order of the topology view (polled routers); routers that were not polled
  // one row above their neighbour; within a row ordered by the position of the neighbours (fewer crossings)
  const adjAll = (S.data.analysis.l3 || {}).adjacencies || {};
  const nbrs = {};
  const addN = (a, b) => { if (a !== b) { (nbrs[a] = nbrs[a] || new Set()).add(b); (nbrs[b] = nbrs[b] || new Set()).add(a); } };
  for (const r of d.routers) for (const e of adjAll[r] || []) if (e.peer && d.routers.includes(e.peer)) addN(r, e.peer);
  for (const sg of d.segments) if (sg.routers.length === 2) addN(sg.routers[0], sg.routers[1]);
  const P = {};
  const polled = d.routers.filter((r) => byId(r).managed && S.pos[r]).sort((a, b) => S.pos[a].y - S.pos[b].y);
  const rowOf = {};
  let ri = -1, lastY = null;
  for (const r of polled) {
    if (lastY === null || Math.abs(S.pos[r].y - lastY) >= 80) { ri++; lastY = S.pos[r].y; }
    rowOf[r] = ri;
  }
  for (const r of d.routers.filter((x) => rowOf[x] == null)) {
    const pr = [...(nbrs[r] || [])].map((x) => rowOf[x]).filter((x) => x != null);
    rowOf[r] = pr.length ? Math.min(...pr) - 1 : ri + 1;
  }
  const minRow = Math.min(...Object.values(rowOf));
  const rows = {};
  for (const [r, i] of Object.entries(rowOf)) (rows[i - minRow] = rows[i - minRow] || []).push(r);
  const GAPX = 150, ROWH = 250;
  const place = (row, i, key) => {
    row.sort((a, b) => key(a) - key(b));
    const tot = row.length * RW + (row.length - 1) * GAPX;
    row.forEach((r, j) => (P[r] = { x: -tot / 2 + j * (RW + GAPX), y: i * ROWH, row: i }));
  };
  Object.entries(rows).forEach(([i, row]) => place(row, +i, (r) => (S.pos[r] || { x: 0 }).x));
  for (let pass = 0; pass < 2; pass++) {
    Object.entries(rows).forEach(([i, row]) => place(row, +i, (r) => {
      const xs = [...(nbrs[r] || [])].filter((x) => P[x] && P[x].row !== +i).map((x) => P[x].x);
      return xs.length ? xs.reduce((a, c) => a + c, 0) / xs.length : P[r].x;
    }));
  }
  const RP = rtPos(), dk = (k) => `${k}:${d.id}|`;
  for (const r of Object.keys(P)) if (RP[dk("r") + r]) Object.assign(P[r], RP[dk("r") + r]);   // moved by hand
  const C = (r) => ({ x: P[r].x + RW / 2, y: P[r].y + RH / 2 });
  // segments
  const shared0 = d.segments.filter((s) => s.kind === "shared" && s.routers.some((r) => P[r]));
  // many networks on the same routers (e.g. all user VLANs on the core pair): one pill, click expands
  const byKey = {};
  shared0.forEach((s) => { const k = s.routers.slice().sort().join("|") + (s.in_protocol ? "|p" : ""); (byKey[k] = byKey[k] || []).push(s); });
  RT.open = RT.open || {};
  const shared = [];
  for (const [k, list] of Object.entries(byKey)) {
    const hot = list.some((x) => RT.trace && RT.trace.prefix === x.prefix);
    if (list.length >= 4 && !RT.open[k] && !hot && !k.endsWith("|p")) {
      shared.push({ group: k, list, prefix: `${list.length} networks`, routers: list[0].routers, ifaces: {},
        kind: "shared", in_protocol: list.every((x) => x.in_protocol), redistributed: list.every((x) => x.redistributed || x.announced), announced: list.some((x) => x.announced === false) ? false : list.every((x) => x.announced) ? true : null });
    } else shared.push(...list);
  }
  const p2p = d.segments.filter((s) => s.kind === "p2p" && s.routers.every((r) => P[r]));
  const stubs = {};
  d.segments.filter((s) => s.kind === "stub" || (s.kind === "p2p" && !s.routers.every((r) => P[r])))
    .forEach((s) => s.routers.filter((r) => P[r]).forEach((r) => (stubs[r] = stubs[r] || []).push(s)));
  const hotPfx = RT.trace && RT.trace.prefix;
  const segCol = (s) => (hotPfx === s.prefix ? TRACE_COL : s.announced === false ? "#E24B4A" : s.in_protocol ? (PCOL[d.kind] || "#555")
    : s.announced || s.redistributed ? BORDER_COL : "#888780");
  // adjacencies to routers that were not polled (no segment known): dashed lines
  const adj = (S.data.analysis.l3 || {}).adjacencies || {};
  const drawn = new Set();
  for (const r of d.routers.filter((x) => byId(x).managed)) {
    for (const e of adj[r] || []) {
      if (!e.peer || !P[e.peer] || byId(e.peer).managed || e.remote) continue;
      const k = r + "|" + e.peer;
      if (drawn.has(k)) continue;
      drawn.add(k);
      const a = C(r), b = C(e.peer);
      el("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, stroke: e.ok ? (PCOL[e.proto.toLowerCase()] || "#555") : "#E24B4A",
        "stroke-width": 2, "stroke-dasharray": "6 4" }, gl);
      const t = txt(gb, (a.x + b.x) / 2 + 6, (a.y + b.y) / 2 - 4, `${e.proto} · ${short(e.interface || "")}${e.ok ? "" : " ⚠ " + (e.state || "")}`,
        { "font-size": 10.5, fill: e.ok ? "#555" : "#A32D2D" });
      t.setAttribute("paint-order", "stroke"); t.setAttribute("stroke", "#fff"); t.setAttribute("stroke-width", 3);
    }
  }
  for (const s of p2p) {
    const [a, b] = s.routers.map(C);
    const col = segCol(s);
    const ln = el("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, stroke: col, "stroke-width": hotPfx === s.prefix ? 4 : 2.4, class: "rseg" }, gl);
    const t = txt(gb, (a.x + b.x) / 2 + 6, (a.y + b.y) / 2 + 4, s.prefix, { "font-size": 10.5, fill: col === "#888780" ? "#555" : col });
    t.setAttribute("paint-order", "stroke"); t.setAttribute("stroke", "#fff"); t.setAttribute("stroke-width", 3);
    [ln, t].forEach((x) => { x.style.cursor = "pointer"; x.addEventListener("click", () => runTrace(s.prefix)); });
    el("title", {}, ln).textContent = `${s.prefix}\n${s.routers.map((r) => `${label(byId(r))} ${short(s.ifaces[r] || "")}`).join("\n")}`;
  }
  // shared networks: below the lowest of their routers, spread horizontally
  const pills = shared.map((s) => {
    const rs = s.routers.filter((r) => P[r]);
    const vl = Object.values(s.ifaces).find((x) => /^Vlan/.test(x));
    const vls = s.group ? s.list.map((x) => Object.values(x.ifaces).find((y) => /^Vlan/.test(y))).filter(Boolean) : [];
    const label2 = s.group ? `▸ ${s.list.length} networks${vls.length ? " · " + vls.slice(0, 3).map(short).join(", ") + (vls.length > 3 ? " …" : "") : ""}`
      : `${vl ? short(vl) + " · " : ""}${s.prefix}`;
    return { s, rs, label2, w: tw(label2, 6.4) + 26, y: Math.max(...rs.map((r) => P[r].y)) + RH + 120,
      x: rs.reduce((a, r) => a + C(r).x, 0) / rs.length };
  });
  for (const y of [...new Set(pills.map((p) => p.y))]) {
    const row = pills.filter((p) => p.y === y).sort((a, b) => a.x - b.x);
    for (let i = 1; i < row.length; i++) {
      const min = row[i - 1].x + row[i - 1].w / 2 + row[i].w / 2 + 14;
      if (row[i].x < min) row[i].x = min;
    }
    const shift = (row.reduce((a, p) => a + p.x, 0) - row.reduce((a, p) => a + p.rs.reduce((b, r) => b + C(r).x, 0) / p.rs.length, 0)) / row.length;
    row.forEach((p) => (p.x -= shift));
  }
  for (const p of pills) {
    p.key = dk("n") + (p.s.group || p.s.prefix);
    if (RP[p.key]) Object.assign(p, RP[p.key]);
  }
  pills.forEach((pl) => {
    const { s, rs, label2, w, x: cx, y: cy } = pl;
    const pts = rs.map(C);
    const col = segCol(s);
    for (const p of pts) el("line", { x1: p.x, y1: p.y + RH / 2, x2: cx, y2: cy - 12, stroke: col, "stroke-width": 1.4, "stroke-opacity": 0.8 }, gl);
    const g = el("g", { class: "node rnode", transform: `translate(${cx - w / 2},${cy - 12})` }, gn);
    el("rect", { width: w, height: 24, rx: 12, fill: hotPfx === s.prefix ? "#FAEEDA" : "#fff", stroke: col, "stroke-width": hotPfx === s.prefix ? 2.5 : 1.4 }, g);
    txt(g, w / 2, 16, label2, { anchor: "middle", "font-size": 11, fill: col === "#888780" ? "#444" : col });
    el("title", {}, g).textContent = s.group ? s.list.map((x) => x.prefix).join("\n") + "\nClick to show them individually" : segTitle(s);
    rtDraggable(g, pl.key, pl);
    g.addEventListener("click", () => { if (rtDragged()) return; if (s.group) { RT.open[s.group] = true; render(); } else runTrace(s.prefix); });
  });
  // routers
  for (const r of Object.keys(P)) {
    const n = byId(r), p = P[r], t = traced[r];
    const border = rtA().borders.find((b) => b.node === r);
    const g = el("g", { class: "node rnode" + (S.sel === r ? " sel" : ""), transform: `translate(${p.x},${p.y})` }, gn);
    el("rect", { width: RW, height: RH, rx: 8, fill: n.managed ? "#fff" : "#f7f7f7",
      stroke: t ? TRACE_COL : border ? "#534AB7" : "#666", "stroke-width": t ? 3 : border ? 2 : 1.2,
      "stroke-dasharray": n.managed ? null : "4 3" }, g);
    txt(g, RW / 2, 21, label(n).length > 22 ? label(n).slice(0, 21) + "…" : label(n), { anchor: "middle", "font-weight": "bold" });
    let sub = t ? `${t.code || "–"}${t.ad != null ? ` [${t.ad}/${t.metric}]` : ""}${t.nh && t.nh[0] && t.nh[0].ip ? " via " + nodeName(t.nh[0].node, t.nh[0].ip) : t.origin ? " · origin" : ""}`
      : border ? (border.domains.filter((x) => x !== d.id).length
        ? `${border.roles.join("/") || "border"} → ${border.domains.filter((x) => x !== d.id).map((x) => (domById(x) || {}).label || x).join(", ")}`
        : `${border.roles.join("/") || "border"} · ${[...new Set(border.redistribute.map((r) => `${short3(r.from)}→${short3(r.into)}`))].join(", ")}`)
        : n.managed ? (n.rib_count != null ? `${n.rib_count} routes` : "") : "not polled";
    txt(g, RW / 2, 40, sub.length > 28 ? sub.slice(0, 27) + "…" : sub, { anchor: "middle", fill: t ? "#854F0B" : border ? "#534AB7" : "#666", "font-size": 11 });
    const sts = stA().routes.filter((x) => x.node === r);
    if (sts.length) {
      const lv = sts.some((x) => x.level === "crit") ? "crit" : sts.some((x) => x.level === "warn") ? "warn" : null;
      const bt = `S ${sts.length}`, bw = tw(bt, 6.4) + 12;
      const bg = el("g", { transform: `translate(${RW - bw + 6},-9)` }, g);
      el("rect", { width: bw, height: 17, rx: 8.5, fill: lv ? ST_COL[lv] : "#5F5E5A" }, bg);
      txt(bg, bw / 2, 12.5, bt, { anchor: "middle", fill: "#fff", "font-size": 10.5, "font-weight": "bold" });
      el("title", {}, bg).textContent = `${sts.length} static route(s) – click for the static view\n` + sts.slice(0, 10).map((x) => `${x.prefix} → ${x.nh || short(x.iface || "")}`).join("\n");
      bg.addEventListener("click", (e) => { e.stopPropagation(); if (rtDragged()) return; RT.level = "static"; S.sel = r; render(); fitRouting(); });
    }
    rtDraggable(g, dk("r") + r, p);
    g.addEventListener("click", (e) => { e.stopPropagation(); if (rtDragged()) return; S.sel = S.sel === r ? null : r; render(); });
    // stub networks under the router (max. 3, then +N)
    const st = (stubs[r] || []).sort((a, b) => (a.prefix > b.prefix ? 1 : -1));
    st.slice(0, 3).forEach((s, i) => {
      const w = tw(s.prefix) + 18, col = segCol(s);
      const sg = el("g", { class: "node rnode", transform: `translate(${RW / 2 - w / 2},${RH + 8 + i * 22})` }, g);
      el("rect", { width: w, height: 18, rx: 9, fill: hotPfx === s.prefix ? "#FAEEDA" : "#fff", stroke: col, "stroke-width": 1 }, sg);
      txt(sg, w / 2, 13, s.prefix, { anchor: "middle", "font-size": 10.5, fill: col === "#888780" ? "#444" : col });
      el("title", {}, sg).textContent = segTitle(s);
      sg.addEventListener("click", (e) => { e.stopPropagation(); if (rtDragged()) return; runTrace(s.prefix); });
    });
    if (st.length > 3) {
      const more = txt(g, RW / 2, RH + 8 + 3 * 22 + 12, `+${st.length - 3} more networks`, { anchor: "middle", "font-size": 10.5, fill: "#666" });
      more.style.cursor = "pointer";
      more.addEventListener("click", (e) => { e.stopPropagation(); if (rtDragged()) return; S.sel = r; render(); });
    }
  }
  rtTop(gn);
}
function segTitle(s) {
  return `${s.prefix}${s.in_protocol ? "" : s.redistributed ? ` – redistributed (redistribute connected${Array.isArray(s.redistributed) ? ", route-map " + s.redistributed.join(", ") + " may filter it" : ""})` : " – not in the routing protocol (passive, redistributed or not announced)"}` +
    `${s.announced === false ? (s.guess ? "\n⚠ presumably not announced: not on an interface of the routing protocol and no 'redistribute connected'" : "\n⚠ not announced: no other polled router knows this network") : ""}\n` +
    s.routers.map((r) => `${label(byId(r))} ${short(s.ifaces[r] || "")}`).join("\n") + "\nClick: where does it come from?";
}
function nodeName(id, ip) { return id ? label(byId(id)) : ip; }

// ---------------------------------------------------------------- level C: origin tree
function drawTrace(T) {
  const gl = $("links"), gn = $("nodes"), gb = $("badges");
  if (!T.prefix) {
    txt(gn, 0, 0, `${T.query}: ${T.notes.join(" ")}`, { "font-size": 14, fill: "#666" });
    return;
  }
  const BW = 200, BH = 62, CX = 270, RY = 96;
  const cols = {};
  T.nodes.forEach((n) => (cols[n.depth] = cols[n.depth] || []).push(n));
  const P = {};
  const maxRows = Math.max(...Object.values(cols).map((c) => c.length));
  for (const [dep, list] of Object.entries(cols)) {
    const off = ((maxRows - list.length) * RY) / 2;
    list.forEach((n, i) => (P[n.id] = { x: +dep * CX, y: off + i * RY }));
  }
  for (const e of T.edges) {
    const a = P[e.from], b = P[e.to];
    if (!a || !b) continue;
    const col = PCOL[e.proto] || "#888";
    const x1 = a.x + BW, y1 = a.y + BH / 2, x2 = b.x, y2 = b.y + BH / 2, mx = (x1 + x2) / 2;
    el("path", { d: `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2 - 6},${y2}`, fill: "none", stroke: col, "stroke-width": 2.6,
      "marker-end": "url(#rt-arrow)", "stroke-dasharray": b.y === a.y || true ? null : null }, gl);
    const t = txt(gb, mx, (y1 + y2) / 2 - 6, `${e.code}${e.via ? " · " + short(e.via) : ""}`, { anchor: "middle", "font-size": 10.5, fill: col });
    t.setAttribute("paint-order", "stroke"); t.setAttribute("stroke", "#fff"); t.setAttribute("stroke-width", 3);
  }
  ensureArrow();
  for (const n of T.nodes) {
    const p = P[n.id];
    const real = byId(n.id);
    const name = real && real.label ? real.label : n.label;
    const g = el("g", { class: "node rnode" + (S.sel === n.id ? " sel" : ""), transform: `translate(${p.x},${p.y})` }, gn);
    el("rect", { width: BW, height: BH, rx: 8, fill: n.origin ? "#EAF3DE" : n.managed ? "#fff" : "#f7f7f7",
      stroke: n.origin ? "#3B6D11" : n.managed ? "#666" : "#999", "stroke-width": n.origin ? 2 : 1.2,
      "stroke-dasharray": n.managed ? null : "4 3" }, g);
    txt(g, BW / 2, 20, name.length > 26 ? name.slice(0, 25) + "…" : name, { anchor: "middle", "font-weight": "bold" });
    const l2 = n.code ? `${n.code}${n.ad != null ? ` [${n.ad}/${n.metric}]` : ""}${n.proto === "connected" ? " · " + short((n.nh[0] || {}).iface || "") : ""}`
      : n.external ? "external – not polled" : n.beyond ? "not polled – trail ends" : "";
    txt(g, BW / 2, 38, l2 || (n.origin ? "origin" : ""), { anchor: "middle", fill: "#444", "font-size": 11 });
    if (n.origin) txt(g, BW / 2, 54, n.beyond ? "origin or further away" : "origin", { anchor: "middle", fill: "#3B6D11", "font-size": 10.5 });
    if (n.redistribution) {
      const w = tw("redistribute " + n.redistribution, 6.2) + 16;
      const rg = el("g", { transform: `translate(${BW / 2 - w / 2},${BH + 4})` }, g);
      el("rect", { width: w, height: 18, rx: 9, fill: "#EEEDFE", stroke: "#534AB7", "stroke-width": 1 }, rg);
      txt(rg, w / 2, 13, "redistribute " + n.redistribution, { anchor: "middle", "font-size": 10.5, fill: "#3C3489" });
    }
    if (real && real.managed) g.addEventListener("click", (e) => { e.stopPropagation(); S.sel = S.sel === n.id ? null : n.id; render(); });
  }
}
function ensureArrow() {
  if (document.getElementById("rt-arrow")) return;
  let defs = svg.querySelector("defs");
  if (!defs) defs = el("defs", {}, svg);
  const m = el("marker", { id: "rt-arrow", viewBox: "0 0 10 10", refX: 8, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" }, defs);
  el("path", { d: "M1 1L9 5L1 9", fill: "none", stroke: "context-stroke", "stroke-width": 1.6 }, m);
}

// ---------------------------------------------------------------- level D: static routes
function stEdges(ST) {
  const E = {};
  for (const r of ST.routes) {
    if (!r.to) continue;
    const k = r.node + "\u0000" + r.to;
    (E[k] = E[k] || { from: r.node, to: r.to, routes: [] }).routes.push(r);
  }
  return Object.values(E);
}
const stLvl = (rs) => (rs.some((r) => r.level === "crit") ? "crit" : rs.some((r) => r.level === "warn") ? "warn" : null);
function stLabel(r) { return r.prefix + (r.vrf !== "default" ? ` (${r.vrf})` : ""); }
function drawStatic(ST) {
  const gl = $("links"), gn = $("nodes"), gb = $("badges");
  ensureArrow();
  const BW = 190, BH = 50, CX = 360, PORT = 19, GAP = 34;
  const edges = stEdges(ST);
  const ids = [...new Set([...ST.nodes, ...edges.map((e) => e.to)])];
  const out = {};
  edges.forEach((e) => (out[e.from] = out[e.from] || []).push(e.to));
  // columns: longest path from a router that is not a next hop of anyone (back edges of loops ignored)
  const col = {}, indeg = {};
  edges.forEach((e) => (indeg[e.to] = (indeg[e.to] || 0) + 1));
  const visit = (n, d, stack) => {
    if (stack.has(n) || (col[n] != null && col[n] >= d)) return;
    col[n] = d;
    stack.add(n);
    for (const t of out[n] || []) visit(t, d + 1, stack);
    stack.delete(n);
  };
  ids.filter((n) => !indeg[n]).forEach((n) => visit(n, 0, new Set()));
  ids.filter((n) => col[n] == null).forEach((n) => visit(n, 0, new Set()));
  const fwd = edges.filter((e) => col[e.to] > col[e.from]);
  const back = edges.filter((e) => col[e.to] <= col[e.from]);
  // box height: one port per outgoing arrow (+ arrows of a loop that end on the right side)
  const nRight = {};
  fwd.forEach((e) => (nRight[e.from] = (nRight[e.from] || 0) + 1));
  back.forEach((e) => (nRight[e.to] = (nRight[e.to] || 0) + 1));
  const nLeft = {};
  fwd.forEach((e) => (nLeft[e.to] = (nLeft[e.to] || 0) + 1));
  back.forEach((e) => (nLeft[e.from] = (nLeft[e.from] || 0) + 1));
  const BHn = (n) => (n.startsWith("~") ? 8 : Math.max(BH, Math.max(nRight[n] || 0, nLeft[n] || 0) * PORT + 14));
  // arrows over more than one column get waypoints (they take a slot, so no box is crossed)
  const cols = {}, chain = {}, nb = {};
  ids.forEach((n) => (cols[col[n]] = cols[col[n]] || []).push(n));
  const link = (x, y) => { (nb[x] = nb[x] || []).push(y); (nb[y] = nb[y] || []).push(x); };
  const K = (e) => e.from + "\u0000" + e.to;
  for (const e of fwd) {
    const pts = [e.from];
    for (let c = col[e.from] + 1; c < col[e.to]; c++) {
      const w = `~${K(e)}~${c}`;
      (cols[c] = cols[c] || []).push(w);
      col[w] = c;
      pts.push(w);
    }
    pts.push(e.to);
    for (let i = 1; i < pts.length; i++) link(pts[i - 1], pts[i]);
    chain[K(e)] = pts;
  }
  back.forEach((e) => link(e.from, e.to));
  const P = {};
  const place = (key) => {
    const hs = Object.values(cols).map((c) => c.reduce((t, n) => t + BHn(n) + GAP, 0));
    const maxH = Math.max(...hs);
    for (const [c, list] of Object.entries(cols)) {
      list.sort((x, y) => key(x) - key(y) || (x > y ? 1 : -1));
      let y = (maxH - list.reduce((t, n) => t + BHn(n) + GAP, 0)) / 2;
      for (const n of list) { P[n] = { x: +c * CX, y, h: BHn(n) }; y += BHn(n) + GAP; }
    }
  };
  const cy = (n) => P[n].y + P[n].h / 2;
  place((n) => (S.pos[n] ? S.pos[n].y : 0));
  for (let pass = 0; pass < 4; pass++) place((n) => {
    const ys = (nb[n] || []).filter((x) => P[x] && col[x] !== col[n]).map(cy);
    return ys.length ? ys.reduce((t, c) => t + c, 0) / ys.length : cy(n);
  });
  const RP = rtPos();
  for (const n of Object.keys(P)) if (!n.startsWith("~") && RP["st:" + n]) Object.assign(P[n], RP["st:" + n]);   // moved by hand
  // ports: right side of the source (sorted by where the arrow goes), left side of the target (sorted by source)
  const nextY = (e) => (e.back ? cy(e.to) - 1e5 : cy(chain[K(e)][1]));
  const rightUse = {}, leftUse = {};
  fwd.forEach((e) => (rightUse[e.from] = rightUse[e.from] || []).push({ e, k: nextY(e) }));
  back.forEach((e) => (rightUse[e.to] = rightUse[e.to] || []).push({ e, k: cy(e.from) + 1e5, inb: true }));
  fwd.forEach((e) => { const pv = chain[K(e)][chain[K(e)].length - 2]; (leftUse[e.to] = leftUse[e.to] || []).push({ e, k: cy(pv) }); });
  back.forEach((e) => (leftUse[e.from] = leftUse[e.from] || []).push({ e, k: cy(e.to) + 1e5, outb: true }));
  const port = {};
  const spread = (n, list, side) => {
    list.sort((x, y) => x.k - y.k);
    const h = P[n].h, step = Math.min(PORT, (h - 10) / Math.max(1, list.length));
    const y0 = P[n].y + h / 2 - ((list.length - 1) * step) / 2;
    list.forEach((u, i) => (port[side + K(u.e)] = y0 + i * step));
  };
  Object.entries(rightUse).forEach(([n, l]) => spread(n, l, "R"));
  Object.entries(leftUse).forEach(([n, l]) => spread(n, l, "L"));
  const curve = (x0, y0, x1, y1) => { const m = (x0 + x1) / 2; return ` C${m},${y0} ${m},${y1} ${x1},${y1}`; };
  for (const e of edges) {
    const k = K(e);
    if (!P[e.from] || !P[e.to]) continue;
    const rs = e.routes, lvl = stLvl(rs);
    const dflt = rs.some((r) => r.default && !r.floating);
    const allFloat = rs.every((r) => r.floating);
    const sel = RT.stEdge === k || (RT.stPfx && rs.some((r) => r.prefix === RT.stPfx));
    const colr = sel ? TRACE_COL : lvl ? ST_COL[lvl] : dflt ? "#444441" : "#888780";
    let d, lx, ly, anchor = "start";
    if (col[e.to] > col[e.from]) {
      const pts = [[P[e.from].x + BW, port["R" + k]]];
      chain[k].slice(1, -1).forEach((w) => pts.push([P[w].x, cy(w)], [P[w].x + BW, cy(w)]));
      pts.push([P[e.to].x - 4, port["L" + k]]);
      d = `M${pts[0][0]},${pts[0][1]}`;
      for (let i = 1; i < pts.length; i++) d += i % 2 === 1 ? curve(...pts[i - 1], ...pts[i]) : ` L${pts[i][0]},${pts[i][1]}`;
      lx = pts[0][0] + 8; ly = pts[0][1] - 4;
    } else {
      // back to an earlier column (static loop): left side of the source -> right side of the target
      const x0 = P[e.from].x, y0 = port["L" + k], x1 = P[e.to].x + BW + 4, y1 = port["R" + k];
      d = `M${x0},${y0}` + curve(x0, y0, x1, y1);
      lx = x0 - 8; ly = y0 + 13; anchor = "end";
    }
    const path = el("path", { d, fill: "none", stroke: colr, "stroke-width": sel ? 3.6 : dflt ? 3 : 2,
      "stroke-dasharray": allFloat ? "2 5" : "7 5", "marker-end": "url(#rt-arrow)", class: "rseg" }, gl);
    const hit = el("path", { d, fill: "none", stroke: "transparent", "stroke-width": 12 }, gl);
    const lab = [...new Set(rs.map((r) => (r.floating ? `(${stLabel(r)} AD ${r.ad})` : stLabel(r))))];
    const t = lab.slice(0, 2).join(", ") + (lab.length > 2 ? ` +${lab.length - 2}` : "") + (lvl ? " ⚠" : "");
    const tt = txt(gb, lx, ly, t, { anchor, "font-size": 10.5, "font-weight": dflt ? "bold" : null,
      fill: lvl ? (lvl === "crit" ? "#A32D2D" : "#854F0B") : "#444" });
    tt.setAttribute("paint-order", "stroke"); tt.setAttribute("stroke", "#fff"); tt.setAttribute("stroke-width", 3);
    const tip = rs.map((r) => `${r.prefix} via ${r.nh || short(r.iface || "")}${r.ad != null ? ` [AD ${r.ad}]` : ""}${r.vrf !== "default" ? ` VRF ${r.vrf}` : ""}` +
      (r.notes.length ? "\n   " + r.notes.join("\n   ") : "")).join("\n");
    el("title", {}, hit).textContent = tip;
    el("title", {}, tt).textContent = tip;
    [path, hit, tt].forEach((x) => { x.style.cursor = "pointer"; x.addEventListener("click", (ev) => { ev.stopPropagation(); RT.stEdge = k; RT.stPfx = null; render(); }); });
  }
  // boxes
  for (const id of ids) {
    const p = P[id];
    if (!p) continue;
    const real = S.data.nodes.find((x) => x.id === id);
    const t = ST.targets[id];
    const own = ST.routes.filter((r) => r.node === id);
    const lvl = stLvl(own);
    const g = el("g", { class: "node rnode" + (S.sel === id ? " sel" : ""), transform: `translate(${p.x},${p.y})` }, gn);
    const my = p.h / 2;
    if (real) {
      el("rect", { width: BW, height: p.h, rx: 8, fill: real.managed ? "#fff" : "#f7f7f7", stroke: lvl ? ST_COL[lvl] : real.managed ? "#666" : "#999",
        "stroke-width": lvl ? 2 : 1.2, "stroke-dasharray": real.managed ? null : "4 3" }, g);
      const nm = label(real);
      txt(g, BW / 2, my - 3, nm.length > 24 ? nm.slice(0, 23) + "…" : nm, { anchor: "middle", "font-weight": "bold" });
      txt(g, BW / 2, my + 14, own.length ? `${own.length} static route${own.length === 1 ? "" : "s"}` : real.managed ? "polled" : (TYPE_NAME[real.type] || "not polled"),
        { anchor: "middle", fill: lvl === "crit" ? "#A32D2D" : lvl === "warn" ? "#854F0B" : "#666", "font-size": 11 });
      g.addEventListener("click", (e) => { e.stopPropagation(); if (rtDragged()) return; S.sel = S.sel === id ? null : id; RT.stEdge = null; render(); });
      // discard routes (Null0) under the router
      own.filter((r) => r.discard).slice(0, 2).forEach((r, i) => {
        const tt = `Null0 · ${r.prefix}`, w = tw(tt, 6.2) + 16;
        const sg = el("g", { transform: `translate(${BW / 2 - w / 2},${p.h + 5 + i * 21})` }, g);
        el("rect", { width: w, height: 17, rx: 8.5, fill: "#fff", stroke: "#888780", "stroke-width": 1 }, sg);
        txt(sg, w / 2, 12.5, tt, { anchor: "middle", "font-size": 10.5, fill: "#5F5E5A" });
        el("title", {}, sg).textContent = r.notes.join("\n");
      });
    } else if (t) {
      el("rect", { width: BW, height: p.h, rx: Math.min(25, p.h / 2), fill: "#F1EFE8", stroke: "#888780", "stroke-width": 1.2, "stroke-dasharray": "5 4" }, g);
      txt(g, BW / 2, my - 3, t.label, { anchor: "middle", "font-weight": "bold", fill: "#444441" });
      txt(g, BW / 2, my + 14, t.kind === "vip" ? `virtual IP · ${(t.nodes || []).map((x) => label(byId(x))).join(" / ")}`.slice(0, 32) : t.sub,
        { anchor: "middle", fill: "#5F5E5A", "font-size": 10.5 });
    }
    rtDraggable(g, "st:" + id, p);
  }
  rtTop(gn);
}

// ---------------------------------------------------------------- actions
async function runTrace(q, vrf) {
  q = String(q || "").trim();
  if (!q || !rtA().rib_nodes.length) return;    // without routing tables there is nothing to trace
  RT.q = q;
  if (vrf) RT.vrf = vrf;
  const r = await fetch(`/api/routing/trace?q=${encodeURIComponent(q)}&vrf=${encodeURIComponent(RT.vrf)}`);
  RT.trace = await r.json();
  RT.level = "trace";
  S.sel = null;
  render();
  fitRouting();
}
async function loadTable(id) {
  const r = await fetch(`/api/routing/table?node=${encodeURIComponent(id)}`);
  RT.table = r.ok ? await r.json() : null;
  renderSide();
}
function fitRouting() {
  requestAnimationFrame(() => {
    let b;
    try { b = vp.getBBox(); } catch (e) { return; }
    if (!b || !b.width) return;
    const r = svg.getBoundingClientRect();
    const top = $("rtsum") && !$("rtsum").hidden ? 56 : 0;     // room for the summary line
    const k = Math.min(r.width / (b.width + 80), (r.height - top) / (b.height + 80), 1.4);
    S.t = { k, x: (r.width - b.width * k) / 2 - b.x * k, y: top + (r.height - top - b.height * k) / 2 - b.y * k };
    applyT();
  });
}

// ---------------------------------------------------------------- side panel
function routingSide() {
  const A = rtA(), d = S.data;
  const ribN = A.rib_nodes.length;
  const srcs = [...new Set([...d.nodes.filter((n) => n.managed).map((n) => label(n)),
    ...d.nodes.flatMap((n) => Object.keys(n.interfaces_ip || {}).filter((k) => /^Vlan\d+$/.test(k)).map((k) => "VLAN " + k.slice(4)))])]
    .sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  let h = `<div class="card"><h4>Trace <small>packet path, or where a network comes from</small></h4>
    <div class="rtq-q"><input id="rtq-src" list="rtq-srcs" placeholder="From: device, VLAN 10 or IP (optional)" value="${esc(RT.src)}" ${ribN ? "" : "disabled"}>
      <datalist id="rtq-srcs">${srcs.map((x) => `<option value="${esc(x)}">`).join("")}</datalist></div>
    <div class="rtq-q" style="margin-top:6px"><input id="rtq-q" placeholder="To: IP, e.g. 10.30.5.1 (or a network)" value="${esc(RT.dst || RT.q)}" ${ribN ? "" : "disabled"}>
    ${A.vrfs.length > 1 ? `<select id="rtq-vrf">${A.vrfs.map((v) => `<option ${v === RT.vrf ? "selected" : ""}>${esc(v)}</option>`).join("")}</select>` : ""}
    <button id="rtq-go" class="primary" ${ribN ? "" : "disabled"}>Trace</button></div>
    ${ribN ? `<p class="muted" style="margin:6px 0 0;font-size:11px">With <b>From</b>: the path hop by hop, drawn on the map. Without: where the network comes from. Routing tables of ${ribN} device(s)${A.rib_from ? ` · <span class="pct-warn">from the scan of ${esc(A.rib_from)}</span>` : ""}.</p>`
      : `<p class="muted" style="margin:6px 0 0">No routing tables read. Enable <b>Read routing tables</b> in the scan dialog to trace networks; domains and adjacencies are shown without it.</p>`}
    ${(A.rib_skipped || []).map((x) => `<div class="warn" style="margin-top:6px">⚠ ${esc(label(byId(x.node)))}: ${esc(x.reason)}</div>`).join("")}
  </div>`;
  const crumbs = [`<a href="#" data-rt="map">All domains</a>`];
  if (RT.level === "static") crumbs.push("<b>Static routes</b>");
  if (RT.level !== "map" && RT.level !== "static" && RT.domain && domById(RT.domain)) crumbs.push(`<a href="#" data-rt="domain">${esc(domById(RT.domain).label)}</a>`);
  if (RT.level === "trace" && RT.trace) crumbs.push(`<b>${esc(RT.trace.prefix || RT.trace.query)}</b>`);
  h += `<div class="crumbs">${crumbs.join(" › ")}${RT.trace && RT.level !== "trace" ? ` · <a href="#" data-rt="trace">back to trace ${esc(RT.trace.prefix || "")}</a>` : ""}${RT.trace || RT.path ? ` · <a href="#" data-rt="clear">clear trace</a>` : ""}${RT.level !== "trace" && rtMovedHere() ? ` · <a href="#" data-rt="resetpos" title="Arrange the boxes of this view automatically again">reset arrangement</a>` : ""}</div>`;
  if (RT.path && RT.level === "map") h += pathCard(RT.path);
  if (RT.level === "trace" && RT.trace) h += traceCard(RT.trace);
  else if (RT.level === "static") h += staticCard(stA());
  else if (RT.level === "domain" && domById(RT.domain)) h += domainCard(domById(RT.domain));
  else h += mapCard(A);
  if (RT.table && S.sel === RT.table.node) h += tableCard(RT.table);
  return h;
}
function stIssues(list, max = 99) {
  return list.slice(0, max).map((i) => `<div class="alert ${i.level === "crit" ? "crit" : "warn"}" style="margin-bottom:6px">${i.level === "crit" ? "⛔" : "⚠"} ${esc(i.text)}</div>`).join("");
}
function stRow(r, withNode) {
  const via = r.discard ? "Null0" : `${r.nh ? esc(r.nh) : ""}${r.iface ? ` <span class="muted">${esc(short(r.iface))}</span>` : ""}`;
  const tags = [];
  if (r.default) tags.push('<span class="badge" style="background:#444441">default</span>');
  if (r.floating) tags.push(`<span class="badge" style="background:#888780" title="${esc(r.notes.find((x) => x.startsWith("floating")) || "")}">floating</span>`);
  if (r.active === false && !r.floating) tags.push('<span class="badge" style="background:#E24B4A">not installed</span>');
  if (r.discard) tags.push('<span class="badge" style="background:#888780">discard</span>');
  if (r.level) tags.push(`<span class="badge" style="background:${ST_COL[r.level]}" title="${esc(r.notes.join("\n"))}">⚠</span>`);
  const to = r.to && isNode(r.to) ? ` <span class="muted">→ ${esc(label(byId(r.to)))}</span>` : "";
  return `<tr class="rt-row" data-stp="${esc(r.prefix)}" title="${esc(r.notes.join("\n"))}">${withNode ? `<td>${esc(label(byId(r.node)))}</td>` : ""}<td class="mono">${esc(r.prefix)}${r.vrf !== "default" ? ` <span class="muted">${esc(r.vrf)}</span>` : ""}</td>
    <td>${via}${to}</td><td class="mono">${r.ad != null ? r.ad : ""}</td><td>${tags.join(" ")}</td></tr>`;
}
function staticCard(ST) {
  const issues = ST.issues.filter((i) => i.level !== "info");
  let h = stIssues(issues);
  const sel = RT.stEdge ? RT.stEdge.split("\u0000") : null;
  if (sel) {
    const rs = ST.routes.filter((r) => r.node === sel[0] && r.to === sel[1]);
    const tn = isNode(sel[1]) ? label(byId(sel[1])) : (ST.targets[sel[1]] || {}).label || sel[1];
    h += `<div class="card"><h4>${esc(label(byId(sel[0])))} → ${esc(tn)} <small>${rs.length} route(s)</small></h4>
      <table class="t"><tr><th>Network</th><th>Next hop</th><th>AD</th><th></th></tr>${rs.map((r) => stRow(r)).join("")}</table>
      ${rs.flatMap((r) => r.notes.map((x) => `<p class="muted" style="margin:4px 0 0;font-size:11px">${esc(r.prefix)}: ${esc(x)}</p>`)).join("")}</div>`;
  }
  const byN = {};
  ST.routes.forEach((r) => (byN[r.node] = byN[r.node] || []).push(r));
  const order = Object.keys(byN).sort((a, b) => (label(byId(a)) > label(byId(b)) ? 1 : -1));
  h += `<div class="card"><h4>Static routes <small>${ST.routes.length} on ${ST.nodes.length} router(s)</small></h4>
    <table class="t"><tr><th>Network</th><th>Next hop</th><th>AD</th><th></th></tr>
    ${order.map((n) => `<tr><td colspan="4" style="padding-top:8px"><b>${esc(label(byId(n)))}</b></td></tr>` +
      byN[n].sort((a, b) => (a.prefix > b.prefix ? 1 : -1)).map((r) => stRow(r)).join("")).join("")}</table>
    <p class="muted" style="margin:6px 0 0;font-size:11px">Read with <span class="mono">show ip static route</span> (NX-OS: <span class="mono">show ip route static</span> + <span class="mono">show ip static-route</span>) on every routing device – also without “Read routing tables”. Not installed routes (floating static, dead next hop) are included. Dotted arrows: floating static only.</p></div>`;
  return h;
}
function mapCard(A) {
  const ST = stA();
  let st = "";
  if (ST.routes.length) {
    const bad = ST.issues.filter((i) => i.level !== "info");
    st = `<div class="card"><h4>Static routes <small>${ST.routes.length} on ${ST.nodes.length} router(s)</small></h4>
      ${bad.length ? stIssues(bad, 3) + (bad.length > 3 ? `<p class="muted" style="margin:0 0 6px">+${bad.length - 3} more</p>` : "") : '<p class="muted" style="margin:0 0 6px">No problems found.</p>'}
      <a href="#" data-rt="static">▸ open static view</a></div>`;
  }
  let h = st + `<div class="card"><h4>Routing domains <small>${A.domains.length}</small></h4><table class="t"><tr><th>Domain</th><th>Routers</th><th>Nets</th></tr>
    ${A.domains.map((d) => `<tr class="rt-row" data-dom="${esc(d.id)}"><td><span class="dot" style="background:${(DFILL[d.kind] || ["", "#666"])[1]}"></span> ${esc(d.label)}${d.external ? ' <span class="muted">external</span>' : ""}</td><td>${d.routers.length}</td><td>${d.prefixes}</td></tr>`).join("")}</table></div>`;
  if (A.borders.length) {
    h += `<div class="card"><h4>Border routers <small>ABR / ASBR / several domains</small></h4>
      ${A.borders.map((b) => `<div class="rt-b"><b>${esc(label(byId(b.node)))}</b> <span class="muted">${esc(b.roles.join(", ") || "border")}</span>
        <div class="muted" style="font-size:11px">${esc(b.domains.map((x) => (domById(x) || {}).label || x).join(" · "))}</div>
        ${b.redistribute.map((r) => `<div style="font-size:12px">redistribute <b>${esc(r.from)}</b> → ${esc(r.into)}${r.route_map ? ` <span class="muted">route-map ${esc(r.route_map)}</span>` : ""}</div>`).join("")}
        ${b.external_lsas ? `<div class="muted" style="font-size:11px">${b.external_lsas} external OSPF routes originated (LSA type 5)</div>` : ""}</div>`).join("")}</div>`;
  }
  return h;
}
function domainCard(d) {
  const segs = [...d.segments].sort((a, b) => (a.announced === false ? -1 : 0) - (b.announced === false ? -1 : 0) || (a.prefix > b.prefix ? 1 : -1));
  const notAnn = segs.filter((s) => s.announced === false);
  let h = notAnn.map((s) => `<div class="warn">⚠ ${esc(s.prefix)} on ${esc(s.routers.map((r) => label(byId(r))).join(", "))}: ${s.guess
    ? "presumably not announced – not on an interface of the routing protocol and no 'redistribute connected'"
    : "not announced – no other polled router knows it"}</div>`).join("");
  h += `<div class="card"><h4>${esc(d.label)} <small>${d.routers.length} routers · ${segs.length} nets</small></h4>
    <table class="t"><tr><th>Network</th><th>Where</th><th></th></tr>
    ${segs.map((s) => `<tr class="rt-row" data-pfx="${esc(s.prefix)}"><td class="mono">${esc(s.prefix)}</td>
      <td>${esc(s.routers.map((r) => `${label(byId(r))} ${short(s.ifaces[r] || "")}`).join(", "))}</td>
      <td>${s.announced === false ? `<span class="badge" style="background:#E24B4A">${s.guess ? "not announced?" : "not announced"}</span>`
        : s.in_protocol ? "" : s.announced || s.redistributed ? `<span class="badge" style="background:#7F77DD" title="${s.announced ? "other routers know it: redistributed" : "redistribute connected" + (Array.isArray(s.redistributed) ? " route-map " + esc(s.redistributed.join(", ")) + " – the route-map may filter it" : "")}">redistributed</span>`
        : '<span class="badge" style="background:#888780" title="not on an interface of the routing protocol: passive, redistributed or not announced">not in protocol</span>'}</td></tr>`).join("")}</table>
    <p class="muted" style="margin:6px 0 0;font-size:11px">Click a network: where does it come from? Lines: /30 transfer networks; pills: networks with several routers (HSRP, transit VLAN); small pills under a router: its other networks.</p></div>`;
  return h;
}
function traceCard(T) {
  if (!T.prefix) return `<div class="card"><h4>${esc(T.query)}</h4><p>${esc(T.notes.join(" "))}</p></div>`;
  const tl = Object.fromEntries(T.nodes.map((n) => [n.id, n.label]));
  const nb = (id) => esc(byId(id).label || (S.data.nodes.some((x) => x.id === id) ? id : tl[id] || id));
  const origin = T.nodes.filter((n) => n.origin);
  let h = `<div class="card"><h4>${esc(T.prefix)} <small>${T.vrf !== "default" ? "VRF " + esc(T.vrf) + " · " : ""}${T.query !== T.prefix ? "for " + esc(T.query) : ""}</small></h4>
    ${kv("Origin", origin.map((n) => `${nb(n.id)}${n.code ? ` <span class="muted">(${esc(n.code)})</span>` : n.beyond ? ' <span class="muted">not polled</span>' : ""}`).join("<br>") || "–")}
    ${T.nodes.filter((n) => n.redistribution).map((n) => kv("Redistribution", `${nb(n.id)}: ${esc(n.redistribution)}`)).join("")}
    ${kv("Steps", T.steps)}
    <table class="t" style="margin-top:6px"><tr><th>Router</th><th>Code</th><th>Learned from</th></tr>
    ${T.nodes.filter((n) => n.code).map((n) => `<tr><td>${nb(n.id)}</td><td><span class="mono">${esc(n.code)}</span>${n.ad != null ? ` <span class="muted">${n.ad}/${n.metric}</span>` : ""}</td>
      <td>${n.proto === "connected" ? `connected ${esc(short((n.nh[0] || {}).iface || ""))}` : n.nh.map((x) => `${x.node ? nb(x.node) : esc(x.ip || "")}${x.iface ? ` <span class="muted">${esc(short(x.iface))}</span>` : ""}`).join("<br>")}</td></tr>`).join("")}</table>
    ${T.covered.length ? `<p class="muted" style="margin:8px 0 2px">Only a less specific route:</p>${T.covered.map((c) => `<div style="font-size:12px">${nb(c.node)}: ${esc(c.code)} ${esc(c.prefix)}</div>`).join("")}` : ""}
    ${T.missing.length ? `<div class="warn" style="margin-top:8px">⚠ Not in the routing table of: ${T.missing.map(nb).join(", ")}</div>` : ""}
    ${T.notes.map((x) => `<p class="muted" style="margin:6px 0 0;font-size:11px">${esc(x)}</p>`).join("")}
    <p class="muted" style="margin:6px 0 0;font-size:11px">Arrows in the direction of the advertisement; the tree follows the installed next hops. Alternative paths that lost (AD/metric) are not in the routing table.</p></div>`;
  return h;
}
function tableCard(t) {
  const f = RT.tableFilter.toLowerCase();
  const rows = [];
  for (const [v, lst] of Object.entries(t.rib || {})) for (const e of lst) if (!f || (e.prefix + " " + e.code + " " + v).toLowerCase().includes(f)) rows.push([v, e]);
  return `<div class="card"><h4>Routing table ${esc(label(byId(t.node)))} <small>${rows.length} routes</small></h4>
    <input id="rt-tf" placeholder="Filter (prefix, code, VRF)" value="${esc(RT.tableFilter)}" style="width:100%;margin-bottom:6px">
    <table class="t"><tr><th>Network</th><th>Code</th><th>Next hop</th></tr>
    ${rows.slice(0, 400).map(([v, e]) => `<tr class="rt-row" data-pfx="${esc(e.prefix)}" data-vrf="${esc(v)}"><td class="mono">${esc(e.prefix)}${v !== "default" ? ` <span class="muted">${esc(v)}</span>` : ""}</td><td class="mono">${esc(e.code)}</td>
      <td>${e.proto === "connected" ? esc(short(e.iface || "")) : e.nh.map((x) => esc(x.ip || "") + (x.iface ? ` <span class="muted">${esc(short(x.iface))}</span>` : "")).join("<br>")}</td></tr>`).join("")}</table>
    ${rows.length > 400 ? `<p class="muted">First 400 of ${rows.length} – use the filter.</p>` : ""}</div>`;
}
function routingNodeExtra(n) {
  if (S.view !== "routing" || !n.managed) return "";
  const sts = stA().routes.filter((r) => r.node === n.id);
  const st = sts.length ? `<table class="t" style="margin:2px 0 8px"><tr><th>Static route</th><th>Next hop</th><th>AD</th><th></th></tr>${sts.map((r) => stRow(r)).join("")}</table>`
    : n.statics ? kv("Static routes", "none") : "";
  return routingTableExtra(n) + st;
}
function routingTableExtra(n) {
  const info = n.rib_info || {};
  if (n.rib_count == null) return info.reason ? kv("Routing table", `<span class="pct-warn">${esc(info.reason)}</span>`) : "";
  const codes = Object.entries(n.rib_codes || {}).map(([c, k]) => `${esc(c)} ${k}`).join(" · ");
  return kv("Routing table", `${n.rib_count} routes <span class="muted">· ${codes}</span>${info.from ? `<br><span class="pct-warn">from the scan of ${esc(info.from)}</span>` : ""}`) +
    `<button id="rt-table" style="margin:4px 0 8px">Show routing table</button>`;
}
function bindRouting(side) {
  const go = () => runPath(($("rtq-src") || {}).value, $("rtq-q").value, ($("rtq-vrf") || {}).value);
  const b = $("rtq-go"); if (b) b.onclick = go;
  const q = $("rtq-q"); if (q) q.onkeydown = (e) => { if (e.key === "Enter") go(); };
  const sq = $("rtq-src"); if (sq) sq.onkeydown = (e) => { if (e.key === "Enter") go(); };
  const pp = $("rp-plan"); if (pp) pp.onclick = showPathInPlan;
  const pc = $("rp-clear"); if (pc) pc.onclick = () => { RT.path = null; S.pathHL = null; render(); fitRouting(); };
  side.querySelectorAll(".hop[data-node]").forEach((x) => (x.onclick = () => { S.sel = x.dataset.node; render(); }));
  side.querySelectorAll("[data-rt]").forEach((a) => (a.onclick = (e) => {
    e.preventDefault();
    const k = a.dataset.rt;
    if (k === "resetpos") return rtResetPos();
    if (k === "clear") { RT.trace = null; RT.path = null; RT.level = RT.domain ? "domain" : "map"; }
    else RT.level = k;
    if (k === "static") { RT.stEdge = null; RT.stPfx = null; }
    if (k === "map") RT.domain = null;
    render(); fitRouting();
  }));
  side.querySelectorAll("[data-dom]").forEach((r) => (r.onclick = () => { if ((domById(r.dataset.dom) || {}).external) return; RT.level = "domain"; RT.domain = r.dataset.dom; render(); fitRouting(); }));
  side.querySelectorAll("[data-pfx]").forEach((r) => (r.onclick = () => runTrace(r.dataset.pfx, r.dataset.vrf)));
  side.querySelectorAll("[data-stp]").forEach((r) => (r.onclick = () => {
    if (RT.level !== "static") { RT.level = "static"; fitRouting(); }
    RT.stPfx = RT.stPfx === r.dataset.stp ? null : r.dataset.stp; RT.stEdge = null; render();
  }));
  const tb = $("rt-table"); if (tb) tb.onclick = () => loadTable(S.sel);
  const tf = $("rt-tf"); if (tf) tf.oninput = () => { RT.tableFilter = tf.value; const pos = tf.selectionStart; renderSide(); const n = $("rt-tf"); n.focus(); n.setSelectionRange(pos, pos); };
}

// ---------------------------------------------------------------- map: redistribution, default route, counters
const PROTO_LBL = { ospf: "OSPF", eigrp: "EIGRP", bgp: "BGP", isis: "IS-IS", connected: "connected", static: "static", rip: "RIP" };
// 'redistribute eigrp 100 into ospf 1' -> domain ids of this border router
function redistFlows(b) {
  const dom = (txt_, vrf) => {
    const [p, id] = String(txt_ || "").toLowerCase().split(/\s+/);
    // a domain of another VRF has the id 'ospf:0@GUEST'
    const v = vrf && vrf !== "default" ? "@" + vrf : "", mine = (x) => (v ? x.endsWith(v) : !x.includes("@"));
    if (p === "ospf") return b.domains.find((x) => x === "ospf:0" + v) || b.domains.find((x) => x.startsWith("ospf:") && mine(x)) || null;
    if (p === "eigrp") return b.domains.find((x) => x === `eigrp:${id}${v}`) || b.domains.find((x) => x.startsWith("eigrp:") && mine(x)) || null;
    if (p === "bgp") return b.domains.find((x) => x === `bgp:${id}`) || null;
    if (p === "isis") return b.domains.find((x) => x === "isis") || null;
    return null;     // connected, static, rip …: no domain of their own
  };
  const kind = (t) => String(t || "").toLowerCase().split(/\s+/)[0];
  const lbl = (t, d) => (d && domById(d) ? domById(d).label : PROTO_LBL[kind(t)] || t);
  const out = [], seen = new Set();
  for (const r of b.redistribute || []) {
    const into = dom(r.into, r.vrf), from = dom(r.from, r.vrf);
    const key = `${from}|${into}|${kind(r.from)}`;
    if (!into || !from || seen.has(key) || from === into) continue;    // connected/static: shown in the router box
    seen.add(key);
    out.push({ into, from, fromKind: kind(r.from), fromLabel: lbl(r.from, from), intoLabel: lbl(r.into, into), rm: r.route_map, raw: r });
  }
  return out;
}
const RT_AREAS = new Set(["Routing", "Static routes"]);
function rtFindings(ids) {
  if (typeof findingsAll !== "function") return [];
  const set = new Set(ids);
  return findingsAll().filter((f) => RT_AREAS.has(f.area) && f.nodes.some((n) => set.has(n)));
}
function rtCounter(g, w, list) {
  if (!list.length) return;
  const lv = list.some((f) => f.level === "crit") ? "crit" : "warn";
  const c = el("g", { class: "rt-cnt" }, g);
  el("circle", { cx: w - 4, cy: 2, r: 11, fill: lv === "crit" ? "#D92D20" : "#DC6803", stroke: "#fff", "stroke-width": 2 }, c);
  const t = el("text", { x: w - 4, y: 6.5, "text-anchor": "middle", "font-size": 12, "font-weight": "bold", fill: "#fff" }, c);
  t.textContent = list.length;
  el("title", {}, c).textContent = list.map((f) => `${f.level === "crit" ? "✖" : "⚠"} ${f.text}`).join("\n");
}
// where the default route enters: amber pill on the border router (or on its domain)
function drawDefaultRoute(A, pos, chips, CW, CH) {
  const D = A.default;
  if (!D || !D.entries.length) return;
  const gb = $("badges");
  const by = {};
  for (const e of D.entries) {
    const c = chips.find((x) => x.b.node === e.router);
    let x, y;
    if (c) { x = c.x; y = c.y - 25; }
    else {
      const d = A.domains.find((dd) => !dd.external && dd.routers.includes(e.router) && pos[dd.id]);
      if (!d) continue;
      by[d.id] = (by[d.id] || 0) + 1;
      x = pos[d.id].x - 8; y = pos[d.id].y - 12 + (by[d.id] - 1) * 22;
    }
    const t = `⬇ 0.0.0.0/0 · ${PROTO_LBL[e.proto] || e.code || "?"}${e.from ? " from " + e.from : ""}${c ? "" : " · " + label(byId(e.router))}`;
    const g = el("g", { class: "rdef" }, gb);
    el("rect", { x, y, width: tw(t, 6.1) + 12, height: 20, rx: 10, fill: "#FAEEDA", stroke: DEF_COL, "stroke-width": 1 }, g);
    txt(g, x + 6, y + 14, t, { fill: "#854F0B", "font-size": 11, "font-weight": "bold" });
    el("title", {}, g).textContent = `Default route: ${label(byId(e.router))} learns 0.0.0.0/0 (${e.code || e.proto})${e.from ? " from " + e.from : ""}`;
  }
}

// ---------------------------------------------------------------- packet path on the map
function pathLayout(A, pos, chips, CW, CH) {
  const P = RT.path, out = { pts: [], inner: {}, onDom: new Set(), onNode: new Set(), outside: [] };
  if (!P || !P.hops.length || RT.level !== "map") return out;
  const chipOf = (id) => chips.find((c) => c.b.node === id);
  const inDom = (h) => {
    if (h.domain && pos[h.domain] && (domById(h.domain).routers.includes(h.node) || domById(h.domain).external)) return h.domain;
    const ds = A.domains.filter((d) => h.node && d.routers.includes(h.node) && pos[d.id]);
    return (ds.find((d) => !d.external) || ds[0] || {}).id || (h.domain && pos[h.domain] ? h.domain : null);
  };
  const place = {};     // node -> point (a node that comes twice – loop – keeps its point)
  P.hops.forEach((h, i) => {
    const key = h.node || `ext:${h.label}`;
    if (place[key]) { out.pts.push({ ...place[key], i, h }); return; }
    const c = h.node && chipOf(h.node);
    let pt;
    if (c) { pt = { x: c.x + CW / 2, y: c.y + CH / 2, box: { w: CW, h: CH, chip: true } }; out.onNode.add(h.node); }
    else {
      const d = inDom(h);
      if (d && !domById(d).external) {
        (out.inner[d] = out.inner[d] || []).push({ h, i });
        out.onDom.add(d);
        pt = { dom: d, k: out.inner[d].length - 1 };
      } else if (d) { out.onDom.add(d); pt = { x: pos[d].x + pos[d].w / 2, y: pos[d].y + pos[d].h / 2 }; }
      else { out.outside.push({ h, i }); pt = { outside: out.outside.length - 1 }; }
    }
    place[key] = pt;
    out.pts.push({ ...pt, i, h });
  });
  // domains with hop boxes get taller (and wider if needed)
  for (const [d, list] of Object.entries(out.inner)) {
    const p = pos[d];
    p.w = Math.max(p.w, 24 + list.length * 122);
    p.h += 34;
  }
  const maxY = Math.max(...Object.values(pos).map((p) => p.y + p.h), ...chips.map((c) => c.y + CH));
  const ow = out.outside.length * 200 - 20;
  for (const q of out.pts) {
    if (q.dom) { const p = pos[q.dom]; q.x = p.x + 24 + q.k * 122 + 55; q.y = p.y + p.h - 24; q.box = { w: 110, h: 26 }; }
    else if (q.outside !== undefined) { q.x = -ow / 2 + q.outside * 200 + 90; q.y = maxY + 80; q.box = { w: 180, h: 36, out: true }; }
  }
  out.maxY = maxY;
  return out;
}
function drawPath(PI, gn) {
  const svgEl = $("canvas");
  svgEl.classList.toggle("rt-path", !!PI.pts.length);
  if (!PI.pts.length) return;
  const gb = $("badges"), P = RT.path, bad = ["loop", "no_route", "dropped"].includes(P.status);
  // hop boxes (inside domains / outside)
  const drawn = new Set();
  for (const q of PI.pts) {
    if (!q.box || q.box.chip || drawn.has(q.h.node || q.h.label)) continue;
    drawn.add(q.h.node || q.h.label);
    const g = el("g", { class: "rhop" + (q.h.node ? " node" : "") }, gb);
    el("rect", { x: q.x - q.box.w / 2, y: q.y - q.box.h / 2, width: q.box.w, height: q.box.h, rx: 6, fill: q.box.out ? "#fff" : "#E6F1FB",
      stroke: q.box.out ? "#888780" : PATH_COL, "stroke-width": 1.2, "stroke-dasharray": q.h.managed ? null : "4 3" }, g);
    const nm = q.h.label.length > 22 ? q.h.label.slice(0, 21) + "…" : q.h.label;
    txt(g, q.x, q.y + 4, nm, { anchor: "middle", "font-size": 11.5, "font-weight": "bold", fill: q.box.out ? "#444441" : "#0C447C" });
    if (q.h.node && isNode(q.h.node)) g.addEventListener("click", (e) => { e.stopPropagation(); S.sel = q.h.node; render(); });
  }
  // the path
  for (let k = 1; k < PI.pts.length; k++) {
    const a = PI.pts[k - 1], b = PI.pts[k];
    if (a.x === b.x && a.y === b.y) continue;
    const dx = b.x - a.x, dy = b.y - a.y, len = Math.hypot(dx, dy) || 1;
    const sa = a.box ? Math.min(a.box.w / 2 / Math.max(Math.abs(dx / len), 1e-6), a.box.h / 2 / Math.max(Math.abs(dy / len), 1e-6)) : 26;
    const sb = b.box ? Math.min(b.box.w / 2 / Math.max(Math.abs(dx / len), 1e-6), b.box.h / 2 / Math.max(Math.abs(dy / len), 1e-6)) : 26;
    const loop = bad && P.status === "loop" && k === PI.pts.length - 1;
    if (Math.abs(dy) < 12 && a.box && b.box) {     // same row: arc above (left→right) or below (right→left) the boxes
      const up = dx > 0, ya = a.y + (up ? -a.box.h / 2 : a.box.h / 2), yb = b.y + (up ? -b.box.h / 2 : b.box.h / 2);
      const xa = a.x + Math.sign(dx) * Math.min(a.box.w / 4, 40), xb = b.x - Math.sign(dx) * Math.min(b.box.w / 4, 40);
      const lift = (up ? -1 : 1) * (34 + Math.abs(dx) * 0.12);
      el("path", { d: `M${xa} ${ya} Q${(xa + xb) / 2} ${(ya + yb) / 2 + lift * 2} ${xb} ${yb + (up ? -3 : 3)}`, fill: "none",
        stroke: loop ? "#D92D20" : PATH_COL, "stroke-width": 4, "marker-end": "url(#rt-arrow)", "stroke-linecap": "round", class: "rpath" }, gb);
      continue;
    }
    const ox = -dy / len * 5, oy = dx / len * 5;      // to the right of the direction: A→B and B→A stay apart
    el("line", { x1: a.x + dx / len * sa + ox, y1: a.y + dy / len * sa + oy, x2: b.x - dx / len * (sb + 3) + ox, y2: b.y - dy / len * (sb + 3) + oy,
      stroke: loop ? "#D92D20" : PATH_COL, "stroke-width": 4, "marker-end": "url(#rt-arrow)", "stroke-linecap": "round", class: "rpath" }, gb);
  }
  // numbers
  const num = {};
  PI.pts.forEach((q, k) => { const key = q.h.node || q.h.label; (num[key] = num[key] || { q, n: [] }).n.push(k + 1); });
  for (const { q, n } of Object.values(num)) {
    const w = q.box ? q.box.w : 200, h = q.box ? q.box.h : 50;
    const x = q.x - w / 2, y = q.y - h / 2, last = n.includes(PI.pts.length) && bad;
    const t = n.join("·"), r = 10 + (t.length - 1) * 3;
    el("rect", { x: x - r, y: y - 10, width: 2 * r, height: 20, rx: 10, fill: last ? "#D92D20" : PATH_COL, stroke: "#fff", "stroke-width": 2, class: "rpath" }, gb);
    const tt = el("text", { x, y: y + 4, "text-anchor": "middle", "font-size": 11, "font-weight": "bold", fill: "#fff", class: "rpath" }, gb);
    tt.textContent = t;
  }
  // problems at the hop (static route notes)
  const shownIssue = new Set();
  for (const q of PI.pts) {
    if (!q.h.issues || !q.h.issues.length || q.done) continue;
    const t = (q.h.issues[0].level === "crit" ? "⛔ " : "⚠ ") + (q.h.route ? `${PROTO_LBL[q.h.route.proto] || q.h.route.code} ${q.h.route.prefix}` : "problem");
    if (shownIssue.has(q.h.node)) continue;
    shownIssue.add(q.h.node);
    const h = q.box ? q.box.h : 50, wt = tw(t, 6.2) + 10;     // below the hop, centred
    const g = el("g", { class: "rpath" }, gb);
    el("rect", { x: q.x - wt / 2, y: q.y + h / 2 + 5, width: wt, height: 18, rx: 4, fill: "#fff", stroke: q.h.issues[0].level === "crit" ? "#D92D20" : "#DC6803" }, g);
    txt(g, q.x - wt / 2 + 5, q.y + h / 2 + 18, t, { "font-size": 11, fill: q.h.issues[0].level === "crit" ? "#A32D2D" : "#854F0B", "font-weight": "bold" });
    el("title", {}, g).textContent = q.h.issues.map((x) => x.text).join("\n");
  }
}

// ---------------------------------------------------------------- summary in one sentence (map)
function rtSummary(A) {
  const parts = [];
  const D = A.default;
  if (D && D.entries.length) {
    const grp = {};
    for (const e of D.entries) {
      const k = `${PROTO_LBL[e.proto] || e.code}${e.from ? " from " + e.from : ""}`;
      (grp[k] = grp[k] || []).push(label(byId(e.router)));
    }
    parts.push("<b>Default route</b> " + Object.entries(grp).map(([k, r]) => `${esc(r.join(", "))} (${esc(k)})`).join("; "));
  } else if (D) parts.push('<span class="rs-bad">No default route</span>');
  const bb = A.domains.find((d) => d.id === "ospf:0");
  if (bb) parts.push(`<b>Backbone</b> OSPF area 0.0.0.0`);
  let fl = 0;
  for (const b of A.borders) fl += redistFlows(b).length;
  if (fl) parts.push(`<b>${fl}</b> redistribution${fl === 1 ? "" : "s"} between domains`);
  const pr = typeof findingsAll === "function" ? findingsAll().filter((f) => RT_AREAS.has(f.area)) : [];
  if (pr.length) parts.push(`<span class="rs-bad">${pr.length} problem${pr.length === 1 ? "" : "s"}</span>`);
  return parts;
}
function rtSummaryShow() {
  const e = $("rtsum");
  if (!e) return;
  const on = S.view === "routing" && RT.level === "map" && S.data && rtA().domains.length && !RT.path;
  e.hidden = !on;
  if (on) e.innerHTML = rtSummary(rtA()).map((x) => `<span>${x}</span>`).join("<i>·</i>");
}

// ---------------------------------------------------------------- packet path: query, side card, show in the plan
async function runPath(src, dst, vrf) {
  RT.src = String(src || "").trim(); RT.dst = String(dst || "").trim();
  if (vrf) RT.vrf = vrf;
  if (!RT.src) return runTrace(RT.dst, vrf);          // without a source: where does the network come from?
  const r = await fetch(`/api/routing/path?src=${encodeURIComponent(RT.src)}&dst=${encodeURIComponent(RT.dst)}&vrf=${encodeURIComponent(RT.vrf)}`);
  RT.path = await r.json();
  RT.level = "map"; RT.domain = null; S.sel = null;
  render(); fitRouting();
}
const PATH_TXT = { reached: ["Reached", "ok"], left: ["Leaves the polled network", "warn"], loop: ["Routing loop", "crit"],
  no_route: ["No route", "crit"], dropped: ["Discarded (Null0)", "crit"], unknown: ["Not followed further", "warn"], error: ["", "crit"] };
function pathCard(P) {
  const [st, lv] = PATH_TXT[P.status] || [P.status, "warn"];
  const hops = P.hops;
  let h = `<div class="card"><h4>Path <small>${esc(P.src)} → ${esc(P.dst)}${P.vrf !== "default" ? " · VRF " + esc(P.vrf) : ""}</small></h4>`;
  if (P.status === "error") return h + `<div class="alert crit">${esc((P.notes || []).join(" ") || P.start || "Error")}</div></div>`;
  h += `<p class="muted" style="margin:0 0 6px;font-size:12px">${esc(P.start || "")}</p><div class="hops">`;
  hops.forEach((x, i) => {
    const r = x.route;
    const via = r ? `${esc(r.prefix)} · ${esc(PROTO_LBL[r.proto] || r.code || "")}${r.code && !["connected", "static", "local"].includes(r.proto) ? ` <span class="mono">${esc(r.code)}</span>` : ""}${r.ad != null && r.proto !== "connected" ? ` <span class="muted">AD ${r.ad}</span>` : ""}`
      + (r.nh.length ? ` · via ${esc(r.nh[0])}` : "") + (r.iface ? ` · ${esc(short(r.iface))}` : "") : "";
    const dl = x.domain && domById(x.domain) ? ` <span class="muted">· ${esc(domById(x.domain).label)}</span>` : "";
    h += `<div class="hop ${i === hops.length - 1 && lv === "crit" ? "bad" : ""}" ${x.node && isNode(x.node) ? `data-node="${esc(x.node)}"` : ""}>
      <span class="hn">${i + 1}</span><div><b>${esc(x.label)}</b>${x.managed ? "" : ' <span class="muted">not polled</span>'}${dl}
      ${via ? `<div class="hr">${via}</div>` : ""}
      ${(x.issues || []).map((s) => `<div class="hi ${s.level}">${s.level === "crit" ? "⛔" : "⚠"} ${esc(s.text)}</div>`).join("")}
      ${x.note ? `<div class="hnote">${esc(x.note)}</div>` : ""}</div></div>`;
  });
  h += `</div><div class="pst ${lv}">${lv === "ok" ? "✓" : lv === "crit" ? "⛔" : "⚠"} ${esc(st)}${P.status === "reached" ? ` in ${hops.length} hop${hops.length === 1 ? "" : "s"}` : ""}</div>
    ${(P.notes || []).map((x) => `<p class="muted" style="margin:6px 0 0;font-size:11px">${esc(x)}</p>`).join("")}
    <div style="display:flex;gap:6px;margin-top:8px"><button id="rp-plan" class="primary">Show in plan ↗</button><button id="rp-clear">Clear trace</button></div>
    <p class="muted" style="margin:6px 0 0;font-size:11px">Follows the installed route on every polled router (longest match, the first of several equal paths). Devices in between that only switch (Layer 2) are not part of the path.</p></div>`;
  return h;
}
function showPathInPlan() {
  const P = RT.path;
  if (!P) return;
  const ids = [];
  for (const x of P.hops) if (x.node && isNode(x.node) && !ids.includes(x.node)) ids.push(x.node);
  S.pathHL = { ids, seq: P.hops.map((x) => x.node), dst: P.dst, src: P.src, status: P.status };
  S.view = "topo"; S.sel = null; S.selLink = null;
  render();
  if (ids.length) zoomTo(ids);
}
// in the topology plan: the routers of the path, numbered; direct links highlighted, otherwise a dashed line
function applyPathHL() {
  const svgEl = $("canvas"), H_ = S.pathHL, chip = $("pathchip");
  document.querySelectorAll("#canvas .fxp").forEach((e) => e.classList.remove("fxp"));
  document.querySelectorAll("#badges .pathov").forEach((e) => e.remove());
  const on = !!H_ && S.view === "topo";
  svgEl.classList.toggle("pathfx", on);
  if (chip) chip.hidden = !on;
  if (!on) return;
  const ids = new Set(H_.ids);
  for (const g of document.querySelectorAll("#nodes g.node[data-id]")) if (ids.has(g.dataset.id)) g.classList.add("fxp");
  const gb = $("badges");
  const seq = H_.seq.filter((x) => x && S.pos[x]);
  for (let k = 1; k < seq.length; k++) {
    const a = seq[k - 1], b = seq[k];
    if (a === b) continue;
    const direct = [...document.querySelectorAll(`#links [data-l]`)].filter((e) => (e.dataset.a === a && e.dataset.b === b) || (e.dataset.a === b && e.dataset.b === a));
    const bl = [...document.querySelectorAll(`#badges [data-l]`)].filter((e) => (e.dataset.a === a && e.dataset.b === b) || (e.dataset.a === b && e.dataset.b === a));
    if (direct.length) { direct.forEach((e) => e.classList.add("fxp")); bl.forEach((e) => e.classList.add("fxp")); continue; }
    const ca = center(a), cb = center(b);
    el("line", { x1: ca.x, y1: ca.y, x2: cb.x, y2: cb.y, stroke: PATH_COL, "stroke-width": 3, "stroke-dasharray": "8 6", class: "pathov", "pointer-events": "none" }, gb)
      .appendChild(document.createElementNS(SVGNS, "title")).textContent = "via Layer 2 switches (not part of the routing path)";
  }
  const num = {};
  H_.seq.forEach((x, k) => { if (x && S.pos[x]) (num[x] = num[x] || []).push(k + 1); });
  for (const [id, n] of Object.entries(num)) {
    const p = S.pos[id], t = n.join("·"), r = 11 + (t.length - 1) * 3, cy = p.y + sizeOf(id).h / 2;   // left of the box
    el("rect", { x: p.x - 2 * r - 6, y: cy - 11, width: 2 * r, height: 22, rx: 11, fill: PATH_COL, stroke: "#fff", "stroke-width": 2, class: "pathov" }, gb);
    const tt = el("text", { x: p.x - r - 6, y: cy + 4, "text-anchor": "middle", "font-size": 12, "font-weight": "bold", fill: "#fff", class: "pathov" }, gb);
    tt.textContent = t;
  }
  if (chip) {
    const [st, lv] = PATH_TXT[H_.status] || ["", "warn"];
    chip.innerHTML = `<b>Path</b> ${esc(H_.src)} → ${esc(H_.dst)} <span class="pst-i ${lv}">${esc(st)}</span>
      <button class="ghost sm" id="pc-rt" title="Back to the routing view">Routing</button><button class="ghost sm" id="pc-x" title="Remove the path">✕</button>`;
    $("pc-x").onclick = () => { S.pathHL = null; render(); };
    $("pc-rt").onclick = () => { S.view = "routing"; render(); fitRouting(); };
  }
}


// ---------------------------------------------------------------- domain map: move domains / border routers by hand
const rtPos = () => (S.data.routing_pos = S.data.routing_pos || {});
const rtDragged = () => Date.now() - (RT.dragEnd || 0) < 350;     // a drag is not a click
function rtDraggable(g, key, obj) {
  g.style.cursor = "grab";
  g.dataset.rk = key;
  g.addEventListener("pointerdown", (e) => {
    if (e.button !== 0) return;
    e.stopPropagation();
    const w = toWorld(e);
    const d = { ox: w.x - obj.x, oy: w.y - obj.y, sx: e.clientX, sy: e.clientY, moved: false };
    const mv = (ev) => {
      if (!d.moved && Math.abs(ev.clientX - d.sx) + Math.abs(ev.clientY - d.sy) < 4) return;
      d.moved = true; RT.dragKey = key;
      const p = toWorld(ev);
      rtPos()[key] = { x: Math.round((p.x - d.ox) / 10) * 10, y: Math.round((p.y - d.oy) / 10) * 10 };
      if (!RT.raf) RT.raf = requestAnimationFrame(() => { RT.raf = 0; renderRouting(); });
    };
    const up = () => {
      window.removeEventListener("pointermove", mv);
      window.removeEventListener("pointerup", up);
      if (d.moved) { RT.dragEnd = Date.now(); RT.dragKey = null; rtSavePos(); }
    };
    window.addEventListener("pointermove", mv);
    window.addEventListener("pointerup", up);
  });
}
// the tile being dragged lies on top of the others
function rtTop(gn) {
  const top = RT.dragKey && [...gn.children].find((x) => x.dataset && x.dataset.rk === RT.dragKey);
  if (top) gn.appendChild(top);
}
// saved positions belonging to the view on screen (map / one domain / static routes)
function rtViewKey(k) {
  if (RT.level === "domain") return k.startsWith(`r:${RT.domain}|`) || k.startsWith(`n:${RT.domain}|`);
  if (RT.level === "static") return k.startsWith("st:");
  return /^(d|c|s):/.test(k);
}
const rtMovedHere = () => Object.keys(S.data.routing_pos || {}).some(rtViewKey);
function rtSavePos() {
  clearTimeout(RT.saveT);
  RT.saveT = setTimeout(() => fetch("/api/layout/routing", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ positions: rtPos() }) }), 300);
  renderSide();
}
function rtResetPos() {
  const P = rtPos();
  for (const k of Object.keys(P)) if (rtViewKey(k)) delete P[k];
  rtSavePos();
  render(); fitRouting();
}

/* YANT – compare mode: an archived network map ("before") against the current one ("after").
   Archive dialog ▸ Compare. A bar above the plan switches Before / Changes / After; every view marks what changed in
   it (new = green, changed = amber, removed = red dashed ghost). The sidebar lists the changes of the view.
   Read only: nothing is saved while comparing (positions of the "before" plan are not stored). */
"use strict";

const CMP = { on: false, aid: null, meta: null, before: null, after: null, afterPos: null, beforePos: null,
  mode: "changes", list: [], idx: -1, all: false };

// views of the plan and which change categories belong to them
const CMP_ALL = ["topo", "stp", "vtp", "ntp", "hardware", "poe", "errors", "vlans", "redundancy", "uplinks", "inventory", "routing"];
const CMP_VIEW_OF_AREA = { Topology: "topo", STP: "stp", VTP: "vtp", "NTP-Sync": "ntp", Hardware: "hardware", PoE: "poe", Routing: "routing",
  "Interface errors": "errors", VLANs: "vlans", Redundancy: "redundancy", Uplinks: "uplinks", Inventory: "inventory" };
const CMP_VIEW_NAME = { topo: "Topology", stp: "STP", vtp: "VTP", ntp: "NTP-Sync", hardware: "Hardware", poe: "PoE", errors: "Interface errors",
  vlans: "VLANs", redundancy: "Redundancy", uplinks: "Uplinks", inventory: "Inventory", routing: "Routing" };
const CMP_COL = { add: "#1D9E75", chg: "#DC6803", del: "#D92D20", fixed: "#1D9E75" };
const CMP_SKIP = new Set(["endpoint", "server", "phone", "unmanaged", "hub", "stp_switch"]);
const CMP_DEV_VIEWS = ["topo", "stp", "vtp", "ntp", "hardware", "errors", "vlans", "redundancy", "uplinks", "inventory"];

function vlanRanges(vs) {
  const s = [...new Set(vs.map(Number))].sort((a, b) => a - b), out = [];
  for (let i = 0; i < s.length; i++) {
    let j = i;
    while (j + 1 < s.length && s[j + 1] === s[j] + 1) j++;
    out.push(j > i ? `${s[i]}-${s[j]}` : String(s[i]));
    i = j;
  }
  return out.join(",");
}

// ---------------------------------------------------------------- the differences (pure: before, after -> list)
function cmpDiff(B, A) {
  const out = [];
  const add = (kind, cat, text, nodes, views, extra) => out.push(Object.assign({ kind, cat, text, nodes: nodes.filter(Boolean), views }, extra || {}));
  const nm = (d, id) => { const n = (d.nodes || []).find((x) => x.id === id); return (n && (n.hostname || n.label)) || id; };
  const bN = new Map((B.nodes || []).map((n) => [n.id, n])), aN = new Map((A.nodes || []).map((n) => [n.id, n]));
  const keep = (n) => n && !CMP_SKIP.has(n.type) && !String(n.id).startsWith("inf:");
  // devices
  const apB = [], apA = [];
  for (const [id, n] of aN) {
    if (!keep(n)) continue;
    if (!bN.has(id)) { if (n.type === "ap") apA.push(id); else add("add", "device", `${nm(A, id)} is new${n.platform ? ` (${n.platform})` : ""}`, [id], CMP_DEV_VIEWS); continue; }
    const o = bN.get(id), ch = [];
    if (n.type === "ap") continue;
    if (o.ip !== n.ip && o.ip && n.ip) ch.push([`IP ${o.ip} → ${n.ip}`, ["topo", "inventory"]]);
    if (o.platform !== n.platform && o.platform && n.platform) ch.push([`model ${o.platform} → ${n.platform}`, ["topo", "inventory"]]);
    if (o.version !== n.version && o.version && n.version) ch.push([`software ${o.version} → ${n.version}`, ["topo", "inventory"]]);
    if (!!o.managed !== !!n.managed) ch.push([n.managed ? "polled now (was not polled)" : `not polled any more${n.access && n.access.status ? ` (${n.access.status})` : ""}`, ["topo", "inventory"]]);
    const tb = ((B.tier_info || {})[id] || {}).tier, ta = ((A.tier_info || {})[id] || {}).tier;
    if (tb != null && ta != null && tb !== ta && typeof tierLabel === "function") ch.push([`tier ${tierLabel(tb)} → ${tierLabel(ta)}`, ["topo", "redundancy"]]);
    const sb = (((B.analysis || {}).stacks || {})[id] || {}).members, sa = (((A.analysis || {}).stacks || {})[id] || {}).members;
    if ((sb || []).length !== (sa || []).length) ch.push([`stack members ${(sb || []).length || 1} → ${(sa || []).length || 1}`, ["topo", "inventory"]]);
    for (const [t, v] of ch) add("chg", "device", `${nm(A, id)}: ${t}`, [id], v, { before: t });
  }
  for (const [id, n] of bN) {
    if (!keep(n) || aN.has(id)) continue;
    if (n.type === "ap") { apB.push(id); continue; }
    add("del", "device", `${nm(B, id)} is gone${n.platform ? ` (${n.platform})` : ""}`, [id], CMP_DEV_VIEWS, { ghost: true });
  }
  if (apA.length || apB.length) {
    const nb = (B.nodes || []).filter((n) => n.type === "ap").length, na = (A.nodes || []).filter((n) => n.type === "ap").length;
    add(apA.length ? "add" : "del", "aps", `Access points ${nb} → ${na}${apA.length ? ` · ${apA.length} new` : ""}${apB.length ? ` · ${apB.length} gone` : ""}`, apA.slice(0, 50), ["topo"]);
  }
  // links between devices (both ends kept)
  const lkey = (l) => [`${l.a}|${l.a_if}`, `${l.b}|${l.b_if}`].sort().join(" ~ ");
  const linkOk = (d, l) => { const N = d === A ? aN : bN; return keep(N.get(l.a)) && keep(N.get(l.b)) && N.get(l.a).type !== "ap" && N.get(l.b).type !== "ap" && l.a !== l.b; };
  const bL = new Map((B.links || []).filter((l) => linkOk(B, l)).map((l) => [lkey(l), l]));
  const aL = new Map((A.links || []).filter((l) => linkOk(A, l)).map((l) => [lkey(l), l]));
  const LV = ["topo", "stp", "vlans", "redundancy", "uplinks"];
  const lt = (d, l) => `${nm(d, l.a)} ${short(l.a_if)} ↔ ${nm(d, l.b)} ${short(l.b_if)}`;
  for (const [k, l] of aL) {
    const o = bL.get(k);
    if (!o) add("add", "link", `New link ${lt(A, l)}`, [l.a, l.b], LV, { link: l.id });
    else if ((o.members || []).length !== (l.members || []).length) add("chg", "link", `${lt(A, l)}: ${(o.members || []).length} → ${(l.members || []).length} member links`, [l.a, l.b], LV, { link: l.id });
  }
  for (const [k, l] of bL) if (!aL.has(k)) add("del", "link", `Link gone: ${lt(B, l)}`, [l.a, l.b], LV, { oldLink: l });
  // STP: root bridge per VLAN, mode
  const roots = (d) => { const m = {}; for (const g of ((d.analysis || {}).stp || {}).groups || []) for (const v of g.vlans || []) m[v] = g.root; return m; };
  const rb = roots(B), ra = roots(A), pairs = {};
  for (const v of new Set([...Object.keys(rb), ...Object.keys(ra)])) {
    if (rb[v] === ra[v] || !rb[v] || !ra[v]) continue;
    (pairs[`${rb[v]}>${ra[v]}`] = pairs[`${rb[v]}>${ra[v]}`] || []).push(v);
  }
  for (const [k, vs] of Object.entries(pairs)) {
    const [o, n] = k.split(">");
    add("chg", "stp", `Root bridge VLAN ${vlanRanges(vs)}: ${nm(B, o)} → ${nm(A, n)}`, [n, o], ["stp"], { root: n });
  }
  const mb = ((B.analysis || {}).stp || {}).mode, ma = ((A.analysis || {}).stp || {}).mode;
  if (mb && ma && mb !== ma) add("chg", "stp", `STP mode ${mb} → ${ma}`, [], ["stp"]);
  // VTP mode / domain per switch
  const vb = ((B.analysis || {}).vtp || {}).nodes || {}, va = ((A.analysis || {}).vtp || {}).nodes || {};
  for (const [id, x] of Object.entries(va)) {
    const o = vb[id];
    if (!o) continue;
    if (o.mode !== x.mode) add("chg", "vtp", `${nm(A, id)}: VTP ${o.mode || "?"} → ${x.mode || "?"}`, [id], ["vtp"]);
    if (o.domain !== x.domain) add("chg", "vtp", `${nm(A, id)}: VTP domain ${o.domain || "–"} → ${x.domain || "–"}`, [id], ["vtp"]);
  }
  // redundancy status
  const rs = (d) => Object.fromEntries((((d.analysis || {}).redundancy || {}).rows || []).map((r) => [r.node, r.status]));
  const rsb = rs(B), rsa = rs(A), RS = { ok: "redundant", ring: "redundant via ring", one_device: "one upstream device", single: "one uplink only", unknown: "not polled", none: "no path to core" };
  const RK = { ok: 4, ring: 3, one_device: 2, single: 1 };       // ring instead of two uplinks is a step back
  for (const [id, s] of Object.entries(rsa)) if (rsb[id] && rsb[id] !== s) add(RK[s] >= 3 && RK[s] > (RK[rsb[id]] || 0) ? "fixed" : "chg", "redundancy", `${nm(A, id)}: uplinks ${RS[rsb[id]]} → ${RS[s]}`, [id], ["redundancy"]);
  // findings: new and fixed (numbers ignored, so "88 %" → "91 %" is not a change)
  const fk = (f) => `${f.area}|${String(f.text).replace(/\d+([.,]\d+)?/g, "#")}`;
  const fb = cmpFindings(B), fa = cmpFindings(A);
  const kb = new Map(fb.map((f) => [fk(f), f])), ka = new Map(fa.map((f) => [fk(f), f]));
  const fv = (f) => [CMP_VIEW_OF_AREA[typeof repViewOf === "function" ? repViewOf(f.area) : "Topology"] || "topo"];
  for (const [k, f] of ka) if (!kb.has(k) && f.level !== "info") add("chg", "finding", `New finding: ${f.text}`, f.nodes, fv(f), { level: f.level });
  for (const [k, f] of kb) if (!ka.has(k) && f.level !== "info") add("fixed", "finding", `Fixed: ${f.text}`, f.nodes.filter((i) => aN.has(i)), fv(f));
  const order = { device: 0, aps: 1, stp: 2, link: 3, redundancy: 4, vtp: 5, finding: 6 };
  out.sort((x, y) => (order[x.cat] - order[y.cat]) || ({ del: 0, add: 1, chg: 2, fixed: 3 }[x.kind] - { del: 0, add: 1, chg: 2, fixed: 3 }[y.kind]));
  out.forEach((c, i) => { c.i = i; });
  return out;
}
function cmpFindings(d) {           // findingsAll() of another map: it reads S.data
  if (typeof findingsAll !== "function") return [];
  const keep = S.data;
  try { S.data = d; return findingsAll(); } catch (e) { console.error(e); return []; } finally { S.data = keep; }
}

// ---------------------------------------------------------------- start / switch / end
async function cmpStart(aid) {
  if (!S.data) return;
  if (CMP.on) cmpExit(true);
  const end = busyStart("Loading the archive for comparison …");
  let r, j;
  try { r = await fetch(`/api/compare?id=${encodeURIComponent(aid)}`); j = await r.json().catch(() => ({})); } catch (e) { j = { error: "Server unreachable" }; }
  finally { end(); }
  if (!r || !r.ok) { alert(j.error || "The archive could not be loaded"); return; }
  if ($("dlg-archive").open) $("dlg-archive").close();
  CMP.on = true; CMP.aid = aid; CMP.meta = j.archive || {}; CMP.before = j; CMP.after = S.data;
  CMP.afterPos = S.pos;
  CMP.beforePos = Object.assign({}, j.positions || {});
  CMP.list = cmpDiff(j, S.data);
  CMP.mode = "changes"; CMP.idx = -1; CMP.all = false;
  cmpBar();
  render();
}
function cmpExit(quiet) {
  if (!CMP.on) return;
  if (CMP.mode === "before") { S.data = CMP.after; S.pos = CMP.afterPos; }
  CMP.on = false; CMP.before = null; CMP.list = [];
  $("cmpbar").hidden = true;
  const ov = $("cmp-ov"); if (ov) ov.remove();
  if (!quiet) { updateCounts(); render(); }
}
function cmpMode(m) {
  if (!CMP.on || CMP.mode === m) return;
  if (CMP.mode !== "before") CMP.afterPos = S.pos;
  CMP.mode = m;
  if (m === "before") {
    // devices that are still there keep their current place – the plan does not jump
    const pos = {};
    for (const n of CMP.before.nodes) pos[n.id] = Object.assign({}, CMP.afterPos[n.id] || CMP.beforePos[n.id] || { x: 0, y: 0 });
    S.data = CMP.before; S.pos = pos;
  } else { S.data = CMP.after; S.pos = CMP.afterPos; }
  if (S.sel && !byId(S.sel)) S.sel = null;
  S.selLink = null;
  updateCounts(); cmpBar(); render();
}
const cmpInView = () => CMP.list.filter((c) => c.views.includes(S.view));

// ---------------------------------------------------------------- bar above the plan
function cmpBar() {
  const b = $("cmpbar");
  if (!CMP.on) { b.hidden = true; return; }
  const v = cmpInView(), m = CMP.meta || {};
  const when = m.generated || m.archived_at;
  b.hidden = false;
  b.innerHTML = `<b class="cmp-t">Compare</b>
    <span class="cmp-what" title="Archive “${esc(m.name || "")}” – scan ${esc(fmtTs(when))}">${esc(m.name || "Archive")} <small>${esc(fmtTs(when))}</small> ↔ current</span>
    <span class="cmp-seg">${[["before", "Before"], ["changes", "Changes"], ["after", "After"]].map(([k, t]) => `<button type="button" data-cm="${k}" class="${CMP.mode === k ? "on" : ""}">${t}</button>`).join("")}</span>
    <span class="grow"></span>
    <span class="cmp-n">${v.length ? `${v.length} change${v.length === 1 ? "" : "s"} in ${esc(CMP_VIEW_NAME[S.view] || S.view)}` : `No changes in ${esc(CMP_VIEW_NAME[S.view] || S.view)}`}<small> · ${CMP.list.length} in total</small></span>
    <button type="button" class="sm" id="cmp-prev" ${v.length ? "" : "disabled"} title="Previous change">◀</button>
    <button type="button" class="sm" id="cmp-next" ${v.length ? "" : "disabled"} title="Next change">▶</button>
    <button type="button" class="sm" id="cmp-exit">Exit</button>`;
  b.querySelectorAll("[data-cm]").forEach((x) => (x.onclick = () => cmpMode(x.dataset.cm)));
  $("cmp-prev").onclick = () => cmpStep(-1);
  $("cmp-next").onclick = () => cmpStep(1);
  $("cmp-exit").onclick = () => cmpExit();
}
function cmpStep(d) {
  const v = cmpInView();
  if (!v.length) return;
  const pos = v.findIndex((c) => c.i === CMP.idx);
  const c = v[(pos < 0 ? (d > 0 ? 0 : v.length - 1) : (pos + d + v.length) % v.length)];
  cmpFocus(c);
}
function cmpFocus(c) {
  if (!c) return;
  if (!c.views.includes(S.view)) { const b = document.querySelector(`#tabs button[data-view="${c.views[0]}"]`); if (b) b.click(); }
  CMP.idx = c.i;
  render();
  const P = cmpPosMap(), ids = c.nodes.filter((i) => P[i]);
  if (ids.length) {
    const keep = S.pos; S.pos = P;
    try { zoomTo(ids); if (S.t.k > 1.2) zoom(1.2 / S.t.k); } finally { S.pos = keep; }      // not closer than 120 %
  }
}
// positions for zooming: the plan's + ghosts of removed devices
function cmpPosMap() {
  const P = Object.assign({}, S.pos);
  if (CMP.mode !== "before") for (const c of CMP.list) if (c.ghost) for (const id of c.nodes) if (!P[id] && CMP.beforePos[id]) P[id] = CMP.beforePos[id];
  return P;
}

// ---------------------------------------------------------------- marks in the plan (after every render)
function cmpDraw(noBar) {      // noBar: while a device is dragged
  if (noBar && !CMP.on) return;
  let ov = $("cmp-ov");
  if (!CMP.on || !S.data || CMP.mode === "after" || S.view === "routing" || S.view === "poe" || S.view === "inventory" || S.view === "overview") { if (ov) ov.remove(); cmpBar(); return; }
  if (!ov) { ov = document.createElementNS(SVGNS, "g"); ov.id = "cmp-ov"; }
  vp.appendChild(ov);          // on top of the plan
  ov.innerHTML = "";
  if (!noBar) cmpBar();
  const v = cmpInView(), before = CMP.mode === "before";
  const shown = new Set([...document.querySelectorAll("#nodes g.node[data-id]")].map((g) => g.dataset.id));
  const per = {};      // node -> changes
  for (const c of v) for (const id of c.nodes) (per[id] = per[id] || []).push(c);
  const box = (id, p) => { const z = (S.pos[id] && sizeOf(id)) || { w: 110, h: H }; return { x: p.x, y: p.y, w: z.w, h: z.h }; };
  // removed links: dashed red between the ends (ghost position for a removed device)
  const P = cmpPosMap();
  for (const c of v) {
    if (c.cat !== "link" || c.kind !== "del" || before) continue;
    const l = c.oldLink, pa = P[l.a], pb = P[l.b];
    if (!pa || !pb) continue;
    const ba = box(l.a, pa), bb = box(l.b, pb);
    const ln = el("line", { x1: ba.x + ba.w / 2, y1: ba.y + ba.h / 2, x2: bb.x + bb.w / 2, y2: bb.y + bb.h / 2, stroke: CMP_COL.del,
      "stroke-width": c.i === CMP.idx ? 5 : 3, "stroke-dasharray": "7 5", opacity: 0.85, class: "cmp-ln" }, ov);
    el("title", {}, ln).textContent = c.text;
  }
  // new / changed links: coloured line over the plan link
  if (!before) for (const c of v) {
    if (c.cat !== "link" || !c.link) continue;
    const ln = document.querySelector(`#links line.link[data-l="${CSS.escape(c.link)}"]`);
    if (!ln) continue;
    const o = el("line", { x1: ln.getAttribute("x1"), y1: ln.getAttribute("y1"), x2: ln.getAttribute("x2"), y2: ln.getAttribute("y2"),
      stroke: CMP_COL[c.kind], "stroke-width": c.i === CMP.idx ? 7 : 5, opacity: 0.75, "stroke-linecap": "round", class: "cmp-ln" }, ov);
    el("title", {}, o).textContent = c.text;
  }
  // ghosts of removed devices
  if (!before) for (const c of v) {
    if (!c.ghost) continue;
    const id = c.nodes[0], p = CMP.beforePos[id];
    if (!p || shown.has(id)) continue;
    const g = el("g", { transform: `translate(${p.x},${p.y})`, class: "cmp-ghost" }, ov);
    el("rect", { width: 110, height: H, rx: 6, fill: "#fff", "fill-opacity": 0.7, stroke: CMP_COL.del, "stroke-width": c.i === CMP.idx ? 3 : 1.6, "stroke-dasharray": "5 4" }, g);
    const t = el("text", { x: 55, y: H / 2 - 2, "text-anchor": "middle", "font-size": 12, "font-weight": "bold", fill: "#912018", "text-decoration": "line-through" }, g);
    t.textContent = (byIdIn(CMP.before, id) || {}).hostname || id;
    const s = el("text", { x: 55, y: H / 2 + 14, "text-anchor": "middle", "font-size": 10.5, fill: "#912018" }, g);
    s.textContent = "removed";
    el("title", {}, g).textContent = c.text;
  }
  // rings and labels on devices
  for (const [id, cs] of Object.entries(per)) {
    if (!shown.has(id) || !S.pos[id]) continue;
    let list = cs;
    if (before) list = cs.filter((c) => c.kind === "del" || c.kind === "chg");
    else list = cs.filter((c) => !(c.kind === "del" && c.cat === "device"));
    if (!list.length) continue;
    const p = S.pos[id], z = sizeOf(id);
    const kind = before ? (list.some((c) => c.kind === "del" && c.cat === "device") ? "del" : "chg")
      : list.some((c) => c.kind === "add" && c.cat === "device") ? "add" : list.some((c) => c.kind === "fixed") && list.every((c) => c.kind === "fixed") ? "fixed" : "chg";
    const foc = list.some((c) => c.i === CMP.idx);
    el("rect", { x: p.x - 5, y: p.y - 5, width: z.w + 10, height: z.h + 10, rx: 9, fill: "none", stroke: CMP_COL[kind],
      "stroke-width": foc ? 4 : 2.5, "stroke-dasharray": kind === "fixed" ? "4 3" : null, class: "cmp-ring" }, ov);
    const first = list[0];
    const txt = before && kind === "del" ? "removed later" : kind === "add" ? "new" : first.cat === "stp" && first.root === id ? "★ root now"
      : first.cat === "stp" ? "root before" : first.cat === "finding" ? (first.kind === "fixed" ? "✓ fixed" : "new finding")
      : first.cat === "redundancy" ? first.text.split(": uplinks ")[1] || "changed" : first.cat === "link" ? "link changed" : "changed";
    const lab = txt + (list.length > 1 ? `  +${list.length - 1}` : "");
    const pill = svgPill(ov, p.x + z.w / 2, p.y - 22, lab, CMP_COL[kind], null, list.map((c) => c.text).join("\n"));
    pill.classList.add("cmp-pill");
  }
}
function byIdIn(d, id) { return (d.nodes || []).find((n) => n.id === id); }

// ---------------------------------------------------------------- sidebar: list of the changes
function cmpSideHtml() {
  if (!CMP.on) return "";
  const list = CMP.all ? CMP.list : cmpInView();
  const icon = { add: "+", del: "−", chg: "≠", fixed: "✓" };
  const rows = list.slice(0, 300).map((c) => `<div class="cmp-row${c.i === CMP.idx ? " on" : ""}" data-cmp="${c.i}">
      <span class="cmp-k" style="color:${CMP_COL[c.kind]}">${icon[c.kind]}</span><span class="cmp-x">${esc(c.text)}</span>
      ${CMP.all ? `<small class="muted">${esc(CMP_VIEW_NAME[c.views[0]] || "")}</small>` : ""}</div>`).join("");
  return `<div class="card cmp-card"><h4>Changes <small>${CMP.all ? "all views" : esc(CMP_VIEW_NAME[S.view] || S.view)}</small>
      <a href="#" id="cmp-all" style="font-weight:400;margin-left:auto">${CMP.all ? "this view only" : `all views (${CMP.list.length})`}</a></h4>
    ${rows || `<p class="muted" style="margin:0">Nothing changed in this view since the archive.</p>`}
    ${list.length > 300 ? `<p class="muted">… ${list.length - 300} more</p>` : ""}
    <p class="muted" style="margin:6px 0 0;font-size:11px">Green: new · amber: changed · red dashed: removed. Numbers inside findings (e.g. %) are ignored.</p></div>`;
}
function cmpSideBind(side) {
  side.querySelectorAll(".cmp-row[data-cmp]").forEach((r) => (r.onclick = () => cmpFocus(CMP.list[+r.dataset.cmp])));
  const a = side.querySelector("#cmp-all"); if (a) a.onclick = (e) => { e.preventDefault(); CMP.all = !CMP.all; renderSide(); };
}

// ---------------------------------------------------------------- hooks into app.js
(function () {
  const _render = render;
  render = function () { _render(); try { cmpDraw(); } catch (e) { console.error(e); } };
  const _rs = renderSide;
  renderSide = function () {
    _rs();
    if (!CMP.on) return;
    const side = $("side");
    const bar = side.querySelector(":scope > .side-bar");          // below pin / collapse
    if (bar) bar.insertAdjacentHTML("afterend", cmpSideHtml()); else side.insertAdjacentHTML("afterbegin", cmpSideHtml());
    cmpSideBind(side);
  };
  const _save = savePositions;
  savePositions = function (ack) { if (CMP.on && CMP.mode === "before") return; return _save(ack); };   // nothing of the old plan is saved
  const _band = bandDrop;       // "before": free placement, no tier is saved
  bandDrop = function (id, ev, from) { return CMP.on && CMP.mode === "before" ? false : _band(id, ev, from); };
  const _load = loadMap;
  loadMap = function (fit, bz) { if (CMP.on) cmpExit(true); return _load(fit, bz); };   // new scan / archive opened: compare ends
})();
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-arc-cmp]");
  if (b && !b.disabled) cmpStart(b.dataset.arcCmp);
});

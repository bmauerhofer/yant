/* YANT – "Devices" tab in the panel on the plan (next to "Layers"): the network devices as a tree (from the core
   down along the links, or grouped by tier), a filter, and for a selected switch its port table at the bottom of
   the plan – filter (errors only, up, free, trunks), every column sortable by a click on its heading.
   The whole panel can be dragged over the plan by its head; double-click puts it back. Kept in the browser ("st.dt"). */
"use strict";

const DT = (() => {
  let v = {};
  try { v = JSON.parse(localStorage.getItem("st.dt") || "{}") || {}; } catch (e) { v = {}; }
  return Object.assign({ tab: "layers", group: "tree", closed: [], pos: null, pf: "all", pk: "port", pd: 1, pOpen: true }, v,
    { q: "", hiddenFor: null, key: "" });
})();
function dtSave() {
  try {
    localStorage.setItem("st.dt", JSON.stringify({ tab: DT.tab, group: DT.group, closed: DT.closed.slice(0, 500), pos: DT.pos,
      pf: DT.pf, pk: DT.pk, pd: DT.pd, pOpen: DT.pOpen }));
  } catch (e) { /* private mode */ }
}
const DT_PLAN = new Set(["topo", "stp", "vtp", "ntp", "hardware", "errors", "vlans", "uplinks", "redundancy"]);
const dtTier = (n) => { const t = ((S.data && S.data.tiers) || {})[n.id]; return typeof t === "number" ? t : 3.5; };
const dtNet = (n) => n.managed || ["switch", "router", "firewall", "gateway", "wlc"].includes(n.type) || INFERRED_TYPES.has(n.type);
// only the network devices that are shown in the plan (Layers, grouped devices, the way to the internet)
const dtNodes = () => visNodes().filter(dtNet);
function dtLevel(n) {
  if (!n.managed && !n.access) return "na";
  const l = worstLevel(findingsOf(n.id).filter((f) => f.level !== "info"));
  return l === "crit" ? "crit" : l === "warn" ? "warn" : n.managed ? "ok" : "na";
}

// ---------------------------------------------------------------- tabs
function dtTab(t) {
  DT.tab = t; dtSave();
  const L = $("layers");
  if (L.classList.contains("collapsed")) { L.classList.remove("collapsed"); try { localStorage.setItem("st.layers.collapsed", "0"); } catch (e) { /* */ } }
  L.classList.toggle("tab-dev", t === "devices");
  $("lay-tab-l").classList.toggle("on", t !== "devices");
  $("lay-tab-d").classList.toggle("on", t === "devices");
  DT.key = "";
  dtRender();
  dtPorts();
}
function dtShow(id) {     // command bar "ports <switch>": Devices tab, the switch selected, its ports
  DT.hiddenFor = null;
  if (DT.tab !== "devices") dtTab("devices");
  dtSelect(id, true);
}

// ---------------------------------------------------------------- tree
function dtTree() {
  const d = S.data, nodes = dtNodes(), ids = new Set(nodes.map((n) => n.id));
  const adj = {};
  for (const l of d.links) {
    if (l.a === l.b || !ids.has(l.a) || !ids.has(l.b)) continue;
    (adj[l.a] = adj[l.a] || []).push(l.b);
    (adj[l.b] = adj[l.b] || []).push(l.a);
  }
  const tierOf = dtTier;
  const byName = (a, b) => label(byId(a)).localeCompare(label(byId(b)), undefined, { numeric: true });
  const roots = nodes.filter((n) => tierOf(n) <= 1).sort((a, b) => tierOf(a) - tierOf(b) || byName(a.id, b.id)).map((n) => n.id);
  const kids = {}, seen = new Set(roots);
  let cur = roots.slice();
  while (cur.length) {         // breadth first: each device hangs below its first neighbour closer to the core
    const nxt = [];
    for (const x of cur) {
      for (const o of (adj[x] || []).slice().sort(byName)) {
        if (seen.has(o)) continue;
        seen.add(o); (kids[x] = kids[x] || []).push(o); nxt.push(o);
      }
    }
    cur = nxt;
  }
  const rest = nodes.filter((n) => !seen.has(n.id)).map((n) => n.id).sort(byName);
  return { roots, kids, rest };
}
function dtItem(id, depth, kids) {
  const n = byId(id), has = kids && kids.length, closed = DT.closed.includes(id);
  return `<div class="dt-it${S.sel === id ? " on" : ""}" data-id="${esc(id)}" style="padding-left:${4 + depth * 14}px">
    <span class="dt-tw" data-tw="${has ? esc(id) : ""}">${has ? (closed ? "▸" : "▾") : ""}</span>
    <span class="dt-dot l-${dtLevel(n)}"></span><span class="dt-nm" title="${esc([label(n), n.ip, n.platform].filter(Boolean).join(" · "))}">${esc(label(n))}</span>
    ${has && closed ? `<small>${kids.length}</small>` : ""}</div>`;
}
function dtTierHtml() {
  const by = {};
  for (const n of dtNodes()) (by[dtTier(n)] = by[dtTier(n)] || []).push(n);
  return Object.keys(by).map(Number).sort((a, b) => a - b).map((t) => {
    const key = "tier:" + t, closed = DT.closed.includes(key);
    const list = by[t].sort((a, b) => label(a).localeCompare(label(b), undefined, { numeric: true }));
    return `<div class="dt-grp" data-tw="${key}">${closed ? "▸" : "▾"} ${esc(tierLabel(t))} <small>${list.length}</small></div>` +
      (closed ? "" : list.map((n) => dtItem(n.id, 1)).join(""));
  }).join("");
}
function dtListHtml() {
  const q = DT.q.trim().toLowerCase();
  if (q) {
    const hits = dtNodes().filter((n) => [label(n), n.ip, n.platform, n.serial].some((x) => x && String(x).toLowerCase().includes(q)))
      .sort((a, b) => label(a).localeCompare(label(b), undefined, { numeric: true }));
    return hits.length ? hits.slice(0, 300).map((n) => dtItem(n.id, 0)).join("") : '<div class="dt-none">No device matches.</div>';
  }
  if (DT.group === "tier") return dtTierHtml();
  const T = dtTree();
  if (!T.roots.length) return '<div class="dt-none">No core device known – grouped by tier.</div>' + dtTierHtml();
  let h = "";
  const walk = (id, depth) => {
    const k = T.kids[id] || [];
    h += dtItem(id, depth, k);
    if (!DT.closed.includes(id)) k.forEach((c) => walk(c, depth + 1));
  };
  T.roots.forEach((r) => walk(r, 0));
  if (T.rest.length) {
    const closed = DT.closed.includes("rest");
    h += `<div class="dt-grp" data-tw="rest">${closed ? "▸" : "▾"} No link to the core <small>${T.rest.length}</small></div>`;
    if (!closed) T.rest.forEach((id) => (h += dtItem(id, 1)));
  }
  return h;
}
function dtRender(force) {
  const box = $("dt-body");
  if (!S.data || DT.tab !== "devices") return;
  const key = [S.data.generated, dtNodes().map((n) => n.id).join(","), DT.q, DT.group, DT.closed.join(","), S.sel, (findingsAll() || []).length].join("|");
  if (!force && key === DT.key && box.querySelector(".dt-list")) return;
  DT.key = key;
  if (!box.querySelector(".dt-list")) {
    box.innerHTML = `<div class="dt-tools"><input type="search" id="dt-q" placeholder="Filter devices" autocomplete="off" spellcheck="false">
      <select id="dt-grp" title="Order of the devices"><option value="tree">From the core</option><option value="tier">By tier</option></select></div>
      <div class="dt-list" id="dt-list"></div>
      <div class="dt-foot muted">Only devices shown in the plan · click: select · double-click: zoom · the ports of a switch open below the plan</div>`;
    $("dt-q").addEventListener("input", (e) => { DT.q = e.target.value; dtRender(); });
    $("dt-q").addEventListener("keydown", (e) => { if (e.key === "Escape") { e.target.value = ""; DT.q = ""; dtRender(); e.stopPropagation(); } });
    $("dt-grp").onchange = (e) => { DT.group = e.target.value; dtSave(); dtRender(); };
    $("dt-list").addEventListener("click", (e) => {
      const tw = e.target.closest("[data-tw]");
      if (tw && tw.dataset.tw) {
        const k = tw.dataset.tw, i = DT.closed.indexOf(k);
        if (i >= 0) DT.closed.splice(i, 1); else DT.closed.push(k);
        dtSave(); dtRender(); return;
      }
      const it = e.target.closest(".dt-it");
      if (it) dtSelect(it.dataset.id, false);
    });
    $("dt-list").addEventListener("dblclick", (e) => {
      const it = e.target.closest(".dt-it");
      if (it && S.pos[it.dataset.id]) zoomTo([it.dataset.id]);
    });
  }
  $("dt-grp").value = DT.group;
  const list = $("dt-list"), top = list.scrollTop;
  list.innerHTML = dtListHtml();
  list.scrollTop = top;
  dtFit();
  const on = list.querySelector(".dt-it.on");
  if (on && (on.offsetTop < list.scrollTop || on.offsetTop > list.scrollTop + list.clientHeight - 20)) on.scrollIntoView({ block: "nearest" });
}
function dtSelect(id, zoom) {
  const n = byId(id);
  if (typeof palReveal === "function") palReveal(n);
  if (!DT_PLAN.has(S.view)) S.view = "topo";
  S.sel = id; S.selLink = null; DT.hiddenFor = null;
  render();
  if (!S.pos[id]) return;
  if (zoom) { zoomTo([id]); return; }
  const r = svg.getBoundingClientRect(), c = center(id), k = S.t.k;      // centre it, keep the zoom
  const x = c.x * k + S.t.x, y = c.y * k + S.t.y;
  if (x < 60 || y < 60 || x > r.width - 60 || y > r.height * 0.55) { S.t.x = r.width / 2 - c.x * k; S.t.y = r.height * 0.35 - c.y * k; applyT(); }
}

// ---------------------------------------------------------------- port table
const DT_PCOLS = [["port", "Port"], ["st", "Status"], ["vlan", "VLAN"], ["speed", "Speed"], ["sev", "Error status"], ["err", "Errors"],
  ["nb", "Neighbour / endpoint"], ["desc", "Description"]];
const DT_PF = [["all", "All"], ["err", "Errors only"], ["up", "Up"], ["free", "Free"], ["trunk", "Trunks"]];
function dtNat(a, b) {      // Gi1/0/2 before Gi1/0/10
  const x = String(a).split(/(\d+)/), y = String(b).split(/(\d+)/);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    if (x[i] === y[i]) continue;
    if (x[i] === undefined) return -1;
    if (y[i] === undefined) return 1;
    const nx = /^\d+$/.test(x[i]), ny = /^\d+$/.test(y[i]);
    return nx && ny ? +x[i] - +y[i] : x[i].localeCompare(y[i]);
  }
  return 0;
}
function dtPortRows(n) {
  const IS = n.int_status || {}, ST = n.ifstats || {};
  const names = Object.keys(Object.keys(IS).length ? IS : ST).filter((ifn) => ovPhys(ifn));
  const links = S.data.links.filter((l) => l.a === n.id || l.b === n.id);
  const poe = {};
  for (const p of ((n.poe || {}).ports || [])) poe[p.interface] = p;
  return names.map((ifn) => {
    const is = IS[ifn] || {}, st = ST[ifn] || {}, r = errRow(n.id, ifn);
    const raw = String(is.status || (st.status ? (st.status === "up" ? "connected" : st.status) : "") || "");
    const ed = /err/i.test(raw) || (n.errdisabled || {})[ifn];
    const stTxt = ed ? "err-disabled" : /^connected/i.test(raw) ? "up" : ovFreeStatus(raw) ? (/^disabled/i.test(raw) ? "off" : "free") : raw || "–";
    const trunk = (n.trunks || {})[ifn] || /trunk/i.test(String(is.vlan || ""));
    const half = /half/i.test(String(is.duplex || st.duplex || "")) && stTxt === "up";
    let sev = 0, sevTxt = "";
    if (ed) { const why = (n.errdisabled || {})[ifn]; sev = 4; sevTxt = "err-disabled" + (why && typeof why === "string" ? ` (${why})` : why && why.reason ? ` (${why.reason})` : ""); }
    else if (r && r.level === "crit") { sev = 3; sevTxt = errShort(r) + (r.growing ? " ▲" : ""); }
    else if (r && r.level === "warn") { sev = 2; sevTxt = errShort(r) + (r.growing ? " ▲" : ""); }
    else if (half) { sev = 2; sevTxt = "half duplex"; }
    else if (r && r.level && r.level !== "ok") { sev = 1; sevTxt = errShort(r); }
    const c = r ? r.counters || {} : st;
    const err = (c.input_errors || 0) + (c.output_errors || 0) + (c.collisions || 0);
    const l = links.find((x) => (x.a === n.id && (x.a_if === ifn || (x.members || []).some((m) => m[0] === ifn))) ||
      (x.b === n.id && (x.b_if === ifn || (x.members || []).some((m) => m[1] === ifn))));
    let nb = "";
    if (l) { const me = l.a === n.id; nb = `${label(byId(me ? l.b : l.a))} ${short(me ? l.b_if : l.a_if)}`; }
    else if (poe[ifn] && poe[ifn].device) nb = poe[ifn].device;
    else if ((n.macs || {})[ifn]) { const m = n.macs[ifn].length; nb = `${m} MAC${m === 1 ? "" : "s"}`; }
    const sp = [is.speed || st.speed, is.duplex || st.duplex].filter(Boolean).map((x) => String(x).replace(/^a-/, "")).join(" ");
    return { ifn, port: short(ifn), st: stTxt, vlan: trunk ? "trunk" : String(is.vlan || "–"), speed: sp || "–", sev, sevTxt: sevTxt || "ok",
      err, nb, desc: is.name || "", link: l ? l.id : null };
  });
}
function dtPorts() {
  const box = $("ptab"), n = S.sel ? byId(S.sel) : null;
  const show = S.data && DT.tab === "devices" && DT_PLAN.has(S.view) && !$("layers").hidden && n && n.managed &&
    (n.int_status || n.ifstats) && DT.hiddenFor !== S.sel;
  box.hidden = !show;
  document.querySelector(".canvas-wrap").classList.toggle("pt-on", !!show);
  if (!show) return;
  const all = dtPortRows(n);
  const rows = all.filter((r) => DT.pf === "all" || (DT.pf === "err" && r.sev > 0) || (DT.pf === "up" && r.st === "up") ||
    (DT.pf === "free" && (r.st === "free" || r.st === "off")) || (DT.pf === "trunk" && r.vlan === "trunk"));
  const k = DT.pk, dir = DT.pd;
  rows.sort((a, b) => {
    let v = k === "port" ? dtNat(a.ifn, b.ifn) : k === "sev" ? a.sev - b.sev || a.err - b.err : k === "err" ? a.err - b.err
      : k === "vlan" ? dtNat(a.vlan, b.vlan) : String(a[k]).localeCompare(String(b[k]), undefined, { numeric: true });
    return v * dir || dtNat(a.ifn, b.ifn);
  });
  const nErr = all.filter((r) => r.sev > 0).length;
  const sevCls = (s) => (s >= 3 ? "crit" : s === 2 ? "warn" : s === 1 ? "info" : "ok");
  box.innerHTML = `<div class="pt-hd"><b>Ports · ${esc(label(n))}</b><span class="muted">${rows.length} of ${all.length}</span>
    <span class="pt-chips">${DT_PF.map(([f, t]) => `<button type="button" data-pf="${f}" class="${DT.pf === f ? "on" : ""}">${t}${f === "err" && nErr ? ` <span class="nb ${all.some((r) => r.sev >= 3) ? "red" : "amb"}">${nErr}</span>` : ""}</button>`).join("")}</span>
    <span class="grow"></span>
    <button type="button" class="pt-ic" id="pt-fold" title="${DT.pOpen ? "Fold the table" : "Unfold the table"}">${DT.pOpen ? "▾" : "▸"}</button>
    <button type="button" class="pt-ic" id="pt-x" title="Close (opens again for the next switch)">×</button></div>
    ${DT.pOpen ? `<div class="pt-body"><table class="pt"><thead><tr>${DT_PCOLS.map(([c, t]) => `<th data-k="${c}" class="${c === k ? "s" : ""}">${t}${c === k ? (dir < 0 ? " ▼" : " ▲") : ""}</th>`).join("")}</tr></thead>
    <tbody>${rows.length ? rows.map((r) => `<tr data-l="${esc(r.link || "")}" class="${r.link ? "lk" : ""}${S.selLink && r.link === S.selLink ? " on" : ""}">
      <td>${esc(r.port)}</td><td><span class="pt-st ${esc(r.st.replace(/[^a-z-]/gi, ""))}"></span>${esc(r.st)}</td><td>${esc(r.vlan)}</td><td>${esc(r.speed)}</td>
      <td>${r.sev ? `<span class="pt-sev l-${sevCls(r.sev)}">${esc(r.sevTxt)}</span>` : '<span class="muted">ok</span>'}</td>
      <td class="num">${r.err ? r.err.toLocaleString() : "–"}</td><td>${esc(r.nb)}</td><td>${esc(r.desc)}</td></tr>`).join("")
      : `<tr><td colspan="${DT_PCOLS.length}" class="muted">${DT.pf === "err" ? "No port with errors on this switch." : "No port matches the filter."}</td></tr>`}</tbody></table></div>` : ""}`;
  box.querySelectorAll("[data-pf]").forEach((b) => (b.onclick = () => {
    DT.pf = b.dataset.pf;
    if (DT.pf === "err" && DT.pk === "port") { DT.pk = "sev"; DT.pd = -1; }     // errors: the worst first
    dtSave(); dtPorts();
  }));
  box.querySelectorAll("th[data-k]").forEach((th) => (th.onclick = () => {
    const c = th.dataset.k;
    if (DT.pk === c) DT.pd = -DT.pd; else { DT.pk = c; DT.pd = c === "sev" || c === "err" ? -1 : 1; }
    dtSave(); dtPorts();
  }));
  box.querySelectorAll("tr.lk").forEach((tr) => (tr.onclick = () => { S.selLink = S.selLink === tr.dataset.l ? null : tr.dataset.l; render(); }));
  $("pt-fold").onclick = () => { DT.pOpen = !DT.pOpen; dtSave(); dtPorts(); };
  $("pt-x").onclick = () => { DT.hiddenFor = S.sel; dtPorts(); };
}

// ---------------------------------------------------------------- drag the panel over the plan
function dtPlace() {
  const L = $("layers"), wrap = L.parentElement;
  if (!DT.pos) { L.style.left = ""; L.style.top = ""; dtFit(); return; }
  const W = wrap.clientWidth, Hh = wrap.clientHeight;
  const x = Math.max(4, Math.min(DT.pos.x, W - Math.min(L.offsetWidth || 240, W) - 4));
  const y = Math.max(4, Math.min(DT.pos.y, Hh - 60));
  L.style.left = x + "px"; L.style.top = y + "px";
  dtFit();
}
// the device list ends above the bottom of the plan, wherever the panel is
function dtFit() {
  const L = $("layers"), list = $("dt-list");
  if (!list || L.hidden || L.classList.contains("collapsed") || DT.tab !== "devices") return;
  const wrap = L.parentElement.getBoundingClientRect(), r = L.getBoundingClientRect(), lr = list.getBoundingClientRect();
  const below = r.bottom - lr.bottom;                    // filter hint under the list
  list.style.maxHeight = Math.max(110, wrap.bottom - 14 - below - lr.top) + "px";
}
(function () {
  const L = $("layers"), top = $("lay-top");
  $("dt-body").hidden = false;
  $("lay-tab-l").onclick = () => dtTab("layers");
  $("lay-tab-d").onclick = () => dtTab("devices");
  L.classList.toggle("tab-dev", DT.tab === "devices");
  $("lay-tab-l").classList.toggle("on", DT.tab !== "devices");
  $("lay-tab-d").classList.toggle("on", DT.tab === "devices");
  let drag = null;
  top.addEventListener("pointerdown", (e) => {
    if (e.button !== 0 || e.target.closest("button")) return;
    const r = L.getBoundingClientRect(), w = L.parentElement.getBoundingClientRect();
    drag = { dx: e.clientX - r.left, dy: e.clientY - r.top, wx: w.left, wy: w.top, id: e.pointerId };
    top.setPointerCapture(e.pointerId); L.classList.add("dragging"); e.preventDefault();
  });
  top.addEventListener("pointermove", (e) => {
    if (!drag) return;
    DT.pos = { x: e.clientX - drag.wx - drag.dx, y: e.clientY - drag.wy - drag.dy };
    dtPlace();
  });
  const end = () => { if (!drag) return; drag = null; L.classList.remove("dragging"); dtSave(); };
  top.addEventListener("pointerup", end);
  top.addEventListener("pointercancel", end);
  top.addEventListener("dblclick", (e) => { if (e.target.closest("button")) return; DT.pos = null; dtSave(); dtPlace(); });
  window.addEventListener("resize", dtPlace);
  dtPlace();

  const _render = render;
  render = function () {
    _render();
    try { dtRender(); dtPorts(); } catch (e) { console.error(e); }
  };
})();

/* YANT – "New" look of the plan, switchable against the classic look (layer box, kept in the browser):
   tier bands, line width by speed, port-channels as double line, detail levels by zoom, calmer colors,
   finding counter per device, focus on the selected device and its neighbours. */
"use strict";

const LOOK = (() => {
  let v = {};
  try { v = JSON.parse(localStorage.getItem("st.look") || "{}") || {}; } catch (e) { v = {}; }
  // the classic plan and sidebar are gone: always "new" and "inspector" (older saved choices are ignored)
  if (!v.bandsOff1) { v.bands = false; v.bandsOff1 = true; }    // 1.0.3: tier bands start switched off
  return Object.assign({ bands: false, hlErr: false }, v, { plan: "new", side: "inspector" });
})();
function lookSave() { try { localStorage.setItem("st.look", JSON.stringify(LOOK)); } catch (e) { /* private mode */ } }
const lookNew = () => LOOK.plan === "new";
const LOOK_VIEWS = new Set(["topo", "stp", "vtp", "ntp", "hardware", "errors", "vlans", "uplinks", "redundancy"]);
const BAND_VIEWS = new Set(["topo", "stp", "vtp", "ntp", "hardware", "errors", "vlans", "uplinks", "redundancy"]);
const LVL_COL = { crit: "#D92D20", warn: "#DC6803", info: "#98A2B3" };
const tierLabel = (t) => ({ 0: "Firewall / WAN", 0.5: "Datacenter core", 0.75: "Datacenter access",
  1: S.data && S.data.two_tier ? "Core / Distribution" : "Core", 2: "Distribution", 3: "Access", 3.5: "Not polled", 4: "Other devices" }[t] || `Tier ${t}`);

// ---------------------------------------------------------------- link speed (Gbit/s) from "show interfaces status"
function speedG(nodeId, ifn) {
  const st = ((byId(nodeId) || {}).int_status || {})[ifn];
  if (!st || !st.speed) return 0;
  const s = String(st.speed).toLowerCase().replace(/^a-/, "");
  let m = /^([\d.]+)\s*g/.exec(s);
  if (m) return +m[1];
  m = /^(\d+)$/.exec(s);
  return m ? +m[1] / 1000 : 0;
}
// speed of a link in Gbit/s; a port-channel: the sum of its members
function linkSpeed(l) {
  const ms = l.members && l.members.length ? l.members : [[l.a_if, l.b_if]];
  return ms.reduce((t, m) => t + (speedG(l.a, (m || [])[0]) || speedG(l.b, (m || [])[1]) || 0), 0);
}
const speedWidth = (g) => (g >= 40 ? 4.6 : g >= 10 ? 3 : g >= 2.5 ? 2.2 : 1.4);
const speedTxt = (g) => (!g ? "speed unknown" : g >= 1 ? `${g} G` : `${Math.round(g * 1000)} M`);

// ---------------------------------------------------------------- findings per device (counter in the plan, inspector)
function findingsAll() {
  const d = S.data;
  if (!d) return [];
  if (S._fCache && S._fCache.d === d) return S._fCache.list;
  const A = d.analysis || {}, out = [];
  const ids = d.nodes.map((n) => n.id);
  // device names in a text – whole names only (ACC-SW1 must not match ACC-SW10)
  const reEsc = (x) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const rxs = ids.map((i) => [i, new RegExp(`(^|[^\\w.-])${reEsc(String(i))}(?![\\w-]|\\.\\w)`)]);
  const nodesIn = (t) => rxs.filter(([, r]) => r.test(String(t))).map(([i]) => i);
  // detail: facts, why, fix and source – expandable in the list (Details)
  const add = (level, text, nodes, area, detail) => out.push({ level: level === "crit" || level === "loop" ? "crit" : level === "info" ? "info" : "warn",
    text, nodes: [...new Set(nodes && nodes.length ? nodes : nodesIn(text))], area, ...(detail ? { detail } : {}) });
  for (const a of (A.loops || {}).areas || []) add(a.level === "loop" ? "crit" : "warn", a.title, a.nodes, "Loops", a.detail);
  for (const w of (A.fhrp || {}).warnings || []) if (w.level !== "info") add(w.level, w.text, w.nodes, "First hop redundancy", w.detail);
  for (const dm of (A.vpc || {}).domains || []) for (const w of dm.warnings || []) {
    add(w.level, w.text, w.detail ? dm.peers : dm.members || nodesIn(w.text), "vPC", w.detail);
  }
  for (const [id, st] of Object.entries(A.stacks || {})) for (const w of st.warnings || []) add(w.level, `${id}: ${w.text}`, [id], "Stacks");
  for (const w of (A.trunks || {}).issues || []) if (w.level !== "info") add(w.level, w.text, w.nodes, "VLANs / trunks");
  for (const w of (A.uplinks || {}).issues || []) add(w.level, w.text, w.nodes, "Uplinks");
  for (const w of (A.redundancy || {}).issues || []) add(w.level, w.text, w.nodes, "Redundancy");
  for (const w of (A.l3 || {}).warnings || []) add("warn", w.text, null, "Routing");
  for (const w of ((A.routing || {}).statics || {}).issues || []) if (w.level !== "info") add(w.level, w.text, w.nodes, "Static routes");
  for (const w of (A.stp || {}).warnings || []) add(w.level || "warn", w.text || String(w), w.nodes, "STP");
  for (const w of (A.stp || {}).root_findings || []) add(w.level, w.text, w.nodes, "STP", w.detail);
  for (const w of (A.lldp || {}).warnings || []) add(w.level, w.text, w.nodes, "CDP/LLDP", w.detail);
  const vt = (A.vtp || {}).warnings || [];
  for (const w of vt) add("warn", typeof w === "string" ? w : w.text, null, "VTP");
  for (const w of (A.ntp || {}).warnings || []) add(w.level, w.text, [w.node], "NTP-Sync");
  for (const w of (A.hardware || {}).warnings || []) add(w.level, w.text, [w.node], "Hardware");
  for (const w of (A.poe || {}).warnings || []) add(w.level, w.text, w.node ? [w.node] : null, "PoE");
  for (const [id, e] of Object.entries((A.errors || {}).nodes || {})) add(e.level, `${id}: ${e.count} interface(s) with errors`, [id], "Interface errors", e.detail);
  for (const w of A.link_warnings || []) add("warn", `${w.a} ↔ ${w.b}: ${w.text}`, [w.a, w.b], "Links");
  for (const r of (A.inventory || {}).rows || []) {
    if (r.crash) add("warn", `${r.host}: last reload was a crash (${r.reload_reason || "?"})`, [r.id], "Inventory");
    if (r.odd_version) add("info", `${r.host}: software ${r.version} differs from the other devices of this model`, [r.id], "Inventory");
  }
  for (const n of d.nodes) {
    if (n.access && !n.managed && ["auth", "enable", "refused", "timeout", "error", "jump", "hostkey", "forwarding", "dns"].includes(n.access.status))
      add("info", `${label(n)}: ${n.access.text}`, [n.id], "Not polled");
  }
  const rank = { crit: 0, warn: 1, info: 2 };
  out.sort((a, b) => rank[a.level] - rank[b.level]);
  S._fCache = { d, list: out };
  return out;
}
function findingsOf(id) { return findingsAll().filter((f) => f.nodes.includes(id)); }
function worstLevel(list) { return list.some((f) => f.level === "crit") ? "crit" : list.some((f) => f.level === "warn") ? "warn" : list.length ? "info" : null; }

// ---------------------------------------------------------------- tier bands (fixed lanes)
// One band per tier, from the topmost to the lowest device of that tier. Devices placed freely (Alt + drag)
// may reach into a neighbouring band: then the border lies in the middle of the overlap. The bands stay.
function drawBands() {
  const gb = $("bands");
  gb.innerHTML = "";
  S.bandsState = "off"; S.bandList = [];
  if (!lookNew() || !LOOK.bands || !BAND_VIEWS.has(S.view) || !S.data.tier_info || (typeof altName === "function" && altName() !== "plan")) return;
  const info = S.data.tier_info, box = {};
  let X0 = Infinity, X1 = -Infinity;
  for (const n of visNodes()) {
    const p = S.pos[n.id], t = (info[n.id] || {}).tier;
    if (!p || t == null) continue;
    const z = sizeOf(n.id), b = box[t] || (box[t] = { t, items: [] });
    b.items.push({ y: p.y, h: z.h });
    X0 = Math.min(X0, p.x); X1 = Math.max(X1, p.x + z.w);
  }
  // a band covers the row of its tier; single devices placed far away (Alt + drag) do not stretch it
  // the band follows the typical extent of its row: lower median of the tops, upper median of the bottoms
  // (two devices: the whole extent; tall boxes such as a StackWise Virtual pair count fully)
  const lowMed = (a) => a.slice().sort((p, q) => p - q)[Math.floor((a.length - 1) / 2)];
  const upMed = (a) => a.slice().sort((p, q) => p - q)[Math.floor(a.length / 2)];
  for (const b of Object.values(box)) {
    const med = upMed(b.items.map((i) => i.y + i.h / 2));
    const c = (i) => i.y + i.h / 2;
    const inl = b.items.filter((i) => Math.abs(c(i) - med) <= 130);
    // wrapped rows (the auto layout breaks long access rows): a row of 2+ devices next to the band joins it
    for (let more = true; more;) {
      more = false;
      const lo = Math.min(...inl.map(c)), hi = Math.max(...inl.map(c));
      const near = b.items.filter((i) => !inl.includes(i) && (Math.abs(c(i) - lo) <= 160 || Math.abs(c(i) - hi) <= 160) &&
        b.items.filter((j) => Math.abs(c(j) - c(i)) <= 10).length >= 2);
      if (near.length) { inl.push(...near); more = true; }
    }
    b.y0 = Math.min(...inl.map((i) => i.y)); b.y1 = Math.max(...inl.map((i) => i.y + i.h)); b.ys = inl.map((i) => i.y);
    b.m0 = lowMed(inl.map((i) => i.y)); b.m1 = upMed(inl.map((i) => i.y + i.h));   // the typical row
  }
  const bands = Object.values(box).sort((a, b) => a.t - b.t);
  if (bands.length < 2) return;
  S.bandsState = "on";
  const x = X0 - 120, w = X1 - X0 + 150;
  bands.forEach((b, i) => {
    const up = bands[i - 1], dn = bands[i + 1];
    // border between two bands: in the middle between the rows; where rows overlap (devices moved close to
    // the next row), the typical row of each band stays inside its band
    const border = (u, d) => {
      const m = (u.y1 + d.y0) / 2;
      return u.m1 + 8 <= d.m0 - 8 ? Math.min(Math.max(m, u.m1 + 8), d.m0 - 8) : (u.m1 + d.m0) / 2;
    };
    b.top = up ? border(up, b) : b.y0 - 40;
    b.bot = dn ? border(b, dn) : b.y1 + 34;
    const ys = b.ys.slice().sort((p, q) => p - q);
    b.row = ys[Math.floor(ys.length / 2)];       // y of the row (snap target)
  });
  bands.forEach((b, i) => {
    el("rect", { x, y: b.top + 3, width: w, height: Math.max(20, b.bot - b.top - 6), rx: 12, class: "band" + (i % 2 ? " alt" : "") + (b.t === 3.5 ? " np" : "") }, gb);
    const tx = el("text", { x: x + 14, y: b.top + 12, class: "band-t", "dominant-baseline": "hanging" }, gb);
    tx.textContent = tierLabel(b.t);
  });
  S.bandList = bands;
}
// drop of a dragged device: into another band -> snap into its row and take over the tier (switches: core,
// datacenter, distribution, access). Alt key or bands off: free placement. Returns true if handled.
const BAND_KEY = { 0.5: "datacenter", 0.75: "datacenter_access", 1: "core", 2: "distribution", 3: "access" };
function bandDrop(id, ev, from) {
  if (SHARED) return false;      // free placement on the screen, no tier is changed
  if (!lookNew() || !LOOK.bands || S.bandsState !== "on" || !BAND_VIEWS.has(S.view) || (ev && ev.altKey)) return false;
  const n = byId(id), p = S.pos[id], z = sizeOf(id), cy = p.y + z.h / 2;
  const ti = (S.data.tier_info || {})[id] || {};
  const b = S.bandList.find((x) => cy >= x.top && cy < x.bot) ||
    (cy < S.bandList[0].top ? S.bandList[0] : S.bandList[S.bandList.length - 1]);
  if (b.t === ti.tier) return false;                         // within its own band: free in height
  if (n.managed && n.type === "switch" && BAND_KEY[b.t]) {
    p.y = b.row;
    setTier(n, BAND_KEY[b.t]);
    lookNote(`${label(n)} → ${tierLabel(b.t)} (saved). Hold Alt while dragging to place a device freely.`);
    return true;
  }
  S.pos[id] = from;                                          // not allowed: back to where it was
  render();
  lookNote(`${label(n)} cannot be moved to "${tierLabel(b.t)}" – only polled switches change their tier. Hold Alt to place it freely.`);
  return true;
}
function lookNote(t) {
  let e = $("looknote");
  if (!e) { e = document.createElement("div"); e.id = "looknote"; e.className = "float looknote"; $("canvas").parentElement.appendChild(e); }
  e.textContent = t; e.hidden = false;
  clearTimeout(lookNote.t); lookNote.t = setTimeout(() => (e.hidden = true), 4500);
}

// ---------------------------------------------------------------- APs and phones per switch as one chip
const END_TYPES = new Set(["ap", "phone"]);
function endParents() {      // end device -> its only switch neighbour
  if (S._endP && S._endP.d === S.data) return S._endP.m;
  const nb = {};
  for (const l of S.data.links) { (nb[l.a] = nb[l.a] || new Set()).add(l.b); (nb[l.b] = nb[l.b] || new Set()).add(l.a); }
  const m = {};
  for (const n of S.data.nodes) {
    if (!END_TYPES.has(n.type) || !nb[n.id] || nb[n.id].size !== 1) continue;
    const par = byId([...nb[n.id]][0]);
    if (par && (par.type === "switch" || par.managed)) m[n.id] = par.id;
  }
  S._endP = { d: S.data, m };
  return m;
}
const NO_SSH = new Set(["auth", "enable", "refused", "timeout", "error", "jump", "hostkey", "forwarding", "dns"]);
const noSsh = (n) => !n.managed && n.access && NO_SSH.has(n.access.status);
// ---------------------------------------------------------------- links to management ports (toggle, off by default)
// mgmt0, Management1, GigabitEthernet0 and 0/0 of switches, e0M (NetApp) … – not Gi0 of an AP or phone (its only uplink)
// and not Gi0/0 of a router or firewall (a normal port there)
function isMgmtPort(n, ifn) {
  if (!n || !ifn || n.type === "ap" || n.type === "phone") return false;
  const i = String(ifn).trim();
  if (/^(mgmt|management|me0$|fxp0$|e0m$)/i.test(i)) return true;
  if (/^(Gi|Fa|Te|Tw)[a-z]*\s?0$/i.test(i)) return n.type === "switch" || n.type === "router" || n.type === "wlc";
  if (/^(Gi|Te|Tw)[a-z]*\s?0\/0$|^Fa[a-z]*\s?1$/i.test(i)) {
    return n.type === "switch" && !/\bCISCO\s?(8|1[89]|2[89]|3[89])\d\d|\bISR|IOSv|\bvios/i.test(n.platform || "");
  }
  return false;
}
function mgmtLinks() {
  if (S._mg && S._mg.d === S.data) return S._mg.s;
  const s = new Set(S.data.links.filter((l) => l.a !== l.b && (isMgmtPort(byId(l.a), l.a_if) || isMgmtPort(byId(l.b), l.b_if))).map((l) => l.id));
  S._mg = { d: S.data, s };
  return s;
}
const isMgmtLink = (l) => mgmtLinks().has(l.id);
// not drawn: such a link while the toggle is off – except the selected one (findings, search) and one in a loop
const mgmtOff = (l) => !LOOK.mgmt && isMgmtLink(l) && S.selLink !== l.id && !loopsOf().links[l.id];
// hidden in the plan: collapsed end devices, devices without SSH login (toggle)
function lookHidden(n) {
  if (!LOOK.showNoSsh && noSsh(n)) return true;
  if (accHidden(n.id)) return true;
  if (lookNew() && LOOK.groupEnd && S.view !== "routing") {
    const par = endParents()[n.id];
    if (par && !(S.expandEnd && S.expandEnd.has(par))) return true;
  }
  return false;
}
function drawEndChips() {
  if (!lookNew() || !LOOK.groupEnd || !LOOK_VIEWS.has(S.view)) return;
  const m = endParents(), kids = {};
  for (const [c, p] of Object.entries(m)) {
    if (!LOOK.showNoSsh && noSsh(byId(c))) continue;
    if (S.view === "topo" && byId(c).type === "ap" && !S.aps) continue;
    if (byId(c).type === "phone" && !S.phones) continue;
    (kids[p] = kids[p] || []).push(byId(c));
  }
  S.expandEnd = S.expandEnd || new Set();
  const gb = $("badges");
  for (const [p, list] of Object.entries(kids)) {
    const pp = S.pos[p];
    if (!pp || !document.querySelector(`#nodes g.node[data-id="${CSS.escape(p)}"]`)) continue;
    const z = sizeOf(p), open = S.expandEnd.has(p);
    const ap = list.filter((n) => n.type === "ap").length, ph = list.length - ap;
    const t = `${open ? "▾" : "▸"} ${[ap ? `${ap} AP${ap > 1 ? "s" : ""}` : "", ph ? `${ph} phone${ph > 1 ? "s" : ""}` : ""].filter(Boolean).join(" · ")}`;
    const w = t.length * 6.6 + 18, x = pp.x + z.w / 2 - w / 2, y = pp.y + z.h + 8 + (accChipAt(p) ? 26 : 0);
    const g = el("g", { class: "endchip node" + (open ? " open" : ""), "data-a": p, "data-b": p }, gb);
    el("rect", { x, y, width: w, height: 20, rx: 10 }, g);
    const tx = el("text", { x: x + w / 2, y: y + 14, "text-anchor": "middle" }, g);
    tx.textContent = t;
    el("title", {}, g).textContent = (open ? "Collapse: " : "Show: ") + list.map((n) => label(n)).join(", ");
    g.addEventListener("pointerdown", (e) => e.stopPropagation());
    g.addEventListener("click", (e) => { e.stopPropagation(); open ? S.expandEnd.delete(p) : S.expandEnd.add(p); render(); });
  }
}

// ---------------------------------------------------------------- access switches per uplink switch as one chip
// An access switch (tier "Access") hangs below the switch it is connected to one tier up (distribution, or core in a
// two-tier network); with two uplink switches, below the first one by name. Access switches chained behind another
// access switch go with it. Only where at least two access switches hang below the same uplink switch.
function accParents() {
  if (!S.data) return {};
  if (S._accP && S._accP.d === S.data) return S._accP.m;
  const info = S.data.tier_info || {}, tier = (id) => (info[id] || {}).tier;
  const isSw = (id) => { const n = byId(id); return n && (n.type === "switch" || n.type === "router" || n.managed); };
  const nb = {};
  for (const l of S.data.links) { (nb[l.a] = nb[l.a] || new Set()).add(l.b); (nb[l.b] = nb[l.b] || new Set()).add(l.a); }
  const nbU = {};                                         // a management port is no uplink
  for (const l of S.data.links) if (!isMgmtLink(l)) { (nbU[l.a] = nbU[l.a] || new Set()).add(l.b); (nbU[l.b] = nbU[l.b] || new Set()).add(l.a); }
  const acc = S.data.nodes.filter((n) => tier(n.id) === 3 && isSw(n.id)).map((n) => n.id);
  const m = {};
  for (const id of acc) {
    const up = [...(nbU[id] || [])].filter((x) => isSw(x) && tier(x) != null && tier(x) < 3);
    if (!up.length) continue;
    const best = Math.max(...up.map(tier));                 // the closest tier above: distribution before core
    m[id] = up.filter((x) => tier(x) === best).sort()[0];
  }
  for (let changed = true; changed;) {                    // daisy chains: behind an access switch that is grouped
    changed = false;
    for (const id of acc) {
      if (m[id]) continue;
      const via = [...(nb[id] || [])].find((x) => m[x] && tier(x) === 3);
      if (via) { m[id] = m[via]; changed = true; }
    }
  }
  const cnt = {};
  for (const p of Object.values(m)) cnt[p] = (cnt[p] || 0) + 1;
  for (const id of Object.keys(m)) if (cnt[m[id]] < 2) delete m[id];
  // behind a group: everything that reaches the core/distribution only through grouped access switches (not polled
  // switches, the APs / phones / servers behind them, chains of them) goes with the group and is hidden with it
  const behind = {}, reach = new Set();
  const queue = S.data.nodes.filter((n) => !m[n.id] && tier(n.id) != null && tier(n.id) < 3).map((n) => n.id);
  queue.forEach((id) => reach.add(id));
  while (queue.length) {
    for (const x of nb[queue.shift()] || []) if (!m[x] && !reach.has(x)) { reach.add(x); queue.push(x); }
  }
  for (const g of Object.keys(m).sort()) {
    const q = [g];
    while (q.length) {
      for (const x of nb[q.shift()] || []) {
        if (m[x] || reach.has(x) || behind[x]) continue;
        behind[x] = m[g]; q.push(x);
      }
    }
  }
  S._accP = { d: S.data, m, nb, behind };
  return m;
}
const accOn = () => lookNew() && LOOK.groupAcc && S.view !== "routing" && LOOK_VIEWS.has(S.view);
// hidden: a grouped access switch, and the APs / phones / other devices hanging only below it
function accHidden(id) {
  if (!accOn()) return false;
  const m = accParents();
  S.expandAcc = S.expandAcc || new Set();
  if (m[id]) return !S.expandAcc.has(m[id]);
  const p = S._accP.behind[id];
  return !!p && !S.expandAcc.has(p);
}
// a selected device (search, findings list) that is grouped away: open its group
// only when the selection changes: afterwards the chip can collapse the group again with the device still selected
function accRevealSel() {
  if (!S.data || !S.sel || !accOn()) { S._accRev = null; return; }
  if (S._accRev === S.sel) return;
  S._accRev = S.sel;
  const m = accParents();
  const p = m[S.sel] || S._accP.behind[S.sel];
  if (p && typeof inetRevealed === "function" && inetRevealed(S.sel)) return;      // visible without its group
  if (p) { S.expandAcc = S.expandAcc || new Set(); S.expandAcc.add(p); }
}
function accChipAt(p) { return accOn() && Object.values(accParents()).includes(p); }
function drawAccChips() {
  if (!accOn()) return;
  const kids = {};
  for (const [c, p] of Object.entries(accParents())) (kids[p] = kids[p] || []).push(c);
  S.expandAcc = S.expandAcc || new Set();
  const gb = $("badges");
  for (const [p, list] of Object.entries(kids)) {
    const pp = S.pos[p];
    if (!pp || !document.querySelector(`#nodes g.node[data-id="${CSS.escape(p)}"]`)) continue;
    const z = sizeOf(p), open = S.expandAcc.has(p);
    const f = list.flatMap((c) => findingsOf(c)), lv = worstLevel(f.filter((x) => x.level !== "info"));
    const t = `${open ? "▾" : "▸"} ${list.length} access switches`;
    const w = t.length * 6.6 + 18 + (lv ? 14 : 0), x = pp.x + z.w / 2 - w / 2, y = pp.y + z.h + 8;
    const g = el("g", { class: "endchip accchip node" + (open ? " open" : ""), "data-a": p, "data-b": p }, gb);
    el("rect", { x, y, width: w, height: 20, rx: 10 }, g);
    const tx = el("text", { x: x + (w - (lv ? 14 : 0)) / 2, y: y + 14, "text-anchor": "middle" }, g);
    tx.textContent = t;
    if (lv) el("circle", { cx: x + w - 12, cy: y + 10, r: 4.5, fill: LVL_COL[lv] }, g);
    el("title", {}, g).textContent = (open ? "Collapse: " : "Show: ") + list.map((c) => label(byId(c))).sort().join(", ") +
      (lv ? `\n${f.filter((x) => x.level !== "info").length} finding(s) on these switches` : "");
    g.addEventListener("pointerdown", (e) => e.stopPropagation());
    g.addEventListener("click", (e) => { e.stopPropagation(); open ? S.expandAcc.delete(p) : S.expandAcc.add(p); render(); });
  }
}

// ---------------------------------------------------------------- layer box: collapsible sections with a summary
const LAY_SECS = [
  { k: "dev", t: "Devices", rows: ["chk-aps", "chk-phones", "chk-nossh", "chk-inferred", "chk-servers", "chk-endpoints"] },
  { k: "grp", t: "Grouping", rows: ["chk-end", "chk-acc"] },
  { k: "ovl", t: "Overlays", rows: ["chk-l3", "chk-fhrp", "chk-loops", "chk-loopspot"] },
  { k: "lbl", t: "Display", rows: ["chk-hlerr", "chk-bands", "chk-ports", "chk-mgmt"] },
];
const LAY_SHORT = { "chk-aps": "APs", "chk-phones": "phones", "chk-nossh": "no SSH", "chk-inferred": "inferred",
  "chk-endpoints": "other", "chk-servers": "servers", "chk-end": "APs / phones", "chk-acc": "access switches", "chk-l3": "L3", "chk-fhrp": "FHRP",
  "chk-loops": "loops", "chk-loopspot": "suspected", "chk-hlerr": "findings", "chk-bands": "tier bands", "chk-ports": "interfaces", "chk-mgmt": "mgmt links" };
function layBuild() {
  const body = $("layers").querySelector(".body");
  const open = LOOK.laySec || "dev";
  body.querySelectorAll(".sep").forEach((x) => x.remove());
  for (const s of LAY_SECS) {
    const d = document.createElement("details");
    d.className = "lay-sec"; d.dataset.k = s.k; d.open = s.k === open;
    d.innerHTML = `<summary><b>${s.t}</b><span class="lay-sum" id="lay-sum-${s.k}"></span></summary>`;
    for (const id of s.rows) {
      const row = $(id) && $(id).closest("label");
      if (row) d.appendChild(row);
    }
    const note = s.k === "lbl" ? $("lk-bands-note") : s.k === "dev" ? $("lk-ep-note") : null;
    if (note) d.appendChild(note);
    body.appendChild(d);
    d.addEventListener("toggle", () => {
      if (!d.open) return;
      body.querySelectorAll("details.lay-sec").forEach((o) => { if (o !== d) o.open = false; });   // one open at a time
      LOOK.laySec = s.k; lookSave();
    });
  }
  body.addEventListener("change", laySums);
}
function laySums() {
  for (const s of LAY_SECS) {
    const e = $(`lay-sum-${s.k}`);
    if (!e) continue;
    const vis = s.rows.filter((id) => $(id) && !$(id).closest("label").hidden);
    const on = vis.filter((id) => $(id).checked);
    e.textContent = !on.length ? "all off" : on.length === vis.length && vis.length > 2 ? "all on" : on.map((id) => LAY_SHORT[id]).join(", ");
  }
}

// ---------------------------------------------------------------- links: width by speed, port-channel double line
function styleLinks() {
  const byL = Object.fromEntries(S.data.links.map((l) => [l.id, l]));
  for (const line of [...document.querySelectorAll("#links .link[data-l]")]) {
    const l = byL[line.dataset.l];
    if (!l || line.getAttribute("stroke") !== "#000") continue;                                       // keeps status colors
    if (line.hasAttribute("stroke-dasharray") && !(typeof altCross === "function" && altCross(l))) continue;
    const g = linkSpeed(l), po = (l.members || []).length > 1;
    line.setAttribute("stroke", "#475467");
    line.classList.add("plain");
    line.setAttribute("stroke-width", po ? Math.max(speedWidth(g), 3) + 3.4 : speedWidth(g));
    if (po) {
      const inner = line.cloneNode(false);
      inner.setAttribute("stroke", "#fff");
      inner.setAttribute("stroke-width", 1.6);
      inner.setAttribute("class", "link pin");
      inner.setAttribute("pointer-events", "none");
      line.after(inner);
    }
    const t = line.querySelector("title");
    if (t && !t.dataset.sp) { t.dataset.sp = 1; t.textContent += `\nSpeed: ${speedTxt(g)}${po ? ` (port-channel, ${l.members.length} members)` : ""}`; }
  }
}

// ---------------------------------------------------------------- per device: finding counter, "?" for an uncertain tier
function nodeExtras() {
  const info = S.data.tier_info || {};
  for (const g of document.querySelectorAll("#nodes g.node[data-id]")) {
    const id = g.dataset.id, z = sizeOf(id), f = findingsOf(id), lv = worstLevel(f);
    if (lv) {
      const c = el("g", { class: "cnt" }, g);
      el("circle", { cx: z.w - 2, cy: 2, r: 11, fill: LVL_COL[lv], stroke: "#fff", "stroke-width": 2 }, c);
      const t = el("text", { x: z.w - 2, y: 6.5, "text-anchor": "middle", "font-size": 12, "font-weight": "bold", fill: "#fff" }, c);
      t.textContent = f.length;
      el("title", {}, c).textContent = f.map((x) => `${x.level === "crit" ? "✖" : x.level === "warn" ? "⚠" : "·"} ${x.text}`).join("\n");
    }
    const ti = info[id], n = byId(id);
    if (LOOK.bands && ti && ti.confidence === "low" && n.managed && ti.tier >= 0.5 && ti.tier <= 3) {
      const q = el("g", { class: "tq" }, g);
      el("circle", { cx: 2, cy: z.h - 2, r: 9, fill: "#fff", stroke: "#98A2B3", "stroke-width": 1.2 }, q);
      const t = el("text", { x: 2, y: z.h + 2, "text-anchor": "middle", "font-size": 11, "font-weight": "bold", fill: "#667085" }, q);
      t.textContent = "?";
      el("title", {}, q).textContent = `Tier "${tierLabel(ti.tier)}" is a guess: ${ti.reasons.join(", ")}.\nRight-click ▸ Tier to set it.`;
    }
    if (typeof noteMarks === "function") noteMarks(g, n, z);
  }
}

// ---------------------------------------------------------------- focus: selected device + neighbours, rest pale
function applyFocus() {
  const svgEl = $("canvas");
  document.querySelectorAll("#canvas .fx").forEach((e) => e.classList.remove("fx"));
  const id = S.sel;
  if (lookNew() && LOOK_VIEWS.has(S.view) && LOOK.hlErr &&
      (!id || !document.querySelector(`#nodes g.node[data-id="${CSS.escape(id)}"]`))) {
    // no device selected: highlight the devices with critical findings or warnings, like a selection
    const keep = new Set(findingsAll().filter((f) => f.level !== "info").flatMap((f) => f.nodes));
    svgEl.classList.add("focus");
    for (const g of document.querySelectorAll("#nodes g.node[data-id]")) if (keep.has(g.dataset.id)) g.classList.add("fx");
    for (const e of document.querySelectorAll(`#links [data-a], #badges [data-a]`)) {
      if (keep.has(e.dataset.a) && keep.has(e.dataset.b)) e.classList.add("fx");
    }
    for (const e of document.querySelectorAll("#links .alttrunk.bad")) e.classList.add("fx");
    return;
  }
  if (!lookNew() || !id || !LOOK_VIEWS.has(S.view) || !document.querySelector(`#nodes g.node[data-id="${CSS.escape(id)}"]`)) {
    svgEl.classList.remove("focus"); return;
  }
  const keep = new Set([id]);
  for (const l of S.data.links) { if (mgmtOff(l)) continue; if (l.a === id) keep.add(l.b); if (l.b === id) keep.add(l.a); }
  svgEl.classList.add("focus");
  for (const g of document.querySelectorAll("#nodes g.node[data-id]")) if (keep.has(g.dataset.id)) g.classList.add("fx");
  for (const e of document.querySelectorAll(`#links [data-a], #badges [data-a]`)) {
    if (e.dataset.a === id || e.dataset.b === id) e.classList.add("fx");
  }
  if (typeof altFocus === "function") altFocus();        // Blocks / Tree: the whole way up to the core
}

// ---------------------------------------------------------------- detail level by zoom
function lookZoom() {
  const svgEl = $("canvas"), k = S.t.k, on = lookNew() && LOOK_VIEWS.has(S.view);
  svgEl.classList.toggle("z-lo", on && k < 0.8);
  svgEl.classList.toggle("z-mid", on && k >= 0.8 && k < 1.1);
  // zoomed out: names larger (readable) and centred, the other lines are hidden
  for (const t of document.querySelectorAll("#nodes text.nm")) {
    if (on && k < 0.8) {
      const g = t.closest("g.node"), z = sizeOf(g.dataset.id);
      const len = Math.max(4, (t.textContent || "").length);
      const fs = Math.min(11 / k, (z.w - 26) / (len * 0.72), 26);
      t.style.fontSize = fs + "px";
      t.style.transform = isSVL(g.dataset.id) ? "" : `translateY(${(H / 2 + fs * 0.36 - 17).toFixed(1)}px)`;
    } else { t.style.fontSize = ""; t.style.transform = ""; }
  }
  const bf = Math.max(13, Math.min(12 / k, 30));   // band labels stay readable
  for (const t of document.querySelectorAll("#bands text.band-t")) t.style.fontSize = bf + "px";
}

function lookAfterRender() {
  if (S.view !== "routing") $("canvas").classList.remove("rt-path");
  if (typeof rtSummaryShow === "function") rtSummaryShow();
  if (typeof applyPathHL === "function") applyPathHL();
  const lg = $("upleg");
  if (lg && S.view !== "uplinks") lg.hidden = true;     // uplink legend: only in the Uplinks view
  const svgEl = $("canvas"), on = lookNew() && LOOK_VIEWS.has(S.view);
  svgEl.classList.toggle("look-new", on);
  if (!S.data || !on) { $("bands").innerHTML = ""; svgEl.classList.remove("focus", "z-lo", "z-mid"); lookControls(); return; }
  drawBands();
  styleLinks();
  nodeExtras();
  drawEndChips();
  drawAccChips();
  applyFocus();
  lookZoom();
  lookControls();
}

// ---------------------------------------------------------------- controls in the layer box
function lookControls() {
  const b = $("lk-bands-note");
  if (!b) return;
  b.hidden = true;
  $("lk-bands-row").hidden = !lookNew() || (typeof altName === "function" && altName() !== "plan");
  $("lk-end-row").hidden = !lookNew();
  $("lk-hlerr-row").hidden = !lookNew();
  const ns = S.data ? S.data.nodes.filter(noSsh).length : 0;
  $("lk-ssh-n").textContent = ns ? `(${ns})` : "";
  const na = Object.keys(accParents()).length;
  $("lk-acc-n").textContent = na ? `(${na})` : "";
  const nn = Object.keys((S.data && S.data.notes) || {}).length; if ($("lk-notes-n")) $("lk-notes-n").textContent = nn ? `(${nn})` : "";
  const nm = S.data ? mgmtLinks().size : 0;
  $("lk-mgmt-n").textContent = nm ? `(${nm})` : "";
  laySums();
}
(function initLook() {
  const vpg = $("viewport");
  const g = document.createElementNS(SVGNS, "g");
  g.id = "bands";
  vpg.insertBefore(g, vpg.firstChild);
  $("layers").querySelector(".body").insertAdjacentHTML("afterbegin", `
    <label class="row" id="lk-bands-row" title="Horizontal bands for firewall/WAN, core, distribution, access – only while the devices are arranged by tier">
      <span class="key"><span class="k-band"></span></span><span class="lbl">Tier bands</span><input type="checkbox" id="chk-bands"><span class="sw2"></span></label>
    <label class="row" id="lk-hlerr-row" title="Highlight the devices with critical findings or warnings, the others pale – like a selected device">
      <span class="key"><span class="k-hl"></span></span><span class="lbl">Highlight devices with findings</span><input type="checkbox" id="chk-hlerr"><span class="sw2"></span></label>
    <label class="row" id="lk-mgmt-row" title="Links to management ports (mgmt0, GigabitEthernet0 and 0/0 of switches, Management1, e0M …). Off: they are hidden, the devices stay">
      <span class="key"><span class="k-line" style="background:#98a2b3"></span></span><span class="lbl">Links to management ports <span class="muted" id="lk-mgmt-n"></span></span><input type="checkbox" id="chk-mgmt"><span class="sw2"></span></label>
    <div class="lk-note" id="lk-bands-note" hidden><button class="ghost sm" id="lk-auto">Auto-arrange</button></div>
    <label class="row" id="lk-end-row" title="APs and phones connected to one switch as one chip under the switch (click the chip to show them)">
      <span class="key"><span class="k-chip">▸ 3</span></span><span class="lbl">Group APs / phones</span><input type="checkbox" id="chk-end"><span class="sw2"></span></label>
    <label class="row" id="lk-notes-row" title="A ✎ on devices with a note – point at it to read the note. Write notes in the device card.">
      <span class="key"><span class="k-note">✎</span></span><span class="lbl">Notes <span class="muted" id="lk-notes-n"></span></span><input type="checkbox" id="chk-notes"><span class="sw2"></span></label>
    <label class="row" title="Show devices on which the SSH login failed (login/enable rejected, SSH refused, no answer, host key, jumphost). Off: they are hidden">
      <span class="key"><span class="k-nossh">✕</span></span><span class="lbl">Devices without SSH login <span class="muted" id="lk-ssh-n"></span></span><input type="checkbox" id="chk-nossh"><span class="sw2"></span></label>
    <label class="row" id="lk-acc-row" title="Access switches below the same uplink switch as one chip under it (click the chip to show them) – clearer in large networks">
      <span class="key"><span class="k-chip">▸ 9</span></span><span class="lbl">Group access switches <span class="muted" id="lk-acc-n"></span></span><input type="checkbox" id="chk-acc"><span class="sw2"></span></label>`);
  layBuild();
  $("chk-notes").checked = LOOK.notes !== false;
  $("chk-notes").onchange = (e) => { LOOK.notes = e.target.checked; lookSave(); render(); };
  $("chk-mgmt").checked = !!LOOK.mgmt;
  $("chk-mgmt").onchange = (e) => { LOOK.mgmt = e.target.checked; lookSave(); render(); };
  $("chk-acc").checked = !!LOOK.groupAcc;
  $("chk-acc").onchange = (e) => { LOOK.groupAcc = e.target.checked; lookSave(); render(); };
  if (LOOK.groupEnd === undefined) LOOK.groupEnd = true;
  $("chk-bands").checked = LOOK.bands;
  $("chk-hlerr").checked = !!LOOK.hlErr;
  $("chk-hlerr").onchange = (e) => { LOOK.hlErr = e.target.checked; lookSave(); render(); };
  $("chk-end").checked = LOOK.groupEnd;
  $("chk-end").onchange = (e) => { LOOK.groupEnd = e.target.checked; lookSave(); render(); };
  if (LOOK.showNoSsh === undefined) LOOK.showNoSsh = !LOOK.hideNoSsh;      // saved before: 'hide' (inverted)
  delete LOOK.hideNoSsh;
  $("chk-nossh").checked = LOOK.showNoSsh;
  $("chk-nossh").onchange = (e) => { LOOK.showNoSsh = e.target.checked; lookSave(); render(); };
  $("chk-bands").onchange = (e) => { LOOK.bands = e.target.checked; lookSave(); render(); };
  $("lk-auto").onclick = () => $("btn-auto").click();
  if (lookNew()) {
    S.l3 = false; $("chk-l3").checked = false;
    let c = null; try { c = localStorage.getItem("st.layers.collapsed"); } catch (e) { /* */ }
    if (c === null) $("layers").classList.add("collapsed");    // new look: layer box starts collapsed
  }
  // hooks into app.js (function declarations are global and can be wrapped)
  const _render = render;
  render = function () { accRevealSel(); _render(); try { lookAfterRender(); } catch (e) { console.error(e); } };
  const _applyT = applyT;
  applyT = function () { _applyT(); try { lookZoom(); } catch (e) { console.error(e); } };
  const _fit = fitView;
  fitView = function () {   // the bands need room for their labels on the left
    _fit();
    if (lookNew() && LOOK.bands && S.bandsState === "on" && BAND_VIEWS.has(S.view)) {
      const r = $("canvas").getBoundingClientRect(), k = S.t.k, need = 130 * k;
      const ids = visNodes().map((n) => n.id).filter((i) => S.pos[i]);
      const minX = Math.min(...ids.map((i) => S.pos[i].x)) * k + S.t.x;
      if (minX < need) {
        const f = Math.max(0.2, (r.width - need - 20) / (r.width - 40));
        zoom(f, r.width - 20, r.height / 2);
      }
    }
  };
})();

// ---------------------------------------------------------------- set the tier (right-click menu)
async function setTier(n, tier) {
  if (SHARED) return;
  const r = await fetch("/api/device-tier", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ hostname: n.id, tier }) });
  if (!r.ok) { const j = await r.json().catch(() => ({})); return alert(j.error || "Could not save the tier"); }
  const num = { core: 1, datacenter: 0.5, datacenter_access: 0.75, distribution: 2, access: 3 }[tier];
  const info = S.data.tier_info || {};
  const PP = S.planPos || S.pos;      // of the plan; Blocks and Tree follow the tier by themselves
  if (num != null && PP[n.id]) {   // move the device into the row of its new tier
    const ys = Object.entries(info).filter(([i, v]) => v.tier === num && i !== n.id && PP[i]).map(([i]) => PP[i].y).sort((a, b) => a - b);
    if (ys.length) {
      const y = ys[Math.floor(ys.length / 2)], me = sizeOf(n.id), p = PP[n.id];
      p.y = y;
      const row = Object.keys(PP).filter((i) => i !== n.id && Math.abs(PP[i].y - y) < me.h);
      const hit = (x) => row.some((i) => x < PP[i].x + sizeOf(i).w + 20 && x + me.w + 20 > PP[i].x);
      if (hit(p.x)) p.x = Math.round((Math.max(...row.map((i) => PP[i].x + sizeOf(i).w)) + 40) / 10) * 10;   // free place at the end of the row
      await fetch("/api/layout", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ positions: PP }) });
    }
  }
  await load(false);
}

// ---------------------------------------------------------------- sidebar: collapse to a narrow rail, pin
// Pinned: stays as it is. Not pinned: opens when a device is selected, closes on a click into the empty plan.
if (LOOK.sideOpen === undefined) LOOK.sideOpen = true;
if (LOOK.sidePin === undefined) LOOK.sidePin = true;
function sideApply() {
  const main = document.querySelector(".main");
  main.classList.toggle("side-closed", !LOOK.sideOpen);
  const r = $("rail");
  if (!r || LOOK.sideOpen) return;
  const f = S.data ? findingsAll() : [];
  const c = f.filter((x) => x.level === "crit").length, w = f.filter((x) => x.level === "warn").length;
  const sel = S.sel ? byId(S.sel) : null;
  r.innerHTML = `<button class="rl-open" data-open="1" title="Open the sidebar">${IC.chevl || "‹"}</button>
    ${c ? `<button class="rl-n crit" data-lvl="crit" title="${c} critical finding(s)">${c}</button>` : ""}
    ${w ? `<button class="rl-n warn" data-lvl="warn" title="${w} warning(s)">${w}</button>` : ""}
    ${sel ? `<button class="rl-dev" data-open="1" title="Selected: ${esc(label(sel))} – open the details"><span>${esc(label(sel).slice(0, 2).toUpperCase())}</span></button>` : ""}`;
  r.querySelectorAll("button").forEach((b) => b.onclick = () => {
    if (b.dataset.lvl && typeof INS !== "undefined") { INS.lvl = b.dataset.lvl; INS.all = false; S.sel = null; }
    sideSet(true);
  });
}
function sideSet(open) {
  if (LOOK.sideOpen === open) return;
  LOOK.sideOpen = open; lookSave();
  sideApply();
  if (open) renderSide();
  if (S.data) applyT();
}
function sideBar() {   // pin + collapse at the top of the sidebar
  const side = $("side");
  if (!side || side.querySelector(".side-bar")) return;
  side.insertAdjacentHTML("afterbegin", `<div class="side-bar">
    <button class="ghost sm ${LOOK.sidePin ? "on" : ""}" id="side-pin" title="${LOOK.sidePin ? "Pinned: stays open – click to unpin (closes on a click into the empty plan)" : "Not pinned: closes on a click into the empty plan – click to pin"}">${IC.pin}${LOOK.sidePin ? "Pinned" : "Pin"}</button>
    <button class="ghost sm" id="side-close" title="Collapse the sidebar">${IC.chevr || "›"}</button></div>`);
  $("side-pin").onclick = () => { LOOK.sidePin = !LOOK.sidePin; lookSave(); side.querySelector(".side-bar").remove(); sideBar(); };
  $("side-close").onclick = () => sideSet(false);
}
(function initSide() {
  const side = $("side");
  side.insertAdjacentHTML("afterend", '<div class="rail" id="rail"></div>');
  const _rs = renderSide;
  let lastSel = null;
  renderSide = function () {
    if (!LOOK.sidePin && S.sel && S.sel !== lastSel && !LOOK.sideOpen) { LOOK.sideOpen = true; lookSave(); }
    lastSel = S.sel;
    _rs();
    sideBar();
    sideApply();
  };
  // click into the empty plan (not a drag) closes an unpinned sidebar
  let down = null;
  $("canvas").addEventListener("pointerdown", (e) => { down = { x: e.clientX, y: e.clientY }; });
  $("canvas").addEventListener("pointerup", (e) => {
    if (!down || Math.hypot(e.clientX - down.x, e.clientY - down.y) > 4) return;
    if (!LOOK.sidePin && LOOK.sideOpen && !e.target.closest("g.node, .hit, #badges *, #areas *")) sideSet(false);
  });
  sideApply();
})();

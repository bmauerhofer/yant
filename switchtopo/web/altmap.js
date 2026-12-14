/* YANT – alternative displays of the Topology view, switched at the top left of the plan:
   Plan   – the plan arranged by hand or by Auto-arrange (S.planPos), as before
   Blocks – core / distribution switches with the switches below them as tiles in one box
            (hierarchical: what hangs behind a switch stands below it; vPC pairs side by side in a frame)
   Tree   – fixed rows by tier, right-angled lines with a common bus per uplink switch
   Both are calculated here from the links and tiers; what was moved by hand is kept per display
   (layout.json "alt", /api/layout/alt) and never changes the positions of the plan.
   S.pos always returns the positions of the display on the screen, so cloud, loops, badges, focus, packet path
   and the draw.io export work the same way in all of them. */
"use strict";

const ALT = { mode: "plan", pos: {}, boxes: [], g: null, rows: [], up: null, busy: false, fit: false };
const ALT_MODES = [["plan", "Plan", "The plan as you arranged it"],
  ["blocks", "Blocks", "Core / distribution switches with the switches below them as tiles in one box – few lines, for large networks"],
  ["tree", "Tree", "Rows by tier with right-angled lines"]];
const altName = () => (S.view === "topo" && !(typeof CMP !== "undefined" && CMP.on) && (LOOK.map === "blocks" || LOOK.map === "tree") ? LOOK.map : "plan");
const ALT_GAP = 24, ALT_PAD = 20, ALT_HEAD = 74;

// S.pos: positions of the display on the screen; S.planPos: always those of the plan. Assigning S.pos sets the plan.
(function altPositions() {
  let plan = S.pos;
  Object.defineProperty(S, "pos", { configurable: true, enumerable: true,
    get: () => (ALT.busy || altName() === "plan" ? plan : ALT.pos), set: (v) => { plan = v; } });
  Object.defineProperty(S, "planPos", { configurable: true, get: () => plan });
})();

// ---------------------------------------------------------------- what was moved by hand
function altSaved(mode) {
  const a = S.data.alt_layout = S.data.alt_layout || {};
  const m = a[mode] = a[mode] || {};
  if (mode === "blocks") { for (const k of ["box", "order", "free", "member"]) m[k] = m[k] || {}; } else m.x = m.x || {};
  return m;
}
let altTimer = null;
function altSave() {
  clearTimeout(altTimer);
  const body = JSON.stringify({ alt: S.data.alt_layout || {} });
  altTimer = setTimeout(() => fetch("/api/layout/alt", { method: "POST", headers: { "Content-Type": "application/json" }, body })
    .then((r) => { if (!r.ok) lookNote("The arrangement could not be saved."); }, () => lookNote("The arrangement could not be saved: server unreachable.")), 300);
}

// ---------------------------------------------------------------- which device belongs to which block
const altTier = (id) => { const t = ((S.data.tier_info || {})[id] || {}).tier; return t == null ? 4 : t; };
const altCmp = (a, b) => String(a).localeCompare(String(b), "en", { numeric: true }) || (a < b ? -1 : a > b ? 1 : 0);
// vPC peers (both polled and visible) always stand side by side, like the two members of a StackWise Virtual pair
function altPeer(id) {
  const N = ((S.data.analysis || {}).vpc || {}).nodes || {}, p = (N[id] || {}).peer;
  return p && p !== id && (N[p] || {}).peer === id ? p : null;
}
const ALT_PGAP = 48;           // between the two switches of a vPC pair
// list of devices -> list of units [a] or [a, b] (vPC pair); the order stays, a pair stands at its first device
function altUnits(list) {
  const has = new Set(list), seen = new Set(), out = [];
  for (const i of list) {
    if (seen.has(i)) continue;
    const p = altPeer(i), u = p && has.has(p) ? [i, p].sort(altCmp) : [i];
    u.forEach((x) => seen.add(x)); out.push(u);
  }
  return out;
}
const altUnitW = (u) => u.reduce((s, i) => s + sizeOf(i).w, 0) + (u.length - 1) * ALT_PGAP;
// ---------------------------------------------------------------- datacenter block: which switches are its core
// The Nexus switch (vPC pair) with the most other Cisco switches connected to it is the core. A second datacenter core
// that is connected to it is a branch below it – unless it leads to the same switches (redundant cores) or its tier
// was set by hand: right-click > Tier > DC core keeps a switch on top, DC acc. puts it below. A small block of its own
// joins as well.
function altDcCore({ ids, nb, blocks, of, via, into, isSw, demoted }) {
  const hand = (u) => u.some((i) => ((S.data.tier_info || {})[i] || {}).source === "manual");
  const below = (u) => new Set(u.flatMap((h) => [...nb.get(h).keys()]).filter((x) => !u.includes(x) && isSw(x) && !isServer(byId(x)) && kindOf(byId(x)) !== "router" && altTier(x) < 4));
  const links = (u) => u.reduce((s, h) => s + [...nb.get(h).values()].reduce((p, q) => p + q, 0), 0);
  const linked = (u, v) => u.some((h) => v.some((x) => nb.get(h).has(x)));
  const dcs = () => blocks.filter((b) => b.heads.every((h) => altTier(h) === 0.5));
  for (const b of dcs()) {
    b.dc = true;
    const us = altUnits(b.heads).sort((p, q) => below(q).size - below(p).size || links(q) - links(p) || altCmp(p[0], q[0]));
    if (us.length < 2) continue;
    const A = below(us[0]);
    const main = us.filter((u, k) => !k || hand(u) || [...below(u)].filter((x) => A.has(x)).length * 2 >= [...A].filter((x) => !u.includes(x)).length);
    const top = main.flat();
    b.was = b.heads.slice().sort(altCmp).join("|");
    for (const u of us) if (!main.includes(u) && linked(u, top)) { u.forEach((i) => demoted.add(i)); b.heads = b.heads.filter((h) => !u.includes(h)); }
  }
  for (const c of dcs().sort((p, q) => below(p.heads).size - below(q.heads).size)) {
    const n = below(c.heads).size;
    const m = hand(c.heads) ? null : dcs().filter((x) => x !== c && n * 2 <= below(x.heads).size && linked(c.heads, x.heads))
      .sort((p, q) => below(q.heads).size - below(p.heads).size)[0];
    if (!m) continue;
    c.heads.forEach((i) => demoted.add(i));
    for (const i of ids) if (of.get(i) === c) of.set(i, m);
    blocks.splice(blocks.indexOf(c), 1);
  }
  // what is not connected to the core itself stands below the switch it is connected to
  for (const b of dcs()) {
    const own = ids.filter((i) => of.get(i) === b && !b.heads.includes(i));
    const put = new Set(own.filter((i) => !via.has(i) && b.heads.some((h) => nb.get(i).has(h))));
    for (let more = true; more;) {
      const add = [];
      for (const i of own) {
        if (put.has(i) || via.has(i)) continue;
        const v = [...nb.get(i)].filter(([x]) => put.has(x)).sort((p, q) => q[1] - p[1] || altCmp(p[0], q[0]))[0];
        if (v) add.push([i, v[0]]);
      }
      for (const [i, v] of add) { via.set(i, v); put.add(i); }
      more = add.length > 0;
    }
    for (const i of own) if (!put.has(i) && !via.has(i) && demoted.has(into.get(i)) && of.get(into.get(i)) === b) via.set(i, into.get(i));
  }
}
// switches of the management network: more management ports than other switches are connected to them
function altOob(ids, nb, isSw) {
  const vis = new Set(ids), c = new Map();
  const add = (sw, o) => { if (!c.has(sw)) c.set(sw, new Set()); c.get(sw).add(o); };
  for (const l of S.data.links) {
    if (l.a === l.b || !vis.has(l.a) || !vis.has(l.b) || !isMgmtLink(l)) continue;
    const a = isMgmtPort(byId(l.a), l.a_if), b = isMgmtPort(byId(l.b), l.b_if);
    if (a && !b && isSw(l.b)) add(l.b, l.a);
    if (b && !a && isSw(l.a)) add(l.a, l.b);
  }
  return new Set([...c].filter(([i, s]) => s.size >= 2 && s.size > [...nb.get(i).keys()].filter(isSw).length).map(([i]) => i));
}
// member: devices put into a block by hand {device: head switch of the block}; dcTree: datacenter blocks with one core
function altGroups(nodes, member = {}, dcTree = false) {
  const ids = nodes.map((n) => n.id).sort(altCmp), vis = new Set(ids);
  const nb = new Map(ids.map((i) => [i, new Map()])), nbM = new Map(ids.map((i) => [i, new Map()]));
  for (const l of S.data.links) {
    if (l.a === l.b || !vis.has(l.a) || !vis.has(l.b)) continue;
    // a link to a management port is no uplink: it only counts for devices without any other link
    const m = isMgmtLink(l) ? nbM : nb, n = Math.max(1, (l.members || []).length);
    m.get(l.a).set(l.b, (m.get(l.a).get(l.b) || 0) + n); m.get(l.b).set(l.a, (m.get(l.b).get(l.a) || 0) + n);
  }
  const pair = new Map();
  for (const i of ids) { const p = altPeer(i); if (p && vis.has(p)) pair.set(i, p); }
  const isSw = (id) => { const n = byId(id); return n.type === "switch" || (n.managed && n.type !== "wlc" && n.type !== "firewall"); };
  // put into a block by hand: follow the chain to a switch that still stands on its own
  const into = new Map();
  for (const i of ids) {
    let h = member[i];
    const seen = new Set([i]);
    while (h != null && member[h] != null && vis.has(member[h])) { if (seen.has(h)) { h = null; break; } seen.add(h); h = member[h]; }
    if (h != null && h !== i && vis.has(h)) into.set(i, h);
  }
  // datacenter access below a datacenter core: a tile of that block, never the head of its own one
  const dcSet = new Set(ids.filter((id) => altTier(id) === 0.75 && [...nb.get(id).keys()].some((x) => isSw(x) && altTier(x) === 0.5)));
  // Blocks: also what is only connected to such a switch
  if (dcTree) for (const i of dcSet) for (const x of nb.get(i).keys()) if (altTier(x) === 0.75 && isSw(x)) dcSet.add(x);
  const dcUp = (id) => dcSet.has(id);
  const isTile = (id) => into.has(id) || dcUp(id) || (pair.has(id) && altTier(id) === 0.75 && dcUp(pair.get(id)));
  // the uplink switches of a switch: the closest tier above it (distribution before core); the datacenter by itself
  const isKid = (id) => isSw(id) && !into.has(id) && (altTier(id) === 3 || altTier(id) === 3.5 || altTier(id) === 0.75);
  const ups = (id) => {
    const dc = altTier(id) === 0.75;
    const u = [...nb.get(id).keys()].filter((x) => isSw(x) && (dc ? altTier(x) === 0.5 : altTier(x) >= 0.5 && altTier(x) < 3));
    const best = Math.max(...u.map(altTier));
    return u.filter((x) => altTier(x) === best);
  };
  const up = new Map(), kids = new Map(), behind = new Map();
  for (const id of ids) {
    if (!isKid(id)) continue;
    const all = ups(id), u = all.filter((x) => !isTile(x));
    if (!u.length) {                                    // below a tile: stands under it in the same block
      // a datacenter switch that is only connected to other datacenter access switches stands below these
      const b = all.length || !dcTree || altTier(id) !== 0.75 ? all : [...nb.get(id).keys()].filter((x) => isSw(x) && altTier(x) === 0.75 && x !== pair.get(id));
      if (b.length) behind.set(id, b);
      continue;
    }
    up.set(id, u);
    for (const h of u) { if (!kids.has(h)) kids.set(h, new Set()); kids.get(h).add(id); }
  }
  for (const h of into.values()) if (!kids.has(h)) kids.set(h, new Set());
  for (const h of [...kids.keys()]) { const p = pair.get(h); if (p && !kids.has(p) && !into.has(p)) kids.set(p, new Set()); }
  // uplink switches that share at least half of their switches (redundant pair), and vPC peers, head one block
  const heads = [...kids.keys()].sort(altCmp), root = new Map(heads.map((h) => [h, h]));
  const find = (h) => { while (root.get(h) !== h) h = root.get(h); return h; };
  heads.forEach((a, i) => heads.slice(i + 1).forEach((b) => {
    if (pair.get(a) === b) { root.set(find(b), find(a)); return; }
    if (altTier(a) !== altTier(b)) return;
    const A = kids.get(a), B = kids.get(b), sh = [...A].filter((x) => B.has(x)).length;
    if (sh && sh * 2 >= Math.min(A.size, B.size)) root.set(find(b), find(a));
  }));
  const of = new Map(), via = new Map(), viaMgmt = new Set(), demoted = new Set(), blocks = [];
  for (const h of heads) {
    const r = find(h);
    let b = blocks.find((x) => x.root === r);
    if (!b) blocks.push(b = { root: r, heads: [], tiles: [] });
    b.heads.push(h); of.set(h, b);
  }
  for (const [i, h] of into) if (of.has(h) && !of.has(i)) of.set(i, of.get(h));
  // a switch joins the block with most of its links (equal: the first by name)
  const num = (id, x) => nb.get(id).get(x) || nbM.get(id).get(x) || 1;
  const pick = (id, cands) => {
    const c = new Map();
    for (const x of cands) c.set(of.get(x), (c.get(of.get(x)) || 0) + num(id, x));
    return [...c].sort((p, q) => q[1] - p[1] || blocks.indexOf(p[0]) - blocks.indexOf(q[0]))[0][0];
  };
  for (const [id, u] of up) if (!of.has(id)) of.set(id, pick(id, u));
  // vPC peers are never torn apart
  const together = () => {
    for (const [a, p] of pair) {
      if (a > p || into.has(a) !== into.has(p)) continue;
      const A = of.get(a), B = of.get(p);
      if (A === B || (A && A.heads.includes(a)) || (B && B.heads.includes(p))) continue;
      if (A) { of.set(p, A); via.delete(p); } else { of.set(a, B); via.delete(a); }
    }
  };
  together();
  // what only hangs behind a device of a block (chained switches, APs, hubs, servers …) goes with it; in a second
  // round what is only connected by a management port
  let layer = ids.filter((i) => !of.has(i) && (altTier(i) >= 3 || behind.has(i) || byId(i).type === "wlc"));
  for (const mg of [false, true]) {
    for (let more = true; more;) {
      const add = [];
      for (const id of layer) {
        const c = (behind.get(id) || [...nb.get(id).keys()].concat(mg ? [...nbM.get(id).keys()] : [])).filter((x) => of.has(x)).sort(altCmp);
        if (c.length) add.push([id, pick(id, c), c]);
      }
      for (const [id, b, c] of add) {
        const v = c.find((x) => of.get(x) === b);
        of.set(id, b); via.set(id, v);
        if (!nb.get(id).has(v)) viaMgmt.add(id);
      }
      layer = layer.filter((i) => !of.has(i));
      more = add.length > 0;
    }
  }
  together();
  // put in by hand and connected to a tile of its block: below that tile
  for (const i of into.keys()) {
    const b = of.get(i);
    if (!b || altTier(i) < 3 || [...nb.get(i).keys()].some((x) => b.heads.includes(x))) continue;
    const v = [...nb.get(i).keys()].filter((x) => of.get(x) === b && !into.has(x) && !via.has(x)).sort(altCmp)[0];
    if (v) via.set(i, v);
  }
  // a vPC pair without anything below it: a block of its own
  for (const [a, p] of pair) {
    if (a > p || of.has(a) || of.has(p)) continue;
    const b = { root: a, heads: [a, p], tiles: [] };
    blocks.push(b); of.set(a, b); of.set(p, b);
  }
  if (dcTree) altDcCore({ ids, nb, blocks, of, via, into, isSw, demoted });
  // tiles of a block: by name, what is chained right after its switch
  for (const b of blocks) {
    const own = ids.filter((i) => of.get(i) === b && !b.heads.includes(i)), mine = new Set(own), seen = new Set();
    const put = (i, d) => { if (seen.has(i)) return; seen.add(i); b.tiles.push(i); b.depth[i] = d; own.filter((x) => via.get(x) === i).forEach((x) => put(x, d + 1)); };
    b.depth = {};
    own.filter((i) => !mine.has(via.get(i))).sort((x, y) => altTier(x) - altTier(y) || altCmp(x, y)).forEach((i) => put(i, 0));
    own.forEach((i) => { if (!seen.has(i)) { via.delete(i); put(i, 0); } });
    b.key = b.heads.slice().sort(altCmp).join("|"); b.tier = Math.min(...b.heads.map(altTier));
    b.heads = altUnits(b.heads).flat();
  }
  const planX = (i) => (S.planPos[i] || { x: 0 }).x, mean = (a) => a.reduce((s, x) => s + x, 0) / (a.length || 1);
  blocks.sort((a, b) => a.tier - b.tier || mean(a.heads.map(planX)) - mean(b.heads.map(planX)) || altCmp(a.key, b.key));
  return { ids, nb, pair, blocks, of, via, viaMgmt, into, demoted, oob: dcTree ? altOob(ids, nb, isSw) : new Set(), free: ids.filter((i) => !of.has(i)), planX, mean };
}

// free place in a row: the x nearest to the wanted one that does not touch the boxes already there
function altSlot(row, x, w, gap) {
  const hit = (v) => row.some((r) => v < r.x + r.w + gap && v + w + gap > r.x);
  if (!hit(x)) return x;
  const c = row.flatMap((r) => [r.x + r.w + gap, r.x - w - gap]).filter((v) => !hit(v));
  return c.sort((a, b) => Math.abs(a - x) - Math.abs(b - x) || a - b)[0];
}
const snap = (v) => Math.round(v / SNAP) * SNAP;

// ---------------------------------------------------------------- inside a block: the uplink switches on top, below them the
// switches connected to them, below each of these what hangs behind it (in a light frame); vPC pairs side by side
const ALT_VGAP = 46;
const altClass = (id) => (altTier(id) < 3 ? 0 : altTier(id) < 4 ? 1 : 2);      // datacenter access … / access, not polled / end devices
function altBox(G, b, sv) {
  // order by hand first, switches found since then at the end
  const old = (sv.order[b.key] || sv.order[b.was] || []).filter((i) => b.tiles.includes(i));
  const order = old.length ? old.concat(b.tiles.filter((i) => !old.includes(i))) : b.tiles;
  const at = new Map(order.map((i, k) => [i, k])), units = altUnits(order), unit = new Map(), kids = new Map(), top = [];
  units.forEach((u) => u.forEach((i) => unit.set(i, u)));
  for (const u of units) {
    const i = u.length > 1 && b.depth[u[1]] < b.depth[u[0]] ? u[1] : u[0], p = b.dc && G.viaMgmt.has(i) ? null : unit.get(G.via.get(i));
    if (p && p !== u) { if (!kids.has(p)) kids.set(p, []); kids.get(p).push(u); } else top.push(u);
  }
  const box = { key: b.key, block: b, order, rel: {}, cells: [], panels: [] };
  const uh = (u) => Math.max(...u.map((i) => sizeOf(i).h));
  const cell = (u, parent) => {
    const x = { u, parent, w: altUnitW(u), h: uh(u) };
    if (kids.has(u)) { x.sub = grid(kids.get(u), u, 0); x.w = Math.max(x.w, x.sub.w) + (b.dc ? 44 : 24); x.h += (b.dc ? ALT_DCSUB : ALT_VGAP) + x.sub.h + (b.dc ? 22 : 12); }
    return x;
  };
  const grid = (us, parent, min, cap = null, vg = b.dc ? ALT_DCSUB : ALT_VGAP) => {
    const cells = us.map((u) => cell(u, parent));
    const key = (x) => altClass(x.u[0]) * 1e6 + (old.length || x.sub ? 0 : 5e5) + at.get(x.u[0]);
    cells.sort((x, y) => key(x) - key(y));
    const n = us.reduce((s, u) => s + u.length, 0), cols = n <= 4 ? n : Math.min(12, Math.max(3, Math.ceil(Math.sqrt(n * 1.25))));
    const limit = Math.max(min, ...cells.map((x) => x.w), cap != null ? cap : cells.some((x) => x.sub)
      ? Math.sqrt(2.4 * cells.reduce((s, x) => s + (x.w + ALT_GAP) * (x.h + ALT_VGAP), 0)) : cols * W + (cols - 1) * ALT_GAP);
    const rows = [];
    for (const x of cells) {
      const q = rows[rows.length - 1], cl = altClass(x.u[0]);
      if (!q || q.cl !== cl || q.w + ALT_GAP + x.w > limit + 1) rows.push({ cl, l: [x], w: x.w, h: x.h });
      else { q.l.push(x); q.w += ALT_GAP + x.w; q.h = Math.max(q.h, x.h); }
    }
    const w = Math.max(...rows.map((q) => q.w));
    let h = 0;
    rows.forEach((q, j) => {
      const p = rows[j - 1], cont = p && p.cl === q.cl && !q.l.concat(p.l).some((x) => x.sub) && p.x + q.w <= w + 1;
      q.x = cont ? p.x : (w - q.w) / 2; q.y = h; h += q.h + vg;       // a further row of the same list starts below the first one
    });
    return { rows, w, h: h - vg };
  };
  const putUnit = (u, x, y, h) => { for (const i of u) { const z = sizeOf(i); box.rel[i] = { x, y: y + (h - z.h) / 2 }; x += z.w + ALT_PGAP; } };
  // o (datacenter block): from – units above with a bundled line to every cell, vg – height of its bus above the row
  const putGrid = (g, x0, y0, o = {}) => {
    g.rows.forEach((q, j) => {
      let x = x0 + q.x;
      const y = y0 + q.y;
      for (const m of q.l) {
        putUnit(m.u, x + (m.w - altUnitW(m.u)) / 2, y, uh(m.u));
        box.cells.push({ u: m.u, parent: m.parent, x, y, w: m.w, h: m.h, k: o.k });
        if (o.from) {
          const cx = x + m.w / 2, bus = y - o.vg, side = x0 - 17, ty = y - (m.u.length > 1 ? 10 : 0), b0 = y0 - o.vg;
          for (const u of o.from) box.trunks.push({ from: [u], to: [m.u], lab: !!o.lab, laby: y - 29, way: (s) => (j
            ? [s, { x: s.x, y: b0 }, { x: side, y: b0 }, { x: side, y: bus }, { x: cx, y: bus }, { x: cx, y: ty }]
            : [s, { x: s.x, y: bus }, { x: cx, y: bus }, { x: cx, y: ty }]) });
        }
        if (m.sub) { box.panels.push({ x, y: y - 16, w: m.w, h: m.h + 16 }); putGrid(m.sub, x + (m.w - m.sub.w) / 2, y + uh(m.u) + (b.dc ? ALT_DCSUB : ALT_VGAP), b.dc ? { from: [m.u], vg: 28 } : {}); }
        x += m.w + ALT_GAP;
      }
    });
  };
  if (b.dc) return altDcBox(G, b, box, { top, kids, grid, putGrid, putUnit, uh });
  const hu = altUnits(b.heads), hw = hu.reduce((s, u) => s + altUnitW(u), 0) + (hu.length - 1) * 90, hh = uh(b.heads);
  const g = top.length ? grid(top, null, hw) : null, inner = Math.max(hw, g ? g.w : 0, 2 * W + ALT_GAP);
  box.w = inner + 2 * ALT_PAD;
  let x = (box.w - hw) / 2;
  for (const u of hu) { putUnit(u, x, ALT_HEAD, hh); x += altUnitW(u) + 90; }
  if (g) putGrid(g, (box.w - g.w) / 2, ALT_HEAD + hh + 66);
  box.h = ALT_HEAD + hh + (g ? 66 + g.h : 0) + 40;
  return box;
}

// ---------------------------------------------------------------- datacenter block: the core on top, below it one branch per
// vPC pair or switch with devices behind it; single switches, other devices and the management network in panels beside them.
// Uplinks are bundled: one right-angled line per branch / panel (box.trunks), coloured by the worst state of its links.
const ALT_DCGAP = 72, ALT_DCSUB = 56;            // between the rows: branches / inside a branch
const ALT_DCPANEL = { sw: "Switches on the core", ot: "Other devices", mg: "Management" };
function altDcBox(G, b, box, { top, kids, grid, putGrid, putUnit, uh }) {
  const isSw = (id) => { const n = byId(id); return n.type === "switch" && !isServer(n) && kindOf(n) !== "router"; };
  const kind = (u) => (u.length === 1 && (G.oob.has(u[0]) || G.viaMgmt.has(u[0])) ? "mg" : kids.has(u) || u.length > 1 ? "br" : isSw(u[0]) ? "sw" : "ot");
  const by = { br: [], sw: [], ot: [], mg: [] };
  for (const u of top) by[kind(u)].push(u);
  const gB = by.br.length ? grid(by.br, null, 0, null, ALT_DCGAP) : null, panels = [];
  // the panels: as many columns as needed to become about as high as the branches
  const ks = ["sw", "ot", "mg"].filter((k) => by[k].length);
  for (let c = 2; ks.length && c <= 12; c++) {
    panels.length = 0;
    for (const k of ks) panels.push({ k, g: grid(by[k], null, 0, c * W + (c - 1) * ALT_GAP, 34) });
    const h = panels.reduce((s, p) => s + p.g.h + 62, -22), w = Math.max(...panels.map((p) => p.g.w));
    if (h <= Math.max(gB ? gB.h + 16 : 0, w * 0.62, 190)) break;
  }
  const pw = panels.length ? Math.max(...panels.map((p) => p.g.w), 2 * W) + 32 : 0;
  const hu = altUnits(b.heads), hw = hu.reduce((s, u) => s + altUnitW(u), 0) + (hu.length - 1) * 90, hh = uh(b.heads);
  const body = (gB ? gB.w : 0) + (gB && pw ? 44 : 0) + pw, inner = Math.max(hw, body, 2 * W + ALT_GAP), m = ALT_PAD + 16;
  box.w = inner + 2 * m;
  box.top = ALT_HEAD + hh + 24; box.trunks = [];
  let x = (box.w - hw) / 2;
  for (const u of hu) { putUnit(u, x, ALT_HEAD, hh); x += altUnitW(u) + 90; }
  const y0 = ALT_HEAD + hh + 104, left = (box.w - body) / 2;
  if (gB) putGrid(gB, left, y0, { from: hu, vg: 44, lab: true });
  let yp = y0 - 16, low = gB ? y0 + gB.h : y0;
  const px = left + body - pw, bus = y0 - 44;
  panels.forEach((p, j) => {
    const us = by[p.k], h = p.g.h + 40, n = us.length;
    box.panels.push({ x: px, y: yp, w: pw, h, t: `${ALT_DCPANEL[p.k]} (${n})`, mg: p.k === "mg" });
    putGrid(p.g, px + (pw - p.g.w) / 2, yp + 30, { k: p.k });
    if (p.k !== "mg") for (const u of hu) box.trunks.push({ from: [u], to: us, lab: false, way: (s) => (j === 0
      ? [s, { x: s.x, y: bus }, { x: px + pw / 2, y: bus }, { x: px + pw / 2, y: y0 - 16 }]
      : [s, { x: s.x, y: bus }, { x: px + pw + 14, y: bus }, { x: px + pw + 14, y: yp0(j) }, { x: px + pw, y: yp0(j) }]) });
    p.y = yp; yp += h + 22; low = Math.max(low, yp - 22);
  });
  function yp0(j) { return panels[j].y + 16; }
  box.h = low + 34;
  altTrunks(box);
  return box;
}
// the links of every bundled line and its way; a line without links is dropped
function altTrunks(box) {
  const at = (u) => {                             // bottom of a switch / below the label of a vPC pair
    const p = u.map((i) => box.rel[i]), z = sizeOf(u[u.length - 1]);
    return { x: (p[0].x + p[p.length - 1].x + z.w) / 2, y: Math.max(...u.map((i, k) => p[k].y + sizeOf(i).h)) + (u.length > 1 ? 19 : 0) };
  };
  const links = visLinks().filter((l) => l.a !== l.b && box.rel[l.a] && box.rel[l.b] && !isMgmtLink(l)), by = new Map();
  for (const l of links) for (const i of [l.a, l.b]) { if (!by.has(i)) by.set(i, []); by.get(i).push(l); }
  box.trunks = box.trunks.filter((t) => {
    const up = t.from.flat(), to = new Set(t.to.flat());
    t.links = up.flatMap((i) => (by.get(i) || []).filter((l) => to.has(l.a === i ? l.b : l.a)));
    t.down = to;
    t.up = new Set(up);
    t.pts = t.way(at(up)).filter((p, i, a) => !i || p.x !== a[i - 1].x || p.y !== a[i - 1].y);
    return t.links.length > 0;
  });
}
function altTrunkDraw(b, gl) {
  S._lk = null;
  const lps = loopsOf().links, RANK = { loop: 5, crit: 4, protect: 3, suspect: 2, l3: 1 }, out = [];
  for (const t of b.trunks) {
    let st = null;
    for (const l of t.links) {
      const lp = lps[l.id], s = lp && loopLevelOn(lp) ? lp : (l.warnings || []).length ? "crit" : S.l3 && (l3Of(l) || sviOf(l)) ? "l3" : null;
      if (s && (RANK[s] || 0) > (RANK[st] || 0)) st = s;
    }
    out.push({ t, st });
  }
  out.sort((p, q) => (RANK[p.st] || 0) - (RANK[q.st] || 0));      // faults on top
  for (const { t, st } of out) {
    const pts = t.pts.map((p) => ({ x: Math.round(b.x + p.x), y: Math.round(b.y + p.y) })), d = altPath(pts), n = t.links.length;
    const ports = t.links.reduce((s, l) => s + Math.max(1, (l.members || []).length), 0);
    const col = st === "crit" ? "#E24B4A" : st === "l3" ? L3_COL : st ? LOOP_COL[st] : "#475467";
    const p = el("path", { d, fill: "none", stroke: col, "stroke-width": ports > 3 ? 5 : ports > 1 ? 3.4 : 2, "stroke-linejoin": "round",
      class: "alttrunk" + (st && st !== "l3" ? " bad" : st ? "" : " ok") + (st === "loop" ? " link loopflow" : "") }, gl);
    p._t = t;
    if (t.links.every((l) => l.inferred)) p.setAttribute("stroke-dasharray", "5 3");
    const sp = new Set(t.links.map((l) => linkSpeed(l) / Math.max(1, (l.members || []).length)));
    const name = (u) => u.map((i) => label(byId(i))).join(" + "), one = sp.size === 1 && [...sp][0] ? [...sp][0] : 0;
    const hit = el("path", { d, fill: "none", stroke: "transparent", "stroke-width": 14, class: "hit" }, gl);
    hit.addEventListener("pointerenter", (e) => {
      const row = (l) => { const a = t.up.has(l.a), lp = lps[l.id], w = (l.warnings || []).concat(lp && loopLevelOn(lp) ? [lp === "loop" ? "loop" : lp === "protect" ? "loop blocked by a protection" : "possible loop"] : []), r = S.l3 && (l3Of(l) || sviOf(l));
        return `<tr><td><b>${esc(label(byId(a ? l.a : l.b)))}</b> ${esc(short(a ? l.a_if : l.b_if))}</td><td>↔</td><td><b>${esc(label(byId(a ? l.b : l.a)))}</b> ${esc(short(a ? l.b_if : l.a_if))}</td><td class="muted">${esc(linkSpeed(l) ? speedTxt(linkSpeed(l)) : "")}${r ? " · " + esc(r.label) : ""}</td><td style="color:#E24B4A">${esc(w.join(", "))}</td></tr>`; };
      const bad = (l) => ((l.warnings || []).length || lps[l.id] ? 0 : 1), list = t.links.slice().sort((p, q) => bad(p) - bad(q));
      $("tip").innerHTML = `<b>${esc(name([...t.up]))} ↔ ${t.to.length > 1 ? `${t.down.size} devices` : esc(name(t.to[0]))}</b><div class="muted">${n} link${n > 1 ? "s" : ""}${ports > n ? ` with ${ports} interfaces` : ""}</div>
        <table>${list.slice(0, 14).map(row).join("")}</table>${n > 14 ? `<div class="muted">… and ${n - 14} more</div>` : ""}
        ${t.to.length === 1 ? '<div class="muted" style="margin-top:4px;font-size:11px">Click to see the single links</div>' : ""}`;
      $("tip").hidden = false; moveTip(e);
    });
    hit.addEventListener("pointermove", moveTip); hit.addEventListener("pointerleave", hideTip);
    if (t.to.length === 1) hit.addEventListener("click", () => {
      const i = t.to[0][0];
      S.selLink = n === 1 ? (S.selLink === t.links[0].id ? null : t.links[0].id) : null;
      S.sel = n === 1 ? null : S.sel === i ? null : i;
      hideTip(); render();
    });
    if (!t.lab) continue;
    const s = one ? `${ports > 1 ? `${ports} × ` : ""}${speedTxt(one)}` : n > 1 ? `${n} links` : "", e = pts[pts.length - 1], w = s.length * 6.6 + 12;
    if (!s) continue;
    const y = Math.round(b.y + t.laby);
    el("rect", { x: e.x - w / 2, y: y - 9, width: w, height: 18, rx: 5, fill: "#fff", stroke: "#ccc", class: "altspd" }, gl);
    el("text", { x: e.x, y: y + 4, "text-anchor": "middle", "font-size": 12, fill: "#333", class: "altspd" }, gl).textContent = s;
  }
}
// a link that is part of a bundled line: drawn on its own only at the lower device when that is selected, when the link
// itself is selected and on the packet path
const altTrunkOf = (l) => { for (const b of ALT.boxes) if (b.trunks) { const t = b.trunks.find((x) => x.links.includes(l)); if (t) return t; } return null; };

// ---------------------------------------------------------------- Blocks
function altBlocks(G) {
  const sv = altSaved("blocks"), pos = {}, boxes = [];
  for (const b of G.blocks) boxes.push(altBox(G, b, sv));
  // rows by tier: single devices (firewall, router, core without access switches …), then the blocks of that tier
  const items = [], near = new Map();
  // datacenter blocks stand beside the blocks of the core (or of the distribution), not above them
  const low = Math.min(...boxes.map((b) => b.block.tier).filter((t) => t >= 1)), tierOf = (b) => (b.block.tier < 1 && isFinite(low) ? low : b.block.tier);
  const tiers = [...new Set(boxes.map(tierOf).concat(G.free.map(altTier)))].sort((a, b) => a - b);
  // blocks first (they give the width), the single devices are then placed near their neighbours
  const rows = [];
  for (const t of tiers) {
    const fr = G.free.filter((i) => altTier(i) === t), bx = boxes.filter((x) => tierOf(x) === t);
    if (fr.length) rows.push({ free: fr });
    if (!bx.length) continue;
    // columns: small blocks stand below each other next to the large ones
    const limit = Math.max(...bx.map((b) => b.h), Math.sqrt(bx.reduce((s, b) => s + (b.w + 60) * (b.h + 70), 0) / 2)), cols = [];
    for (const b of bx) {
      let c = cols[cols.length - 1];
      if (!c || c.h + b.h > limit) cols.push(c = { l: [], w: 0, h: 0 });
      c.l.push(b); c.h += b.h + 70; c.w = Math.max(c.w, b.w);
    }
    rows.push({ cols, w: cols.reduce((s, c) => s + c.w + 60, 0) - 60, h: Math.max(...cols.map((c) => c.h)) - 70 });
  }
  let y = 0;
  for (const r of rows) {
    r.y = y;
    if (r.cols) {
      let x = -r.w / 2;
      for (const c of r.cols) {
        let cy = y;
        for (const b of c.l) { b.x = snap(x + (c.w - b.w) / 2); b.y = snap(cy); cy += b.h + 70; for (const i of Object.keys(b.rel)) near.set(i, b.x + b.rel[i].x + sizeOf(i).w / 2); }
        x += c.w + 60;
      }
      y += r.h + 90;
    } else y += Math.max(...r.free.map((i) => sizeOf(i).h)) + 80;
  }
  const free = {};
  for (const r of rows.filter((x) => x.free).reverse()) {
    const want = new Map(r.free.map((i) => {
      const v = [...G.nb.get(i).keys()].filter((k) => near.has(k)).map((k) => near.get(k));
      return [i, v.length ? G.mean(v) : 0];
    }));
    const placed = [];
    for (const i of r.free.slice().sort((a, b) => want.get(a) - want.get(b) || G.planX(a) - G.planX(b) || altCmp(a, b))) {
      const w = sizeOf(i).w, x = snap(altSlot(placed, want.get(i) - w / 2, w, 50));
      placed.push({ x, w }); near.set(i, x + w / 2);
      free[i] = { id: i, x, y: r.y, w, h: sizeOf(i).h };
    }
  }
  // moved by hand: exactly there; everything else takes a free place, nothing is put on top of a block
  const all = boxes.map((b) => ({ it: b, s: sv.box[b.key] || sv.box[b.block.was] })).concat(Object.values(free).map((f) => ({ it: f, s: sv.free[f.id] })));
  for (const a of all) if (a.s) { a.it.x = a.s.x; a.it.y = a.s.y; }
  // a block that has grown since then (new switches): what was beside it moves to the right, what was below it down
  for (const g of all.filter((a) => a.s && a.s.w && a.it.w > a.s.w + 1).sort((a, b) => a.s.x - b.s.x)) {
    const d = snap(g.it.w - g.s.w + 5);
    for (const a of all) if (a.s && a !== g && a.s.x >= g.s.x + g.s.w && a.it.y < g.it.y + g.it.h && a.it.y + a.it.h > g.it.y) a.it.x += d;
  }
  for (const g of all.filter((a) => a.s && a.s.h && a.it.h > a.s.h + 1).sort((a, b) => a.s.y - b.s.y)) {
    const d = snap(g.it.h - g.s.h + 5);
    for (const a of all) if (a.s && a !== g && a.s.y >= g.s.y + g.s.h && a.it.x < g.it.x + g.it.w && a.it.x + a.it.w > g.it.x) a.it.y += d;
  }
  all.sort((a, b) => !!b.s - !!a.s);
  for (const { it, s } of all) {
    for (let k = 0; !s && k < 200; k++) {
      const o = items.find((p) => it.x < p.x + p.w + 20 && it.x + it.w + 20 > p.x && it.y < p.y + p.h + 20 && it.y + it.h + 20 > p.y);
      if (!o) break;
      it.x = snap(o.x + o.w + 30);
    }
    items.push(it);
  }
  for (const b of boxes) for (const [i, p] of Object.entries(b.rel)) pos[i] = { x: Math.round(b.x + p.x), y: Math.round(b.y + p.y) };
  for (const f of Object.values(free)) pos[f.id] = { x: f.x, y: f.y };
  return { pos, boxes, rows: [] };
}

// ---------------------------------------------------------------- Tree
function altTree(G) {
  const sv = altSaved("tree").x, pos = {}, gap = 40;
  const below = new Set();         // devices with lines downwards: each gets its own bus height
  for (const [i, m] of G.nb) for (const j of m.keys()) if (altRank(G, i) < altRank(G, j)) below.add(i);
  // x: blocks side by side, the uplink switches centred above their switches
  const want = {}, row = {}, seat = new Map();
  let x = 0;
  for (const b of G.blocks) {
    const lv = {};
    for (const i of b.tiles) (lv[b.depth[i]] = lv[b.depth[i]] || []).push(i);
    const rows = [];
    for (const d of Object.keys(lv).map(Number).sort((p, q) => p - q)) {
      const l = altUnits(lv[d]), per = Math.max(2, Math.ceil(l.length / Math.ceil(l.length / 6)));
      for (let k = 0; k < l.length; k += per) rows.push({ d, l: l.slice(k, k + per) });
    }
    const wide = (l, g) => l.reduce((s, u) => s + altUnitW(u), 0) + (l.length - 1) * g, hu = altUnits(b.heads);
    const w = Math.max(wide(hu, 80), ...rows.map((r) => wide(r.l, gap)));
    const one = (u, p, r) => { for (const i of u) { want[i] = p; if (r != null) row[i] = r; p += sizeOf(i).w + ALT_PGAP; } };
    const put = (l, g, r) => { let p = x + (w - wide(l, g)) / 2; for (const u of l) { one(u, p, r); p += altUnitW(u) + g; } };
    put(hu, 80);
    rows.forEach((r, k) => {
      if (r.d === 0) return put(r.l, gap, k);
      // chained devices: below the device they hang on
      const placed = [];
      for (const u of r.l) { const z = altUnitW(u), v = G.via.get(u[0]) || G.via.get(u[1]), q = altSlot(placed, want[v] != null ? want[v] + (sizeOf(v).w - z) / 2 : x, z, gap); one(u, q, k); placed.push({ x: q, w: z }); }
    });
    x = Math.max(x + w, ...b.tiles.map((i) => want[i] + sizeOf(i).w)) + 90;
  }
  // y: one row per tier, then the rows of the switches below the uplink switches
  const top = (i) => G.free.includes(i) ? altTier(i) < 3 : !(i in row);
  const tiers = [...new Set(G.ids.filter(top).map(altTier))].sort((a, b) => a - b);
  let y = 0;
  const rowY = {}, rowsAt = [];
  for (const t of tiers) {
    const l = G.ids.filter((i) => top(i) && altTier(i) === t), h = Math.max(...l.map((i) => sizeOf(i).h));
    rowY[t] = y; rowsAt.push({ y, h, ids: l });
    y += h + 112 + 9 * Math.min(8, l.filter((i) => below.has(i)).length);
  }
  const sub = [...new Set(Object.values(row))].sort((a, b) => a - b), subY = {};
  for (const k of sub) {
    const l = Object.keys(row).filter((i) => row[i] === k), h = Math.max(...l.map((i) => sizeOf(i).h));
    subY[k] = y; rowsAt.push({ y, h, ids: l }); y += h + 108;
  }
  const rest = G.free.filter((i) => !top(i));
  if (rest.length) rowsAt.push({ y, h: H, ids: rest });
  // single devices near their neighbours, from the lowest row upwards
  const near = new Map(Object.keys(want).map((i) => [i, want[i] + sizeOf(i).w / 2]));
  for (const r of rowsAt.slice().reverse()) {
    const placed = r.ids.filter((i) => i in want).map((i) => ({ x: want[i], w: sizeOf(i).w }));
    const pull = new Map(r.ids.filter((i) => !(i in want)).map((i) => {
      const v = [...G.nb.get(i).keys()].filter((k) => near.has(k)).map((k) => near.get(k));
      return [i, v.length ? G.mean(v) : x / 2];
    }));
    for (const [i, c] of [...pull].sort((p, q) => p[1] - q[1] || altCmp(p[0], q[0]))) {
      const w = sizeOf(i).w; want[i] = altSlot(placed, c - w / 2, w, 50); placed.push({ x: want[i], w }); near.set(i, want[i] + w / 2);
    }
  }
  // moved sideways by hand: these first, devices found since then take the next free place
  for (const r of rowsAt) {
    const done = [];
    const set = (u, v) => { done.push({ x: snap(v), w: altUnitW(u) }); for (const i of u) { pos[i] = { x: snap(v), y: r.y }; v += sizeOf(i).w + ALT_PGAP; } };
    const units = altUnits(r.ids), hand = (u) => (sv[u[0]] != null ? sv[u[0]] : sv[u[1]] != null ? sv[u[1]] : null);
    units.filter((u) => hand(u) != null).forEach((u) => set(u, hand(u)));
    units.filter((u) => hand(u) == null).sort((p, q) => want[p[0]] - want[q[0]]).forEach((u) => set(u, done.length && Object.keys(sv).length ? altSlot(done, want[u[0]], altUnitW(u), 20) : want[u[0]]));
  }
  return { pos, boxes: [], rows: rowsAt };
}
// order from top to bottom in the tree (tier, then depth below the uplink switches)
function altRank(G, i) {
  const b = G.of.get(i);
  if (G.demoted.has(i)) return 0.6;
  return b && !b.heads.includes(i) && altTier(i) >= 3 ? 10 + (b.depth[i] || 0) : altTier(i) < 3 ? altTier(i) : 100;
}

// ---- right-angled way of a link: down from the upper device to its bus, along it, down into the lower device
function altRoutes() {
  ALT.way = new Map();
  if (ALT.mode !== "tree") return;
  const P = ALT.pos, links = visLinks().filter((l) => l.a !== l.b && P[l.a] && P[l.b]);
  const rowOf = new Map();
  ALT.rows.forEach((r, k) => r.ids.forEach((i) => rowOf.set(i, k)));
  const E = links.map((l) => {
    const ra = rowOf.get(l.a), rb = rowOf.get(l.b), up = ra <= rb;
    const a = anchor(l.a, l.a_if), b = anchor(l.b, l.b_if);
    return { l, same: ra === rb, a, b, u: up ? l.a : l.b, v: up ? l.b : l.a, ux: (up ? a : b).x, vx: (up ? b : a).x, up, ru: up ? ra : rb, rv: up ? rb : ra };
  });
  const bot = (i) => P[i].y + sizeOf(i).h, into = {}, lane = {};
  for (const e of E) if (!e.same) { (into[e.v] = into[e.v] || []).push(e); (lane[e.ru] = lane[e.ru] || new Set()).add(e.u); }
  for (const k of Object.keys(into)) into[k].sort((p, q) => p.ux - q.ux || altCmp(p.l.id, q.l.id));
  for (const k of Object.keys(lane)) lane[k] = [...lane[k]].sort((p, q) => P[p].x - P[q].x);
  const rects = visNodes().filter((n) => P[n.id]).map((n) => ({ id: n.id, x: P[n.id].x, y: P[n.id].y, w: sizeOf(n.id).w, h: sizeOf(n.id).h }));
  const blocked = (x, y0, y1, u, v) => rects.some((r) => r.id !== u && r.id !== v && x > r.x - 4 && x < r.x + r.w + 4 && r.y < y1 && r.y + r.h > y0);
  const under = {};
  for (const e of E) {
    let pts;
    if (e.same) {
      const [L, R] = e.a.x <= e.b.x ? [e.l.a, e.l.b] : [e.l.b, e.l.a], y = P[L].y + sizeOf(L).h / 2;
      const free = !rects.some((r) => r.id !== L && r.id !== R && r.y < y && r.y + r.h > y && r.x > P[L].x && r.x < P[R].x);
      if (free) continue;                                              // next to each other: the straight line
      const n = under[e.ru] = (under[e.ru] || 0) + 1, row = ALT.rows[e.ru], yy = row.y + row.h + 14 + (n % 4) * 6;
      pts = [{ x: e.a.x + 30, y: bot(e.l.a) }, { x: e.a.x + 30, y: yy }, { x: e.b.x - 30, y: yy }, { x: e.b.x - 30, y: bot(e.l.b) }];
      ALT.way.set(e.l.id, { pts, cross: true });
      continue;
    }
    const row = ALT.rows[e.ru], list = into[e.v], k = list.indexOf(e), vy = P[e.v].y, sp = Math.min(70, 134 / Math.max(1, list.length - 1));
    const ex = e.vx + (list.length > 1 ? (k - (list.length - 1) / 2) * sp : 0);
    const bus = row.y + row.h + 44 + (lane[e.ru].indexOf(e.u) % 8) * 9;
    pts = [{ x: e.ux, y: bot(e.u) }, { x: e.ux, y: bus }];
    if (!blocked(ex, bus, vy - 2, e.u, e.v)) pts.push({ x: ex, y: bus }, { x: ex, y: vy });
    else {                                                             // past the rows in between: beside the device
      const gx = P[e.v].x - 12 - (k % 3) * 7, yy = vy - 34 - (k % 3) * 6;
      pts.push({ x: gx, y: bus }, { x: gx, y: yy }, { x: ex, y: yy }, { x: ex, y: vy });
    }
    if (!e.up) pts.reverse();                                          // always from side a to side b
    ALT.way.set(e.l.id, { pts, child: e.v, n: k });
  }
  for (const w of ALT.way.values()) w.pts = w.pts.filter((p, i, a) => !i || p.x !== a[i - 1].x || p.y !== a[i - 1].y);
}
// used by renderLinks: way of a link in the tree (null: straight line)
function altWay(l) { return ALT.mode === "tree" && ALT.way ? ALT.way.get(l.id) || null : null; }
const altPath = (pts) => pts.map((p, i) => `${i ? "L" : "M"}${p.x},${p.y}`).join("");
function altMid(pts) {       // middle of the longest horizontal part (labels)
  let best = null;
  for (let i = 1; i < pts.length; i++) { const d = Math.abs(pts[i].x - pts[i - 1].x); if (!best || d > best.d) best = { d, x: (pts[i].x + pts[i - 1].x) / 2, y: (pts[i].y + pts[i - 1].y) / 2 }; }
  return best;
}
// a link between two devices of the same row / the same kind inside a block: no uplink, drawn dashed
function altCross(l) {
  if (ALT.mode === "plan" || !ALT.g) return false;
  const b = ALT.g.of.get(l.a), c = ALT.g.of.get(l.b);
  if (!b || !c || b.heads.includes(l.a) || c.heads.includes(l.b)) return false;
  return !altVia(l);
}
// the link by which a device hangs on another tile of its block (or on one of a vPC pair), and the one within a pair
function altVia(l) {
  const G = ALT.g, on = (x, y) => { const v = G.via.get(x); return v != null && (v === y || G.pair.get(v) === y); };
  return on(l.a, l.b) || on(l.b, l.a) || G.pair.get(l.a) === l.b;
}
// the links between the two switches of a vPC pair: short, their label is part of the frame around the pair
const altPairLink = (l) => ALT.mode !== "plan" && !!ALT.g && ALT.g.pair.get(l.a) === l.b;
// Blocks: the uplinks inside a block are not drawn (the tile names them) – except those of the selected device, of a
// loop, with a warning, on the packet path and with a routing label; cross links and links between the heads always
function altHides(l) {
  if (ALT.mode !== "blocks" || !ALT.g) return false;
  const b = ALT.g.of.get(l.a);
  if (!b || b !== ALT.g.of.get(l.b)) return false;
  if (b.heads.includes(l.a) && b.heads.includes(l.b)) return false;
  const t = b.dc && S.selLink !== l.id ? altTrunkOf(l) : null, seq = S.pathHL && S.pathHL.seq;
  if (t) return !(S.sel && t.down.has(S.sel) && (S.sel === l.a || S.sel === l.b)) && !(seq && seq.some((x, i) => i && ((seq[i - 1] === l.a && x === l.b) || (seq[i - 1] === l.b && x === l.a))));
  if (S.sel === l.a || S.sel === l.b || S.selLink === l.id || altCross(l) || (altVia(l) && !b.heads.includes(l.a) && !b.heads.includes(l.b)) || (ALT.up && ALT.up.links.has(l.id))) return false;
  if ((l.warnings || []).length || (S.l3 && (l3Of(l) || sviOf(l)))) return false;
  const lp = loopsOf().links[l.id];
  if (lp && loopLevelOn(lp)) return false;
  const q = S.pathHL && S.pathHL.seq;
  if (q && q.some((x, i) => i && ((q[i - 1] === l.a && x === l.b) || (q[i - 1] === l.b && x === l.a)))) return false;
  return true;
}
// Blocks: third line of a tile – its uplinks, or the device it hangs on
function altSub(n) {
  if (ALT.mode !== "blocks" || !ALT.g) return null;
  const b = ALT.g.of.get(n.id);
  if (!b || b.heads.includes(n.id)) return null;
  const v = ALT.g.via.get(n.id);
  if (v && ALT.g.viaMgmt.has(n.id)) return `mgmt via ${label(byId(v))}`;
  if (v && !b.heads.includes(v)) return `via ${label(byId(v))}`;
  let c = 0;
  for (const [x, k] of ALT.g.nb.get(n.id)) if (altTier(x) < 3 && (altTier(x) < altTier(n.id) || (ALT.g.demoted.has(n.id) && b.heads.includes(x)))) c += k;
  return c ? `${c} uplink${c > 1 ? "s" : ""}` : null;
}

// Blocks: lines between blocks first, then a translucent cover over the tiles of every block, then the lines inside the
// blocks and the way of the selected device – lines that only pass behind a block do not disturb its tiles
function altOrder(links) {
  if (ALT.mode !== "blocks") return links;
  const top = (l) => { const b = ALT.g.of.get(l.a); return (b && b === ALT.g.of.get(l.b)) || (ALT.up && ALT.up.links.has(l.id)) || S.sel === l.a || S.sel === l.b || S.selLink === l.id; };
  return links.filter((l) => !top(l)).concat({ cover: true }, links.filter(top));
}
function altTileArea(b) {
  const y = b.top != null ? b.top : Math.min(...b.order.map((i) => b.rel[i].y)) - 34;
  return { x: b.x + 2, y: b.y + y, w: b.w - 4, h: b.h - y - 2 };
}
function altCover(gl) {
  for (const b of ALT.boxes) {
    if (!b.order.length) continue;
    const a = altTileArea(b);
    el("rect", { x: a.x, y: a.y, width: a.w, height: a.h, rx: 12, class: "altcover" }, gl);
    for (const p of b.panels) el("rect", { x: b.x + p.x, y: b.y + p.y, width: p.w, height: p.h, rx: 10, class: "altpanel" + (p.mg ? " mg" : "") }, gl);
    for (const p of b.panels) if (p.t) el("text", { x: b.x + p.x + 14, y: b.y + p.y + 19, class: "altpanel-t" }, gl).textContent = p.t;
    if (b.trunks) altTrunkDraw(b, gl);
  }
}
// labels of a link; returns true if they are drawn here. Tree: both interfaces at the lower device, one above the other
// (the upper one belongs to the upper device) – at the upper device all lines start at the same point. Blocks: the
// speed in the middle of a line, the interfaces only at the lines of the selected device.
function altLabels(l, way, gb, mid, po) {
  if (ALT.mode === "plan") return false;
  if (altPairLink(l)) return true;
  const txt = (i) => (i && i !== "?" ? (po ? `${short(i)} (${l.members.length}x)` : short(i)) : "");
  const put = (x, y, i) => { const t = txt(i); if (t) badge(gb, x, y, t, "#fff", "#333", true); };
  if (way) {
    if (!S.ports) return true;
    const p = way.pts;
    if (way.cross) { put(p[1].x + 34 * Math.sign(p[2].x - p[1].x), p[1].y, l.a_if); put(p[2].x - 34 * Math.sign(p[2].x - p[1].x), p[2].y, l.b_if); return true; }
    const down = way.child === l.b, e = down ? p[p.length - 1] : p[0];
    put(e.x, e.y - 31, down ? l.a_if : l.b_if); put(e.x, e.y - 13, down ? l.b_if : l.a_if);
    return true;
  }
  if (ALT.mode !== "blocks" || S.sel === l.a || S.sel === l.b || S.selLink === l.id) return false;
  const b = ALT.g.of.get(l.a);
  if (b && b === ALT.g.of.get(l.b) && !(b.heads.includes(l.a) && b.heads.includes(l.b))) return true;      // inside a block: too close for a label
  if (ALT.boxes.some((x) => { if (!x.order.length) return false; const r = altTileArea(x); return mid.x > r.x && mid.x < r.x + r.w && mid.y > r.y && mid.y < r.y + r.h; })) return true;
  if (b && ALT.boxes.some((x) => x.block.heads.some((h) => { const q = ALT.pos[h], z = sizeOf(h); return mid.x > q.x - 24 && mid.x < q.x + z.w + 24 && mid.y > q.y && mid.y < q.y + z.h; }))) return true;      // behind an uplink switch
  const g = linkSpeed(l), n = Math.max(1, (l.members || []).length);
  if (!g || (S.l3 && (l3Of(l) || sviOf(l))) || ((S.data.analysis.vpc || {}).peer_links || []).includes(l.id)) return true;
  const t = (n > 1 ? `${n} × ` : "") + speedTxt(g / n), w = t.length * 7.4 + 12;
  el("rect", { x: mid.x - w / 2, y: mid.y - 10, width: w, height: 20, rx: 5, fill: "#fff", stroke: "#ccc", class: "altspd" }, gb);
  el("text", { x: mid.x, y: mid.y + 4.5, "text-anchor": "middle", "font-size": 13, fill: "#333", class: "altspd" }, gb).textContent = t;
  return true;
}

// ---- the way of the selected device up to the core: {nodes, links}
function altWayUp(id) {
  const G = ALT.g, up = { nodes: new Set([id]), links: new Set() };
  if (!G.nb.has(id)) return null;
  for (const q = [id]; q.length;) {
    const i = q.shift();
    if (altTier(i) <= 1 && altTier(i) !== 0.75 && !G.demoted.has(i)) continue;
    for (const l of S.data.links) {
      if (mgmtOff(l)) continue;
      const o = l.a === i ? l.b : l.b === i ? l.a : null;
      if (o == null || o === i || !G.nb.has(o) || altRank(G, o) >= altRank(G, i)) continue;
      up.links.add(l.id);
      if (!up.nodes.has(o)) { up.nodes.add(o); q.push(o); }
    }
  }
  return up;
}
function altFocus() {             // after applyFocus (look.js): the whole way stays bright, not only the neighbours
  if (ALT.mode === "plan" || !ALT.up) return;
  for (const g of document.querySelectorAll("#nodes g.node[data-id]")) if (ALT.up.nodes.has(g.dataset.id)) g.classList.add("fx");
  for (const e of document.querySelectorAll("#links [data-l], #badges [data-l]")) if (ALT.up.links.has(e.dataset.l)) e.classList.add("fx");
  for (const e of document.querySelectorAll("#links .alttrunk")) {
    if (e._t.up.has(S.sel) || (!e._t.down.has(S.sel) && e._t.links.some((l) => ALT.up.links.has(l.id)))) e.classList.add("fx");
  }
}

// ---------------------------------------------------------------- calculated before every drawing of the plan
function altBuild() {
  const was = ALT.mode;
  ALT.mode = altName();
  if (was !== ALT.mode) ALT.fit = true;
  altSwitch();
  if (ALT.mode === "plan" || !S.data) { ALT.g = null; ALT.boxes = []; ALT.pos = {}; ALT.way = null; ALT.up = null; return; }
  ALT.busy = true;
  let nodes;
  try { nodes = visNodes(); } finally { ALT.busy = false; }
  ALT.g = altGroups(nodes, ALT.mode === "blocks" ? altSaved("blocks").member : {}, ALT.mode === "blocks");
  Object.assign(ALT, ALT.mode === "blocks" ? altBlocks(ALT.g) : altTree(ALT.g));
  ALT.up = S.sel ? altWayUp(S.sel) : null;
  altRoutes();
}
function altDrawBoxes() {
  const g = $("altboxes");
  g.innerHTML = "";
  for (const b of ALT.boxes) {
    const f = b.block.heads.concat(b.block.tiles).flatMap((i) => findingsOf(i)), c = (v) => new Set(f.filter((x) => x.level === v)).size;
    const sel = S.sel && b.rel[S.sel];
    const bg = el("g", { class: "altbox" + (sel ? " sel" : ""), "data-box": b.key, transform: `translate(${b.x},${b.y})` }, g);
    el("rect", { x: 0, y: 0, width: b.w, height: b.h, rx: 14 }, bg);
    const t = el("text", { x: 16, y: 23, class: "altbox-t" }, bg);
    t.textContent = b.block.heads.map((h) => label(byId(h))).join(" + ");
    const r = el("text", { x: b.w - 16, y: 23, "text-anchor": "end", class: "altbox-n" }, bg);
    r.textContent = `${b.order.length} device${b.order.length === 1 ? "" : "s"}${c("crit") ? ` · ${c("crit")} critical` : ""}${c("warn") ? ` · ${c("warn")} warning${c("warn") > 1 ? "s" : ""}` : ""}`;
    el("title", {}, bg).textContent = "Drag to move the whole block. Devices can be re-ordered inside their block and dragged into another one.";
    bg.addEventListener("pointerdown", (e) => altDrag(e, { box: b }));
  }
}

// ---------------------------------------------------------------- moving by hand
// Blocks: a block (its frame or an uplink switch in it) and single devices move freely; a device dropped on another block
// becomes part of it (an uplink switch: with everything below it), dragged out again it goes back to its own place.
// Tree: sideways, the row stays (it stands for the tier).
function altStartDrag(e, id, g) {
  if (ALT.mode === "plan" || !ALT.pos[id]) return false;
  const box = ALT.boxes.find((b) => b.rel[id]);
  if (box && box.block.heads.includes(id)) altDrag(e, { box, id, g });
  else altDrag(e, { box: null, tile: box || null, id, g });
  return true;
}
function altDrag(e, d) {
  if (e.button) return;
  e.stopPropagation();
  const own = d.g || e.currentTarget, w0 = toWorld(e), ids = d.box ? Object.keys(d.box.rel) : altUnitOf(d.id);
  const from = Object.fromEntries(ids.map((i) => [i, { ...ALT.pos[i] }])), b0 = d.box && { x: d.box.x, y: d.box.y };
  const els = ids.map((i) => [i, document.querySelector(`#nodes g.node[data-id="${CSS.escape(i)}"]`)]);
  const boxEl = d.box && document.querySelector(`#altboxes [data-box="${CSS.escape(d.box.key)}"]`);
  let moved = false, over = null;
  const mark = (b) => {       // the block that would take the device
    if (b === over) return;
    over = b;
    document.querySelectorAll("#altboxes .altbox").forEach((x) => x.classList.toggle("drop", !!b && x.dataset.box === b.key));
  };
  own.setPointerCapture(e.pointerId);
  const done = () => { own.removeEventListener("pointermove", move); own.removeEventListener("pointerup", up); own.removeEventListener("pointercancel", cancel); };
  const move = (ev) => {
    if (Math.abs(ev.clientX - e.clientX) + Math.abs(ev.clientY - e.clientY) > 3) moved = true;
    if (!moved) return;
    const w = toWorld(ev), dx = snap(w.x - w0.x), dy = ALT.mode === "tree" ? 0 : snap(w.y - w0.y);
    for (const [i, x] of els) { ALT.pos[i] = { x: from[i].x + dx, y: from[i].y + dy }; if (x) x.setAttribute("transform", `translate(${ALT.pos[i].x},${ALT.pos[i].y})`); }
    if (d.box) { d.box.x = b0.x + dx; d.box.y = b0.y + dy; if (boxEl) boxEl.setAttribute("transform", `translate(${d.box.x},${d.box.y})`); }
    if (d.id && ALT.mode === "blocks") mark(ALT.boxes.find((b) => b !== (d.box || d.tile) && w.x > b.x && w.x < b.x + b.w && w.y > b.y && w.y < b.y + b.h) || null);
    altRoutes();
    renderLinks();
    viewAfterRender();
  };
  const cancel = () => { done(); render(); };
  const up = () => {
    done();
    if (!moved) {
      if (d.id) S.sel = S.sel === d.id ? null : d.id; else { S.sel = null; S.selLink = null; }
      return render();
    }
    if (ALT.mode === "tree") {
      const sv = altSaved("tree").x;
      for (const [i, p] of Object.entries(ALT.pos)) sv[i] = p.x;
      altSave();
    } else if (over) altJoin(d.box ? d.box.block.heads : ids, over, d.box);
    else if (d.tile) altDropTile(d.tile, d.id);
    else { altKeep(); altSave(); }
    render();
  };
  own.addEventListener("pointermove", move); own.addEventListener("pointerup", up); own.addEventListener("pointercancel", cancel);
}
const altUnitOf = (id) => { const p = ALT.g && ALT.g.pair.get(id); return p && ALT.pos[p] ? [id, p].sort(altCmp) : [id]; };
// all places as they are now: nothing else jumps after a move
function altKeep() {
  const sv = altSaved("blocks");
  for (const b of ALT.boxes) sv.box[b.key] = { x: b.x, y: b.y, w: Math.round(b.w), h: Math.round(b.h) };
  for (const i of ALT.g.free) sv.free[i] = { ...ALT.pos[i] };
}
function altJoin(ids, b, from) {
  const sv = altSaved("blocks");
  if (Object.keys(sv.box).length) altKeep();          // arranged by hand: the other blocks keep their places
  for (const i of ids) { sv.member[i] = b.block.heads[0]; delete sv.free[i]; }
  if (from) delete sv.box[from.key];
  altSave();
  lookNote(`Now part of the block ${b.block.heads.map((h) => label(byId(h))).join(" + ")}: ${ids.map((i) => label(byId(i))).join(" + ")}. Drag it out to undo.`);
}
function altDropTile(b, id) {
  const z = sizeOf(id), p = ALT.pos[id], c = { x: p.x + z.w / 2 - b.x, y: p.y + z.h / 2 - b.y }, sv = altSaved("blocks"), ids = altUnitOf(id);
  if (c.x < 0 || c.y < 0 || c.x > b.w || c.y > b.h) {
    if (ids.some((i) => i in sv.member)) {            // was put in by hand: back to its own place
      const hand = Object.keys(sv.box).length > 0;
      if (hand) altKeep();
      for (const i of ids) { delete sv.member[i]; if (hand) sv.free[i] = { ...ALT.pos[i] }; }
      altSave();
      return lookNote(`${ids.map((i) => label(byId(i))).join(" + ")} is no longer part of this block.`);
    }
    return lookNote(`${label(byId(id))} stays in its block: it is connected to ${label(byId(ALT.g.via.get(id) || b.block.heads[0]))}. Drop it on another block to move it there.`);
  }
  // the place among the devices below the same switch, in reading order: rows from top to bottom, from left to right
  const me = b.cells.find((x) => x.u.includes(id)), cl = altClass(me.u[0]), read = (x, y) => x.y - y.y || x.x - y.x;
  const sib = b.cells.filter((x) => x !== me && x.parent === me.parent && x.k === me.k && altClass(x.u[0]) === cl).sort(read);
  let at = sib.length;
  for (let k = 0; k < sib.length; k++) {
    const r = sib[k];
    if (c.y < r.y - 23 || (c.y <= r.y + r.h + 23 && c.x < r.x + r.w / 2)) { at = k; break; }
  }
  const l = sib.map((x) => x.u);
  l.splice(at, 0, me.u);
  sv.order[b.key] = l.concat(b.cells.slice().sort(read).map((x) => x.u).filter((u) => !l.includes(u))).flat();
  altSave();
}
// frame around a vPC pair that stands side by side (all displays of the Topology view)
function altPairs() {
  const g = $("vpcpairs");
  g.innerHTML = "";
  if (!S.data || S.view !== "topo") return;
  const vis = new Set(visNodes().map((n) => n.id)), N = ((S.data.analysis || {}).vpc || {}).nodes || {};
  for (const i of vis) {
    const p = altPeer(i);
    if (!p || !vis.has(p) || !S.pos[i] || !S.pos[p]) continue;
    const [a, b] = S.pos[i].x <= S.pos[p].x ? [i, p] : [p, i];
    if (i !== a) continue;
    const A = S.pos[a], B = S.pos[b], z = sizeOf(a), gap = B.x - A.x - z.w;
    if (Math.abs(A.y - B.y) > 12 || gap < 0 || gap > 170) continue;
    const st = N[a].status, col = st === "crit" ? "#E24B4A" : st === "warn" ? "#EF9F27" : VPC_COL;
    const y = Math.min(A.y, B.y), h = Math.max(A.y + z.h, B.y + sizeOf(b).h) - y, f = el("g", { class: "vpcpair" }, g);
    el("rect", { x: A.x - 10, y: y - 10, width: B.x + sizeOf(b).w - A.x + 20, height: h + 20, rx: 10, stroke: col }, f);
    if (ALT.mode === "plan") continue;             // there the peer-link has its own label
    const s = `vPC domain ${N[a].domain}`, w = s.length * 6.3 + 14, x = A.x + z.w + gap / 2, yb = y + h + 10;
    el("rect", { x: x - w / 2, y: yb - 9, width: w, height: 18, rx: 9, class: "lb", stroke: col }, f);
    el("text", { x, y: yb + 4, "text-anchor": "middle", "font-size": 11, "font-weight": "bold", fill: col }, f).textContent = s;
  }
}

// ---------------------------------------------------------------- switch, hooks
function altSwitch() {
  const b = $("mapsw");
  b.hidden = !S.data || S.view !== "topo" || (typeof CMP !== "undefined" && CMP.on);
  b.querySelectorAll("button").forEach((x) => { const on = x.dataset.map === (LOOK.map || "plan"); x.classList.toggle("on", on); x.setAttribute("aria-pressed", on); });
  $("btn-auto").title = altName() === "plan" ? "Auto-arrange positions by tier" : "Back to the automatic arrangement of this display";
  $("lk-bands-row").hidden = altName() !== "plan";
}
(function initAlt() {
  const g = document.createElementNS(SVGNS, "g");
  g.id = "altboxes";
  $("viewport").insertBefore(g, $("areas"));
  const sw = document.createElement("div");
  sw.className = "float mapsw seg"; sw.id = "mapsw"; sw.hidden = true;
  sw.setAttribute("role", "group"); sw.setAttribute("aria-label", "Display of the topology");
  sw.innerHTML = ALT_MODES.map(([k, t, tip]) => `<button type="button" data-map="${k}" title="${esc(tip)}">${t}</button>`).join("");
  $("layers").before(sw);
  sw.querySelectorAll("button").forEach((b) => (b.onclick = () => { LOOK.map = b.dataset.map; lookSave(); render(); }));
  const pg = document.createElementNS(SVGNS, "g");
  pg.id = "vpcpairs";
  $("viewport").insertBefore(pg, $("nodes"));
  const _links = renderLinks;
  renderLinks = function () { _links(); altPairs(); };
  const _nodes = renderNodes;
  renderNodes = function () { altBuild(); altDrawBoxes(); _nodes(); };
  const _render = render;
  render = function () {
    _render();
    if (S.data && S.view !== "topo") { altSwitch(); $("altboxes").innerHTML = ""; $("vpcpairs").innerHTML = ""; }
    if (ALT.fit) { ALT.fit = false; if (S.data) fitView(); }
  };
  const _auto = $("btn-auto").onclick;
  $("btn-auto").onclick = () => {
    const m = altName();
    if (m === "plan") return _auto();
    if (!S.data || !confirm(`Arrange the display "${m === "blocks" ? "Blocks" : "Tree"}" automatically? Your own adjustments in it will be lost; the other displays stay as they are.`)) return;
    (S.data.alt_layout = S.data.alt_layout || {})[m] = {};
    altSave(); render(); fitView();
  };
})();

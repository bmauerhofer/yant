/* YANT – views "VLANs" (trunks per VLAN) and "Uplinks" (utilization at scan time).
   Both draw on the normal topology plan: app.js calls viewLinkStyle() per link and viewAfterRender() at the end. */
"use strict";

const VL_COL = { fwd: "#378ADD", blk: "#378ADD", one: "#E24B4A", trunk: "#378ADD" };
const trA = () => (S.data && S.data.analysis.trunks) || { vlans: [], links: {}, issues: [], counts: {} };
const upA = () => (S.data && S.data.analysis.uplinks) || { links: [], issues: [], oversub: [], thresholds: { warn: 50, crit: 80 } };
const rdA = () => (S.data && S.data.analysis.redundancy) || { rows: [], issues: [], counts: {}, summary: {}, have: false };
const RD_COL = { ok: "#1D9E75", ring: "#1D9E75", one_device: "#EF9F27", single: "#E24B4A", unknown: "#98A2B3", none: "#98A2B3" };
const RD_TXT = { ok: "redundant", ring: "redundant via ring", one_device: "one upstream device", single: "one uplink only", unknown: "not polled", none: "no path to core" };
function rdLinks() {      // link id -> status of the device whose uplink it is (worst one if two)
  if (S._rdL && S._rdL.d === S.data) return S._rdL.m;
  const rank = { single: 4, one_device: 3, ok: 2, ring: 2, unknown: 1, none: 0 }, m = {};
  for (const r of rdA().rows) for (const u of r.ups) if (!m[u.link] || rank[r.status] > rank[m[u.link]]) m[u.link] = r.status;
  // the link that closes a ring is nobody's uplink: it belongs to the second way of the ring switches
  const pairs = new Set();
  for (const r of rdA().rows) for (let i = 1; i < (r.backup || []).length; i++) pairs.add([r.backup[i - 1], r.backup[i]].sort().join("|"));
  if (pairs.size) for (const l of S.data.links) if (!m[l.id] && !l.inferred && pairs.has([l.a, l.b].sort().join("|"))) m[l.id] = "ring";
  S._rdL = { d: S.data, m };
  return m;
}
const vlanSel = () => trA().vlans.find((v) => v.id === S.vlan) || null;
const fmtBps = (b) => (b >= 1e9 ? `${+(b / 1e9).toFixed(b >= 1e10 ? 0 : 1)}G` : b >= 1e6 ? `${Math.round(b / 1e6)}M` : `${Math.round(b / 1e3)}k`);
const lvlIcon = (l) => (l === "crit" ? "⛔" : l === "warn" ? "⚠" : "ℹ");
const NAME = (id) => label(byId(id));

function svgPill(p, x, y, text, bg, fg, title) {
  const w = text.length * 6.1 + 14, g = el("g", { transform: `translate(${x - w / 2},${y})`, class: "vpill" }, p);
  el("rect", { width: w, height: 17, rx: 8.5, fill: bg }, g);
  const t = el("text", { x: w / 2, y: 12.3, "text-anchor": "middle", "font-size": 10.5, "font-weight": "bold", fill: fg || "#fff" }, g);
  t.textContent = text;
  if (title) el("title", {}, g).textContent = title;
  return g;
}

// ---------------------------------------------------------------- link styling (called from renderLinks)
function viewLinkStyle(l, line, pa, pb, po) {
  if (S.view === "vlans") {
    line.removeAttribute("stroke-dasharray");
    const T = trA(), v = vlanSel(), info = T.links[l.id];
    let col = "#cfcfcf", w = po ? 2.5 : 1.3, dash = null;
    if (v) {
      const st = v.links[l.id];
      if (st) { col = VL_COL[st]; w = po ? 5 : 4; dash = st === "blk" ? "7 5" : st === "one" ? "6 4" : null; }
    } else if (info && ((info.a || {}).mode === "trunk" || (info.b || {}).mode === "trunk")) {
      const lv = info.issues.map((i) => T.issues[i].level);
      col = lv.includes("crit") ? "#E24B4A" : lv.includes("warn") ? "#EF9F27" : VL_COL.trunk;
      w = po ? 4.5 : 3;
    }
    line.setAttribute("stroke", col); line.setAttribute("stroke-width", w);
    if (dash) line.setAttribute("stroke-dasharray", dash);
    if (S.selLink === l.id) line.setAttribute("stroke-width", w + 2.5);
  }
  if (S.view === "redundancy") {
    line.removeAttribute("stroke-dasharray");
    const st = rdLinks()[l.id];
    const col = st ? RD_COL[st] : "#d4d4d4", w = st ? (st === "unknown" ? 2.5 : 4) : 1.3;
    line.setAttribute("stroke", col); line.setAttribute("stroke-width", w);
    if (st === "unknown") line.setAttribute("stroke-dasharray", "6 4");
    if (S.selLink === l.id) line.setAttribute("stroke-width", w + 2.5);
  }
  if (S.view === "uplinks") {
    line.removeAttribute("stroke-dasharray");
    const u = upA().links.find((x) => x.link === l.id);
    const col = !u ? "#d4d4d4" : u.level === "crit" ? "#E24B4A" : u.level === "warn" ? "#EF9F27" : "#1D9E75";
    const w = !u ? 1.3 : 2 + u.max / 11;
    line.setAttribute("stroke", col); line.setAttribute("stroke-width", w);
    line.setAttribute("stroke-linecap", "round");
    if (S.selLink === l.id) line.setAttribute("stroke-width", w + 2.5);
  }
}

// geometry of a link like renderLinks (without parallel offset) – for labels
function linkGeo(l) {
  let a = anchor(l.a, l.a_if), b = anchor(l.b, l.b_if);
  const dx = b.x - a.x, dy = b.y - a.y;
  return { pa: borderPt(a, dx, dy, a.w, a.h), pb: borderPt(b, -dx, -dy, b.w, b.h) };
}
const linkById = (id) => S.data.links.find((x) => x.id === id);
// point on a link 25 % away from the lower end (labels next to the access switch, away from busy core areas)
function lowerEnd(l, g) {
  const aLow = (S.pos[l.a] || {}).y > (S.pos[l.b] || {}).y, t = 0.25;
  const [p0, p1] = aLow ? [g.pa, g.pb] : [g.pb, g.pa];
  return { x: p0.x + (p1.x - p0.x) * t, y: p0.y + (p1.y - p0.y) * t };
}

// legend of the uplink colours as a small card in the plan (visible also with a collapsed sidebar)
function uplinkLegendHtml(compact) {
  const th = (upA() || {}).thresholds || { warn: 50, crit: 80 };
  const ln = (col, w, txt, dash) => `<div class="ul-row"><span class="ul-ln" style="border-top:${w}px ${dash ? "dashed" : "solid"} ${col}"></span><span>${txt}</span></div>`;
  return `${compact ? '<div class="ul-h">Uplink utilization</div>' : ""}
    ${ln("#1D9E75", 4, `below ${th.warn} %`)}${ln("#EF9F27", 6, `${th.warn} – ${th.crit} %`)}${ln("#E24B4A", 9, `${th.crit} % and more`)}${ln("#d4d4d4", 2, "no rate (not polled, no switch uplink)")}
    <div class="ul-note">Busier direction of the 5-minute rate, relative to the port speed; thicker line = busier.
      Labels: ↑ towards the device higher up, ↓ downwards.</div>`;
}
function viewAfterRender() {
  const lg = $("upleg");
  if (lg) { lg.hidden = S.view !== "uplinks" || !S.data; if (!lg.hidden) lg.innerHTML = uplinkLegendHtml(true); }
  if (S.view !== "vlans" && S.view !== "uplinks" && S.view !== "redundancy") return;
  const gb = $("badges");
  const vis = new Set(visLinks().map((l) => l.id));
  if (S.view === "redundancy") {
    for (const r of rdA().rows) {
      if (!S.pos[r.node] || ((r.status === "ok" || r.status === "ring") && !S.rdAll && S.sel !== r.node)) continue;
      const g = document.querySelector(`#nodes g.node[data-id="${CSS.escape(r.node)}"]`);
      if (!g) continue;
      const p = S.pos[r.node], z = sizeOf(r.node);
      const txt = r.status === "ok" ? `✓ ${r.phys} uplinks · ${r.devices.length > 1 ? r.devices.length + " devices" : "2 members"}`
        : r.status === "ring" ? "✓ redundant via ring" : r.status === "single" ? "1 uplink only" : r.status === "one_device" ? `${r.phys} uplinks → 1 device`
        : r.status === "unknown" ? `not polled · ${r.phys} link${r.phys === 1 ? "" : "s"} seen` : "no path to core";
      svgPill(gb, p.x + z.w / 2, p.y + z.h + 4, txt, RD_COL[r.status], null, r.text || RD_TXT[r.status]);
    }
  }
  if (S.view === "vlans") {
    const T = trA(), v = vlanSel();
    if (v) {
      const users = new Set([...v.defined, ...Object.keys(v.access), ...v.svis.map((s) => s.node)]);
      document.querySelectorAll("#nodes g.node[data-id]").forEach((g) => {
        const n = byId(g.dataset.id);
        if (n.managed && !users.has(n.id)) g.style.opacity = 0.3;
        else if (!n.managed && !Object.values(v.links).length) g.style.opacity = 0.3;
      });
      // pills under the boxes: access ports, SVI/FHRP, transit / not used, STP root
      for (const id of new Set([...Object.keys(v.access), ...v.svis.map((s) => s.node), ...v.unused_on])) {
        if (!S.pos[id]) continue;
        const p = S.pos[id], z = sizeOf(id);
        let y = p.y + z.h + 4;
        const acc = v.access[id];
        if (acc && acc[0]) { svgPill(gb, p.x + z.w / 2, y, `${acc[0]} access port${acc[0] === 1 ? "" : "s"} · ${acc[1]} up`, "#378ADD", null, "Access ports in this VLAN (show interfaces status) · connected"); y += 20; }
        const svi = v.svis.find((s) => s.node === id);
        if (svi) {
          const f = v.fhrp.find((x) => x.node === id);
          svgPill(gb, p.x + z.w / 2, y, `SVI ${svi.ip}${f ? ` · ${(f.proto || "").toUpperCase()} ${f.state || ""}` : ""}`, f && /active|master/i.test(f.state || "") ? "#1D9E75" : "#7F56D9",
            null, f ? `Gateway ${f.vip || ""} (${f.proto} group ${f.group})` : "Layer 3 interface in this VLAN");
          y += 20;
        }
        if (v.unused_on.includes(id)) svgPill(gb, p.x + z.w / 2, y, "carried, not used", "#888780", null, "The VLAN reaches this switch over its trunks, but no port uses it");
      }
      if (v.root && S.pos[v.root]) { const p = S.pos[v.root], z = sizeOf(v.root); svgPill(gb, p.x + z.w - 22, p.y - 18, "STP root", "#534AB7"); }
      for (const [lid, st] of Object.entries(v.links)) {
        if (st !== "one" || !vis.has(lid)) continue;
        const l = linkById(lid), g = linkGeo(l), q = lowerEnd(l, g);
        const iss = T.issues.find((i) => i.link === lid && i.vlans.includes(v.id));
        svgPill(gb, q.x, q.y - 8, `VLAN ${v.id} allowed on one side only`, "#E24B4A", null, iss ? iss.text : "");
      }
    } else {
      for (const [lid, info] of Object.entries(T.links)) {
        if (!info.issues.length || !vis.has(lid)) continue;
        const l = linkById(lid), g = linkGeo(l);
        const iss = info.issues.map((i) => T.issues[i]);
        const top = iss.find((i) => i.level === "crit") || iss[0];
        const q = lowerEnd(l, g);
        const txt = /native VLAN/.test(top.text) ? `native ${(info.a || {}).native} ≠ ${(info.b || {}).native}` : /allowed VLAN lists differ/.test(top.text) ? "allowed VLANs differ" : "trunk ≠ access";
        svgPill(gb, q.x, q.y - 8, txt, top.level === "crit" ? "#E24B4A" : "#EF9F27", null, iss.map((i) => i.text).join("\n"));
      }
    }
  }
  if (S.view === "uplinks") {
    for (const u of upA().links) {
      if (!vis.has(u.link) || (u.max < 30 && S.selLink !== u.link && !S.upAll)) continue;
      const l = linkById(u.link), g = linkGeo(l);
      // ↑ = towards the device that is higher in the plan (usually the core)
      const aUp = (S.pos[l.a] || {}).y < (S.pos[l.b] || {}).y;
      const up = aUp ? u.ba : u.ab, down = aUp ? u.ab : u.ba;
      const t = 0.3, x = g.pa.x + (g.pb.x - g.pa.x) * (aUp ? 1 - t : t), y = g.pa.y + (g.pb.y - g.pa.y) * (aUp ? 1 - t : t);
      const col = u.level === "crit" ? "#E24B4A" : u.level === "warn" ? "#EF9F27" : "#1D9E75";
      svgPill(gb, x, y - 8, `${Math.round(up)} % ↑  ${Math.round(down)} % ↓`, col, null,
        `${NAME(l.a)} → ${NAME(l.b)}: ${u.ab} % (${fmtBps(u.ab_bps)})\n${NAME(l.b)} → ${NAME(l.a)}: ${u.ba} % (${fmtBps(u.ba_bps)})\nSpeed ${fmtBps(u.speed)} · measured on ${NAME(u.measured)} ${short(u.port)}`);
    }
  }
}

// ---------------------------------------------------------------- VLAN bar (groupbar)
function renderVlanBar() {
  const gb = $("groupbar");
  const T = trA();
  const bad = T.vlans.filter((v) => v.level);
  const opt = (v) => `<option value="${v.id}" ${S.vlan === v.id ? "selected" : ""}>${v.id} · ${esc(v.name || "")}${v.level ? " ⚠" : ""}</option>`;
  gb.innerHTML = `<span class="lbl">VLAN</span>
    <select id="vl-sel"><option value="">All trunks (overview)</option>${T.vlans.map(opt).join("")}</select>
    ${bad.map((v) => `<button data-v="${v.id}" class="${S.vlan === v.id ? "on" : ""}" title="${esc(v.name)}">${v.id}<span class="dot" style="color:${v.level === "crit" ? "#E24B4A" : "#EF9F27"}">●</span></button>`).join("")}
    <span class="grow"></span><span class="lbl">${T.vlans.length} VLANs · ${(T.counts.crit || 0) + (T.counts.warn || 0)} problem(s)</span>`;
  $("vl-sel").onchange = (e) => { S.vlan = e.target.value ? +e.target.value : null; S.selLink = null; render(); };
  gb.querySelectorAll("button[data-v]").forEach((b) => (b.onclick = () => { S.vlan = S.vlan === +b.dataset.v ? null : +b.dataset.v; render(); }));
}

// ---------------------------------------------------------------- side panels
function issueList(list, all, max) {
  return list.slice(0, max || 99).map((i) => `<div class="alert ${i.level === "crit" ? "crit" : i.level === "warn" ? "warn" : "inf"} iss" data-iss="${all.indexOf(i)}">${lvlIcon(i.level)} ${esc(i.text)}</div>`).join("");
}
function vlanSide() {
  const T = trA();
  if (!T.have) return `<div class="card"><h4>VLANs</h4><p class="muted" style="margin:0">No trunk data – run a new scan (it reads <span class="mono">show interfaces trunk</span>).</p></div>`;
  const v = vlanSel();
  let h = "";
  if (v) {
    const acc = Object.entries(v.access), tot = acc.reduce((s, [, a]) => s + a[0], 0), up = acc.reduce((s, [, a]) => s + a[1], 0);
    const gw = v.fhrp.length ? `${esc(v.fhrp[0].vip || "")} · ${esc((v.fhrp[0].proto || "").toUpperCase())} group ${esc(v.fhrp[0].group ?? "")} · ${esc(v.fhrp.filter((f) => /active|master/i.test(f.state || "")).map((f) => NAME(f.node)).join(", ") || "?")} active`
      : v.svis.length ? v.svis.map((s) => `${esc(NAME(s.node))} ${esc(s.ip)}`).join("<br>") : "–";
    h += `<div class="card"><h4>VLAN ${v.id} · ${esc(v.name)} <a href="#" id="vl-all" style="font-weight:400">overview</a></h4><table class="t">
      <tr><td>Defined on</td><td>${v.defined.length} switch(es)</td></tr>
      <tr><td>In use</td><td>${acc.length ? `${acc.length} switch(es) · ${tot} access ports (${up} up)` : "no access port"}</td></tr>
      <tr><td>Gateway</td><td>${gw}</td></tr>
      <tr><td>STP root</td><td>${esc(v.root ? NAME(v.root) : "–")}</td></tr>
      <tr><td>Trunks</td><td>${Object.values(v.links).filter((s) => s !== "one").length} carry it${Object.values(v.links).filter((s) => s === "blk").length ? ` (${Object.values(v.links).filter((s) => s === "blk").length} blocked by STP)` : ""}${Object.values(v.links).includes("one") ? ` · <span class="pct-crit">${Object.values(v.links).filter((s) => s === "one").length} one-sided</span>` : ""}</td></tr></table>
      ${v.unused_on.length ? `<p class="muted" style="margin:6px 0 0;font-size:11.5px">Carried to ${esc(v.unused_on.map(NAME).join(", "))} without a port in it – could be removed from the allowed list there.</p>` : ""}</div>`;
    h += issueList(v.issues.map((i) => T.issues[i]), T.issues);
    const rows = Object.entries(v.links).map(([lid, st]) => {
      const l = linkById(lid); if (!l) return "";
      const info = T.links[lid] || {};
      return `<tr class="vl-link${S.selLink === lid ? " sel" : ""}" data-link="${lid}" style="${st === "one" ? "color:#A32D2D" : ""}"><td>${esc(NAME(l.a))} ${esc(short(l.a_if))}</td><td>${esc(NAME(l.b))} ${esc(short(l.b_if))}</td>
        <td>${st === "fwd" ? "forwarding" : st === "blk" ? "blocked (STP)" : "one side only"}</td><td class="mono">${esc((info.a || {}).native ?? "")}${(info.b || {}).native != null && (info.a || {}).native !== (info.b || {}).native ? " / " + esc(info.b.native) : ""}</td></tr>`;
    }).join("");
    h += `<div class="card"><h4>Trunks with VLAN ${v.id}</h4><table class="t"><tr><th>Side A</th><th>Side B</th><th>State</th><th>Native</th></tr>${rows}</table>
      <p class="muted" style="margin:6px 0 0;font-size:11px">From <span class="mono">show interfaces trunk</span>: allowed and active VLANs, forwarding/not pruned.</p></div>`;
  } else {
    const bad = T.issues.filter((i) => i.level !== "info"), info = T.issues.filter((i) => i.level === "info");
    h += bad.length ? issueList(bad, T.issues) : '<div class="card"><h4>Trunks</h4><p class="muted" style="margin:0">No problems with allowed lists, native VLANs or trunk modes.</p></div>';
    if (info.length) h += `<div class="card"><h4 class="toggle" id="vl-info-t">${S.vlInfo ? "▾" : "▸"} Pruning candidates <small>${info.length}</small></h4>${S.vlInfo ? issueList(info, T.issues) : ""}</div>`;
    h += `<div class="card"><h4>VLANs <small>click to show the path</small></h4><table class="t"><tr><th>VLAN</th><th>Name</th><th style="text-align:right">Switches</th><th style="text-align:right">Ports</th><th>Gateway</th></tr>
      ${T.vlans.map((v) => { const p = Object.values(v.access).reduce((s, a) => s + a[0], 0);
        return `<tr class="vl-row" data-v="${v.id}"><td><b>${v.id}</b>${v.level ? ` <span style="color:${v.level === "crit" ? "#E24B4A" : "#EF9F27"}">●</span>` : ""}</td><td>${esc(v.name)}</td><td style="text-align:right">${v.defined.length}</td><td style="text-align:right">${p || ""}</td><td>${v.fhrp.length ? esc(v.fhrp[0].vip || "") : v.svis.length ? "SVI" : ""}</td></tr>`; }).join("")}</table></div>`;
  }
  h += nodeCard();
  h += `<div class="card"><h4>Legend</h4><div class="legend">
    <span><span style="display:inline-block;width:18px;height:4px;background:#378ADD;vertical-align:3px;margin-right:3px"></span>trunk carries the VLAN</span>
    <span><span style="display:inline-block;width:18px;border-top:3px dashed #378ADD;vertical-align:3px;margin-right:3px"></span>blocked by STP</span>
    <span><span style="display:inline-block;width:18px;border-top:3px dashed #E24B4A;vertical-align:3px;margin-right:3px"></span>allowed on one side only</span>
    <span><span style="display:inline-block;width:18px;height:3px;background:#EF9F27;vertical-align:3px;margin-right:3px"></span>native VLAN / mode mismatch</span>
    <span class="muted">Overview: every trunk; pick a VLAN to see its path.</span></div></div>`;
  return h;
}

function uplinkSide() {
  const U = upA();
  const th = U.thresholds;
  const sorted = U.links.slice().sort((a, b) => b.max - a.max);
  let h = `<div class="card"><h4>Uplink utilization <small>snapshot at scan time</small></h4>
    <p class="muted" style="margin:0;font-size:11.5px">5-minute input/output rate from <span class="mono">show interfaces</span> (already read), relative to the port speed. ↑ = towards the device higher up in the plan. Line width and colour: the busier direction (≥ ${th.warn} % orange, ≥ ${th.crit} % red). Not a replacement for monitoring.</p>
    <label class="chk" style="margin-top:6px"><input type="checkbox" id="up-all" ${S.upAll ? "checked" : ""}> Show values on all links (default: from 30 %)</label></div>
    <div class="card"><h4>Legend</h4><div class="ul-leg">${uplinkLegendHtml(false)}</div></div>`;
  h += issueList(U.issues.filter((i) => i.level !== "info"), U.issues) + issueList(U.issues.filter((i) => i.level === "info"), U.issues);
  h += `<div class="card"><h4>Busiest links</h4><table class="t"><tr><th>Link</th><th>Speed</th><th style="text-align:right">A→B</th><th style="text-align:right">B→A</th></tr>
    ${sorted.slice(0, 12).map((u) => { const l = linkById(u.link);
      const c = (p) => (p >= th.crit ? "pct-crit" : p >= th.warn ? "pct-warn" : "");
      return `<tr class="vl-link${S.selLink === u.link ? " sel" : ""}" data-link="${u.link}"><td>${esc(NAME(l.a))} → ${esc(NAME(l.b))}</td><td>${fmtBps(u.speed)}</td><td class="${c(u.ab)}" style="text-align:right">${Math.round(u.ab)} %</td><td class="${c(u.ba)}" style="text-align:right">${Math.round(u.ba)} %</td></tr>`; }).join("")}</table></div>`;
  if (U.oversub.length) h += `<div class="card"><h4>Oversubscription per access switch</h4><table class="t"><tr><th>Switch</th><th>Access (up)</th><th>Uplinks</th><th style="text-align:right">Ratio</th></tr>
    ${U.oversub.map((o) => `<tr class="pick" data-node="${esc(o.node)}"><td>${esc(NAME(o.node))}</td><td>${o.access_ports} · ${fmtBps(o.access_bw)}</td><td>${o.uplinks} × ${fmtBps(Math.max(...o.uplink_speeds))}${o.active < o.uplinks ? ` (${o.active} active)` : ""}</td>
      <td style="text-align:right" class="${o.ratio >= 20 ? "pct-crit" : o.ratio >= 10 ? "pct-warn" : ""}">${o.ratio != null ? o.ratio + " : 1" : "–"}</td></tr>`).join("")}</table>
    <p class="muted" style="margin:6px 0 0;font-size:11px">Connected access ports × their speed against the uplinks that forward (STP blocked ones not counted; a port-channel counts all members). Up to about 20 : 1 is common for office clients.</p></div>`;
  h += nodeCard();
  return h;
}

function redundancySide() {
  const A = rdA(), sm = A.summary || {};
  if (!A.have) return `<div class="card"><h4>Redundancy</h4><p class="muted" style="margin:0">No core found – set the tier of the core switches (right-click ▸ Tier).</p></div>`;
  const tile = (k, n, t) => `<button class="rd-tile${S.rdF === k ? " on" : ""}" data-rdf="${k}" style="--c:${RD_COL[k]}"><b>${n || 0}</b><small>${t}</small></button>`;
  let h = `<div class="card"><h4>Uplink redundancy <small>towards the core</small></h4>
    <div class="rd-tiles">${tile("ok", (sm.ok || 0) + (sm.ring || 0), "redundant")}${tile("one_device", sm.one_device, "one upstream device")}${tile("single", sm.single, "one uplink")}${tile("unknown", (sm.unknown || 0) + (sm.none || 0), "not polled / no path")}</div>
    <p class="muted" style="margin:6px 0 0;font-size:11.5px">Uplinks = links to devices closer to the core. Redundant: two or more uplinks to two devices (or to two members of a stack / SVL), or another way round a ring. Port-channel members count as separate links. Cabling only: whether STP and the allowed VLANs let the second way take over is not checked.</p>
    <label class="chk" style="margin-top:6px"><input type="checkbox" id="rd-all" ${S.rdAll ? "checked" : ""}> Label redundant devices in the plan too</label></div>`;
  h += issueList(A.issues.filter((i) => i.level !== "info"), A.issues) + issueList(A.issues.filter((i) => i.level === "info"), A.issues);
  const order = { single: 0, one_device: 1, none: 2, unknown: 3, ring: 4, ok: 5 };
  const rows = A.rows.filter((r) => !S.rdF || r.status === S.rdF || (S.rdF === "unknown" && r.status === "none") || (S.rdF === "ok" && r.status === "ring"))
    .sort((a, b) => order[a.status] - order[b.status] || NAME(a.node).localeCompare(NAME(b.node)));
  h += `<div class="card"><h4>Devices${S.rdF ? ` <a href="#" id="rd-clear" style="font-weight:400">show all</a>` : ""}</h4><table class="t rd-t"><tr><th>Device</th><th>Uplinks</th><th>To</th></tr>
    ${rows.map((r) => `<tr class="pick${S.sel === r.node ? " sel" : ""}" data-node="${esc(r.node)}" title="${esc(r.text || RD_TXT[r.status])}">
      <td><span class="rd-dot" style="background:${RD_COL[r.status]}"></span>${esc(NAME(r.node))}</td>
      <td>${r.ups.map((u) => esc(short(u.port)) + (u.phys > 1 ? ` (${u.phys})` : "")).join(", ") || "–"}${r.local_members.length === 1 && r.phys > 1 ? ' <span class="pct-warn" title="All uplinks on one stack member">· member ' + r.local_members[0] + "</span>" : ""}</td>
      <td>${esc(r.devices.map(NAME).join(", ") || "–")}${r.status === "ring" ? ' <span class="muted">· ring</span>' : ""}</td></tr>`).join("") || '<tr><td colspan="3" class="muted">None</td></tr>'}</table></div>`;
  h += nodeCard();
  h += `<div class="card"><h4>Legend</h4><div class="legend">
    ${Object.entries({ ok: "redundant uplinks or ring", one_device: "all uplinks to one device", single: "only one uplink", unknown: "not polled – links seen from neighbours" })
      .map(([k, t]) => `<span><span style="display:inline-block;width:18px;border-top:${k === "unknown" ? "3px dashed" : "4px solid"} ${RD_COL[k]};vertical-align:3px;margin-right:3px"></span>${t}</span>`).join("")}</div></div>`;
  return h;
}

function bindViews(side) {
  side.querySelectorAll(".vl-row").forEach((r) => (r.onclick = () => { S.vlan = +r.dataset.v; S.selLink = null; render(); }));
  side.querySelectorAll(".vl-link").forEach((r) => (r.onclick = () => {
    S.selLink = S.selLink === r.dataset.link ? null : r.dataset.link; render();
    const l = linkById(r.dataset.link); if (l && S.selLink) zoomTo([l.a, l.b]);
  }));
  side.querySelectorAll(".iss").forEach((r) => (r.onclick = () => {
    const all = S.view === "vlans" ? trA().issues : S.view === "redundancy" ? rdA().issues : upA().issues, i = all[+r.dataset.iss];
    if (!i) return;
    if (i.link) S.selLink = i.link;
    if (S.view === "vlans" && i.vlans && i.vlans.length === 1 && !S.vlan) S.vlan = i.vlans[0];
    render();
    if (i.nodes && i.nodes.length) zoomTo(i.nodes);
  }));
  const va = $("vl-all"); if (va) va.onclick = (e) => { e.preventDefault(); S.vlan = null; render(); };
  const vi = $("vl-info-t"); if (vi) vi.onclick = () => { S.vlInfo = !S.vlInfo; renderSide(); };
  const ua = $("up-all"); if (ua) ua.onchange = (e) => { S.upAll = e.target.checked; render(); };
  const ra = $("rd-all"); if (ra) ra.onchange = (e) => { S.rdAll = e.target.checked; render(); };
  side.querySelectorAll(".rd-tile").forEach((b) => (b.onclick = () => { S.rdF = S.rdF === b.dataset.rdf ? null : b.dataset.rdf; renderSide(); }));
  const rc = $("rd-clear"); if (rc) rc.onclick = (e) => { e.preventDefault(); S.rdF = null; renderSide(); };
}

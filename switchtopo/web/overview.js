/* YANT – "Overview" (first tab): the state of the network at a glance – figures, the most urgent findings, the ports
   with the most CRC errors, the switches with the fewest free ports, redundancy and the findings per area. Every
   tile leads into its view. Start page: check box on the page, kept in the browser ("st.start"). */
"use strict";

const OV_VIEW = { Topology: "topo", STP: "stp", VTP: "vtp", "NTP-Sync": "ntp", Hardware: "hardware", PoE: "poe", Routing: "routing",
  "Interface errors": "errors", VLANs: "vlans", Redundancy: "redundancy", Uplinks: "uplinks", Inventory: "inventory" };
const OV_PLAN = new Set(["topo", "stp", "vtp", "ntp", "hardware", "errors", "vlans", "uplinks", "redundancy"]);
// physical ports only: no SVIs, port-channels, loopbacks, tunnels, management or app-hosting ports
const ovPhys = (ifn) => !/^(vlan|port-channel|po\d|loopback|tunnel|null|nve|bdi|mgmt|app|ap\d)/i.test(ifn);
const ovFreeStatus = (st) => /^(notconn|disabled|sfpabsent|xcvrabsent)/i.test(String(st || ""));

try { if (localStorage.getItem("st.start") === "overview") S.view = "overview"; } catch (e) { /* private mode */ }

// ---------------------------------------------------------------- figures
function ovFreePorts() {
  const out = [];
  for (const n of S.data.nodes) {
    if (!n.managed || !n.int_status) continue;
    const k = kindOf(n);
    if (k !== "sw" && k !== "l3") continue;
    const ports = Object.entries(n.int_status).filter(([ifn]) => ovPhys(ifn));
    if (!ports.length) continue;
    out.push({ id: n.id, total: ports.length, free: ports.filter(([, v]) => ovFreeStatus(v.status)).length });
  }
  return out.sort((a, b) => a.free - b.free || b.total - a.total || label(byId(a.id)).localeCompare(label(byId(b.id))));
}
function ovCrc() {
  return errRows().filter((r) => r.counters && r.counters.crc > 0).sort((a, b) => b.counters.crc - a.counters.crc);
}
function ovFigures() {
  const d = S.data, A = d.analysis || {};
  const items = typeof repItems === "function" ? repItems() : findingsAll();
  const crit = items.filter((f) => f.level === "crit"), warn = items.filter((f) => f.level === "warn");
  const managed = d.nodes.filter((n) => n.managed);
  const bad = new Set(crit.concat(warn).flatMap((f) => f.nodes || []));
  const rows = ((A.redundancy || {}).rows || []).filter((r) => r.status !== "unknown");
  const notRed = rows.filter((r) => ["single", "one_device", "none"].includes(r.status));
  const ntpBad = Object.entries((A.ntp || {}).nodes || {}).filter(([, v]) => v.status === "lost" || v.status === "never").map(([id]) => id);
  const hwBad = Object.entries((A.hardware || {}).nodes || {}).filter(([, v]) => v.level === "crit" || v.level === "warn").map(([id]) => id);
  return { items, crit, warn, managed, healthy: managed.filter((n) => !bad.has(n.id)).length, rows, notRed, ntpBad, hwBad };
}

// ---------------------------------------------------------------- hardware table (hardware.py): filter, sort by a click on a heading
const OVHW = { all: false, k: "lvl", desc: true };     // default: the worst device first
const OV_RANK = { crit: 3, warn: 2, ok: 1, na: 0 };
const OV_HW_COLS = [
  ["dev", "Device", (id) => label(byId(id)).toLowerCase()],
  ["psu", "Power supply", (id, h) => OV_RANK[h.status.psu] * 100 + (h.psu ? h.psu.fail.length : 0)],
  ["fan", "Fans", (id, h) => OV_RANK[h.status.fan] * 100 + (h.fans ? h.fans.fail.length : 0)],
  ["temp", "Temperature", (id, h) => OV_RANK[h.status.temp] * 1000 + ((h.temp && h.temp.value) || 0)],
  ["mem", "Memory", (id, h) => (h.mem ? h.mem.pct : -1)],
  ["crash", "Crash files", (id, h) => (h.crash && h.crash.last ? (h.status.crash === "warn" ? "2" : "1") + (h.crash.last.date || "") : "0")],
];
function ovHwCard() {
  const A = (S.data.analysis || {}).hardware;
  if (!A || !Object.keys(A.nodes || {}).length)
    return '<div class="ov-card ov-hw"><div class="ov-h">Hardware health</div><p class="muted">No hardware data in this scan – scan again with this version.</p></div>';
  let ids = Object.keys(A.nodes).filter((id) => byId(id));
  const probs = ids.filter((id) => ["crit", "warn"].includes(A.nodes[id].level));
  if (!OVHW.all) ids = probs;
  const col = OV_HW_COLS.find((c) => c[0] === OVHW.k);
  const key = (id) => (col ? col[2](id, A.nodes[id]) : OV_RANK[A.nodes[id].level]);
  ids.sort((a, b) => {
    const x = key(a), y = key(b);
    let r = typeof x === "string" || typeof y === "string" ? String(x).localeCompare(String(y), undefined, { numeric: true }) : x - y;
    if (OVHW.desc) r = -r;
    return r || OV_RANK[A.nodes[b].level] - OV_RANK[A.nodes[a].level] || label(byId(a)).localeCompare(label(byId(b)), undefined, { numeric: true });
  });
  const cell = (h, k) => {
    const st = k === "crash" ? (h.status.crash === "warn" ? "warn" : h.crash ? "ok" : "na") : h.status[k] || "na";
    let t = typeof hwPartText === "function" ? hwPartText(h, k) : "";
    if (k === "psu" && h.psu) t = h.psu.fail.length ? `${h.psu.fail.join(", ")} failed` : `${h.psu.ok} OK`;
    if (k === "fan" && h.fans) t = h.fans.fail.length ? `${h.fans.fail.length} failed` : `${h.fans.ok} OK`;
    if (k === "temp" && h.temp) t = h.temp.value != null ? `${h.temp.value} °C` : HW_LV[h.status.temp].txt;
    if (k === "mem" && h.mem) t = `${h.mem.pct} %`;
    if (k === "crash" && h.crash) t = h.crash.count ? `${h.crash.count} · ${h.crash.last.date ? h.crash.last.date.slice(0, 10) : "?"}` : "none";
    return `<td class="hv-${st}" title="${esc(typeof hwPartText === "function" ? hwPartText(h, k) : "")}">${esc(t)}</td>`;
  };
  const th = OV_HW_COLS.map(([k, t]) => `<th data-hk="${k}" class="${OVHW.k === k ? "on" + (OVHW.desc ? "" : " up") : ""}">${t}</th>`).join("");
  const rows = ids.map((id) => {
    const h = A.nodes[id];
    return `<tr class="r" data-n="${esc(id)}"><td><span class="rp-dot lv-${h.level === "na" ? "info" : h.level === "ok" ? "ok" : h.level}"></span> ${ovDev(id)}</td>${["psu", "fan", "temp", "mem", "crash"].map((k) => cell(h, k)).join("")}</tr>`;
  }).join("");
  return `<div class="ov-card ov-hw"><div class="ov-h">Hardware health <span class="ov-flt"><button type="button" data-hf="0" class="${OVHW.all ? "" : "on"}">Problems only ${probs.length}</button><button type="button" data-hf="1" class="${OVHW.all ? "on" : ""}">All ${Object.keys(A.nodes).length}</button></span>
    <button type="button" class="ov-more" data-go="hardware">Hardware view →</button></div>
    ${ids.length ? `<table><thead><tr>${th}</tr></thead><tbody>${rows}</tbody></table>` : '<p class="muted">No hardware problem reported.</p>'}</div>`;
}

// ---------------------------------------------------------------- page
function ovGo(view, nodes, link) {
  S.view = view || "topo";
  S.sel = nodes && nodes.length ? nodes[0] : null;
  S.selLink = link || null;
  render();
  if (OV_PLAN.has(S.view) && nodes && nodes.some((i) => S.pos[i])) zoomTo(nodes.filter((i) => S.pos[i]));
}
const ovDev = (id) => esc(label(byId(id)));
const ovNames = (ids, most = 3) => ids.slice(0, most).map(ovDev).join(", ") + (ids.length > most ? ` +${ids.length - most}` : "");
const ovLvl = (l) => (l === "crit" ? "crit" : l === "warn" ? "warn" : "ok");

function ovMiniMap() {
  const d = S.data, ids = d.nodes.filter((n) => n.managed && S.pos[n.id]).map((n) => n.id);
  if (!ids.length) return '<p class="muted">No positions yet.</p>';
  const set = new Set(ids), c = (i) => center(i);
  const xs = ids.map((i) => c(i).x), ys = ids.map((i) => c(i).y);
  const x0 = Math.min(...xs) - 60, y0 = Math.min(...ys) - 60, w = Math.max(...xs) - x0 + 60, h = Math.max(...ys) - y0 + 60;
  const r = Math.max(w, h) / 45;
  const lines = d.links.filter((l) => l.a !== l.b && set.has(l.a) && set.has(l.b)).map((l) => {
    const a = c(l.a), b = c(l.b), lw = (l.warnings || []).length || loopsOf().links[l.id];
    return `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" class="${lw ? "ov-ln bad" : "ov-ln"}" style="stroke-width:${r / 3}"/>`;
  }).join("");
  const dots = ids.map((i) => {
    const p = c(i), lv = worstLevel(findingsOf(i).filter((f) => f.level !== "info"));
    return `<circle cx="${p.x}" cy="${p.y}" r="${r}" class="ov-dot l-${ovLvl(lv)}"><title>${ovDev(i)}</title></circle>`;
  }).join("");
  return `<svg class="ov-map" viewBox="${x0} ${y0} ${w} ${h}" preserveAspectRatio="xMidYMid meet">${lines}${dots}</svg>`;
}

function ovBars(rows, max) {
  return rows.map((x) => `<button type="button" class="ov-br" data-go="${x.go}" data-n="${esc(x.node)}" ${x.link ? `data-l="${esc(x.link)}"` : ""} title="${esc(x.tip || "")}">
    <span class="ov-bn">${x.name}</span><span class="ov-bt"><span class="l-${x.lvl}" style="width:${Math.max(2, Math.round(100 * x.v / (max || 1)))}%"></span></span>
    <span class="ov-bv">${x.txt}</span></button>`).join("");
}

function renderOverview() {
  const d = S.data, A = d.analysis || {}, dash = $("dash"), F = ovFigures();
  dash.classList.add("ov");
  let start = false; try { start = localStorage.getItem("st.start") === "overview"; } catch (e) { /* */ }
  const hp = F.managed.length ? Math.round(100 * F.healthy / F.managed.length) : 100;
  const hpL = hp >= 90 ? "ok" : hp >= 70 ? "warn" : "crit";
  const nSw = F.managed.length;
  const head = `<div class="ov-head"><span class="muted">${d.source === "demo" ? "Demo · " : ""}Scan ${esc(d.generated || "")} · ${nSw} switch${nSw === 1 ? "" : "es"} polled · ${d.nodes.length} devices on the plan${d.timing ? ` · took ${fmtDur(d.timing.total)}` : ""}</span>
    <span class="grow"></span>
    <label class="ov-start" title="Open YANT with this page instead of the topology"><input type="checkbox" id="ov-start" ${start ? "checked" : ""}> Start with this page</label>
    ${SHARED ? "" : '<button type="button" id="ov-scan" class="ghost">Scan again</button>'}</div>`;
  const tile = (k, v, sub, lvl, go, tip) => `<button type="button" class="ov-tile" data-go="${go}" title="${esc(tip)}"><small>${k}</small><b class="l-${lvl}">${v}</b><span class="muted">${sub}</span></button>`;
  const tiles = `<div class="ov-tiles">
    ${tile("Healthy switches", hp + " %", `${F.healthy} of ${nSw} without warnings`, hpL, "topo", "Polled switches without a critical finding or a warning")}
    ${tile("Critical", F.crit.length, F.crit.length ? esc([...new Set(F.crit.map((f) => f.area))].slice(0, 2).join(", ")) : "none", F.crit.length ? "crit" : "ok", "report", "Critical findings – open the report")}
    ${tile("Warnings", F.warn.length, F.warn.length ? esc([...new Set(F.warn.map((f) => f.area))].slice(0, 2).join(", ")) : "none", F.warn.length ? "warn" : "ok", "report", "Warnings – open the report")}
    ${tile("Not redundant", F.notRed.length, F.rows.length ? `of ${F.rows.length} switches` : "no core found", F.notRed.length ? "warn" : "ok", "redundancy", "Switches with a single uplink, all uplinks to one device, or no way to the core")}
    ${tile("Hardware", F.hwBad.length, F.hwBad.length ? ovNames(F.hwBad) : (A.hardware && Object.keys(A.hardware.nodes || {}).length ? "no problem reported" : "no data yet"), F.hwBad.length ? (((A.hardware || {}).nodes || {})[F.hwBad.find((i) => A.hardware.nodes[i].level === "crit")] ? "crit" : "warn") : "ok", "hardware", "Switches with a failed power supply or fan, too warm, memory over 85 % or a recent crash file")}
    ${tile("NTP not synced", F.ntpBad.length, F.ntpBad.length ? ovNames(F.ntpBad) : "all in sync", F.ntpBad.length ? "warn" : "ok", "ntp", "Switches whose clock lost or never had NTP synchronisation")}
  </div>`;
  const top = F.crit.concat(F.warn).slice(0, 7);
  const findings = `<div class="ov-card"><div class="ov-h">Findings by priority <button type="button" class="ov-more" data-go="report">All ${F.crit.length + F.warn.length} →</button></div>
    ${top.length ? top.map((f, i) => `<button type="button" class="ov-f" data-f="${i}"><span class="rp-dot lv-${f.level}"></span><span class="ov-ft">${esc(f.text)}</span><span class="ov-fa">${esc(f.view || f.area)}</span></button>`).join("")
      : '<p class="muted">No critical findings and no warnings.</p>'}</div>`;
  const map = `<div class="ov-card"><div class="ov-h">Topology <button type="button" class="ov-more" data-go="topo">Open →</button></div><button type="button" class="ov-mapbtn" data-go="topo">${ovMiniMap()}</button></div>`;
  const crc = ovCrc().slice(0, 5), cmax = crc.length ? crc[0].counters.crc : 1;
  const crcCard = `<div class="ov-card"><div class="ov-h">Most CRC errors <button type="button" class="ov-more" data-go="errors">Interface errors →</button></div>
    ${crc.length ? ovBars(crc.map((r) => ({ go: "errors", node: r.node, name: `${ovDev(r.node)} <small>${esc(short(r.interface))}</small>`, v: r.counters.crc,
      txt: r.counters.crc.toLocaleString() + (r.growing ? " ▲" : ""), lvl: r.level === "crit" ? "crit" : "warn", tip: (r.issues || []).join("\n") })), cmax)
      : '<p class="muted">No port with CRC errors.</p>'}</div>`;
  const fp = ovFreePorts().slice(0, 5);
  const fpCard = `<div class="ov-card"><div class="ov-h">Fewest free ports <button type="button" class="ov-more" data-go="inventory">Inventory →</button></div>
    ${fp.length ? ovBars(fp.map((x) => {
      const pct = (x.total - x.free) / x.total;     // bar: share of the ports in use
      return { go: "topo", node: x.id, name: ovDev(x.id), v: pct, txt: `${x.free} free / ${x.total}`, lvl: x.free <= 2 || pct >= 0.95 ? "crit" : pct >= 0.85 ? "warn" : "ok",
        tip: "Free: not connected or shut down. Uplink and module ports count too." };
    }), 1) : '<p class="muted">No port status in the scan.</p>'}</div>`;
  const sm = (A.redundancy || {}).summary || {}, rTot = Object.values(sm).reduce((a, b) => a + b, 0) || 1;
  const seg = [["ok", (sm.ok || 0) + (sm.ring || 0), "redundant"], ["warn", sm.one_device || 0, "one device"], ["crit", (sm.single || 0) + (sm.none || 0), "single uplink / no way"], ["na", sm.unknown || 0, "not polled"]];
  const redCard = `<div class="ov-card"><div class="ov-h">Redundancy <button type="button" class="ov-more" data-go="redundancy">Open →</button></div>
    ${(A.redundancy || {}).have === false ? '<p class="muted">No core found – set the tier of the core switches (right click on the plan).</p>'
      : `<div class="ov-seg">${seg.filter((s) => s[1]).map((s) => `<span class="l-${s[0]}" style="flex:${s[1]}" title="${s[1]} ${s[2]}"></span>`).join("")}</div>
      <div class="ov-leg">${seg.filter((s) => s[1]).map((s) => `<span><i class="l-${s[0]}"></i>${s[1]} ${s[2]}</span>`).join("")}</div>`}</div>`;
  const areas = ["STP", "VTP", "VLANs", "Uplinks", "Routing", "Hardware", "PoE", "Interface errors", "Inventory"].map((v) => {
    const l = F.items.filter((f) => (f.view || "") === v && f.level !== "info");
    const c = l.filter((f) => f.level === "crit").length, w = l.length - c;
    const extra = v === "PoE" && A.poe && A.poe.totals && A.poe.totals.available ? `<small>${Math.round(A.poe.totals.used)} / ${Math.round(A.poe.totals.available)} W</small>` : "";
    return `<button type="button" class="ov-ar" data-go="${OV_VIEW[v]}"><span>${v}</span>${extra}<b class="l-${c ? "crit" : w ? "warn" : "ok"}">${c + w ? c + w : "ok"}</b></button>`;
  }).join("");
  const areaCard = `<div class="ov-card"><div class="ov-h">Findings per area</div><div class="ov-areas">${areas}</div></div>`;
  dash.innerHTML = `${head}${tiles}<div class="ov-row2">${findings}${map}</div><div class="ov-grid">${crcCard}${fpCard}${redCard}${areaCard}${ovHwCard()}</div>`;
  ovBind(dash, top);
}

function ovBind(dash, top) {
  dash.querySelectorAll("[data-go]").forEach((b) => (b.onclick = (e) => {
    e.stopPropagation();
    const go = b.dataset.go;
    if (go === "report") { if (typeof openReport === "function") openReport(); return; }
    ovGo(go, b.dataset.n ? [b.dataset.n] : null, b.dataset.l || null);
  }));
  dash.querySelectorAll(".ov-f").forEach((b) => (b.onclick = () => {
    const f = top[+b.dataset.f];
    ovGo(OV_VIEW[f.view] || "topo", (f.nodes || []).filter((i) => byId(i)));
  }));
  dash.querySelectorAll(".ov-hw [data-hf]").forEach((b) => (b.onclick = () => { OVHW.all = b.dataset.hf === "1"; renderOverview(); }));
  dash.querySelectorAll(".ov-hw th[data-hk]").forEach((b) => (b.onclick = () => {
    const k = b.dataset.hk;
    if (OVHW.k === k) OVHW.desc = !OVHW.desc; else { OVHW.k = k; OVHW.desc = k !== "dev"; }   // names A–Z, values highest first
    renderOverview();
  }));
  dash.querySelectorAll(".ov-hw tr.r").forEach((r) => (r.onclick = () => ovGo("hardware", [r.dataset.n])));
  const st = $("ov-start");
  if (st) st.onchange = () => { try { localStorage.setItem("st.start", st.checked ? "overview" : "topo"); } catch (e) { /* */ } };
  const sc = $("ov-scan");
  if (sc) sc.onclick = () => $("btn-scan").click();
}

// the plan is not visible on this page: fit it when a view with the plan is opened next
(function () {
  const noPlan = () => S.view === "overview" || S.view === "poe" || S.view === "inventory";
  const _fit = fitView;
  fitView = function () { if (noPlan()) { S.fitLater = true; return; } S.fitLater = false; return _fit.apply(this, arguments); };
  const _render = render;
  render = function () {
    _render();
    if (S.fitLater && S.data && !noPlan()) { S.fitLater = false; fitView(); }
  };
})();

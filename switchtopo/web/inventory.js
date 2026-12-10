/* YANT – view "Inventory": dashboard (key figures + clickable bars) and the device list.
   A click on a bar filters the list; several values of one group are OR, different groups AND. */
"use strict";

const INV = { f: {}, q: "", sort: "host", dir: 1 };
const invRows = () => ((S.data && S.data.analysis.inventory) || {}).rows || [];
const INV_DIMS = { kind: "Device type", version: "Software", model: "Model", reason: "Last reload reason", mode: "Mode", util: "Port utilization" };
const invPct = (r) => (r.ports_total ? Math.round((100 * r.ports_used) / r.ports_total) : null);
function invVal(r, k) {
  if (k === "kind") return KIND_NAME[r.kind] || r.kind;
  if (k === "version") return r.version || "?";
  if (k === "model") return r.model || "?";
  if (k === "reason") return r.reload_reason || "?";
  if (k === "mode") return r.sw_mode || (r.os === "nxos" ? "– (NX-OS)" : "–");
  if (k === "util") { const p = invPct(r); return p == null ? "no ports" : p >= 90 ? "≥ 90 % (full)" : p >= 70 ? "70–89 %" : p >= 40 ? "40–69 %" : "< 40 %"; }
  return "";
}
const invWarn = (k, v, rows) => (k === "reason" && rows.some((r) => r.crash && r.reload_reason === v)) || (k === "mode" && v === "BUNDLE") ||
  (k === "util" && v.startsWith("≥")) || (k === "version" && rows.some((r) => r.odd_version && r.version === v));
function invMatch(r, skip) {
  if (INV.q) {
    const q = INV.q.toLowerCase();
    if (![r.host, r.ip, r.model, ...(r.serials || []), r.version].some((x) => x && String(x).toLowerCase().includes(q))) return false;
  }
  return Object.entries(INV.f).every(([k, set]) => k === skip || set.has(invVal(r, k)));
}
const invList = () => invRows().filter((r) => invMatch(r));
function invToggle(k, v) {
  const s = (INV.f[k] = INV.f[k] || new Set());
  s.has(v) ? s.delete(v) : s.add(v);
  if (!s.size) delete INV.f[k];
  renderInventory();
}

function invBars(k, max) {
  const all = invRows(), cur = invList();
  const c = {}, cc = {};
  all.forEach((r) => (c[invVal(r, k)] = (c[invVal(r, k)] || 0) + 1));
  cur.forEach((r) => (cc[invVal(r, k)] = (cc[invVal(r, k)] || 0) + 1));
  const ent = Object.entries(c).sort((a, b) => b[1] - a[1] || (a[0] > b[0] ? 1 : -1));
  const top = Math.max(1, ...ent.map((x) => x[1]));
  const filt = Object.keys(INV.f).length > 0 || !!INV.q;
  const shown = INV.more === k ? ent : ent.slice(0, max);
  return `<div class="ib">${shown.map(([v, n]) => {
    const on = INV.f[k] && INV.f[k].has(v), n2 = cc[v] || 0;
    return `<div class="ibr${on ? " on" : ""}${filt && !on && !n2 ? " dim" : ""}" data-k="${k}" data-v="${esc(v)}" title="${esc(INV_DIMS[k])}: ${esc(v)} – ${n} device(s). Click to filter the list">
      <span class="ibl">${invWarn(k, v, all) ? '<i class="wdot">!</i>' : ""}${esc(v)}</span>
      <span class="ibt"><span class="ibf${filt && !on ? " bg" : ""}" style="width:${(n / top) * 100}%"></span>${filt && !on && n2 ? `<span class="ibf" style="width:${(n2 / top) * 100}%"></span>` : ""}</span>
      <span class="ibn">${filt && !on ? `${n2}<small>/${n}</small>` : n}</span></div>`;
  }).join("")}${ent.length > max ? `<a href="#" class="ibmore" data-more="${k}">${INV.more === k ? "show less" : `+ ${ent.length - max} more`}</a>` : ""}</div>`;
}

function invTable(list) {
  const cols = [["host", "Hostname"], ["ip", "IP address"], ["model", "Model"], ["serial", "Serial number"], ["version", "Software"],
    ["uptime_s", "Uptime"], ["reload_reason", "Last reload reason"], ["restarted_at", "System restarted at"], ["sw_mode", "Mode"], ["util", "Port utilization"]];
  const key = (r, k) => (k === "util" ? invPct(r) ?? -1 : k === "serial" ? (r.serials || [])[0] || "" : k === "ip" ? (r.ip || "").split(".").map((x) => x.padStart(3, "0")).join(".") : r[k] ?? "");
  const rows = list.slice().sort((a, b) => { const x = key(a, INV.sort), y = key(b, INV.sort); return (x > y ? 1 : x < y ? -1 : 0) * INV.dir; });
  return `<table class="t itab"><tr>${cols.map(([k, t]) => `<th data-sort="${k}">${t}${INV.sort === k ? (INV.dir > 0 ? " ▲" : " ▼") : ""}</th>`).join("")}</tr>
    ${rows.map((r) => { const p = invPct(r);
      return `<tr class="inv-row${S.sel === r.id ? " sel" : ""}" data-id="${esc(r.id)}"><td><b>${esc(r.host)}</b>${invHa(r)}<div class="muted" style="font-size:10.5px">${esc(KIND_NAME[r.kind] || "")}${r.members > 1 ? ` · ${{ svl: "SVL", ha: "HA SSO" }[r.stack_type] || "stack"} ×${r.members}` : ""}${r.aps != null ? ` · ${r.aps} APs` : ""}</div></td>
        <td class="mono">${esc(r.ip || "")}</td><td>${esc(r.model || "")}${r.members > 1 ? ` <span class="muted">×${r.members}</span>` : ""}</td>
        <td class="mono" title="${esc((r.serials || []).join(", "))}">${esc((r.serials || [])[0] || "")}${(r.serials || []).length > 1 ? ` <span class="muted">+${r.serials.length - 1}</span>` : ""}</td>
        <td class="${r.odd_version ? "pct-warn" : ""}" title="${r.odd_version ? "differs from the most common version of this model" : ""}">${esc(r.version || "")}</td>
        <td title="${esc(r.uptime || "")}">${esc(fmtUptime(r.uptime_s))}</td>
        <td class="wrap ${r.crash ? "pct-crit" : ""}">${r.crash ? "⚠ " : ""}${esc(r.reload_reason || "–")}</td><td class="mono">${esc(r.restarted_at || "–")}</td>
        <td>${r.sw_mode === "BUNDLE" ? '<span class="pct-warn" title="IOS-XE: Cisco recommends INSTALL mode">BUNDLE</span>' : esc(r.sw_mode || "–")}</td>
        <td>${p == null ? "–" : `<div class="pu" title="${r.ports_used} of ${r.ports_total} physical ports connected (incl. ${r.trunk_ports} trunk/uplink ports)"><span class="pub"><span style="width:${p}%;background:${p >= 90 ? "#E24B4A" : p >= 70 ? "#EF9F27" : "#378ADD"}"></span></span><span class="mono">${r.ports_used}/${r.ports_total}</span><span class="muted">${p} %</span></div>`}</td></tr>`
        + invChassis(r); }).join("")}</table>`;
}
// C9800 HA SSO: symbol next to the name (green: standby hot) and one row per chassis with role and serial number
function invHa(r) {
  if (!r.ha) return "";
  const ok = r.ha.ok, col = ok ? "#1D9E75" : r.ha.status === "crit" ? "#E24B4A" : "#EF9F27";
  return ` <span class="ha-chip" style="background:${col}" title="HA SSO · ${esc((r.ha.mode || "?").toUpperCase())} · peer ${esc(r.ha.peer_state || "?")}">${ok ? "⇄" : "!"}</span>`;
}
function invChassis(r) {
  if (!r.chassis) return "";
  return r.chassis.map((c) => `<tr class="inv-sub" data-id="${esc(r.id)}"><td class="muted">${c.num} · ${esc(c.role)}${c.state && c.state !== "Ready" ? ` <span class="pct-warn">${esc(c.state)}</span>` : ""}</td>
    <td></td><td>${esc(c.model || "")}</td><td class="mono">${esc(c.serial || "")}</td><td colspan="6"></td></tr>`).join("");
}
function fmtUptime(s) {
  if (s == null) return "–";
  const d = Math.floor(s / 86400);
  if (d >= 365) return `${Math.floor(d / 365)} y ${Math.floor((d % 365) / 7)} w`;
  if (d >= 14) return `${Math.floor(d / 7)} w ${d % 7} d`;
  if (d >= 1) return `${d} d ${Math.floor((s % 86400) / 3600)} h`;
  return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
}

function renderInventory() {
  const d = $("dash"), all = invRows(), list = invList();
  const vers = new Set(all.map((r) => r.version).filter(Boolean)).size;
  const odd = all.filter((r) => r.odd_version).length, bundle = all.filter((r) => r.sw_mode === "BUNDLE").length, crash = all.filter((r) => r.crash).length;
  const pu = all.reduce((s, r) => s + r.ports_used, 0), pt = all.reduce((s, r) => s + r.ports_total, 0), full = all.filter((r) => (invPct(r) || 0) >= 90).length;
  const chips = Object.entries(INV.f).flatMap(([k, s]) => [...s].map((v) => `<span class="ichip" data-k="${k}" data-v="${esc(v)}">${INV_DIMS[k]}: <b>${esc(v)}</b> ✕</span>`)).join("");
  const kpi = (cls, l, n, s, filt) => `<div class="kpi ${cls}${filt ? " click" : ""}" ${filt ? `data-kpi="${filt}"` : ""}><div class="l">${l}</div><div class="n">${n}</div><div class="s">${s}</div></div>`;
  d.innerHTML = `<div class="dash-head"><h2>Inventory</h2><span class="muted">Scan ${esc((S.data.generated || "").replace("T", " ").slice(0, 16))} · ${all.length} polled devices</span></div>
    <div class="kpis">
      ${kpi("", "Devices", `${list.length}${list.length !== all.length ? `<small> / ${all.length}</small>` : ""}`, "polled via SSH")}
      ${kpi(odd ? "warn" : "", "Software versions", vers, odd ? `${odd} device(s) differ from their model's usual version` : "per model consistent", odd ? "odd" : "")}
      ${kpi(bundle ? "warn" : "", "BUNDLE mode", bundle, "IOS-XE: INSTALL mode recommended", bundle ? "bundle" : "")}
      ${kpi(crash ? "crit" : "", "Crash / power loss", crash, "as last reload reason", crash ? "crash" : "")}
      ${kpi(full ? "warn" : "", "Ports in use", pt ? Math.round((100 * pu) / pt) + " %" : "–", `${pu.toLocaleString()} / ${pt.toLocaleString()}${full ? ` · ${full} device(s) ≥ 90 %` : ""}`, full ? "full" : "")}</div>
    <div class="igrid3">${["kind", "version", "model"].map((k) => `<div class="panel"><h3>${INV_DIMS[k]}</h3>${invBars(k, 7)}</div>`).join("")}</div>
    <div class="igrid3">${["reason", "mode", "util"].map((k) => `<div class="panel"><h3>${INV_DIMS[k]}</h3>${invBars(k, 5)}</div>`).join("")}</div>
    <div class="panel" style="margin-top:12px"><div class="ichips">${chips || '<span class="muted">No filter – click a bar or a key figure to filter the list</span>'}${chips ? '<a href="#" id="inv-clear">clear all</a>' : ""}
      <span class="grow"></span><input id="inv-q" class="isearch" placeholder="Search hostname, IP, serial, model …" value="${esc(INV.q)}">
      <button id="inv-csv">Export CSV</button><button id="inv-xlsx">Export Excel</button></div>
      <div class="icount">${list.length} of ${all.length} devices</div>${invTable(list)}</div>`;
  d.querySelectorAll(".ibr").forEach((b) => (b.onclick = () => invToggle(b.dataset.k, b.dataset.v)));
  d.querySelectorAll(".ichip").forEach((b) => (b.onclick = () => invToggle(b.dataset.k, b.dataset.v)));
  d.querySelectorAll("[data-more]").forEach((a) => (a.onclick = (e) => { e.preventDefault(); INV.more = INV.more === a.dataset.more ? null : a.dataset.more; renderInventory(); }));
  d.querySelectorAll("[data-kpi]").forEach((b) => (b.onclick = () => {
    const k = b.dataset.kpi, rows = invRows();
    INV.f = {};
    if (k === "odd") INV.f.version = new Set(rows.filter((r) => r.odd_version).map((r) => invVal(r, "version")));
    if (k === "bundle") INV.f.mode = new Set(["BUNDLE"]);
    if (k === "crash") INV.f.reason = new Set(rows.filter((r) => r.crash).map((r) => invVal(r, "reason")));
    if (k === "full") INV.f.util = new Set(["≥ 90 % (full)"]);
    renderInventory();
  }));
  const c = $("inv-clear"); if (c) c.onclick = (e) => { e.preventDefault(); INV.f = {}; INV.q = ""; renderInventory(); };
  const q = $("inv-q");
  q.oninput = () => { INV.q = q.value; renderInventory(); const x = $("inv-q"); x.focus(); x.setSelectionRange(x.value.length, x.value.length); };
  d.querySelectorAll("th[data-sort]").forEach((th) => (th.onclick = () => { INV.dir = INV.sort === th.dataset.sort ? -INV.dir : 1; INV.sort = th.dataset.sort; renderInventory(); }));
  d.querySelectorAll(".inv-row").forEach((r) => {
    r.onclick = () => { S.sel = S.sel === r.dataset.id ? null : r.dataset.id; renderInventory(); renderSide(); };
    r.ondblclick = () => { S.sel = r.dataset.id; S.view = "topo"; render(); zoomTo([r.dataset.id]); };
  });
  $("inv-csv").onclick = () => invExport("csv");
  $("inv-xlsx").onclick = () => invExport("xlsx");
}

function invExport(fmt) {
  const ids = invList().map((r) => r.id);
  const a = document.createElement("a");
  a.href = `/api/inventory.${fmt}?ids=${encodeURIComponent(ids.join(","))}`;
  a.download = "";
  document.body.appendChild(a); a.click(); a.remove();
}

function inventorySide() {
  const r = invRows().find((x) => x.id === S.sel);
  let h = "";
  if (!r) h += `<div class="card"><h4>Inventory</h4><p class="muted" style="margin:0">Click a device in the list for details, double click opens it in the plan.</p></div>`;
  h += nodeCard();
  h += `<div class="card"><h4>Data sources</h4><p class="muted" style="margin:0;font-size:11.5px">Read during the scan – no additional commands:
    <span class="mono">show version</span> (model, serial, software, uptime, last reload reason, restarted at, INSTALL/BUNDLE from the switch table or the boot image),
    <span class="mono">show switch</span> (stack members), <span class="mono">show interfaces status</span> (ports: connected / physical ports, incl. uplinks; port-channels and SVIs not counted).
    The software is marked when it differs from the most common version of the same model.</p></div>`;
  return h;
}

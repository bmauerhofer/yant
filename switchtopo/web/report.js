/* YANT – written report of the findings, in three layouts (switch at the top):
   by view (STP, VTP, NTP, PoE, Routing …), by device, and an action list (what to do, most urgent first).
   Filter: critical only / + warnings / + notes. Printing (or "Save as PDF") goes through the browser. */
"use strict";

const REP = (() => {
  let v = {};
  try { v = JSON.parse(localStorage.getItem("st.report") || "{}") || {}; } catch (e) { v = {}; }
  if (!["view", "device", "actions"].includes(v.mode)) delete v.mode;
  return Object.assign({ mode: "view", lvl: "warn" }, v);
})();
function repSave() { try { localStorage.setItem("st.report", JSON.stringify({ mode: REP.mode, lvl: REP.lvl })); } catch (e) { /* private mode */ } }

// ---------------------------------------------------------------- sections in the order of the view tabs
const REP_VIEWS = [
  ["Topology", ["Links", "vPC", "Stacks", "Not polled"]],
  ["STP", ["Loops", "STP"]],
  ["VTP", ["VTP"]],
  ["NTP-Sync", ["NTP-Sync"]],
  ["Hardware", ["Hardware"]],
  ["PoE", ["PoE"]],
  ["Routing", ["Routing", "Static routes", "First hop redundancy"]],
  ["Interface errors", ["Interface errors"]],
  ["VLANs", ["VLANs / trunks"]],
  ["Redundancy", ["Redundancy"]],
  ["Uplinks", ["Uplinks"]],
  ["Inventory", ["Inventory"]],
];
const repViewOf = (area) => (REP_VIEWS.find(([, a]) => a.includes(area)) || ["Other"])[0];

// ---------------------------------------------------------------- short solution hints: [area, text pattern, key, hint]
// The key groups findings with the same remedy in the action list. The first match wins.
const REP_HINTS = [
  ["Loops", /self-loop/i, "loop-self", "Remove the cable between two ports of the same switch; enable BPDU guard on access ports."],
  ["Loops", /triggered/i, "loop-trig", "Loop protection has triggered: check the port and the device behind it (small switch, docking station)."],
  ["Loops", /./, "loop", "Find and break the loop (STP view); enable BPDU guard, loop guard and storm control on access ports."],
  ["STP", /./, "stp", "Check the STP root placement and the port roles in the STP view."],
  ["VTP", /revision/i, "vtp-rev", "Reset the configuration revision of this client (VTP mode transparent and back) before it is reconnected."],
  ["VTP", /./, "vtp", "Check VTP domain, password and mode; align the VLAN database with the server."],
  ["NTP-Sync", /never/i, "ntp-never", "Configure NTP servers (ntp server …) and check that they are reachable (ACL, VRF, source interface)."],
  ["NTP-Sync", /./, "ntp", "Check that the NTP server is reachable and answers (ACL, VRF, source interface, stratum)."],
  ["Hardware", /power supply/i, "hw-psu", "Check the power cord and the feed of the failed power supply; replace it if it stays failed."],
  ["Hardware", /fan/i, "hw-fan", "Replace the fan module (most can be swapped while the switch runs)."],
  ["Hardware", /temperature/i, "hw-temp", "Check the airflow, blocked vents and the room or rack temperature; compare with the neighbours in the rack."],
  ["Hardware", /memory/i, "hw-mem", "Look for a memory leak (show processes memory sorted); plan a reload or a software update in a maintenance window."],
  ["Hardware", /crash/i, "hw-crash", "Analyse the crash file (Cisco bug search, TAC case), then delete it so a new crash stands out."],
  ["Hardware", /./, "hw", "Check the hardware state (show environment all)."],
  ["PoE", /deny/i, "poe-deny", "Raise the PoE budget (second power supply) or lower the power class of the device."],
  ["PoE", /faulty/i, "poe-fault", "Check the cable and the powered device on this port."],
  ["PoE", /./, "poe-budget", "PoE budget nearly used up: plan more power or move powered devices to other switches."],
  ["First hop redundancy", /both active|hellos/i, "fhrp-split", "Allow the gateway VLAN on the trunk between the pair; check ACLs, version and authentication."],
  ["First hop redundancy", /version/i, "fhrp-ver", "Use the same HSRP/VRRP version on both routers."],
  ["First hop redundancy", /STP root/i, "fhrp-root", "Make the active gateway the STP root of the VLAN (spanning-tree vlan … root primary)."],
  ["First hop redundancy", /flap|state change/i, "fhrp-flap", "Check the link between the pair, CPU load and the hello/hold timers."],
  ["First hop redundancy", /no standby/i, "fhrp-standby", "Bring up the standby router (interface, VLAN, configuration)."],
  ["First hop redundancy", /preempt/i, "fhrp-preempt", "Configure preempt on the router with the highest priority."],
  ["First hop redundancy", /./, "fhrp", "Check the first hop redundancy settings of both routers."],
  ["Routing", /EXSTART|EXCHANGE/, "ospf-mtu", "Use the same MTU on both OSPF neighbours."],
  ["Routing", /BGP/, "bgp", "Check reachability, AS number, password and update source of the BGP peer."],
  ["Routing", /OSPF|EIGRP/i, "igp", "Check the neighbourship: area, timers, authentication, passive interface."],
  ["Routing", /./, "routing", "Check the routing configuration of the device."],
  ["Static routes", /routing loop/i, "st-loop", "Fix the static routes that point at each other."],
  ["Static routes", /not reachable/i, "st-nh", "Fix or remove the static route: its next hop is not reachable."],
  ["Static routes", /overrides/i, "st-ad", "Remove the static route or make it a floating static (AD above the routing protocol)."],
  ["Static routes", /without a next hop/i, "st-if", "Add the next-hop address to the static route."],
  ["Static routes", /differ/i, "st-diff", "Configure the same static routes on both routers of the gateway pair."],
  ["Static routes", /./, "st", "Check the static routes."],
  ["vPC", /peer-switch with/i, "vpc-ps-prio", "Set the same STP priority on both vPC peers for all VLANs / MST instances, or remove peer-switch and use primary / secondary root."],
  ["vPC", /peer-switch, but/i, "vpc-ps-root", "Make the vPC pair root for all VLANs / MST instances, or remove peer-switch."],
  ["vPC", /consisten/i, "vpc-cons", "Align the settings named in the consistency check (MTU, allowed VLANs, mode) on both vPC peers."],
  ["vPC", /./, "vpc", "Check peer link, peer keepalive and the vPC configuration of both peers."],
  ["Stacks", /uplinks are on member/i, "stack-up", "Spread the uplinks over two stack members."],
  ["Stacks", /ring open/i, "stack-ring", "Check and reseat the stack cables of the open ring."],
  ["Stacks", /./, "stack", "Check the stack members (show switch, show switch stack-ports)."],
  ["VLANs / trunks", /allowed VLAN/i, "tr-allowed", "Make the allowed VLAN lists match on both ends of the trunk."],
  ["VLANs / trunks", /native VLAN/i, "tr-native", "Use the same native VLAN on both ends of the trunk."],
  ["VLANs / trunks", /./, "trunk", "Check the trunk configuration on both ends."],
  ["Redundancy", /only one uplink/i, "rd-single", "Add a second uplink, ideally to a second upstream switch (or a second stack member)."],
  ["Redundancy", /single point of failure/i, "rd-spof", "Connect the ring or the switches behind it to a second device towards the core, so one device failure does not cut them off."],
  ["Redundancy", /./, "rd-dev", "Connect the second uplink to another upstream switch or stack member, so one failure does not cut the switch off."],
  ["Uplinks", /blocked by STP/i, "up-lb", "Use both uplinks: a port-channel or STP load balancing per VLAN group."],
  ["Uplinks", /./, "up-load", "Uplink close to full: add bandwidth (port-channel, faster link) or find what loads it."],
  ["Interface errors", /CRC/, "if-crc", "Check cabling, patch panel, SFP/optics and duplex; swap the patch cable first."],
  ["Interface errors", /collision/i, "if-duplex", "Duplex mismatch: set both ends to auto (or to the same fixed values); check the cable length."],
  ["Interface errors", /output drops/i, "if-drops", "Congestion or microbursts: check speed, QoS buffers and uplink bandwidth."],
  ["Interface errors", /resets/i, "if-flap", "The link flaps: check cable, SFP and the remote end."],
  ["Interface errors", /./, "if-err", "Check cabling and the device on the other end."],
  ["Inventory", /crash/i, "inv-crash", "Analyse the crash (show crashinfo / tracelogs); check for a fixed software release."],
  ["Inventory", /differs/i, "inv-ver", "Bring all devices of this model to one software release."],
  ["Links", /./, "links", "Check the link on both ends (speed, duplex, configuration)."],
  ["Not polled", /./, "notpolled", "Check SSH access and credentials, or add the device to 'Do not log in to'."],
];
function repHint(area, text) {
  const h = REP_HINTS.find(([a, rx]) => a === area && rx.test(text));
  return h ? { key: h[2], hint: h[3] } : { key: "other:" + area, hint: "" };
}

const repIfShort = (s) => String(s || "").replace(/^TwentyFiveGigE/i, "Twe").replace(/^TenGigabitEthernet/i, "Te")
  .replace(/^FortyGigabitEthernet/i, "Fo").replace(/^HundredGigE/i, "Hu").replace(/^GigabitEthernet/i, "Gi")
  .replace(/^FastEthernet/i, "Fa").replace(/^Ethernet/i, "Eth").replace(/^Port-channel/i, "Po");

// all findings for the report: like the sidebar, but interface errors one per port with its counters
function repItems() {
  const A = (S.data && S.data.analysis) || {};
  const out = [];
  for (const f of findingsAll()) {
    if (f.area === "Interface errors") continue;
    out.push(Object.assign({}, f));
  }
  for (const r of ((A.errors || {}).interfaces || [])) {
    if (r.level !== "crit" && r.level !== "warn") continue;
    const peer = r.peer ? ` → ${r.peer}${r.peer_if ? " " + repIfShort(r.peer_if) : ""}` : "";
    out.push({ level: r.level, area: "Interface errors", nodes: [r.node],
      text: `${r.node} ${repIfShort(r.interface)}${peer}: ${r.issues.map((t) => t.split(" – ")[0]).join("; ")}${r.growing ? " (growing)" : ""}` });
  }
  for (const it of out) Object.assign(it, repHint(it.area, it.text), { view: repViewOf(it.area) });
  const rank = { crit: 0, warn: 1, info: 2 };
  out.sort((a, b) => rank[a.level] - rank[b.level]);
  return out;
}
const repShown = (list) => list.filter((f) => f.level === "crit" || (REP.lvl !== "crit" && f.level === "warn") || (REP.lvl === "info" && f.level === "info"));

// ---------------------------------------------------------------- building blocks
const repDot = (lvl) => `<span class="rp-dot lv-${lvl}" title="${esc(LVL_TXT[lvl] || lvl)}"></span>`;
const repDev = (id) => `<a class="rp-dev" data-node="${esc(id)}">${esc(label(byId(id)))}</a>`;
const repDevs = (ids, max = 8) => ids.slice(0, max).map(repDev).join(", ") + (ids.length > max ? ` <span class="muted">+${ids.length - max}</span>` : "");
const repCount = (list) => {
  const c = (l) => list.filter((f) => f.level === l).length;
  return ["crit", "warn", "info"].filter((l) => c(l)).map((l) => `<span class="rp-n lv-${l}">${c(l)}</span>`).join("");
};
const worst = (list) => worstLevel(list) || "info";

function repHead(all) {
  const d = S.data;
  const polled = d.nodes.filter((n) => n.managed).length;
  const np = d.nodes.filter((n) => n.access && !n.managed).length;
  const c = (l) => all.filter((f) => f.level === l).length;
  const devs = new Set(repShown(all).flatMap((f) => f.nodes)).size;
  const net = d.scan_mode === "ips" ? "IP list" : (d.seeds || []).join(", ");
  const ver = (($("brand-ver") || {}).textContent || "").trim();
  return `<div class="rp-head">
    <div class="rp-brand"><img src="/static/yant.svg" alt=""><div><b>YANT</b><small>${esc(ver)}</small></div></div>
    <div class="rp-title"><h2>Network report</h2>
      <div class="muted">${d.source === "demo" ? "Demo · " : ""}Scan ${esc(String(d.generated || "").replace("T", " "))}${net ? ` · seed ${esc(net)}` : ""}${(d.scope || []).length ? ` · scope ${esc(d.scope.join(", "))}` : ""}</div>
      <div class="muted">${polled} switches polled · ${np} not polled · ${d.links.length} links · report of ${esc(new Date().toLocaleString())}</div></div></div>
    <div class="rp-tiles">
      <div class="rp-tile lv-crit"><b>${c("crit")}</b><small>Critical</small></div>
      <div class="rp-tile lv-warn"><b>${c("warn")}</b><small>Warnings</small></div>
      <div class="rp-tile lv-info"><b>${c("info")}</b><small>Notes</small></div>
      <div class="rp-tile lv-aff"><b>${devs}</b><small>devices affected</small></div></div>`;
}

// by view: one section per view, inside it the findings grouped by remedy
function repByView(list) {
  let h = "";
  for (const [view] of [...REP_VIEWS, ["Other"]]) {
    const items = list.filter((f) => f.view === view);
    if (!items.length) continue;
    h += `<section class="rp-sec"><h3>${esc(view)} ${repCount(items)}</h3>`;
    const groups = new Map();
    for (const f of items) { if (!groups.has(f.key)) groups.set(f.key, []); groups.get(f.key).push(f); }
    for (const [, g] of groups) {
      h += `<div class="rp-grp">${g[0].hint ? `<div class="rp-hint">→ ${esc(g[0].hint)}</div>` : ""}<table class="rp-t">${g.map((f) =>
        `<tr><td class="c-dot">${repDot(f.level)}</td><td>${esc(f.text)}</td><td class="c-dev">${repDevs(f.nodes, 4)}</td></tr>`).join("")}</table></div>`;
    }
    h += "</section>";
  }
  return h;
}

// by device: worst devices first; a finding about several devices appears at each of them
function repByDevice(list) {
  const per = new Map();
  for (const f of list) for (const id of f.nodes.length ? f.nodes : ["(no device)"]) {
    if (!per.has(id)) per.set(id, []);
    per.get(id).push(f);
  }
  const rank = { crit: 0, warn: 1, info: 2 };
  const ids = [...per.keys()].sort((a, b) => rank[worst(per.get(a))] - rank[worst(per.get(b))] ||
    per.get(b).length - per.get(a).length || String(a).localeCompare(String(b)));
  return ids.map((id) => {
    const n = byId(id), fs = per.get(id);
    const meta = [n.ip, n.platform, n.version].filter(Boolean).map(esc).join(" · ");
    return `<section class="rp-sec rp-devsec"><h3>${repDot(worst(fs))}${id === "(no device)" ? "No device named" : repDev(id)}
        <small class="muted">${meta}</small> ${repCount(fs)}</h3>
      <table class="rp-t">${fs.map((f) => `<tr><td class="c-dot">${repDot(f.level)}</td><td class="c-area">${esc(f.view)}</td>
        <td>${esc(f.text)}${f.hint ? `<div class="rp-hint sm">→ ${esc(f.hint)}</div>` : ""}</td></tr>`).join("")}</table></section>`;
  }).join("");
}

// action list: one line per remedy with the devices it concerns, most urgent first; the details as appendix
function repActions(list) {
  const acts = new Map();
  for (const f of list) {
    if (!acts.has(f.key)) acts.set(f.key, { key: f.key, hint: f.hint || `Check: ${f.area}`, view: f.view, items: [] });
    acts.get(f.key).items.push(f);
  }
  const rank = { crit: 0, warn: 1, info: 2 };
  const all = [...acts.values()].map((a) => Object.assign(a, { level: worst(a.items), nodes: [...new Set(a.items.flatMap((f) => f.nodes))] }))
    .sort((a, b) => rank[a.level] - rank[b.level] || b.items.length - a.items.length);
  const block = (lvl, title) => {
    const as = all.filter((a) => a.level === lvl);
    if (!as.length) return "";
    return `<section class="rp-sec"><h3>${title} <span class="rp-n lv-${lvl}">${as.length}</span></h3><ol class="rp-acts">${as.map((a) => {
      const i = all.indexOf(a) + 1;
      return `<li><div class="rp-act">${repDot(a.level)}<b>${esc(a.hint)}</b> <a class="rp-ref" href="#rp-a${i}">[${i}]</a></div>
        <div class="rp-actsub"><span class="rp-tag">${esc(a.view)}</span>${a.items.length} finding${a.items.length > 1 ? "s" : ""} · ${repDevs(a.nodes, 10)}</div></li>`;
    }).join("")}</ol></section>`;
  };
  let h = block("crit", "Immediately") + block("warn", "Soon") + block("info", "When convenient");
  if (all.length) {
    h += `<section class="rp-sec rp-app"><h3>Appendix: findings per action</h3>${all.map((a, i) => `<div class="rp-grp" id="rp-a${i + 1}">
      <div class="rp-hint">[${i + 1}] ${esc(a.hint)}</div><table class="rp-t">${a.items.map((f) =>
        `<tr><td class="c-dot">${repDot(f.level)}</td><td>${esc(f.text)}</td></tr>`).join("")}</table></div>`).join("")}</section>`;
  }
  return h;
}

function repBody() {
  const all = repItems(), list = repShown(all);
  const body = !list.length ? `<p class="muted rp-empty">No ${REP.lvl === "crit" ? "critical findings" : "findings at this level"}.</p>`
    : REP.mode === "device" ? repByDevice(list) : REP.mode === "actions" ? repActions(list) : repByView(list);
  return repHead(all) + `<div class="rp-body">${body}</div>`;
}

// ---------------------------------------------------------------- window
function openReport() {
  if (!S.data) return;
  let dlg = $("dlg-report");
  if (!dlg) {
    dlg = document.createElement("dialog");
    dlg.id = "dlg-report";
    dlg.className = "report";
    document.body.appendChild(dlg);
    dlg.addEventListener("close", () => { dlg.innerHTML = ""; });
  }
  const seg = (name, opts, cur) => `<div class="seg" data-seg="${name}">${opts.map(([v, t]) =>
    `<button type="button" data-v="${v}" class="${cur === v ? "on" : ""}">${t}</button>`).join("")}</div>`;
  const draw = () => {
    dlg.innerHTML = `<div class="rp-bar">
        ${seg("mode", [["view", "By view"], ["device", "By device"], ["actions", "Action list"]], REP.mode)}
        ${seg("lvl", [["crit", "Critical"], ["warn", "+ Warnings"], ["info", "+ Notes"]], REP.lvl)}
        <span class="grow"></span>
        <button type="button" id="rp-print" title="Print, or choose 'Save as PDF' as the printer"><i data-ic="dl"></i>Print / PDF</button>
        <button type="button" id="rp-close">Close</button></div>
      <div class="rp-doc" id="rp-doc">${repBody()}</div>`;
    dlg.querySelectorAll("[data-ic]").forEach((x) => (x.innerHTML = IC[x.dataset.ic] || ""));
    dlg.querySelectorAll(".seg button").forEach((b) => (b.onclick = () => {
      REP[b.parentNode.dataset.seg] = b.dataset.v; repSave(); draw();
    }));
    $("rp-close").onclick = () => dlg.close();
    $("rp-print").onclick = () => themeLight(printReport);
    dlg.querySelectorAll(".rp-dev[data-node]").forEach((a) => (a.onclick = () => {
      const id = a.dataset.node;
      if (!S.pos[id]) return;
      dlg.close();
      const was = S.view;
      if (!LOOK_VIEWS.has(S.view) || S.view === "routing") S.view = "topo";   // a view with the plan
      S.sel = id; S.selLink = null;
      render();
      if (was === "routing") fitView();
      zoomTo([id]);
      if (S.t.k > 1.2) zoom(1.2 / S.t.k);
    }));
    dlg.querySelectorAll("a.rp-ref").forEach((a) => (a.onclick = (e) => {
      e.preventDefault();
      const t = dlg.querySelector(a.getAttribute("href"));
      if (t) t.scrollIntoView({ behavior: "smooth", block: "start" });
    }));
  };
  draw();
  if (!dlg.open) dlg.showModal();
}

// print in a hidden frame with the report only: the plan, the dialog frame and the buttons stay out
function printReport() {
  const doc = $("rp-doc");
  if (!doc) return;
  const css = [...document.styleSheets].map((s) => { try { return [...s.cssRules].map((r) => r.cssText).join("\n"); } catch (e) { return ""; } })
    .join("\n").split("\n").filter((l) => /\.rp-|\.lv-|\.muted|^\s*\.seg/.test(l)).join("\n");
  const mode = { view: "by view", device: "by device", actions: "action list" }[REP.mode];
  const ver = (($("brand-ver") || {}).textContent || "").trim();
  const foot = `YANT ${ver} · Network report · ${mode} · scan ${String(S.data.generated || "").replace("T", " ").slice(0, 16)}`.replace(/["\\<>]/g, "");
  const fr = document.createElement("iframe");
  fr.style.cssText = "position:fixed;right:0;bottom:0;width:0;height:0;border:0";
  document.body.appendChild(fr);
  const w = fr.contentWindow;
  w.document.open();
  w.document.write(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>YANT report – ${esc(mode)}</title>
    <style>body{font:12px/1.45 system-ui,"Segoe UI",sans-serif;color:#101828;margin:0;-webkit-print-color-adjust:exact;print-color-adjust:exact}${css}
    .rp-doc{padding:0;overflow:visible}a.rp-dev{color:#475467;text-decoration:none}a.rp-ref{color:#667085;text-decoration:none}
    .rp-sec{break-inside:auto}.rp-grp,tr{break-inside:avoid}h3{break-after:avoid}
    @page{margin:14mm 12mm 16mm;@bottom-left{content:"${foot}";font:9px system-ui,sans-serif;color:#98a2b3}
      @bottom-right{content:"Page " counter(page) " / " counter(pages);font:9px system-ui,sans-serif;color:#98a2b3}}</style></head><body><div class="rp-doc">${doc.innerHTML}</div></body></html>`);
  w.document.close();
  let done = false;
  const go = () => { if (done) return; done = true; w.focus(); w.print(); setTimeout(() => fr.remove(), 1000); };
  const img = w.document.querySelector(".rp-brand img");
  if (img && !img.complete) { img.onload = img.onerror = () => setTimeout(go, 50); setTimeout(go, 1500); } else setTimeout(go, 150);
}

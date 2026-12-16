/* YANT – Inspector sidebar (switchable against the classic sidebar in the layer box):
   without a selection the findings of the network (click -> device) and the network sections collapsed,
   with a selection the device at the top with tabs Overview / Ports / L3 / Config. */
"use strict";

const INS = { tab: "overview", lvl: null, all: false, open: {}, xp: {} };
// details of a finding (facts, why, recommendation, source), e.g. the vPC peer-switch check
const findingDetail = (dt) => `<div class="fnd-dt">${[].concat(dt.facts || []).map((x) => `<div>${esc(x)}</div>`).join("")}${dt.why ? `<div class="muted">${esc(dt.why)}</div>` : ""}
  ${dt.fix ? `<div><b>Recommendation:</b> ${esc(dt.fix)}</div>` : ""}
  ${dt.source ? `<div class="muted sm">Source: ${dt.url ? `<a href="${esc(dt.url)}" target="_blank" rel="noopener">${esc(dt.source)}</a>` : esc(dt.source)}</div>` : ""}</div>`;
const INS_TABS = [["overview", "Overview"], ["ports", "Ports"], ["l3", "L3"], ["config", "Config"]].filter(([k]) => k !== "config" || !SHARED);
const LVL_TXT = { crit: "Critical", warn: "Warnings", info: "Notes" };

function inspectorSide() {
  return S.sel ? inspectorDevice(byId(S.sel)) : inspectorNetwork();
}

// ---------------------------------------------------------------- no selection: findings + network sections
function inspectorNetwork() {
  const d = S.data, f = findingsAll();
  const cnt = (l) => f.filter((x) => x.level === l).length;
  const managed = d.nodes.filter((n) => n.managed).length;
  const notPolled = d.nodes.filter((n) => n.access && !n.managed).length;
  const tile = (lvl, txt, n, sub) => `<button class="itile ${lvl ? "lv-" + lvl : ""} ${INS.lvl === lvl && lvl ? "on" : ""}" ${lvl ? `data-lvl="${lvl}"` : 'data-np="1"'}>
      <small>${txt}</small><b>${n}</b>${sub ? `<span>${sub}</span>` : ""}</button>`;
  let h = `<div class="card ins"><div class="itiles">
      ${tile("crit", "Critical", cnt("crit"))}${tile("warn", "Warnings", cnt("warn"))}
      ${tile("info", "Notes", cnt("info"))}${tile(null, "Switches polled", managed, `${notPolled} not polled · ${d.links.length} links`)}</div>`;
  const list = f.filter((x) => !INS.lvl || x.level === INS.lvl);
  const show = INS.all ? list : list.slice(0, 25);
  h += `<div class="ins-h">${INS.lvl ? LVL_TXT[INS.lvl] : "Findings"} <small>${list.length} · click to show the device</small>
      ${INS.lvl ? '<button class="ghost sm" id="ins-lvl-x">Show all</button>' : ""}
      ${f.length ? '<button class="ghost sm" id="ins-report" title="Written report: by view, by device or as an action list">Report</button>' : ""}</div>`;
  h += show.length ? `<div class="flist">${show.map((x) => { const xp = x.detail && INS.xp[x.text];
    return `<div class="fnd lv-${x.level}${xp ? " xp" : ""}" data-i="${f.indexOf(x)}" title="${esc(x.text)}">
      <span class="dot"></span><div><small>${esc(x.area)}${x.nodes.length ? " · " + esc(x.nodes.slice(0, 3).join(", ")) + (x.nodes.length > 3 ? " …" : "") : ""}</small>${esc(x.text)}
      ${x.detail ? (xp ? findingDetail(x.detail) : "") + `<button class="ghost sm fnd-more" data-x="${f.indexOf(x)}">${xp ? "Hide details" : "Details"}</button>` : ""}</div></div>`; }).join("")}</div>`
    : '<p class="muted" style="margin:6px 0 0">No findings.</p>';
  if (list.length > show.length) h += `<button class="ghost sm" id="ins-more" style="margin-top:6px">Show all ${list.length}</button>`;
  h += "</div>";
  // the network sections of the classic sidebar, collapsed
  const nb = nodesById();
  const lw = d.analysis.link_warnings;
  const sec = (id, title, body, badge) => body ? `<details class="sec" data-sec="${id}" ${INS.open[id] ? "open" : ""}>
      <summary><span>${title}</span>${badge || ""}</summary>${body}</details>` : "";
  const nbTag = (n, cls) => (n ? `<span class="nb ${cls}">${n}</span>` : "");
  const loops = loopsOf(), act = (loops.areas || []).filter((a) => a.level === "loop").length;
  h += sec("loops", "Loops and loop protection", loopCard(), nbTag(act, "red") || nbTag((loops.areas || []).length, "amb"));
  h += sec("access", "Seen but not polled", accessCard(), nbTag(notPolled, "gray"));
  h += sec("vpc", "vPC", vpcCard(), nbTag(((d.analysis.vpc || {}).domains || []).length, "gray"));
  h += sec("stacks", "Stacks", stackCard(), nbTag(Object.keys(d.analysis.stacks || {}).length, "gray"));
  h += sec("l3", "Layer 3 / routing", l3Card(), nbTag(((d.analysis.l3 || {}).warnings || []).length, "red"));
  h += sec("fhrp", "First hop redundancy", fhrpCard(), nbTag((fhrpOf().warnings || []).filter((w) => w.level === "crit").length, "red"));
  h += sec("inferred", "Detected without CDP/LLDP", inferredCard(), "");
  const ov = `<div class="card">${kv("Scan", esc(d.generated))}${kv("Switches (polled)", managed)}${kv("Other devices", d.nodes.length - managed)}${kv("Links", d.links.length)}
      ${d.scan_mode === "ips" ? kv("IP list", esc((d.targets || []).join(", "))) : kv("Seeds", esc((d.seeds || []).join(", ")))}
      ${d.max_hops != null ? kv("Hop limit", `<span class="pct-warn">${d.max_hops} hop(s) from the seed – diagram may be incomplete</span>`) : ""}
      ${(d.scope || []).length ? kv("Scope", esc(d.scope.join(", "))) : ""}
      ${d.timing ? kv("Scan duration", `${fmtDur(d.timing.total)} <span class="muted">· ${d.timing.commands_run} commands</span>`) : ""}
      ${lw.length ? lw.map((w) => `<div class="warn">${esc(label(nb[w.a] || { id: w.a }))} ↔ ${esc(label(nb[w.b] || { id: w.b }))}: ${esc(w.text)}</div>`).join("") : ""}
      ${(d.new_nodes || []).length ? `<div class="warn">${d.new_nodes.length} new device(s) placed automatically. <button id="ack-new">Clear marker</button></div>` : ""}</div>` + timingCard();
  h += sec("overview", "Scan and overview", ov, `<small class="muted">${esc(String(d.generated || "").slice(0, 16).replace("T", " "))}</small>`);
  return h;
}

// ---------------------------------------------------------------- device selected: header + tabs
function inspectorDevice(n) {
  const d = S.data, f = findingsOf(n.id), lv = worstLevel(f);
  const ti = (d.tier_info || {})[n.id];
  const inv = ((d.analysis.inventory || {}).rows || []).find((r) => r.id === n.id);
  const sub = [n.ip, n.platform, n.version && (n.os === "nxos" ? "NX-OS " : "") + n.version].filter(Boolean).map(esc).join(" · ");
  const tierSel = n.type === "switch" && ti && !SHARED ? `<select id="ins-tier" title="${esc((ti.reasons || []).join(", "))}">
      <option value="">${esc(tierLabel(ti.tier))} · ${ti.source === "manual" ? "set manually" : ti.confidence === "low" ? "guess" : "automatic"}</option>
      ${[["core", "Core"], ["datacenter", "Datacenter core"], ["datacenter_access", "Datacenter access"], ["distribution", "Distribution"], ["access", "Access"]].map(([v, t]) => `<option value="${v}">Set: ${t}</option>`).join("")}
      ${ti.source === "manual" ? '<option value="__auto">Automatic again</option>' : ""}</select>` : "";
  let h = `<div class="card ins"><div class="ins-back" id="ins-back">‹ Network</div>
    <div class="ins-title"><b>${esc(label(n))}</b>${lv ? `<span class="dot lv-${lv}" title="${f.length} finding(s)"></span>` : ""}
      <small>${esc(TYPE_NAME[n.type] || n.type || "")}</small></div>
    <div class="ins-sub">${sub || "–"}</div>
    <div class="ins-act">${typeof canRescan === "function" && canRescan(n) ? `<button class="sm" data-rs="1" data-id="${esc(n.id)}" title="Poll only this device again">Re-scan</button>
      <button class="sm" data-rs="2" data-id="${esc(n.id)}" title="Poll this device and its direct neighbours again">+ neighbours</button>` : ""}
      ${typeof canSSH === "function" && canSSH(n) ? `<button class="sm primary" data-ssh="${esc(n.id)}" title="${esc(SSH_TIP)}">Open SSH</button>` : ""}
      ${n.managed ? '<button class="sm" id="ins-inv">Inventory</button>' : ""}${tierSel}</div>
    ${typeof noteBox === "function" ? noteBox(n) : ""}
    <div class="itabs">${INS_TABS.map(([k, t]) => `<button data-tab="${k}" class="${INS.tab === k ? "on" : ""}">${t}${k === "overview" && f.length ? ` <span class="nb ${lv === "crit" ? "red" : lv === "warn" ? "amb" : "gray"}">${f.length}</span>` : ""}</button>`).join("")}</div>
    <div class="ins-body">`;
  if (INS.tab === "overview") {
    const poe = ((n.poe || {}).modules || []).reduce((a, m) => [a[0] + (+m.used || 0), a[1] + (+m.available || 0)], [0, 0]);
    const tiles = [];
    if (n.uptime) tiles.push(["Uptime", esc(String(n.uptime).split(",")[0])]);
    if (inv && inv.ports_total) tiles.push(["Ports used", `${inv.ports_used} / ${inv.ports_total}`]);
    if (poe[1]) tiles.push(["PoE", `${Math.round(poe[0])} / ${Math.round(poe[1])} W`]);
    if (ti) tiles.push(["Tier", `${esc(tierLabel(ti.tier))}${ti.confidence === "low" ? ' <span class="muted" title="' + esc(ti.reasons.join(", ")) + '">?</span>' : ""}`]);
    if (tiles.length) h += `<div class="itiles mini">${tiles.slice(0, 4).map(([k, v]) => `<div class="itile"><small>${k}</small><b>${v}</b></div>`).join("")}</div>`;
    if (f.length) h += `<div class="ins-h">Findings</div><div class="flist">${f.map((x) => { const xp = x.detail && INS.xp[x.text];
      return `<div class="fnd lv-${x.level} static${xp ? " xp" : ""}"><span class="dot"></span><div><small>${esc(x.area)}</small>${esc(x.text)}${x.detail ?
        (xp ? findingDetail(x.detail) : "") + `<button class="ghost sm fnd-more" data-x="${findingsAll().indexOf(x)}">${xp ? "Hide details" : "Details"}</button>` : ""}</div></div>`; }).join("")}</div>`;
    h += `<div class="ins-h">Details</div>` + nodeCard("overview");
  } else {
    h += nodeCard(INS.tab) || '<p class="muted">Nothing to show for this device.</p>';
  }
  return h + "</div></div>";
}

// tabs Ports / L3 / Config (called from nodeCard in app.js)
function nodeCardPart(n, part, d) {
  let h = "";
  if (part === "ports") {
    const st = Object.entries(n.int_status || {}).filter(([k]) => !/^(vlan|port-channel|po\d|loopback|tunnel|null)/i.test(k));
    if (st.length) {
      const by = (s) => st.filter(([, v]) => v.status === s).length;
      const errd = st.filter(([, v]) => /err/i.test(v.status || ""));
      h += `<div class="itiles mini">${[["Connected", by("connected")], ["Not connected", by("notconnect")], ["Disabled", by("disabled")], ["Err-disabled", errd.length]]
        .map(([k, v]) => `<div class="itile ${k === "Err-disabled" && v ? "lv-crit" : ""}"><small>${k}</small><b>${v}</b></div>`).join("")}</div>`;
      if (errd.length) h += kv("Err-disabled", esc(errd.map(([k]) => short(k)).join(", ")));
    }
    const er = errRows().filter((r) => r.node === n.id && r.level !== "ok");
    if (er.length) h += `<div class="ins-h">Interface errors</div><table class="t">${er.map((r) => `<tr><td>${esc(short(r.interface))}</td><td class="${r.level === "crit" ? "up" : ""}">${esc(errShort(r))}${r.growing ? " ▲" : ""}</td></tr>`).join("")}</table>`;
    const ls = d.links.filter((l) => l.a === n.id || l.b === n.id);
    if (ls.length) {
      h += `<div class="ins-h">Neighbours <small>${ls.length}</small></div><table class="t"><tr><th>Local</th><th>Neighbour</th><th>Port</th><th>Speed</th></tr>` +
        ls.map((l) => {
          const me = l.a === n.id, other = me ? l.b : l.a, po = (l.members || []).length > 1;
          return `<tr class="ins-nb" data-id="${esc(other)}"><td>${esc(short(me ? l.a_if : l.b_if))}${po ? ` <small class="muted">(${l.members.length}x)</small>` : ""}</td>
            <td><a href="#">${esc(label(byId(other)))}</a></td><td>${esc(short(me ? l.b_if : l.a_if))}</td><td>${esc(speedTxt(linkSpeed(l)))}</td></tr>`;
        }).join("") + "</table>";
    }
  } else if (part === "l3") {
    const ips = Object.entries(n.interfaces_ip || {}).filter(([, a]) => a);
    if (ips.length) h += `<div class="ins-h">IP interfaces <small>${ips.length}</small></div><table class="t">${ips.map(([k, a]) => {
      const p = (n.interfaces_prefix || {})[k];
      return `<tr><td>${esc(short(k))}</td><td>${esc(a)}${p != null ? "/" + p : ""}</td></tr>`; }).join("")}</table>`;
    const fs = fhrpOf().groups.filter((g) => g.members.some((m) => m.node === n.id));
    if (fs.length) h += `<div class="ins-h">First hop redundancy <small>${fs.length}</small></div><table class="t"><tr><th>VLAN</th><th>VIP</th><th>State</th><th>Prio</th></tr>${fs.map((g) => {
      const m = g.members.find((x) => x.node === n.id) || {};
      return `<tr><td>${esc(g.vlan ?? short(g.interface || ""))}</td><td>${esc(g.vip || "")}</td><td>${esc(m.state || "")}</td><td>${esc(m.priority ?? "")}</td></tr>`; }).join("")}</table>`;
    if (n.gateway_for) h += kv("Default gateway", `for ${esc(n.gateway_for.join(", "))}`);
    if (n.router_id) h += kv("Router ID", esc(n.router_id));
    h += routingNbCard(n);
    if (!h) h = '<p class="muted">No Layer 3 data for this device.</p>';
  } else if (part === "config") {
    if (typeof rescanBox === "function") h += rescanBox(n);
    if (typeof cfgNodeBox === "function") h += cfgNodeBox(n);
    if (!h) h = '<p class="muted">Only for polled devices.</p>';
  }
  return h;
}

// ---------------------------------------------------------------- events
function bindInspector() {
  const side = $("side");
  if (!side.querySelector(".ins")) return;
  if (INS.lastSel !== S.sel) { INS.lastSel = S.sel; side.scrollTop = 0; }   // another device: start at the top
  side.querySelectorAll(".itile[data-lvl]").forEach((b) => b.onclick = () => { INS.lvl = INS.lvl === b.dataset.lvl ? null : b.dataset.lvl; INS.all = false; renderSide(); });
  side.querySelectorAll(".itile[data-np]").forEach((b) => b.onclick = () => { INS.open.access = true; renderSide(); const s = side.querySelector('[data-sec="access"]'); if (s) s.scrollIntoView({ block: "start" }); });
  const x = $("ins-lvl-x"); if (x) x.onclick = () => { INS.lvl = null; renderSide(); };
  const rep = $("ins-report"); if (rep) rep.onclick = () => busyRun("Building the report …", openReport);
  const more = $("ins-more"); if (more) more.onclick = () => { INS.all = true; renderSide(); };
  side.querySelectorAll(".fnd-more").forEach((b) => b.onclick = (e) => {
    e.stopPropagation();
    const fd = findingsAll()[+b.dataset.x];
    if (fd) { INS.xp[fd.text] = !INS.xp[fd.text]; renderSide(); }
  });
  side.querySelectorAll(".fnd-dt a").forEach((a) => a.addEventListener("click", (e) => e.stopPropagation()));
  side.querySelectorAll(".fnd[data-i]").forEach((e) => e.onclick = () => {
    const fd = findingsAll()[+e.dataset.i];
    if (!fd || !fd.nodes.length) return;
    S.sel = fd.nodes[0]; S.selLink = null; INS.tab = "overview";
    render(); zoomTo(fd.nodes);
    if (S.t.k > 1.2) zoom(1.2 / S.t.k);     // a single device: not closer than 120 %
  });
  side.querySelectorAll("details.sec").forEach((dd) => dd.addEventListener("toggle", () => { INS.open[dd.dataset.sec] = dd.open; }));
  const back = $("ins-back"); if (back) back.onclick = () => { S.sel = null; render(); };
  side.querySelectorAll(".itabs button").forEach((b) => b.onclick = () => { INS.tab = b.dataset.tab; renderSide(); });
  side.querySelectorAll(".ins-nb").forEach((r) => r.onclick = (e) => { e.preventDefault(); S.sel = r.dataset.id; render(); });
  const iv = $("ins-inv"); if (iv) iv.onclick = () => { INV.f = {}; INV.q = label(byId(S.sel)); document.querySelector('#tabs button[data-view="inventory"]').click(); };
  if (typeof noteBind === "function") noteBind(side);
  const ts = $("ins-tier"); if (ts) ts.onchange = () => { if (ts.value) setTier(byId(S.sel), ts.value === "__auto" ? "" : ts.value); };
}
(function () {
  const _rs = renderSide;
  renderSide = function () { _rs(); try { bindInspector(); } catch (e) { console.error(e); } };
})();

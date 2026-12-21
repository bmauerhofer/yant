/* YANT – command bar: the search field also takes commands; Ctrl+K opens it large in the middle of the window.
     go <view>              open a view (overview, topology, stp, vlans, errors …)
     vlan <id or name>      the VLAN view with this VLAN
     locate <mac, ip …>     endpoints only (MAC and ARP tables of the last scan)
     ports <switch>         port table of a switch (Devices tab)
     path <device> <device> the way between two devices, marked on the plan
     fail <device>          outage simulation: what is cut off from its core (analysis.redundancy.fail)
   path and fail mark the plan (the rest is dimmed) with a bar on top; Esc or × clears the mark. */
"use strict";

const PAL = { open: false, mark: null };
const PAL_CMDS = [
  ["go", "<view>", "Open a view: overview, topology, stp, vlans, errors …"],
  ["vlan", "<id or name>", "Where is a VLAN: switches, trunks, access ports"],
  ["locate", "<mac, ip or name>", "Where is an endpoint connected?"],
  ["ports", "<switch>", "Port table of a switch"],
  ["path", "<device> <device>", "The way between two devices, hop by hop"],
  ["fail", "<device>", "Simulate an outage: what is cut off?"],
];
const PAL_VIEWS = [["overview", "Overview"], ["topo", "Topology"], ["stp", "STP"], ["vtp", "VTP"], ["vlans", "VLANs"],
  ["redundancy", "Redundancy"], ["uplinks", "Uplinks"], ["routing", "Routing"], ["ntp", "NTP-Sync"], ["hardware", "Hardware"], ["poe", "PoE"],
  ["errors", "Interface errors"], ["inventory", "Inventory"]];
const PAL_PLAN = new Set(["topo", "stp", "vtp", "ntp", "hardware", "errors", "vlans", "uplinks", "redundancy"]);

function palParse(q) {
  const m = /^\s*(go|vlan|locate|ports|path|fail)(?:\s+(.*))?$/i.exec(q || "");
  return m ? { cmd: m[1].toLowerCase(), arg: (m[2] || "").trim() } : null;
}
// what the endpoint search (locate.js) is asked: the address after "locate", nothing for the other commands
function palEpArg(q) {
  const p = palParse(q);
  return !p ? String(q || "").trim() : p.cmd === "locate" ? p.arg : "";
}

// ---------------------------------------------------------------- devices by name
function palDevices(t, filter) {
  t = String(t || "").trim().toLowerCase();
  const out = [];
  for (const n of S.data.nodes) {
    if (filter && !filter(n)) continue;
    const names = [label(n), n.id, n.hostname, n.ip].filter(Boolean).map((x) => String(x).toLowerCase());
    const r = !t ? 3 : names.includes(t) ? 0 : names.some((x) => x.startsWith(t)) ? 1 : names.some((x) => x.includes(t)) ? 2 : -1;
    if (r >= 0) out.push({ n, r });
  }
  return out.sort((a, b) => a.r - b.r || label(a.n).localeCompare(label(b.n))).map((x) => x.n);
}
const palIsNet = (n) => n.managed || ["switch", "router", "firewall", "gateway", "wlc"].includes(n.type) || INFERRED_TYPES.has(n.type);
function palExact(t) {
  const l = palDevices(t);
  if (!l.length) return null;
  const tl = t.toLowerCase();
  return [label(l[0]), l[0].id, l[0].hostname, l[0].ip].filter(Boolean).some((x) => String(x).toLowerCase() === tl) || l.length === 1 ? l[0] : null;
}

// ---------------------------------------------------------------- path: shortest way over the links of the plan
function palPath(a, b) {
  const adj = {};
  for (const l of S.data.links) {
    if (l.a === l.b) continue;
    (adj[l.a] = adj[l.a] || []).push([l.b, l]);
    (adj[l.b] = adj[l.b] || []).push([l.a, l]);
  }
  const prev = { [a]: null }, q = [a];
  while (q.length && !(b in prev)) {
    const x = q.shift();
    for (const [o, l] of adj[x] || []) {
      if (o in prev) continue;
      const nx = byId(o);
      // only network devices pass traffic on: a phone or server in the middle is no way
      if (o !== b && !palIsNet(nx)) continue;
      prev[o] = [x, l];
      q.push(o);
    }
  }
  if (!(b in prev)) return null;
  const nodes = [b], links = [];
  for (let x = b; prev[x]; x = prev[x][0]) {
    const from = prev[x][0];
    // parallel links: the fastest one
    const par = S.data.links.filter((l) => (l.a === from && l.b === x) || (l.b === from && l.a === x));
    const best = par.sort((p, q2) => linkSpeed(q2) - linkSpeed(p))[0] || prev[x][1];
    links.unshift(best); nodes.unshift(from);
  }
  const sp = links.map((l) => linkSpeed(l)).filter((g) => g > 0);
  const weak = sp.length === links.length && sp.length ? Math.min(...sp) : sp.length ? Math.min(...sp) : 0;
  return { nodes, links, hops: links.length, weak, unknown: sp.length < links.length };
}
function palPathText(p) {
  return `${p.hops} hop${p.hops === 1 ? "" : "s"}${p.weak ? ` · weakest link ${speedTxt(p.weak)}` : ""}${p.unknown ? " · speed partly unknown" : ""}`;
}

// ---------------------------------------------------------------- hits of a command
function palHits(p) {
  const cmd = (title, sub, ty, run, fill) => ({ kind: "cmd", title, sub, ty, run, fill, rank: 0 });
  const a = p.arg;
  if (p.cmd === "go") {
    const t = a.toLowerCase();
    return PAL_VIEWS.filter(([k, v]) => !t || k.startsWith(t) || v.toLowerCase().includes(t))
      .map(([k, v]) => cmd(v, "Open the view", "View", () => palView(k)));
  }
  if (p.cmd === "vlan") {
    const T = typeof trA === "function" ? trA() : { vlans: [] }, t = a.toLowerCase();
    return (T.vlans || []).filter((v) => !t || (/^\d+$/.test(t) ? String(v.id).startsWith(t) : String(v.name || "").toLowerCase().includes(t))).slice(0, 12)
      .map((v) => cmd(`VLAN ${v.id}${v.name ? " · " + v.name : ""}`, `on ${(v.defined || []).length} switch(es) · ${Object.keys(v.links || {}).length} trunk link(s)`,
        "VLAN", () => { S.vlan = v.id; S.selLink = null; palView("vlans"); }));
  }
  if (p.cmd === "locate") return [];      // the endpoint search adds its hits (epHits)
  if (p.cmd === "ports") {
    return palDevices(a, (n) => n.managed && n.int_status).slice(0, 10)
      .map((n) => cmd(label(n), [n.ip, n.platform].filter(Boolean).join(" · "), "Ports", () => palPorts(n.id)));
  }
  if (p.cmd === "fail") {
    const R = (S.data.analysis.redundancy || {});
    if (R.have === false) return [cmd("No core found", "Set the tier of the core switches (right click on the plan) – the simulation needs to know where the core is", "Info", () => {})];
    return palDevices(a, (n) => n.managed).slice(0, 10).map((n) => {
      const cut = (R.fail || {})[n.id] || [];
      return cmd(`Outage of ${label(n)}`, cut.length ? `cuts off ${cut.length} device(s): ${cut.slice(0, 4).map((i) => label(byId(i))).join(", ")}${cut.length > 4 ? " …" : ""}` : "no other device is cut off",
        cut.length ? "Outage" : "OK", () => palFail(n.id));
    });
  }
  if (p.cmd === "path") {
    const parts = a.split(/\s*(?:→|->|>|\bto\b|\s)\s*/i).filter(Boolean);
    if (parts.length < 2 || !palExact(parts[0])) {
      return palDevices(parts[0] || "", (n) => S.pos[n.id]).slice(0, 8)
        .map((n) => cmd(label(n), "From this device – then type the second one", "From", null, `path ${n.id} `));
    }
    const from = palExact(parts[0]);
    return palDevices(parts.slice(1).join(" "), (n) => S.pos[n.id] && n.id !== from.id).slice(0, 8).map((n) => {
      const w = palPath(from.id, n.id);
      return cmd(`${label(from)} → ${label(n)}`, w ? palPathText(w) : "no way between them on the plan", "Path", w ? () => palShowPath(from.id, n.id) : () => {});
    });
  }
  return [];
}
function palHelp() {
  return PAL_CMDS.map(([c, a, t]) => ({ kind: "cmd", title: `${c} ${a}`, sub: t, ty: "Command", fill: c + " ", rank: 0 }));
}

// ---------------------------------------------------------------- actions
function palView(k) {
  const b = document.querySelector(`#tabs button[data-view="${k}"]`);
  if (b) b.click(); else { S.view = k; render(); }
}
function palPorts(id) {
  if (!PAL_PLAN.has(S.view)) S.view = "topo";
  S.sel = id; S.selLink = null;
  if (typeof dtShow === "function") dtShow(id); else { render(); zoomTo([id]); }
}
function palReveal(n) {     // devices hidden by a layer switch
  if (n.type === "ap" && !S.aps) $("chk-aps").click();
  if (INFERRED_TYPES.has(n.type) && !S.inferred) $("chk-inferred").click();
  if (ENDPOINT_TYPES.has(n.type) && !S.endpoints) $("chk-endpoints").click();
  if (isServer(n) && !S.servers) $("chk-servers").click();
  if (n.type === "phone" && !S.phones) $("chk-phones").click();
  if (typeof noSsh === "function" && noSsh(n) && !LOOK.showNoSsh) $("chk-nossh").click();
}
function palShowPath(a, b) {
  const p = palPath(a, b);
  if (!p) return;
  p.nodes.forEach((i) => palReveal(byId(i)));
  if (!PAL_PLAN.has(S.view)) S.view = "topo";
  PAL.mark = { kind: "path", nodes: new Set(p.nodes), links: new Set(p.links.map((l) => l.id)),
    text: `Path ${p.nodes.map((i) => label(byId(i))).join(" → ")} · ${palPathText(p)}` };
  S.sel = null; S.selLink = null;
  render(); zoomTo(p.nodes);
}
function palFail(id) {
  const cut = ((S.data.analysis.redundancy || {}).fail || {})[id] || [];
  if (!PAL_PLAN.has(S.view)) S.view = "topo";
  PAL.mark = { kind: "fail", failed: id, nodes: new Set([id, ...cut]), cut: new Set(cut), links: new Set(),
    text: cut.length ? `Outage of ${label(byId(id))}: ${cut.length} device(s) lose their way to the core – ${cut.slice(0, 6).map((i) => label(byId(i))).join(", ")}${cut.length > 6 ? " …" : ""}`
      : `Outage of ${label(byId(id))}: every other device keeps a way to its core` };
  S.sel = null; S.selLink = null;
  render(); zoomTo([id, ...cut]);
}
function palClearMark() { if (!PAL.mark) return; PAL.mark = null; render(); }

// marks on the plan after each drawing
function palMarkApply() {
  const bar = $("markbar"), M = PAL.mark;
  const on = !!(M && PAL_PLAN.has(S.view) && S.data);
  // overlays of the plan (loop areas, badges, internet cloud …) step back while something is marked
  ["areas", "areatitles", "vpcpairs", "inet", "inet-fw", "badges"].forEach((g) => { if ($(g)) $(g).classList.toggle("mk-gdim", on); });
  if (!on) { bar.hidden = true; return; }
  bar.hidden = false;
  bar.className = "float markbar " + M.kind;
  bar.innerHTML = `<span class="mb-t">${esc(M.text)}</span><span class="mb-n">${M.kind === "fail" ? "cabling only – not the VLANs" : "by cabling – STP blocking not considered"}</span><button type="button" id="mb-x" title="Clear the mark (Esc)">×</button>`;
  $("mb-x").onclick = palClearMark;
  document.querySelectorAll("#nodes g.node[data-id]").forEach((g) => {
    const id = g.dataset.id;
    if (!M.nodes.has(id)) { g.classList.add("mk-dim"); return; }
    const z = sizeOf(id), cls = M.kind === "path" ? "mk-path" : id === M.failed ? "mk-fail" : "mk-cut";
    const r = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    Object.entries({ x: -7, y: -7, width: z.w + 14, height: z.h + 14, rx: 10, class: "mk-ring " + cls }).forEach(([k, v]) => r.setAttribute(k, v));
    g.insertBefore(r, g.firstChild);
  });
  document.querySelectorAll("#links [data-lid]").forEach((ln) => {
    const lid = ln.dataset.lid, l = S.data.links.find((x) => x.id === lid);
    if (M.kind === "path" && M.links.has(lid)) { ln.classList.add("mk-lpath"); return; }
    if (M.kind === "fail" && l && (l.a === M.failed || l.b === M.failed)) { ln.classList.add("mk-lfail"); return; }
    ln.classList.add("mk-ldim");
  });
}

// ---------------------------------------------------------------- the large bar (Ctrl+K)
function palOpen() {
  if (PAL.open) { $("q").focus(); return; }
  PAL.open = true;
  $("search").classList.add("pal");
  $("pal-bg").hidden = false;
  $("q").focus(); $("q").select();
  renderHits();
}
function palClose() {
  if (!PAL.open) return;
  PAL.open = false;
  $("search").classList.remove("pal");
  $("pal-bg").hidden = true;
}

(function () {
  const bg = document.createElement("div");
  bg.id = "pal-bg"; bg.className = "pal-bg"; bg.hidden = true;
  document.body.appendChild(bg);
  bg.addEventListener("pointerdown", () => { $("q-res").hidden = true; palClose(); $("q").blur(); });

  const _searchHits = searchHits;
  searchHits = function (q) {
    const p = palParse(q);
    if (!p || !S.data) return _searchHits(q);
    return palHits(p);
  };
  const _renderHits = renderHits;
  renderHits = function () {
    const q = $("q").value;
    if (!q.trim() && PAL.open && S.data) {      // empty: the list of commands
      qHits = palHelp(); qIdx = Math.min(qIdx, qHits.length - 1);
      const box = $("q-res");
      box.innerHTML = `<div class="qsec">Commands <small>or type a device, IP, MAC or port</small></div>` + qHits.map((h, i) =>
        `<button data-i="${i}" class="${i === qIdx ? "on" : ""}"><span class="t"><b>${esc(h.title)}</b><small>${esc(h.sub)}</small></span><span class="ty">${esc(h.ty)}</span></button>`).join("");
      box.hidden = false;
      box.querySelectorAll("button").forEach((b) => (b.onclick = () => pickHit(qHits[+b.dataset.i])));
      return;
    }
    _renderHits();
  };
  const _pickHit = pickHit;
  pickHit = function (h) {
    if (h && h.kind === "cmd") {
      if (h.fill != null) { $("q").value = h.fill; $("q").focus(); qIdx = 0; renderHits(); return; }
      $("q-res").hidden = true; $("q").value = ""; $("q").blur(); palClose();
      if (h.run) h.run();
      return;
    }
    palClose();
    return _pickHit(h);
  };
  const _epQuery = epQuery;
  epQuery = function (q) { return _epQuery(palEpArg(q)); };
  const _epHits = epHits;
  epHits = function (q) { return _epHits(palEpArg(q)); };
  const _render = render;
  render = function () { _render(); try { palMarkApply(); } catch (e) { console.error(e); } };

  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === "k") {
      if (e.target.closest && e.target.closest("dialog")) return;
      e.preventDefault(); palOpen(); return;
    }
    if (e.key === "Escape") {
      if (PAL.open) { palClose(); return; }
      if (PAL.mark && !e.target.closest("input, textarea, select, dialog")) palClearMark();
    }
  });
  $("q").addEventListener("blur", () => setTimeout(() => {
    if (PAL.open && document.activeElement !== $("q") && $("q-res").hidden) palClose();
  }, 150));
})();

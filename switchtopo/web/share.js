/* YANT – only in an exported HTML file (Export ▸ HTML file, share.py), never loaded by the normal UI.
   Runs before the other scripts and takes the place of the server: requests of the UI are answered from the data in
   the file (map, endpoint search, route trace, packet path). Everything that scans, saves or fetches is refused.
   The trace, the path and the search are the same calculations as in routing.py and locate.py – keep them in step. */
"use strict";

window.YANT_SHARE = true;

(function yantShare() {
  let D = null;
  const ready = (async () => {
    if (document.readyState === "loading") await new Promise((r) => document.addEventListener("DOMContentLoaded", r, { once: true }));
    if (typeof DecompressionStream !== "function") throw new Error("This browser is too old for this file. Please open it with a current version of Edge, Chrome, Firefox or Safari.");
    const b = atob(document.getElementById("yant-data").textContent.trim()), u = new Uint8Array(b.length);
    for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i);
    D = JSON.parse(await new Response(new Blob([u]).stream().pipeThrough(new DecompressionStream("gzip"))).text());
    window.YANT_SHARE = { created: D.created, generated: D.topology.generated };
    const t = document.getElementById("share-tag");
    if (t) t.title = `Network map exported from YANT on ${D.created.replace("T", " ")}. Nothing can be scanned or saved here; moved devices are back in place after a reload.`;
  })();
  document.documentElement.classList.add("share");

  // -------------------------------------------------------------- addresses (IPv4: number, IPv6: BigInt)
  function ip(s) {
    s = String(s == null ? "" : s).trim();
    if (s.includes(":")) return ip6(s);
    const p = s.split(".");
    if (p.length !== 4 || !p.every((x) => /^(0|[1-9]\d{0,2})$/.test(x) && +x < 256)) return null;
    return { v: 4, a: p.reduce((r, x) => r * 256 + +x, 0) };
  }
  function ip6(s) {
    const h = s.toLowerCase().split("%")[0].split("::");
    if (h.length > 2) return null;
    const part = (x) => (x ? x.split(":") : []);
    const l = part(h[0]), r = h.length === 2 ? part(h[1]) : [], gap = 8 - l.length - r.length;
    if (h.length === 2 ? gap < 1 : gap !== 0) return null;
    const all = [...l, ...Array(h.length === 2 ? gap : 0).fill("0"), ...r];
    if (!all.every((x) => /^[0-9a-f]{1,4}$/.test(x))) return null;
    return { v: 6, a: all.reduce((n, x) => n * 65536n + BigInt("0x" + x), 0n) };
  }
  const v4 = (a) => [16777216, 65536, 256, 1].map((d) => Math.floor(a / d) % 256).join(".");
  const NETS = new Map();
  function net(s) {       // "10.0.0.0/8" -> {v, len, lo, hi, str} or null
    s = String(s == null ? "" : s).trim();
    if (!NETS.has(s)) NETS.set(s, netParse(s));
    return NETS.get(s);
  }
  function netParse(s) {
    const [a, m, x] = s.split("/"), p = ip(a);
    if (!p || x !== undefined) return null;
    const max = p.v === 4 ? 32 : 128;
    let len = max;
    if (m !== undefined) {
      if (/^\d{1,3}$/.test(m)) len = +m;
      else {
        const k = p.v === 4 && ip(m);       // netmask
        if (!k) return null;
        len = k.a.toString(2).padStart(32, "0").replace(/0*$/, "").length;
        if (k.a !== 4294967296 - 2 ** (32 - len)) return null;
      }
      if (len > max) return null;
    }
    const size = p.v === 4 ? 2 ** (32 - len) : 2n ** BigInt(128 - len);
    const lo = p.v === 4 ? Math.floor(p.a / size) * size : (p.a / size) * size;
    return { v: p.v, len, lo, hi: p.v === 4 ? lo + size - 1 : lo + size - 1n, str: p.v === 4 ? `${v4(lo)}/${len}` : s.toLowerCase() };
  }
  const has = (n, a) => !!n && n.v === a.v && a.a >= n.lo && a.a <= n.hi;
  const inside = (a, b) => a.v === b.v && a.lo >= b.lo && a.hi <= b.hi;      // a is a subnet of b

  // -------------------------------------------------------------- route trace (routing.py trace)
  const ifShort = (i) => (i ? short(i) : "");
  const get = (id) => D.routing.nodes.find((n) => n.id === id);
  const rib = (n, vrf) => (n.rib && n.rib[vrf]) || null;
  const pname = (t) => ({ connected: "C", static: "S", local: "L" })[t.proto] || t.code || t.proto || "?";
  const EXTERNAL = new Set(["OE1", "OE2", "ON1", "ON2", "DEX"]);

  function findPrefix(q, vrf) {
    const want = net(q);
    if (!want) return null;
    let best = null;
    for (const n of D.routing.nodes) for (const e of rib(n, vrf) || []) {
      const p = net(e.prefix);
      if (!p || p.v !== want.v) continue;
      if (q.includes("/") && p.len === want.len && p.lo === want.lo) return p.str;
      if (inside(want, p) && (!best || p.len > best.len)) best = p;
    }
    return best ? best.str : null;
  }

  function trace(q, vrf) {
    q = String(q || "").trim();
    const prefix = findPrefix(q, vrf);
    const res = { query: q, vrf, prefix, nodes: [], edges: [], missing: [], covered: [], notes: [] };
    if (!prefix) { res.notes.push("No polled routing table contains this address or network."); return res; }
    const pn = net(prefix), addr = D.routing.addr, lsa = {}, holders = new Map(), T = new Map();
    for (const n of D.routing.nodes) {
      for (const x of n.ospf_ext || []) if (x.prefix === prefix && x.adv_router) lsa[x.adv_router] = x;
      const r = rib(n, vrf);
      if (!r) continue;
      const e = r.find((x) => x.prefix === prefix);
      if (e) { holders.set(n.id, e); continue; }
      let cover = null;
      for (const x of r) {
        const p = net(x.prefix);
        if (p && inside(pn, p) && (!cover || p.len > net(cover.prefix).len)) cover = x;
      }
      if (cover) res.covered.push({ node: n.id, prefix: cover.prefix, code: cover.code }); else res.missing.push(n.id);
    }
    const add = (id, kw) => {
      if (!T.has(id)) {
        const n = get(id) || {};
        T.set(id, { id, label: n.label || id, managed: !!n.managed, code: null, proto: null, ad: null, metric: null, nh: [],
          origin: false, redistribution: null, depth: null, external: false });
      }
      const t = T.get(id);
      for (const [k, v] of Object.entries(kw || {})) if (v != null) t[k] = v;
      return t;
    };
    const edges = [];
    for (const [id, e] of holders) {
      const t = add(id, { code: e.code, proto: e.proto, ad: e.ad, metric: e.metric, nh: e.nh.map((h) => ({ ...h, node: (h.ip && addr[h.ip]) || null })) });
      if (e.proto === "connected" || e.proto === "local" || (e.proto === "static" && !e.nh.some((h) => h.ip))) { t.origin = true; continue; }
      for (const h of e.nh) {
        if (!h.ip) continue;
        let src = addr[h.ip];
        if (src == null) {
          src = `nh:${h.ip}`;
          const s = add(src, { label: h.ip, managed: false });
          if (e.proto === "bgp") { s.label = `eBGP peer ${h.ip}`; s.external = true; }
          else if (e.proto === "static") s.label = `${h.ip} (static next hop)`;
        } else if (!holders.has(src)) add(src);
        edges.push({ from: src, to: id, code: e.code, proto: e.proto, via: h.iface });
      }
    }
    const incoming = new Set(edges.map((x) => x.to));
    for (const [id, t] of T) if (!incoming.has(id) && !t.origin && !t.managed) { t.origin = true; t.beyond = true; }
    for (const x of edges) {
      const a = T.get(x.from), b = T.get(x.to);
      if (!a || !b || !a.proto) continue;
      const bn = (b.code || "").replace(/[ *]/g, "");
      if (bn.startsWith("O") && Object.keys(lsa).length) continue;
      if ((EXTERNAL.has(bn) && a.proto !== b.proto) || (b.proto === "bgp" && a.proto !== "bgp")) a.redistribution = `${pname(a)} → ${b.code}`;
    }
    for (const [rid, x] of Object.entries(lsa)) {
      const own = D.routing.rids[rid], t = own && T.get(own);
      if (t && !t.redistribution) t.redistribution = `${t.proto ? pname(t) : "?"} → O E${x.metric_type || 2}`;
      else if (own == null) res.notes.push(`External LSA from router ID ${rid} (ASBR not polled).`);
    }
    const kids = {}, depth = {}, queue = [];
    for (const x of edges) (kids[x.from] = kids[x.from] || []).push(x.to);
    for (const id of T.keys()) if (!incoming.has(id)) { depth[id] = 0; queue.push(id); }
    for (let i = 0; i < queue.length && i < 10000; i++) {
      const x = queue[i];
      for (const c of kids[x] || []) if ((depth[c] ?? -1) < depth[x] + 1 && depth[x] < T.size) { depth[c] = depth[x] + 1; queue.push(c); }
    }
    for (const [id, t] of T) t.depth = depth[id] || 0;
    res.nodes = [...T.values()].sort((a, b) => a.depth - b.depth || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    res.edges = edges;
    res.origin = res.nodes.filter((t) => t.origin).map((t) => t.id);
    res.steps = Math.max(0, ...res.nodes.map((t) => t.depth));
    if (!holders.size) res.notes.push("Not in any polled routing table.");
    return res;
  }

  // -------------------------------------------------------------- packet path (routing.py path)
  function ifNets(n) {        // interface -> connected network
    const out = {};
    for (const l of Object.values(n.rib || {})) for (const e of l) if (e.proto === "connected" && e.iface && !(e.iface in out)) out[e.iface] = e.prefix;
    const ospf = (n.routing || {}).ospf_int || {};
    for (const [i, a] of Object.entries(n.interfaces_ip || {})) {
      if (!a || i in out) continue;
      let p = (n.interfaces_prefix || {})[i] || (ospf[i] || {}).prefix;
      if (p == null && i.startsWith("Loopback")) p = 32;
      const w = p != null && net(`${a}/${p}`);
      if (w) out[i] = w.str;
    }
    return out;
  }
  function lpm(n, vrf, a) {
    const r = rib(n, vrf), cand = [];
    const hit = (p, ad, e) => { if (has(p, a)) cand.push([p.len, ad, typeof e === "function" ? e(p) : e]); };
    let src = "routing table";
    if (r) for (const e of r) hit(net(e.prefix), -(e.ad || 0), e);
    else {
      src = "static routes and connected networks (routing table not read)";
      for (const [i, pf] of Object.entries(ifNets(n))) hit(net(pf), 0, (p) => ({ prefix: p.str, code: "C", proto: "connected", ad: null, metric: null, nh: [], iface: i }));
      for (const s of n.statics || []) {
        if ((s.vrf || "default") !== vrf || s.active === false) continue;
        const nh = s.discard ? [{ ip: null, iface: "Null0" }] : s.nh || s.iface ? [{ ip: s.nh, iface: s.iface }] : [];
        hit(net(s.prefix), -(s.ad || 1), (p) => ({ prefix: p.str, code: "S", proto: "static", ad: s.ad || 1, metric: 0, nh, iface: s.iface }));
      }
    }
    let best = null;
    for (const c of cand) if (!best || c[0] > best[0] || (c[0] === best[0] && c[1] > best[1])) best = c;
    return [best && best[2], src];
  }
  function areaKey(a) {
    a = String(a);
    if (/^\d+$/.test(a)) return a;
    const p = ip(a);
    return p ? String(p.a) : a;
  }
  function learned(n, e) {      // routing domain in which device n learned the route
    const r = n.routing || {}, ifs = (e.nh || []).map((h) => h.iface).filter(Boolean).concat(e.iface ? [e.iface] : []);
    if (e.proto === "ospf") {
      const m = r.ospf_int || {}, i = ifs.find((x) => m[x]);
      if (i) return `ospf:${areaKey(m[i].area)}`;
      const l = Object.values(m).map((x) => areaKey(x.area)).sort();
      return l.length ? `ospf:${l[0]}` : null;
    }
    if (e.proto === "eigrp") {
      const m = r.eigrp_int || {}, i = ifs.find((x) => m[x]);
      if (i) return `eigrp:${m[i].as}`;
      const l = Object.values(m).map((x) => String(x.as)).sort();
      return l.length ? `eigrp:${l[0]}` : null;
    }
    if (e.proto === "bgp") {
      const b = r.bgp || {}, nh = ((e.nh || []).find((h) => h.ip) || {}).ip;
      const peer = (b.neighbors || []).find((x) => x.address === nh);
      if (peer && String(peer.remote_as) !== String(b.local_as)) return `bgp:${peer.remote_as}`;
      return b.local_as ? `bgp:${b.local_as}` : null;
    }
    return e.proto === "isis" ? "isis" : null;
  }
  function start(src) {       // -> [device id, note] or [null, error]
    const s = String(src || "").trim(), low = s.toLowerCase(), addr = D.routing.addr, N = D.routing.nodes;
    const nm = (n) => n.label || n.id;
    if (!s) return [null, "No source given."];
    const n = N.find((x) => String(x.id).toLowerCase() === low || String(x.label || "").toLowerCase() === low);
    if (n) {
      const routes = n.rib || (n.statics || []).length || (n.routing_protos || []).length;
      if (n.managed && !routes && (n.gateways || []).length) {
        const gw = n.gateways[0], g = addr[gw];
        return g ? [g, `${nm(n)} sends via its default gateway ${gw} (${nm(get(g))})`] : [null, `${nm(n)}: default gateway ${gw} is not a known device`];
      }
      return [n.id, `Start: ${nm(n)}`];
    }
    const gwFor = (i) => {
      const c = N.filter((x) => x.managed && (x.interfaces_ip || {})[i]);
      const act = c.filter((x) => (x.fhrp || []).some((g) => g.interface === i && ["active", "master"].includes(String(g.state || "").toLowerCase())));
      return [act[0] || c[0] || null, act.length > 0];
    };
    const fh = (act) => (act ? " (FHRP active)" : "");
    const v = /^(?:vlan|vl)\s*(\d+)$/.exec(low);
    if (v) {
      const [g, act] = gwFor(`Vlan${v[1]}`);
      return g ? [g.id, `Gateway of VLAN ${v[1]}: ${nm(g)}${fh(act)}`] : [null, `No polled device has an interface in VLAN ${v[1]}.`];
    }
    const txt = s.split("/")[0], a = ip(txt), at = addr[txt];
    if (!a) return [null, `Unknown source: ${s} – a device name, 'VLAN 10' or an IP address.`];
    if (at && (get(at) || {}).managed) return [at, `Start: ${nm(get(at))} (${txt})`];
    let best = null;
    for (const x of N) if (x.managed) for (const [i, pf] of Object.entries(ifNets(x))) {
      const p = net(pf);
      if (has(p, a) && (!best || p.len > best[0])) best = [p.len, i];
    }
    if (best) {
      const [g, act] = gwFor(best[1]);
      if (g) return [g.id, `Gateway of ${txt}: ${nm(g)} ${ifShort(best[1])}${fh(act)}`];
    }
    return at ? [at, `Start: ${nm(get(at))} (${txt})`] : [null, `${txt} is not in a network of a polled device.`];
  }

  function path(src, dst, vrf) {
    const res = { src, dst, vrf, status: "error", hops: [], notes: [], start: null }, addr = D.routing.addr;
    const to = String(dst || "").trim().split("/")[0], a = ip(to);
    if (!a) { res.notes.push(`Invalid destination: ${dst} – an IP address is needed.`); return res; }
    let [cur, note] = start(src);
    res.start = note;
    if (cur == null) { res.notes.push(note); return res; }
    const st = ((D.topology.analysis || {}).routing || {}).statics || {}, bad = (l) => l === "crit" || l === "warn";
    const seen = new Set();
    for (let step = 0; step < 32; step++) {
      const n = get(cur) || { id: cur };
      const hop = { node: cur, label: n.label || cur, managed: !!n.managed, route: null, domain: null, issues: [], note: null };
      const end = (s, t) => { if (t) hop.note = t; res.status = s; return res; };
      res.hops.push(hop);
      if (seen.has(cur)) return end("loop", `back at ${hop.label} – routing loop`);
      seen.add(cur);
      if (!n.managed) return end("left", "not polled – the path cannot be followed further");
      const [e, how] = lpm(n, vrf, a);
      if (!n.rib) hop.note = `route from ${how}`;
      if (!e) return end("no_route", `no route to ${to}${n.rib ? "" : ` (${how})`}`);
      const nh = e.nh || [];
      const R = hop.route = { prefix: e.prefix, code: e.code ?? null, proto: e.proto ?? null, ad: e.ad ?? null, metric: e.metric ?? null,
        nh: nh.map((h) => h.ip).filter(Boolean), iface: (nh.find((h) => h.iface) || {}).iface || e.iface || null };
      hop.domain = learned(n, e);
      const hits = (i) => { const p = net(i.prefix || ""); return has(p, a) && (i.prefix === e.prefix || p.len > 0); };
      hop.issues = (st.issues || []).filter((i) => bad(i.level) && (i.nodes || [])[0] === cur && hits(i)).map((i) => ({ level: i.level, text: i.text }));
      for (const r of st.routes || []) if (r.node === cur && r.prefix === e.prefix && bad(r.level)) {
        for (const t of r.notes || []) if (!hop.issues.some((x) => x.text.includes(t))) hop.issues.push({ level: r.level, text: t });
      }
      if (e.proto === "connected" || e.proto === "local") {
        if (Object.values(n.interfaces_ip || {}).includes(to)) return end("reached", `${to} is an address of this device`);
        const tg = addr[to];
        if (tg && tg !== cur) {
          const t = get(tg) || {};
          res.hops.push({ node: tg, label: t.label || tg, managed: !!t.managed, route: null, domain: null, issues: [], note: `directly connected on ${ifShort(R.iface || "")}` });
          return end("reached");
        }
        return end("reached", `${to} is directly connected (${ifShort(R.iface || "")}) – a host in this network`);
      }
      if (!R.nh.length) {
        if (nh.some((h) => String(h.iface || "").toLowerCase().startsWith("null"))) return end("dropped", "discarded (Null0)");
        return end("unknown", `route to an interface (${ifShort(R.iface || "?")}) – next hop by ARP, not followed`);
      }
      if (R.nh.length > 1) hop.note = `${R.nh.length} equal paths (ECMP) – following the first`;
      const nx = addr[R.nh[0]];
      if (nx == null) {
        res.hops.push({ node: null, label: R.nh[0], managed: false, route: null, domain: hop.domain && hop.domain.startsWith("bgp:") ? hop.domain : null,
          issues: [], note: "next hop is not a known device – leaves the polled network" });
        return end("left");
      }
      cur = nx;
    }
    res.status = "loop";
    res.notes.push("More than 32 hops – stopped.");
    return res;
  }

  // -------------------------------------------------------------- endpoint search (locate.py search)
  function endpoints(q, limit) {
    const E = D.endpoints, l = String(q || "").trim().toLowerCase(), h = l.replace(/[^0-9a-f]/g, "");
    const hx = /^[0-9a-f]{2}([:.\-]?[0-9a-f]{1,4})*$/.test(l) && h.length >= 4 ? h : null;
    const ipq = /^\d{1,3}(\.\d{1,3}){0,3}\.?$/.test(l);
    const rank = (it) => {
      if (hx && it.hex.includes(hx)) return 0;
      if (ipq && it.ips.some((x) => x.startsWith(l))) return it.ips.includes(l) ? 0 : 1;
      for (const [k, r] of [["name", 1], ["vendor", 2], ["desc", 2], ["switch", 3], ["port_short", 3], ["platform", 3]]) {
        if (it[k] && String(it[k]).toLowerCase().includes(l)) return r;
      }
      return null;
    };
    const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
    const hit = l ? E.items.map((it) => [rank(it), it]).filter(([r]) => r !== null) : [];
    hit.sort((a, b) => a[0] - b[0] || cmp(a[1].switch, b[1].switch) || cmp(a[1].port, b[1].port));
    return { results: hit.slice(0, limit).map((x) => x[1]), total: hit.length, arp: E.arp, generated: E.generated, count: E.items.length };
  }

  // -------------------------------------------------------------- requests of the UI
  const json = (o, status) => new Response(JSON.stringify(o), { status: status || 200, headers: { "Content-Type": "application/json" } });
  window.fetch = async function (input, init) {
    const u = new URL(typeof input === "string" ? input : input.url, "http://file.invalid"), q = (k) => u.searchParams.get(k) || "";
    try { await ready; } catch (e) { return json({ error: e.message }, 500); }
    const vrf = q("vrf") || "default";
    if (((init && init.method) || "GET").toUpperCase() !== "GET") {
      if (u.pathname === "/api/layout" || u.pathname === "/api/layout/routing" || u.pathname === "/api/layout/alt") return json({ ok: true });     // moving devices: only on the screen
      return json({ error: "This file is read only." }, 403);
    }
    switch (u.pathname) {
      case "/api/topology": return json(D.topology);
      case "/api/about": return json(D.about);
      case "/api/settings": return json({});
      case "/api/discover/status": return json({ running: false });
      case "/api/update": return json({ state: "off", enabled: false });
      case "/api/archives": return json({ archives: [] });
      case "/api/endpoints/search": return json(endpoints(q("q"), Math.max(1, Math.min(500, +q("limit") || 50))));
      case "/api/routing/trace": return json(trace(q("q"), vrf));
      case "/api/routing/path": return json(path(q("src"), q("dst"), vrf));
      case "/api/routing/table": {
        const n = get(q("node"));
        return n ? json({ node: n.id, rib: n.rib ?? null, rib_info: n.rib_info ?? null, ip_protocols: n.ip_protocols ?? null }) : json({ error: "Unknown device." }, 404);
      }
      default: return json({ error: "Not part of this file." }, 404);
    }
  };
})();

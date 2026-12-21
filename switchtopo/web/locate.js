/* YANT – endpoint search: "where is this device connected?" Typing a MAC address (any notation, also a part),
   an IP address, a vendor or a name into the search field also asks the server (/api/endpoints/search, from the
   MAC and ARP tables of the last scan). A hit selects the switch in the plan and shows a card with the port. */
"use strict";

const EP = { q: "", hits: [], total: 0, arp: true, timer: null, seq: 0, sel: null };

// worth asking the server: 3+ characters (MAC parts, IP beginnings, vendor names)
const epWorth = (q) => q.trim().length >= 3;

function epQuery(q) {
  clearTimeout(EP.timer);
  q = q.trim();
  if (!epWorth(q) || !S.data) { EP.q = q; EP.hits = []; EP.total = 0; return; }
  if (q === EP.q) return;
  EP.timer = setTimeout(async () => {
    const seq = ++EP.seq;
    try {
      const r = await fetch(`/api/endpoints/search?q=${encodeURIComponent(q)}&limit=8`);
      const j = r.ok ? await r.json() : { results: [], total: 0 };
      if (seq !== EP.seq) return;
      EP.q = q; EP.hits = j.results || []; EP.total = j.total || 0; EP.arp = j.arp !== false;
      if (epArgOf($("q").value) === q && document.activeElement === $("q")) renderHits();
    } catch (e) { /* server gone: the local hits stay */ }
  }, 180);
}

// rows for the search list (searchHits in app.js appends them after the devices and ports)
function epHits(q) {
  if (q.trim() !== EP.q) return [];
  return EP.hits.map((e, i) => ({
    kind: "ep", id: e.hex, ep: e, rank: 5 + i / 100,
    title: `${e.mac}${e.name ? " · " + e.name : ""}`,
    sub: [e.ips.join(", "), `${label(byId(e.switch))} ${e.port_short}`, e.vlan ? "VLAN " + e.vlan : "", e.vendor || ""]
      .filter(Boolean).join(" · "),
    ty: "Endpoint",
  }));
}
const epMore = () => EP.total > EP.hits.length ? `<div class="none">${EP.total - EP.hits.length} more endpoint(s) – type more of the address</div>` : "";

function epPick(h) {
  EP.sel = h.ep;
  if (S.view !== "topo") S.view = "topo";
  S.sel = h.ep.switch; S.selLink = null;
  render(); zoomTo([h.ep.switch]);
}

const epSpeed = (e) => [e.speed, e.duplex].filter(Boolean).map((x) => String(x).replace(/^a-/, "")).join(" · ");
function epCard() {
  const e = EP.sel;
  if (!e || S.sel !== e.switch) return "";
  const sw = byId(e.switch);
  let where = `<a class="pick" data-node="${esc(e.switch)}" href="#">${esc(label(sw))}</a> ${esc(e.port_short)}`;
  let note = "";
  if (e.behind) note = `${e.behind.type === "ap" ? "WLAN client – via AP" : e.behind.type === "phone" ? "Behind IP phone" : "Behind"} ${esc(e.behind.label)} <span class="muted">(${esc(TYPE_LBL[e.behind.type] || e.behind.type || "device")}${e.behind.platform ? ", " + esc(e.behind.platform) : ""})</span>`;
  else if (e.macs_on_port > 3) note = `${e.macs_on_port} MAC addresses on this port – an unmanaged switch or hub is probably in between`;
  if (e.uplink_only) note = "Seen on uplinks only – the access port is on a device that was not polled";
  return `<div class="card ep-card"><h4>Endpoint <small>${esc(e.vendor || "vendor unknown")}</small>
      <button class="ghost sm ep-x" id="ep-close" title="Close">✕</button></h4>
    ${kv("MAC", `<b>${esc(e.mac)}</b>`)}
    ${kv("IP", e.ips.length ? esc(e.ips.join(", ")) : `<span class="muted">${EP.arp ? "not in an ARP table" : "no ARP data – scan again"}</span>`)}
    ${e.name ? kv("Name", esc(e.name) + (e.platform ? ` <span class="muted">${esc(e.platform)}</span>` : "")) : ""}
    ${kv("Switch / port", where)}
    ${note ? `<div class="ep-note">${note}</div>` : ""}
    ${e.desc ? kv("Description", esc(e.desc)) : ""}
    ${kv("VLAN", esc(e.vlan || "–"))}
    ${kv("Port status", esc([e.status, epSpeed(e)].filter(Boolean).join(" · ") || "–"))}
    ${e.poe ? kv("PoE", esc([e.poe.oper, e.poe.power != null ? e.poe.power + " W" : "", e.poe.device].filter(Boolean).join(" · "))) : ""}
    ${kv("Errors", e.errors ? `<span class="pct-warn">${e.errors.toLocaleString()} error counter(s)</span>` : '<span class="pct-ok">none</span>')}
    ${e.also.length ? kv("Also seen on", esc(e.also.join(", "))) : ""}
    ${kv("Scan", esc(S.data.generated || ""))}
    <div class="row-btn"><button class="sm" id="ep-copy">Copy</button></div></div>`;
}
function epBind(side) {
  const x = side.querySelector("#ep-close");
  if (x) x.onclick = () => { EP.sel = null; renderSide(); };
  const c = side.querySelector("#ep-copy");
  if (c) c.onclick = () => {
    const e = EP.sel;
    const t = [`MAC ${e.mac}`, e.ips.length ? `IP ${e.ips.join(", ")}` : "", e.name ? `Name ${e.name}` : "",
      `Switch ${label(byId(e.switch))} ${e.port_short}`, e.vlan ? `VLAN ${e.vlan}` : "", e.desc ? `Description ${e.desc}` : "",
      e.vendor ? `Vendor ${e.vendor}` : ""].filter(Boolean).join("\n");
    (navigator.clipboard ? navigator.clipboard.writeText(t) : Promise.reject()).then(
      () => { c.textContent = "Copied"; setTimeout(() => (c.textContent = "Copy"), 1200); }, () => {});
  };
}

// endpoint list as Excel (Export menu)
function epExport() {
  const a = document.createElement("a");
  a.href = "/api/endpoints.xlsx";
  document.body.appendChild(a); a.click(); a.remove();
}

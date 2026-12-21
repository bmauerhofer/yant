/* YANT – draw.io export of the view on the screen.
   Exactly what is drawn is exported: the current view (Topology, STP with the selected VLAN group, VTP, PoE, Routing
   at the current level …) with the current layer settings, positions, bands, colours and labels – the whole plan,
   not only the visible part of the window. Devices become draw.io groups (box with its texts and badges, moved as
   one), links are docked to the devices at the same points as on the screen. One page, uncompressed XML. */

async function exportDrawio(prog) {
  if (!S.data) return;
  if (S.view === "inventory" || S.view === "overview" || $("canvas").closest("[hidden]") || !$("canvas").getClientRects().length) {
    if (typeof lookNote === "function") lookNote("This view has no diagram – switch to Topology, STP, VTP, Routing … to export it for draw.io.");
    return;
  }
  // labels hidden or enlarged only because of the zoom level on the screen are exported normally
  const cv = $("canvas"), zc = ["z-lo", "z-mid"].filter((c) => cv.classList.contains(c));
  cv.classList.remove(...zc);
  let xml;
  try { xml = await themeLight(() => drawioXml(prog)); } finally { cv.classList.add(...zc); }
  const blob = new Blob([xml], { type: "application/xml" });
  const a = document.createElement("a");
  const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, "").replace(/^(\d{8})/, "$1-");
  a.href = URL.createObjectURL(blob);
  a.download = `yant-${exportTitle().replace(/[^\w.-]+/g, "_").replace(/_+$/, "")}-${stamp}.drawio`;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

// name of the view on the screen: "STP – VLANs 110", "Routing – OSPF area 0" …
function exportTitle() {
  const tab = document.querySelector("#tabs button.on");
  let t = tab ? [...tab.childNodes].filter((x) => x.nodeType === 3).map((x) => x.textContent).join("").trim() : S.view;
  const gb = $("groupbar");
  if (gb && !gb.hidden) {
    const on = gb.querySelector("button.on"), lb = gb.querySelector(".lbl");
    if (on) t += ` – ${lb ? lb.textContent.trim() + " " : ""}${[...on.childNodes].filter((x) => x.nodeType === 3).map((x) => x.textContent).join("").trim()}`;
  }
  if (S.view === "routing" && typeof RT !== "undefined") {
    if (RT.level === "domain" && typeof domById === "function" && domById(RT.domain)) t += " – " + domById(RT.domain).label;
    else if (RT.level === "static") t += " – static routes";
    else if (RT.level === "trace" && RT.trace) t += " – trace " + (RT.trace.prefix || RT.trace.query || "");
  }
  if (typeof altName === "function" && altName() !== "plan") t += altName() === "blocks" ? " – Blocks" : " – Tree";
  return t || "YANT";
}

// prog(pct): progress (optional); the work is done in steps with a pause for the browser to paint the bar
async function drawioXml(prog) {
  const vp = $("viewport");
  const inv = vp.getCTM().inverse();
  const cells = [];            // [xml string]
  const nodeCell = {};         // device id -> {id, x, y, w, h}
  const boxes = [];            // every device / tile / chip group: {id, x, y, w, h}
  let seq = 0;
  const nid = () => "c" + (++seq);
  const R = (v) => Math.round(v * 100) / 100;
  const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/\n/g, "&#10;");

  // ---- geometry: element coordinates -> plan coordinates (own CSS transforms such as the zoom-dependent
  // label scaling are ignored, only the SVG transform attribute counts)
  const matOf = (e) => {
    let m = inv.multiply(e.parentNode.getCTM());
    const tl = e.transform && e.transform.baseVal;
    if (tl && tl.numberOfItems) m = m.multiply(tl.consolidate().matrix);
    return m;
  };
  const P = (m, x, y) => { const p = new DOMPoint(x, y).matrixTransform(m); return { x: p.x, y: p.y }; };

  // ---- style helpers
  const hex = (c) => {
    if (!c || c === "none" || c.startsWith("url")) return null;
    const m = c.match(/rgba?\(([^)]+)\)/);
    if (!m) return c.startsWith("#") ? { c, a: 1 } : null;
    const v = m[1].split(/[ ,/]+/).filter(Boolean).map(Number);
    if (v.length > 3 && v[3] === 0) return null;
    return { c: "#" + v.slice(0, 3).map((x) => Math.round(x).toString(16).padStart(2, "0")).join(""), a: v.length > 3 ? v[3] : 1 };
  };
  const num = (v, d = 0) => { const f = parseFloat(v); return isNaN(f) ? d : f; };
  const visible = (e) => {
    for (let x = e; x && x !== vp; x = x.parentNode) {
      if (x.hasAttribute && x.hasAttribute("hidden")) return false;
      const cs = getComputedStyle(x);
      if (cs.display === "none" || cs.visibility === "hidden" || num(cs.opacity, 1) === 0) return false;
    }
    return true;
  };
  const alpha = (e) => { let a = 1; for (let x = e; x && x !== vp; x = x.parentNode) a *= num(getComputedStyle(x).opacity, 1); return a; };
  const strokeStyle = (e, scale) => {
    const cs = getComputedStyle(e), st = hex(cs.stroke);
    if (!st) return { s: "strokeColor=none;", has: false };
    const w = num(cs.strokeWidth, 1) * scale;
    let s = `strokeColor=${st.c};strokeWidth=${R(w)};`;
    const op = st.a * num(cs.strokeOpacity, 1);
    if (op < 1) s += `strokeOpacity=${Math.round(op * 100)};`;
    const da = cs.strokeDasharray;
    if (da && da !== "none") {
      const parts = da.split(/[ ,]+/).map((x) => num(x) * scale).filter((x) => x > 0);
      if (parts.length) s += `dashed=1;dashPattern=${parts.map((x) => R(x / Math.max(w, 0.5))).join(" ")};`;
    }
    return { s, has: true, w };
  };
  const fillStyle = (e) => {
    const cs = getComputedStyle(e), f = hex(cs.fill);
    if (!f) return "fillColor=none;";
    const op = f.a * num(cs.fillOpacity, 1);
    return `fillColor=${f.c};` + (op < 1 ? `fillOpacity=${Math.round(op * 100)};` : "");
  };
  const opac = (e) => { const a = alpha(e); return a < 1 ? `opacity=${Math.round(a * 100)};` : ""; };

  // ---- cell writers (parent: a device group or the layer "1"; coordinates relative to the parent)
  const vertex = (style, x, y, w, h, value, parent) => {
    const id = nid(), o = parent ? parent : { id: "1", x: 0, y: 0 };
    cells.push(`<mxCell id="${id}" value="${esc(value || "")}" style="${style}" vertex="1" parent="${o.id}">` +
      `<mxGeometry x="${R(x - o.x)}" y="${R(y - o.y)}" width="${R(Math.max(w, 1))}" height="${R(Math.max(h, 1))}" as="geometry"/></mxCell>`);
    return id;
  };
  const edge = (style, pts, parent, src, dst) => {
    const id = nid(), o = parent ? parent : { id: "1", x: 0, y: 0 };
    const pt = (p, as) => `<mxPoint x="${R(p.x - o.x)}" y="${R(p.y - o.y)}"${as ? ` as="${as}"` : ""}/>`;
    const mid = pts.slice(1, -1);
    cells.push(`<mxCell id="${id}" style="${style}" edge="1" parent="${o.id}"${src ? ` source="${src}"` : ""}${dst ? ` target="${dst}"` : ""}>` +
      `<mxGeometry relative="1" as="geometry">${pt(pts[0], "sourcePoint")}${pt(pts[pts.length - 1], "targetPoint")}` +
      (mid.length ? `<Array as="points">${mid.map((p) => pt(p)).join("")}</Array>` : "") + `</mxGeometry></mxCell>`);
    return id;
  };
  // point halfway along a polyline (draw.io's x=0 on an edge)
  const halfway = (pts) => {
    let total = 0;
    for (let i = 1; i < pts.length; i++) total += Math.hypot(pts[i].x - pts[i - 1].x, pts[i].y - pts[i - 1].y);
    let rest = total / 2;
    for (let i = 1; i < pts.length; i++) {
      const s = Math.hypot(pts[i].x - pts[i - 1].x, pts[i].y - pts[i - 1].y);
      if (s >= rest && s > 0) return { x: pts[i - 1].x + (pts[i].x - pts[i - 1].x) * rest / s, y: pts[i - 1].y + (pts[i].y - pts[i - 1].y) * rest / s };
      rest -= s;
    }
    return pts[0];
  };
  // ---- labels of a link (interface name, STP role, L3 / error badge): a label of the draw.io line, anchored to the
  // nearest end of the line (or its middle) – it moves together with the device when the device is moved in draw.io
  const linkEdge = {};          // link id -> {id, a, b, m}: the docked line of that link
  const done = new Set();       // text elements already written as part of a link label
  const shownText = (t) => [...t.childNodes].filter((x) => x.nodeType === 3 || (x.tagName || "").toLowerCase() === "tspan")
    .map((x) => x.textContent).join("").replace(/\s+/g, " ").trim();
  const linkLabel = (e, tag) => {
    const L = linkEdge[e.getAttribute("data-l")];
    if (!L) return false;
    let box = null, txt = null;
    if (tag === "g") {
      box = [...e.children].find((c) => c.tagName.toLowerCase() === "rect");
      txt = [...e.children].find((c) => c.tagName.toLowerCase() === "text");
    } else if (tag === "rect") {
      box = e;
      const n = e.nextElementSibling;
      if (n && n.tagName.toLowerCase() === "text" && n.getAttribute("data-l") === e.getAttribute("data-l")) txt = n;
    } else if (tag === "text") txt = e;
    if (!txt || !shownText(txt)) return false;
    done.add(txt);
    const ref = box || txt, m = matOf(ref), scale = Math.hypot(m.a, m.b) || 1;
    let bb;
    try { bb = ref.getBBox(); } catch (_) { return false; }
    const c = P(m, bb.x + bb.width / 2, bb.y + bb.height / 2);
    // interface names, STP roles, error badges belong to one end (one device); Layer 3 / vPC badges to the middle
    const mid = (box || txt).classList.contains("l3b");
    const cand = mid ? [[0, L.m]] : [[-1, L.a], [1, L.b]];
    const [ax, ap] = cand.reduce((best, x) => (Math.hypot(c.x - x[1].x, c.y - x[1].y) < Math.hypot(c.x - best[1].x, c.y - best[1].y) ? x : best));
    const cs = getComputedStyle(txt);
    const fsz = num(txt.getAttribute("font-size"), num(cs.fontSize, 12));
    const fc = hex(cs.fill) || { c: "#000000" };
    const bold = (txt.getAttribute("font-weight") || cs.fontWeight) === "bold" || num(cs.fontWeight, 400) >= 600;
    const bg = box && hex(getComputedStyle(box).fill), bd = box && hex(getComputedStyle(box).stroke);
    const tip = (box && box.querySelector("title")) || e.querySelector(":scope > title");
    const id = nid();
    cells.push(`<mxCell id="${id}" value="${esc(shownText(txt))}"${tip ? ` tooltip="${esc(tip.textContent)}"` : ""} ` +
      `style="edgeLabel;html=1;align=center;verticalAlign=middle;resizable=0;points=[];fontFamily=Helvetica;` +
      `fontSize=${R(fsz * scale)};fontColor=${fc.c};${bold ? "fontStyle=1;" : ""}labelBackgroundColor=${bg ? bg.c : "none"};` +
      `${bd ? `labelBorderColor=${bd.c};` : ""}spacingLeft=3;spacingRight=3;${opac(ref)}" vertex="1" connectable="0" parent="${L.id}">` +
      `<mxGeometry x="${ax}" relative="1" as="geometry"><mxPoint x="${R(c.x - ap.x)}" y="${R(c.y - ap.y)}" as="offset"/></mxGeometry></mxCell>`);
    return true;
  };
  // simplify a sampled polyline (Douglas–Peucker)
  const simplify = (pts, eps = 0.8) => {
    if (pts.length < 3) return pts;
    const [a, b] = [pts[0], pts[pts.length - 1]];
    const dx = b.x - a.x, dy = b.y - a.y, L = Math.hypot(dx, dy) || 1;
    let mi = 0, md = 0;
    for (let i = 1; i < pts.length - 1; i++) {
      const d = Math.abs(dy * pts[i].x - dx * pts[i].y + b.x * a.y - b.y * a.x) / L;
      if (d > md) { md = d; mi = i; }
    }
    if (md <= eps) return [a, b];
    return simplify(pts.slice(0, mi + 1), eps).slice(0, -1).concat(simplify(pts.slice(mi), eps));
  };
  const arrows = (e) => {
    const cs = getComputedStyle(e);
    const me = e.getAttribute("marker-end") || cs.markerEnd, ms = e.getAttribute("marker-start") || cs.markerStart;
    return `endArrow=${me && me !== "none" ? "block;endFill=1;endSize=6" : "none"};startArrow=${ms && ms !== "none" ? "block;startFill=1;startSize=6" : "none"};`;
  };
  // dock an end of a link to a device box: same point as on the screen, relative to the box.
  // ids: the devices the link belongs to (data-a / data-b); without them (routing view, chips) the nearest box
  // whose edge is within a few pixels.
  const dock = (p, ids, side) => {
    let best = null, bd = Infinity;
    const list = ids ? ids.map((i) => nodeCell[i]).filter(Boolean) : boxes;
    for (const c of list) {
      const cx = Math.min(Math.max(p.x, c.x), c.x + c.w), cy = Math.min(Math.max(p.y, c.y), c.y + c.h);
      const d = Math.hypot(p.x - cx, p.y - cy);
      if (d < bd) { bd = d; best = c; }
    }
    if (!best || bd > (ids ? 40 : 12)) return null;
    const rx = Math.min(1, Math.max(0, (p.x - best.x) / best.w)), ry = Math.min(1, Math.max(0, (p.y - best.y) / best.h));
    return { id: best.id, s: `${side}X=${R(rx)};${side}Y=${R(ry)};${side}Perimeter=0;` };
  };

  // ---- one SVG element -> cells
  const conv = (e, parent) => {
    const tag = e.tagName.toLowerCase();
    if (tag === "title" || tag === "defs" || tag === "tspan") return;
    if (done.has(e) || !visible(e)) return;
    if (e.classList && (e.classList.contains("hit") || e.classList.contains("kind-ic"))) return;   // click areas, small type icons
    if (!parent && e.getAttribute("data-l") && (tag === "g" || tag === "rect" || tag === "text") && linkLabel(e, tag)) return;
    if (tag === "g" && e.classList.contains("inet-c")) return cloud(e);
    if (tag === "g") {
      // a device / tile / chip: one draw.io group – its first box is the group, everything else inside
      if (e.classList.contains("node") && !parent) return group(e);
      for (const c of e.children) conv(c, parent);
      return;
    }
    const m = matOf(e), scale = Math.hypot(m.a, m.b) || 1;
    if (tag === "rect") {
      const x = num(e.getAttribute("x")), y = num(e.getAttribute("y"));
      const w = e.width.baseVal.value, h = e.height.baseVal.value;
      if (w <= 0 || h <= 0) return;
      const a = P(m, x, y), b = P(m, x + w, y + h);
      const fs = fillStyle(e), ss = strokeStyle(e, scale);
      if (fs === "fillColor=none;" && !ss.has) return;
      const rx = num(e.getAttribute("rx")) * scale;
      vertex(`rounded=${rx > 0 ? 1 : 0};absoluteArcSize=1;arcSize=${R(rx * 2)};${fs}${ss.s}${opac(e)}html=1;`, a.x, a.y, b.x - a.x, b.y - a.y, "", parent);
      return;
    }
    if (tag === "circle" || tag === "ellipse") {
      const cx = num(e.getAttribute("cx")), cy = num(e.getAttribute("cy"));
      const rx = tag === "circle" ? num(e.getAttribute("r")) : num(e.getAttribute("rx")), ry = tag === "circle" ? rx : num(e.getAttribute("ry"));
      if (rx <= 0) return;
      const a = P(m, cx - rx, cy - ry), b = P(m, cx + rx, cy + ry);
      const fs = fillStyle(e), ss = strokeStyle(e, scale);
      if (fs === "fillColor=none;" && !ss.has) return;
      vertex(`ellipse;${fs}${ss.s}${opac(e)}html=1;`, a.x, a.y, b.x - a.x, b.y - a.y, "", parent);
      return;
    }
    if (tag === "text") {
      // the shown text only – not the tooltip (<title>) inside the text element
      const t = [...e.childNodes].filter((x) => x.nodeType === 3 || (x.tagName || "").toLowerCase() === "tspan")
        .map((x) => x.textContent).join("").replace(/\s+/g, " ").trim();
      if (!t) return;
      const cs = getComputedStyle(e);
      const fsz = num(e.getAttribute("font-size"), num(cs.fontSize, 12));
      const css = num(cs.fontSize, fsz) || fsz;
      let len = 0;
      try { len = e.getComputedTextLength() * fsz / css; } catch (_) { len = t.length * fsz * 0.6; }
      const f = hex(cs.fill) || { c: "#000000", a: 1 };
      const anchor = e.getAttribute("text-anchor") || cs.textAnchor || "start";
      const x0 = num(e.getAttribute("x")), y0 = num(e.getAttribute("y"));
      const hang = /hanging|text-before-edge/.test(e.getAttribute("dominant-baseline") || cs.dominantBaseline || "");
      const w = len + 6, h = fsz * 1.35;
      const lx = anchor === "middle" ? x0 - w / 2 : anchor === "end" ? x0 - w + 3 : x0 - 3;
      const ly = hang ? y0 - fsz * 0.1 : y0 - fsz * 1.0;
      const a = P(m, lx, ly), b = P(m, lx + w, ly + h);
      const bold = (e.getAttribute("font-weight") || cs.fontWeight) === "bold" || num(cs.fontWeight, 400) >= 600;
      const halo = (e.getAttribute("paint-order") || cs.paintOrder || "").includes("stroke") && hex(cs.stroke);
      vertex(`text;html=1;whiteSpace=nowrap;overflow=visible;spacing=0;verticalAlign=middle;align=${anchor === "middle" ? "center" : anchor === "end" ? "right" : "left"};` +
        `fontSize=${R(fsz * scale)};fontColor=${f.c};fontFamily=Helvetica;${bold ? "fontStyle=1;" : ""}` +
        `${halo ? `labelBackgroundColor=${hex(cs.stroke).c};` : ""}fillColor=none;strokeColor=none;${opac(e)}`,
      a.x, a.y, b.x - a.x, b.y - a.y, t, parent);
      return;
    }
    if (tag === "line" || tag === "path" || tag === "polyline") {
      const ss = strokeStyle(e, scale);
      if (!ss.has) {
        if (tag !== "line") filled(e, m, parent);
        return;
      }
      let pts;
      if (tag === "line") {
        pts = [P(m, num(e.getAttribute("x1")), num(e.getAttribute("y1"))), P(m, num(e.getAttribute("x2")), num(e.getAttribute("y2")))];
      } else {
        const d = e.getAttribute("d") || "", straight = /^M[-\d.,]+(L[-\d.,]+)+$/.test(d);
        let L = 0;
        try { L = e.getTotalLength(); } catch (_) { return; }
        if (!(L > 0)) return;
        const n = Math.min(160, Math.max(2, Math.ceil(L / 6)));
        pts = straight ? d.slice(1).split("L").map((q) => { const [x, y] = q.split(",").map(Number); return P(m, x, y); })      // Tree display: corners as they are
          : simplify(Array.from({ length: n + 1 }, (_, i) => { const q = e.getPointAtLength(L * i / n); return P(m, q.x, q.y); }));
      }
      const fillOk = tag !== "line" && hex(getComputedStyle(e).fill);
      if (fillOk) { filled(e, m, parent); return; }
      // a link between two devices: docked to both boxes (moves along in draw.io)
      let src = null, dst = null, dk = "";
      const da = e.getAttribute("data-a"), db = e.getAttribute("data-b");
      if (!parent) {
        let s0 = da && db ? dock(pts[0], [da, db], "exit") : null, s1 = da && db ? dock(pts[pts.length - 1], [da, db], "entry") : null;
        if (!s0 || !s1 || s0.id === s1.id) { s0 = dock(pts[0], null, "exit"); s1 = dock(pts[pts.length - 1], null, "entry"); }
        if (s0 && s1 && s0.id !== s1.id) { src = s0.id; dst = s1.id; dk = s0.s + s1.s; }
      }
      const eid = edge(`${ss.s}${arrows(e)}rounded=0;html=1;${dk}${opac(e)}`, pts, parent, src, dst);
      const dl = e.getAttribute("data-l");
      if (src && dst && dl && !linkEdge[dl]) linkEdge[dl] = { id: eid, a: pts[0], b: pts[pts.length - 1], m: halfway(pts) };
    }
    if (tag === "polygon") filled(e, matOf(e), parent);
  };
  // the internet cloud: one draw.io cloud with its text, the line docked to the cloud and to its device
  const cloud = (g) => {
    const ln = g.querySelector(".inet-ln"), p = g.querySelector(".inet-p"), [t1, t2] = g.querySelectorAll("text");
    const dev = nodeCell[g.getAttribute("data-inet")], m = matOf(p), bb = p.getBBox(), ml = matOf(ln);
    const a = P(m, bb.x, bb.y), b = P(m, bb.x + bb.width, bb.y + bb.height);
    const at = (k) => P(ml, num(ln.getAttribute("x" + k)), num(ln.getAttribute("y" + k)));
    const col = (t) => (hex(getComputedStyle(t).fill) || { c: "#000000" }).c, size = (t) => R(num(getComputedStyle(t).fontSize, 12));
    const x = inetD().exits.find((i) => i.node === g.getAttribute("data-inet"));
    const mark = cells.length;
    const id = vertex(`ellipse;shape=cloud;whiteSpace=wrap;html=1;align=center;verticalAlign=middle;spacingTop=4;fontFamily=Helvetica;` +
      `fontSize=${size(t1)};fontColor=${col(t1)};${fillStyle(p)}${strokeStyle(p, 1).s}`, a.x, a.y, b.x - a.x, b.y - a.y,
    `<b>${esc(t1.textContent)}</b><br><font color="${col(t2)}" style="font-size: ${size(t2)}px">${esc(t2.textContent)}</font>`, null);
    if (x) cells[mark] = cells[mark].replace("<mxCell ", () => `<mxCell tooltip="${esc([x.title, ...x.text].join("\n"))}" `);
    const up = at(1).y > (a.y + b.y) / 2, d = dev && dock(at(2), [g.getAttribute("data-inet")], "entry");
    edge(`${strokeStyle(ln, 1).s}endArrow=none;startArrow=none;rounded=0;html=1;exitX=0.5;exitY=${up ? 0.9 : 0.12};exitPerimeter=0;${d ? d.s : ""}`,
      [at(1), at(2)], null, id, d ? d.id : null);
    cells.push(...cells.splice(mark, 1));                    // the cloud above its line
  };
  // closed, filled shapes (arrow heads drawn by hand, icons): as a polygon via draw.io's stencil-less "shape=mxgraph.basic.polygon"
  // is not portable – they become small filled boxes only if large enough, otherwise they are left out
  const filled = (e, m, parent) => {
    let bb;
    try { bb = e.getBBox(); } catch (_) { return; }
    const a = P(m, bb.x, bb.y), b = P(m, bb.x + bb.width, bb.y + bb.height);
    if (Math.abs(b.x - a.x) < 14 && Math.abs(b.y - a.y) < 14) return;
    const fs = fillStyle(e);
    if (fs === "fillColor=none;") return;
    vertex(`${fs}strokeColor=none;${opac(e)}html=1;`, a.x, a.y, b.x - a.x, b.y - a.y, "", parent);
  };
  // a device group: a draw.io group (like Ctrl+G – a click selects the whole tile, a second click a part of it).
  // Its size is the device's box (rectangle or ellipse); the lines dock to it.
  const group = (g) => {
    const base = [...g.children].find((c) => /^(rect|ellipse|circle)$/i.test(c.tagName) && visible(c));
    let x, y, w, h;
    if (base) {
      const m = matOf(base), tg = base.tagName.toLowerCase();
      let a, b;
      if (tg === "rect") {
        a = P(m, num(base.getAttribute("x")), num(base.getAttribute("y")));
        b = P(m, num(base.getAttribute("x")) + base.width.baseVal.value, num(base.getAttribute("y")) + base.height.baseVal.value);
      } else {
        const cx = num(base.getAttribute("cx")), cy = num(base.getAttribute("cy"));
        const rx = tg === "circle" ? num(base.getAttribute("r")) : num(base.getAttribute("rx")), ry = tg === "circle" ? rx : num(base.getAttribute("ry"));
        a = P(m, cx - rx, cy - ry); b = P(m, cx + rx, cy + ry);
      }
      x = a.x; y = a.y; w = b.x - a.x; h = b.y - a.y;
    } else {
      const bb = g.getBBox(), mm = inv.multiply(g.getCTM());
      const a = P(mm, bb.x, bb.y), b = P(mm, bb.x + bb.width, bb.y + bb.height);
      x = a.x; y = a.y; w = b.x - a.x; h = b.y - a.y;
    }
    const tip = g.querySelector(":scope > title");
    const id = vertex("group;html=1;connectable=1;", x, y, w, h, "", null);
    if (tip) cells[cells.length - 1] = cells[cells.length - 1].replace("<mxCell ", `<mxCell tooltip="${esc(tip.textContent)}" `);
    const P0 = { id, x, y, w, h };
    boxes.push(P0);
    const key = g.dataset && (g.dataset.id || g.dataset.rk);
    if (key && !nodeCell[key]) nodeCell[key] = P0;
    if (g.dataset && g.dataset.id) {
      // loop highlight, internet firewall (halo around the box, title pill above it): part of the device, so it moves along in draw.io.
      // Written first, so the device's own texts lie above the halo.
      for (const hl of vp.querySelectorAll("#areas [data-n], #areatitles [data-n], #inet-fw [data-n]")) {
        if (hl.getAttribute("data-n") !== g.dataset.id || done.has(hl)) continue;
        conv(hl, P0);
        done.add(hl);
      }
    }
    if (base) conv(base, P0);
    for (const c of g.children) if (c !== base) conv(c, P0);
    return id;
  };

  // devices, tiles and chips first (so that the links know their boxes), but every layer keeps its place in the
  // drawing order: links below the devices, labels and chips above them
  const layers = [...vp.children];
  const isGroup = (c) => c.tagName.toLowerCase() === "g" && c.classList.contains("node");
  const per = new Map(layers.map((L) => [L, []]));
  const total = layers.reduce((t, L) => t + L.children.length, 0) || 1;
  let n = 0, last = Date.now();
  const tick = async () => {        // every ~100 ms: report and let the browser paint
    n++;
    if (prog && Date.now() - last > 100) { last = Date.now(); prog(95 * n / total); await new Promise((r) => setTimeout(r, 0)); }
  };
  for (const L of layers) {
    const mark = cells.length;
    for (const c of [...L.children]) if (isGroup(c)) { conv(c, null); await tick(); }
    per.get(L).push(...cells.splice(mark));
  }
  for (const L of layers) {
    const mark = cells.length;
    for (const c of [...L.children]) if (!isGroup(c)) { conv(c, null); await tick(); }
    per.get(L).unshift(...cells.splice(mark));      // the layer's own lines/labels below its groups
  }
  if (prog) prog(100);
  for (const L of layers) cells.push(...per.get(L));

  // page size from the content
  const bb = vp.getBBox(), name = exportTitle();
  return `<?xml version="1.0" encoding="UTF-8"?>\n` +
    `<mxfile host="YANT" agent="YANT" type="device">\n` +
    `<diagram id="switchtopo" name="${esc(name)}">\n` +
    `<mxGraphModel dx="1200" dy="800" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" ` +
    `pageWidth="${Math.ceil(bb.width + 80)}" pageHeight="${Math.ceil(bb.height + 80)}" math="0" shadow="0">\n<root>\n<mxCell id="0"/>\n<mxCell id="1" parent="0"/>\n` +
    cells.join("\n") + `\n</root>\n</mxGraphModel>\n</diagram>\n</mxfile>\n`;
}

// ---------------------------------------------------------------- the whole map as one HTML file (share.py)
async function exportHtml() {
  if (!S.data) return;
  let r;
  try { r = await fetch("/api/export/html"); } catch (e) { alert("Server unreachable"); return; }
  if (!r.ok) { alert((await r.json().catch(() => ({}))).error || "The HTML file could not be built"); return; }
  const name = (/filename="([^"]+)"/.exec(r.headers.get("Content-Disposition") || "") || [])[1] || "network-map.html";
  const a = document.createElement("a"), url = URL.createObjectURL(await r.blob());
  a.href = url; a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

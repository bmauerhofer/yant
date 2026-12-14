/* YANT – dark mode: button in the header, kept in the browser (localStorage "st.theme"); light is the default.
   There is no second style sheet: the colours of style.css are converted in place (light surfaces become dark, dark
   texts and lines light, status colours stay), so new styles are covered without further work. Colours written as
   attributes in the plan (fill / stroke) get matching rules. Print, report as PDF and the draw.io export stay light
   (themeLight). */
"use strict";

const THEME = { dark: false, saved: [], seen: new Set(), sheet: null };

// ---------------------------------------------------------------- colour conversion
function thParse(c) {
  let m = /^#([0-9a-f]{3,8})$/i.exec(c);
  if (m) {
    const h = m[1].length < 6 ? [...m[1]].map((x) => x + x).join("") : m[1];
    return [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16)).concat(h.length > 6 ? parseInt(h.slice(6, 8), 16) / 255 : 1);
  }
  m = /^rgba?\(([^)]+)\)$/i.exec(c);
  if (m) { const v = m[1].split(/[ ,/]+/).filter(Boolean).map(Number); return v.length < 4 ? v.concat(1) : v; }
  return c === "white" ? [255, 255, 255, 1] : c === "black" ? [0, 0, 0, 1] : null;
}
function thHsl([r, g, b]) {
  r /= 255; g /= 255; b /= 255;
  const x = Math.max(r, g, b), n = Math.min(r, g, b), l = (x + n) / 2, d = x - n;
  if (!d) return [220, 0, l];
  const h = x === r ? ((g - b) / d + 6) % 6 : x === g ? (b - r) / d + 2 : (r - g) / d + 4;
  return [h * 60, d / (1 - Math.abs(2 * l - 1)), l];
}
const thOut = (h, s, l, a) => {
  const k = s * Math.min(l, 1 - l), f = (n) => { const q = (n + h / 30) % 12; return Math.round(255 * (l - k * Math.max(-1, Math.min(q - 3, 9 - q, 1)))); };
  return a < 1 ? `rgba(${f(0)}, ${f(8)}, ${f(4)}, ${a})` : `rgb(${f(0)}, ${f(8)}, ${f(4)})`;
};
// what: "bg" surface · "fg" text · "ln" border · "st" line in the plan. Returns null if the colour stays
function thMap(c, what) {
  const p = thParse(c);
  if (!p || !p[3]) return null;
  const [h, s, l] = thHsl(p), chroma = (Math.max(p[0], p[1], p[2]) - Math.min(p[0], p[1], p[2])) / 255, blue = h > 195 && h < 265,
    gray = chroma < (l > 0.7 ? (blue ? 0.06 : 0.02) : blue ? 0.14 : 0.09);       // the greys of the UI are slightly blue
  if (what === "fg") {
    if (l > 0.9 || (l > 0.62 && !gray)) return null;
    if (l > 0.62) return thOut(220, 0.1, 0.56, p[3]);                    // pale grey notes
    return thOut(gray ? 220 : h, gray ? 0.16 : Math.min(s, 0.85), 0.95 - 0.62 * l, p[3]);
  }
  if (what === "st" && blue && chroma > 0.4 && l < 0.6) return thOut(h, s, 0.66, p[3]);      // blue lines: brighter
  if (what === "st") what = "ln";
  if (what === "ln" && l < 0.5) return thOut(gray ? 216 : h, gray ? 0.14 : Math.min(s, 0.7), gray ? 0.86 - 0.45 * l : 0.95 - l, p[3]);
  if (l <= (what === "ln" ? 0.7 : 0.8) || (chroma > 0.4 && l < 0.82)) return null;   // status colours, dark surfaces
  return gray ? thOut(220, 0.2, 0.115 + (1 - l) * 1.1, p[3]) : thOut(h, Math.min(s, 0.42), 0.14 + (1 - l) * 0.95, p[3]);
}
const THCOL = /#[0-9a-f]{3,8}\b|rgba?\([^)]+\)|\bwhite\b|\bblack\b/gi;
const thShadow = (v) => v.replace(THCOL, (c) => {
  const p = thParse(c);
  return thHsl(p)[2] > 0.7 ? thMap(c, "bg") || c : `rgba(0, 0, 0, ${Math.min(0.6, p[3] * 3)})`;
});

// ---------------------------------------------------------------- style sheets: converted in place and back
const THPROP = { color: "fg", "caret-color": "fg", "text-decoration-color": "fg", "background-color": "bg", "outline-color": "ln",
  "border-top-color": "ln", "border-right-color": "ln", "border-bottom-color": "ln", "border-left-color": "ln", stroke: "st" };
function thRule(r) {
  const st = r.style, set = (k, v) => {
    const old = st.getPropertyValue(k);
    if (!v || v === old) return;
    THEME.saved.push([st, k, old, st.getPropertyPriority(k)]);
    st.setProperty(k, v, st.getPropertyPriority(k));
  };
  const bg = thParse(st.getPropertyValue("background-color")), keepBg = bg && bg[3] && !thMap(st.getPropertyValue("background-color"), "bg");
  for (const [k, w] of Object.entries(THPROP)) {
    const v = st.getPropertyValue(k);
    if (!v || (k === "color" && keepBg && thHsl(bg)[2] > 0.5)) continue;          // dark text on a coloured badge
    set(k, thMap(v, w));
  }
  const fill = st.getPropertyValue("fill");
  if (fill) {
    const p = thParse(fill), text = /text|-t\b|-s\b|-n\b/.test(r.selectorText);
    if (p) set("fill", thMap(fill, text ? "fg" : "bg"));
  }
  const sh = st.getPropertyValue("box-shadow");
  if (sh && sh !== "none") set("box-shadow", thShadow(sh));
  // gradients used as dots and bars on coloured shapes keep their white; stripes are surfaces
  const im = st.getPropertyValue("background-image");
  if (/repeating-linear/.test(im)) set("background-image", im.replace(THCOL, (c) => thMap(c, "bg") || c));
}
function thWalk(rules) {
  for (const r of rules) {
    if (r.type === 4 && /print/.test(r.media.mediaText)) continue;
    if (r.style && r.selectorText) { if (!/html\.dark/.test(r.selectorText)) thRule(r); }
    else if (r.cssRules && r.type !== 7) thWalk(r.cssRules);
  }
}

// ---------------------------------------------------------------- fill / stroke written as attributes (plan, small graphics)
// The rules have no weight (:where), so every rule of style.css still wins – like over the attribute itself.
function thSvg() {
  if (!THEME.dark || !THEME.sheet) return;
  for (const e of document.querySelectorAll("svg [fill], svg [stroke], svg[fill], svg[stroke]")) {
    const text = e.tagName === "text" || e.tagName === "tspan";
    for (const k of ["fill", "stroke"]) {
      const c = e.getAttribute(k), key = c && `${k}|${text ? 1 : 0}|${c}`;
      if (!key || THEME.seen.has(key)) continue;
      THEME.seen.add(key);
      const v = thMap(c, k === "stroke" ? "st" : text ? "fg" : "bg");
      if (v) THEME.sheet.sheet.insertRule(`:where(html.dark svg${text ? " :is(text, tspan)" : ", html.dark svg *:not(text, tspan)"}):where([${k}="${c}"]) { ${k}: ${v}; }`, 0);
    }
  }
}

// ---------------------------------------------------------------- switch
function themeSet(dark) {
  if (dark === THEME.dark) return;
  THEME.dark = dark;
  const root = document.documentElement;
  for (const [st, k, v, p] of THEME.saved.reverse()) st.setProperty(k, v, p);
  THEME.saved = [];
  root.classList.toggle("dark", dark);
  if (!THEME.sheet) { THEME.sheet = document.createElement("style"); document.head.appendChild(THEME.sheet); }
  if (dark) {
    for (const s of document.styleSheets) if (s !== THEME.sheet.sheet) { try { thWalk(s.cssRules); } catch (e) { /* foreign sheet */ } }
    thSvg();
  }
  thButton();
}
function thButton() {
  const b = document.getElementById("btn-theme"), dark = THEME.dark;
  if (!b) return;
  b.title = dark ? "Light mode" : "Dark mode"; b.setAttribute("aria-label", b.title); b.setAttribute("aria-pressed", dark);
  b.innerHTML = (window.IC && (dark ? IC.sun : IC.moon)) || "";
}
// run something with the light colours (print, export), also if it is asynchronous
async function themeLight(fn) {
  const was = THEME.dark;
  themeSet(false);
  try { return await fn(); } finally { themeSet(was); }
}
themeSet((() => { try { return localStorage.getItem("st.theme") === "dark"; } catch (e) { return false; } })());
document.addEventListener("DOMContentLoaded", () => {
  const b = document.getElementById("btn-theme");
  thButton();
  b.onclick = () => { themeSet(!THEME.dark); try { localStorage.setItem("st.theme", THEME.dark ? "dark" : "light"); } catch (e) { /* private mode */ } };
  // new colours in graphics drawn later
  let t = 0;
  new MutationObserver(() => { if (THEME.dark && !t) t = requestAnimationFrame(() => { t = 0; thSvg(); }); })
    .observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ["fill", "stroke"] });
});
window.addEventListener("beforeprint", () => { THEME.print = THEME.dark; themeSet(false); });
window.addEventListener("afterprint", () => { if (THEME.print) themeSet(true); THEME.print = false; });

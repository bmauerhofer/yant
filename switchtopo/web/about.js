/* YANT – version: small under the name beside the logo (at every window width); "About YANT" with more details
   on a click on the logo. */
"use strict";

const ABOUT = { info: null };
const ABOUT_LICENSE = "https://github.com/bmauerhofer/yant/blob/main/LICENSE";

async function aboutFetch() {
  if (ABOUT.info) return ABOUT.info;
  const r = await fetch("/api/about");
  if (!r.ok) throw new Error(`Request failed (${r.status})`);
  ABOUT.info = await r.json();
  return ABOUT.info;
}

function aboutLines(a) {
  if (SHARED) {
    const t = (x) => String(x || "").replace("T", " ").slice(0, 16);
    return [["Version", `v${a.version}`], ["Scan", t(YANT_SHARE.generated)], ["Exported", t(YANT_SHARE.created)],
      ["File", "read only, works without YANT and offline"]];
  }
  return [
    ["Version", `v${a.version}`],
    ["Released", fmtDate(a.released)],
    ["Python", a.python],
    ["Netmiko", a.netmiko || "not installed"],
    ["Paramiko", (a.paramiko || "not installed") + (a.paramiko_too_new ? " ▲ too new for older Cisco switches" : "")],
    ["System", a.os],
    ["Data folder", a.data_dir + (a.demo ? " (demo)" : "")],
    ["Updates", typeof updLine === "function" ? updLine() : ""],
  ].filter(([, v]) => v !== "");
}

function fmtDate(iso) {
  const d = new Date(iso + "T00:00:00");
  return isNaN(d) ? iso : d.toLocaleDateString([], { day: "2-digit", month: "2-digit", year: "numeric" });
}

function aboutClose() {
  $("about").hidden = true;
  $("btn-about").setAttribute("aria-expanded", "false");
}

async function aboutToggle() {
  const box = $("about");
  if (!box.hidden) return aboutClose();
  let a;
  try { a = await aboutFetch(); } catch (e) { alert("Server unreachable"); return; }
  box.innerHTML = `<div class="ab-h"><img src="/static/yant.svg" alt=""><b>${esc(a.name)}</b><span class="ab-v">v${esc(a.version)}</span></div>
    <table>${aboutLines(a).map(([k, v]) => `<tr><td>${esc(k)}</td><td${k === "Paramiko" && a.paramiko_too_new ? ' class="ab-warn"' : ""}>${esc(v)}</td></tr>`).join("")}</table>
    ${typeof updAboutBlock === "function" ? updAboutBlock() : ""}
    <div class="ab-c">© 2026 Bernhard Mauerhofer<br>Free software under the
      <a href="${ABOUT_LICENSE}" target="_blank" rel="noopener noreferrer">GNU GPL v3</a>, without any warranty</div>
    <div class="row-btn"><a class="btn sm" id="about-logs" href="/api/logs" download
      title="yant.log and the session logs of the switches as a zip (passwords are masked)">Download logs</a>
      <span class="grow"></span><button type="button" class="sm" id="about-copy">Copy info</button></div>`;
  box.hidden = false;
  $("btn-about").setAttribute("aria-expanded", "true");
  $("about-copy").onclick = async () => {
    const txt = `${a.name}\n` + aboutLines(a).map(([k, v]) => `${k}: ${v}`).join("\n") + "\n© 2026 Bernhard Mauerhofer, GPL-3.0";
    try { await navigator.clipboard.writeText(txt); $("about-copy").textContent = "Copied"; }
    catch (e) { $("about-copy").textContent = "Copy failed"; }
  };
}

$("btn-about").onclick = (e) => { e.stopPropagation(); aboutToggle(); };
document.addEventListener("click", (e) => { if (!$("about").hidden && !e.target.closest("#about")) aboutClose(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("about").hidden) { aboutClose(); $("btn-about").focus(); } });

aboutFetch().then((a) => { $("brand-ver").textContent = `v${a.version}`; }).catch(() => {});

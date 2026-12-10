/* YANT – update notice (notice only: nothing is downloaded or installed). The server asks GitHub once at start
   (update.py); here: a badge beside the version, a bar above the plan and a block in the About dialog.
   Release notes are shown as text (esc), never as HTML. The link only ever points at the YANT repository. */
"use strict";

const UPD = { st: null, tries: 0 };
const UPD_SKIP = "st.upd.skip", UPD_LATER = "st.upd.later";

function updGet(k, store) { try { return store.getItem(k); } catch (e) { return null; } }
function updSet(k, v, store) { try { store.setItem(k, v); } catch (e) { /* private mode */ } }

// the server checks in the background: ask again a few times until it has an answer
async function updPoll() {
  try {
    const r = await fetch("/api/update");
    if (r.ok) UPD.st = await r.json();
  } catch (e) { return; }
  if (UPD.st && UPD.st.state === "checking" && ++UPD.tries < 8) { setTimeout(updPoll, 2500); return; }
  updRender();
}

const updNewer = () => !!(UPD.st && UPD.st.newer && UPD.st.latest);
const updUrl = () => (UPD.st && /^https:\/\/github\.com\//.test(UPD.st.url || "")) ? UPD.st.url : null;

function updRender() {
  const b = $("upd-badge"), bar = $("updbar");
  if (!updNewer()) { b.hidden = true; bar.hidden = true; return; }
  const v = UPD.st.latest;
  b.textContent = `● Update ${v}`;
  b.title = `YANT ${v} is available (installed: ${UPD.st.current}) – click for details`;
  b.hidden = false;
  b.onclick = (e) => { e.stopPropagation(); if ($("about").hidden) aboutToggle(); };
  // the bar: until 'Later' (this browser session) or ✕ (this version)
  if (updGet(UPD_SKIP, localStorage) === v || updGet(UPD_LATER, sessionStorage) === v) { bar.hidden = true; return; }
  // short text in the bar: the first list item of the notes (not a heading like "Changes"), else the first line
  const lines = (UPD.st.notes || "").split("\n").map((l) => l.trim()).filter(Boolean);
  const first = ((lines.find((l) => l.startsWith("•")) || lines[0] || "").replace(/^•\s*/, ""));
  bar.innerHTML = `<b>YANT ${esc(v)} is available</b>
    <span class="sub">${first ? "– " + esc(first.length > 90 ? first.slice(0, 90) + "…" : first) : ""}</span>
    <span class="grow"></span>
    ${UPD.st.notes ? '<button type="button" class="sm" id="upd-notes-btn">What\'s new</button>' : ""}
    ${updUrl() ? `<a class="btn sm primary" href="${esc(updUrl())}" target="_blank" rel="noopener noreferrer">Download page ↗</a>` : ""}
    <button type="button" class="sm" id="upd-later" title="Hide until YANT is opened again">Later</button>
    <button type="button" class="x" id="upd-skip" title="Do not show this version again">✕</button>
    <pre class="upd-notes" id="upd-notes" hidden></pre>`;
  bar.hidden = false;
  const nb = $("upd-notes-btn");
  if (nb) nb.onclick = () => { const p = $("upd-notes"); p.textContent = UPD.st.notes; p.hidden = !p.hidden; };
  $("upd-later").onclick = () => { updSet(UPD_LATER, v, sessionStorage); bar.hidden = true; };
  $("upd-skip").onclick = () => { updSet(UPD_SKIP, v, localStorage); bar.hidden = true; };
}

// About dialog: one line in the table …
function updLine() {
  const s = UPD.st;
  if (!s) return "";
  const when = s.checked ? new Date(s.checked).toLocaleString([], { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }) : "";
  switch (s.state) {
    case "off": return "check off (inventory.yaml: update_check)";
    case "newer": return `${s.latest} available`;
    case "current": return `up to date (checked ${when})`;
    case "no_release": return "no release published yet";
    case "no_repo": return "repository not reachable (private or renamed)";
    case "failed": return `check failed – no connection to GitHub (proxy?)${s.error ? ": " + s.error : ""}`;
    default: return s.enabled === false ? "check off (inventory.yaml: update_check)" : "checking …";
  }
}
// … and the notes with the link when a newer version exists
function updAboutBlock() {
  if (!updNewer()) return "";
  const s = UPD.st;
  return `<div class="ab-upd"><b>Version ${esc(s.latest)} available</b>${s.date ? ` <span class="muted">· ${esc(s.date)}</span>` : ""}
    ${s.notes ? `<pre class="upd-notes">${esc(s.notes)}</pre>` : ""}
    ${updUrl() ? `<div class="row-btn"><a class="btn sm primary" href="${esc(updUrl())}" target="_blank" rel="noopener noreferrer">Download page ↗</a></div>` : ""}
    <div class="muted" style="margin-top:4px">Download and replace the program files by hand – data/ and inventory.yaml stay.</div></div>`;
}

updPoll();

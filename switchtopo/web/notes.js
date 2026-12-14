/* YANT – a free note per device (site, rack, contact, planned replacement …).
   Saved in inventory.yaml under 'notes:' (key = hostname), so it survives every scan and archive.
   Shown as a yellow note in the device card (inspector) and as a ✎ mark on the device in the plan (layer "Notes"). */
"use strict";

const NOTE_MAX = 1000;
const noteKey = (n) => String((n && (n.hostname || n.id)) || "").toLowerCase();
function noteOf(n) {
  const all = (S.data && S.data.notes) || {};
  return n ? all[noteKey(n)] || all[String(n.id).toLowerCase()] || null : null;
}
const noteAble = (n) => !!n && !String(n.id).startsWith("inf:") && !["endpoint", "server"].includes(n.type);
const noteLocked = () => SHARED || (typeof CMP !== "undefined" && CMP.on && CMP.mode === "before");      // exported file, archived plan: read only
let noteEdit = null;      // id of the device whose note is being edited

function noteWhen(at) {
  if (!at) return "";
  const d = new Date(at);
  return isNaN(d) ? "" : d.toLocaleDateString([], { day: "2-digit", month: "2-digit", year: "numeric" });
}

// ---------------------------------------------------------------- device card
function noteBox(n) {
  if (!noteAble(n) || (noteLocked() && !SHARED)) return "";
  const nt = noteOf(n);
  if (SHARED) return nt ? `<div class="note-box ro"><div class="note-t">${esc(nt.text)}</div></div>` : "";
  if (noteEdit === n.id) {
    return `<div class="note-box edit"><textarea id="note-ta" maxlength="${NOTE_MAX}" rows="3"
      placeholder="Site, room, rack, contact, planned replacement …">${esc(nt ? nt.text : "")}</textarea>
      <div class="note-act"><small class="muted" id="note-len"></small><span class="grow"></span>
      ${nt ? '<button class="sm ghost" id="note-del" title="Remove the note">Delete</button>' : ""}
      <button class="sm" id="note-cancel">Cancel</button><button class="sm primary" id="note-save">Save</button></div></div>`;
  }
  if (!nt) return `<a href="#" class="note-add" id="note-add">+ Add note</a>`;
  return `<div class="note-box" id="note-open" title="Click to edit"><div class="note-t">${esc(nt.text)}</div>
    <div class="note-m">✎ ${nt.at ? "edited " + esc(noteWhen(nt.at)) : "note"}</div></div>`;
}

function noteBind(side) {
  const n = byId(S.sel);
  if (!n) return;
  const open = () => { noteEdit = n.id; renderSide(); };
  const a = side.querySelector("#note-add"); if (a) a.onclick = (e) => { e.preventDefault(); open(); };
  const o = side.querySelector("#note-open"); if (o) o.onclick = open;
  const ta = side.querySelector("#note-ta");
  if (!ta) return;
  const len = () => { $("note-len").textContent = ta.value.length > NOTE_MAX * 0.8 ? `${ta.value.length} / ${NOTE_MAX}` : ""; };
  ta.oninput = len; len();
  ta.focus(); ta.setSelectionRange(ta.value.length, ta.value.length);
  ta.onkeydown = (e) => {
    if (e.key === "Escape") { e.stopPropagation(); noteEdit = null; renderSide(); }
    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) noteSave(n, ta.value);
  };
  $("note-cancel").onclick = () => { noteEdit = null; renderSide(); };
  $("note-save").onclick = () => noteSave(n, ta.value);
  const d = side.querySelector("#note-del"); if (d) d.onclick = () => noteSave(n, "");
}

async function noteSave(n, text) {
  let r, j;
  try {
    r = await fetch("/api/device-note", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hostname: n.hostname || n.id, note: text }) });
    j = await r.json().catch(() => ({}));
  } catch (e) { alert("Server unreachable"); return false; }
  if (!r.ok) { alert(j.error || "Could not save the note"); return false; }
  S.data.notes = S.data.notes || {};
  delete S.data.notes[String(n.id).toLowerCase()];
  if (j.note) S.data.notes[noteKey(n)] = j.note; else delete S.data.notes[noteKey(n)];
  noteEdit = null;
  render();
  return true;
}

// right-click menu: works in every view, also with a collapsed sidebar
function noteDialog(n) {
  let dlg = $("dlg-note");
  if (!dlg) { dlg = document.createElement("dialog"); dlg.id = "dlg-note"; document.body.appendChild(dlg); }
  const nt = noteOf(n);
  dlg.innerHTML = `<h3>Note <small class="muted">${esc(label(n))}</small></h3>
    <textarea id="nd-ta" maxlength="${NOTE_MAX}" rows="5" placeholder="Site, room, rack, contact, planned replacement …">${esc(nt ? nt.text : "")}</textarea>
    <div class="row-btn">${nt ? '<button type="button" id="nd-del">Delete</button>' : ""}<span class="grow"></span>
      <button type="button" id="nd-no">Cancel</button><button type="button" class="primary" id="nd-ok">Save</button></div>`;
  const ta = $("nd-ta"), save = async (t) => { if (await noteSave(n, t)) dlg.close(); };
  $("nd-no").onclick = () => dlg.close();
  $("nd-ok").onclick = () => save(ta.value);
  if (nt) $("nd-del").onclick = () => save("");
  ta.onkeydown = (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) save(ta.value); };
  dlg.showModal();
  ta.focus(); ta.setSelectionRange(ta.value.length, ta.value.length);
}

// ---------------------------------------------------------------- mark in the plan (called from look.js nodeExtras)
function noteMarks(g, n, z) {
  if (LOOK.notes === false) return;
  const nt = noteOf(n);
  if (!nt) return;
  const m = el("g", { class: "note-mk", transform: "translate(-7,-7)" }, g);
  el("rect", { width: 16, height: 16, rx: 3, fill: "#FEDF89", stroke: "#DC6803", "stroke-width": 1 }, m);
  const t = el("text", { x: 8, y: 12, "text-anchor": "middle", "font-size": 11, fill: "#7A2E0E" }, m);
  t.textContent = "✎";
  m.addEventListener("pointerenter", (e) => noteTip(e, n, nt));
  m.addEventListener("pointermove", (e) => moveTip(e));
  m.addEventListener("pointerleave", hideTip);
}
function noteTip(e, n, nt) {
  $("tip").innerHTML = `<b>${esc(label(n))}</b> <span class="muted">· note</span>
    <div class="note-tip">${esc(nt.text)}</div>${nt.at ? `<div class="muted" style="font-size:11px;margin-top:4px">edited ${esc(noteWhen(nt.at))}</div>` : ""}`;
  $("tip").hidden = false;
  moveTip(e);
}

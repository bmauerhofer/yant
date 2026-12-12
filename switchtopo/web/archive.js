/* YANT – archive the current network map and start over, restore an archive.
   Archiving moves the data folder (scan data, history, plan positions) into data/archive/<name>; nothing is deleted.
   Restoring copies an archive back – it stays in the list; a map opened from an archive is saved back to it under the same name.
   inventory.yaml (seeds, credentials, settings) stays as it is. */
"use strict";

const ARC = { list: [], hasData: false, current: {}, confirm: null, del: null, discard: false, busy: false, name: null };
const fmtTs = (iso) => {
  if (!iso) return "–";
  const d = new Date(iso);
  return isNaN(d) ? iso : d.toLocaleString([], { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" });
};

async function arcFetch() {
  const r = await fetch("/api/archives");
  const j = await r.json();
  ARC.list = j.archives || []; ARC.hasData = !!j.has_data; ARC.current = j.current || {};
  return j;
}

async function arcPost(url, body) {
  const r = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || `Request failed (${r.status})`);
  return j;
}

const arcOpen = () => ARC.list.find((a) => a.open) || null;   // archive the current map was opened from

function arcDefaultName() {
  const o = arcOpen();
  if (o) return o.name;                 // same name: the changes are saved back into that archive
  const d = new Date(), p = (x) => String(x).padStart(2, "0");
  const n = ARC.current.switches;
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}${n ? ` · ${n} switches` : ""}`;
}

function arcRender(msg) {
  const box = $("arc-body");
  const running = PRG.last && PRG.last.running;
  const off = running || ARC.busy ? "disabled" : "";
  const o = arcOpen();
  if (ARC.name == null) ARC.name = arcDefaultName();
  const start = ARC.hasData ? `
    <h3>Start a new network map</h3>
    <p class="muted">${o ? `This network map was opened from the archive <b>${esc(o.name)}</b>. Keep the name to save your
      changes back into it, or enter a new name for a new archive.` : `The current data – topology, device details, history and
      plan positions – is moved to a new archive.`} The plan starts empty. Seeds, credentials and settings stay.</p>
    <label>Archive name <input id="arc-name" maxlength="80" autocomplete="off" value="${esc(ARC.name)}"></label>
    <div class="row-btn"><span class="grow"></span>
      <button type="button" class="primary" id="arc-go" ${off}
        title="${running ? "A scan is running – wait until it is done or stop it" : ""}">Archive and start over</button></div>`
    : `<h3>Archive</h3><p class="muted">The plan is empty – there is nothing to archive. Start a scan or open an archive.</p>`;
  const rows = ARC.list.map((a) => {
    const conf = ARC.confirm === a.id, del = ARC.del === a.id;
    const first = !ARC.hasData ? "" : o ? `Your changes are saved back to “${o.name}” first. ` : "The current network map is saved as a new archive first. ";
    const info = `Archived ${esc(fmtTs(a.archived_at))}${a.switches ? ` · ${a.switches} switches` : ""}${a.generated ? ` · scan of ${esc(fmtTs(a.generated))}` : ""}${a.imported_at ? ` · imported ${esc(fmtTs(a.imported_at))}` : ""}`;
    const exp = `<button type="button" class="sm arc-exp" data-arc-export="${esc(a.id)}" title="Download this archive as a .yant file – for another PC or as a backup" aria-label="Export archive ${esc(a.name)}">⤓ Export</button>`;
    const trash = `<button type="button" class="sm arc-del" data-arc-del="${esc(a.id)}" ${off} title="Delete this archive" aria-label="Delete archive ${esc(a.name)}">🗑</button>`;
    let note = "", btns;
    if (del) {
      note = `<small class="arc-danger">Delete this archive for good? This can't be undone.${a.open ? " The current network map stays." : ""}</small>`;
      btns = `<button type="button" class="sm" data-arc-no="1">Cancel</button><button type="button" class="sm danger" data-arc-delyes="${esc(a.id)}" ${off}>Delete</button>`;
    } else if (conf) {
      note = `<small class="pct-warn">${esc(first)}This archive is opened as the current network map – it stays in the list.</small>`;
      btns = `<button type="button" class="sm" data-arc-no="1">Cancel</button><button type="button" class="sm primary" data-arc-yes="${esc(a.id)}" ${off}>Restore</button>`;
    } else {
      btns = (a.open ? `<span class="arc-tag" title="The current network map was opened from this archive">open now</span>`
        : `<button type="button" class="sm" data-arc-restore="${esc(a.id)}" ${off}>Restore</button>`) +
        (ARC.hasData ? `<button type="button" class="sm" data-arc-cmp="${esc(a.id)}" title="Compare this archive with the current network map – before / after in every view">Compare</button>` : "") + exp + trash;
    }
    return `<div class="arc-row${conf ? " conf" : ""}${del ? " del" : ""}${a.open ? " open" : ""}">
      <div class="arc-i"><b>${esc(a.name)}</b><small>${info}</small>${note}</div>${btns}</div>`;
  }).join("");
  const danger = !ARC.hasData ? "" : `
    <div class="arc-dz${ARC.discard ? " conf" : ""}"><h4>Danger zone</h4>
      <p class="muted">${ARC.discard
        ? `<b class="arc-danger">Delete the current network map for good, without archiving it? This can't be undone.</b>`
        : `Delete the current network map – topology, device details, history and plan positions – without archiving it,
          and start empty.`} Archives, seeds, credentials and settings stay.</p>
      <div class="row-btn"><span class="grow"></span>${ARC.discard
        ? `<button type="button" class="sm" data-arc-no="1">Cancel</button><button type="button" class="sm danger" id="arc-discard-yes" ${off}>Delete scan data</button>`
        : `<button type="button" class="sm danger-o" id="arc-discard" ${off}
            title="${running ? "A scan is running – wait until it is done or stop it" : ""}">Delete scan data…</button>`}</div></div>`;
  box.innerHTML = `${start}
    <div id="arc-msg" class="msg${msg ? " " + msg.kind : ""}" ${msg ? "" : "hidden"}>${msg ? esc(msg.text) : ""}</div>
    <h4 class="arc-h">Saved archives <small class="muted">${ARC.list.length || ""}</small>
      <button type="button" class="sm arc-imp" id="arc-import" ${off} title="Add an archive from a .yant file (exported on this or another PC)">⤒ Import archive…</button></h4>
    <input type="file" id="arc-file" accept=".yant,.zip" hidden>
    ${ARC.list.length ? `<p class="muted arc-sub">Choose an archive to open it. Archives stay in this list when they are opened.
      <b>Export</b> saves an archive as a .yant file – it contains switch outputs and configurations (no passwords): keep it confidential.</p>` : ""}
    <div class="arc-list">${rows || '<p class="muted">No archives yet.</p>'}</div>
    ${danger}
    <div class="row-btn"><span class="grow"></span><button type="button" id="arc-close">Close</button></div>`;
  $("arc-close").onclick = () => $("dlg-archive").close();
  $("arc-import").onclick = () => $("arc-file").click();
  $("arc-file").onchange = () => { const f = $("arc-file").files[0]; if (f) arcImport(f); };
  const go = $("arc-go");
  if (go) go.onclick = arcArchive;
  const nm = $("arc-name");
  if (nm) {
    nm.oninput = () => { ARC.name = nm.value; };
    nm.onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); arcArchive(); } };
  }
}

async function openArchive() {
  ARC.confirm = null; ARC.del = null; ARC.discard = false; ARC.name = null;
  try { await arcFetch(); } catch (e) { alert("Server unreachable"); return; }
  arcRender();
  if (!$("dlg-archive").open) $("dlg-archive").showModal();
  const nm = $("arc-name");
  if (nm) { nm.focus(); nm.select(); }
}

async function arcArchive() {
  if (ARC.busy) return;
  const name = (ARC.name || "").trim();
  if (!name) return arcRender({ kind: "err", text: "Enter a name for the archive." });
  ARC.busy = true; arcRender();
  try {
    await arcPost("/api/archive", { name });
  } catch (e) {
    ARC.busy = false; await arcFetch().catch(() => {});
    arcReload().catch(() => {});
    return arcRender({ kind: "err", text: e.message });
  }
  ARC.busy = false;
  $("dlg-archive").close();
  await arcReload();
}

async function arcRestore(id) {
  if (ARC.busy) return;
  ARC.busy = true; arcRender();
  try {
    await arcPost("/api/archive/restore", { id });
  } catch (e) {
    ARC.busy = false; ARC.confirm = null; await arcFetch().catch(() => {});
    arcReload().catch(() => {});      // part of the files may have moved: show what is there now
    return arcRender({ kind: "err", text: e.message });
  }
  ARC.busy = false; ARC.confirm = null;
  $("dlg-archive").close();
  await arcReload();
}

async function arcDelete(id) {
  if (ARC.busy) return;
  ARC.busy = true; arcRender();
  let msg;
  try {
    const j = await arcPost("/api/archive/delete", { id });
    msg = { kind: "ok", text: `Archive “${j.deleted.name}” deleted.` };
    if (ARC.name === j.deleted.name) ARC.name = null;   // it suggested the deleted archive's name: new default
  } catch (e) {
    msg = { kind: "err", text: e.message };
  }
  ARC.busy = false; ARC.del = null;
  await arcFetch().catch(() => {});
  arcRender(msg);
  arcEmpty();                                // empty plan: update "Restore an archive (n)"
}

async function arcImport(file) {
  if (ARC.busy) return;
  ARC.busy = true; arcRender({ kind: "", text: `Importing “${file.name}” …` });
  let msg;
  try {
    const r = await busyUpload("/api/archive/import", file,
      { "Content-Type": "application/octet-stream", "X-YANT-Upload": "1" }, "Importing archive …");
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || `Import failed (${r.status})`);
    msg = { kind: "ok", text: `Archive “${j.imported.name}” imported${j.imported.switches ? ` (${j.imported.switches} switches)` : ""}. Restore it to open it.` };
  } catch (e) {
    msg = { kind: "err", text: e.message };
  }
  ARC.busy = false;
  await arcFetch().catch(() => {});
  arcRender(msg);
  arcEmpty();
}

function arcExport(id) {
  const a = document.createElement("a");
  a.href = `/api/archive/export?id=${encodeURIComponent(id)}`;
  a.download = "";
  document.body.appendChild(a); a.click(); a.remove();
}

async function arcDiscard() {
  if (ARC.busy) return;
  ARC.busy = true; arcRender();
  try {
    await arcPost("/api/data/discard", { confirm: true });
  } catch (e) {
    ARC.busy = false; ARC.discard = false; await arcFetch().catch(() => {});
    arcReload().catch(() => {});
    return arcRender({ kind: "err", text: e.message });
  }
  ARC.busy = false; ARC.discard = false;
  $("dlg-archive").close();
  await arcReload();
}

// after archive / restore: plan, sidebar and selection from scratch
async function arcReload() {
  S.sel = null; S.data = null;
  load.prompted = true;            // no automatic scan dialog – the empty plan offers it
  await load(true);
}

// empty plan: offer the archives next to "Set up the first scan"
async function arcEmpty() {
  try { await arcFetch(); } catch (e) { return; }
  const b = $("empty-arc");
  if (!b) return;
  b.hidden = !ARC.list.length;
  if (ARC.list.length) { b.textContent = `Restore an archive (${ARC.list.length}) …`; b.onclick = openArchive; }
}

$("btn-archive").onclick = openArchive;
$("dlg-archive").addEventListener("click", (e) => {
  const b = e.target.closest("button");
  if (!b || b.disabled) return;
  const only = (k, v) => { ARC.confirm = ARC.del = null; ARC.discard = false; if (k) ARC[k] = v; arcRender(); };
  if (b.dataset.arcRestore) only("confirm", b.dataset.arcRestore);
  else if (b.dataset.arcDel) only("del", b.dataset.arcDel);
  else if (b.dataset.arcExport) arcExport(b.dataset.arcExport);
  else if (b.id === "arc-discard") only("discard", true);
  else if (b.dataset.arcNo) only(null);
  else if (b.dataset.arcYes) arcRestore(b.dataset.arcYes);
  else if (b.dataset.arcDelyes) arcDelete(b.dataset.arcDelyes);
  else if (b.id === "arc-discard-yes") arcDiscard();
});

// ---------------------------------------------------------------- delete all data (scan dialog), e.g. before handing
// the tool on: current map and logs always; archives, network settings and host keys if ticked
async function wipeOpen() {
  const d = $("dlg-wipe");
  ["wipe-arc", "wipe-set", "wipe-keys"].forEach((i) => ($(i).checked = false));
  $("wipe-confirm").value = ""; $("wipe-go").disabled = true; $("wipe-msg").hidden = true;
  const nSw = S.data ? S.data.nodes.filter((n) => n.managed).length : 0;
  $("wipe-cur").textContent = S.data ? `(${nSw} switches, scan ${String(S.data.generated || "").replace("T", " ")})` : "(none)";
  $("wipe-arc-n").textContent = "";
  d.showModal();
  $("wipe-confirm").focus();
  try { await arcFetch(); $("wipe-arc-n").textContent = `(${ARC.list.length})`; } catch (e) { /* count only */ }
}
async function wipeGo() {
  if ($("wipe-confirm").value.trim() !== "DELETE") return;
  $("wipe-go").disabled = true;
  const m = $("wipe-msg");
  m.hidden = true;
  let j;
  try {
    const r = await fetch("/api/data/wipe", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ confirm: "DELETE", archives: $("wipe-arc").checked, settings: $("wipe-set").checked,
        host_keys: $("wipe-keys").checked }) });
    j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || `Failed (${r.status})`);
  } catch (e) {
    m.className = "msg err"; m.textContent = e.message; m.hidden = false;
    $("wipe-go").disabled = false;
    return;
  }
  $("dlg-wipe").close();
  if ($("dlg-scan").open) $("dlg-scan").close();
  await arcReload();
  if (typeof lookNote === "function") {
    lookNote(`All data deleted${j.settings && j.settings.length ? " – network settings reset" : ""}.`);
  }
}
$("scan-wipe").onclick = wipeOpen;
$("wipe-cancel").onclick = () => $("dlg-wipe").close();
$("wipe-go").onclick = wipeGo;
$("wipe-confirm").addEventListener("input", (e) => ($("wipe-go").disabled = e.target.value.trim() !== "DELETE"));
$("wipe-form").addEventListener("submit", (e) => { e.preventDefault(); wipeGo(); });

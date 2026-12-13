/* YANT – scan profiles: the settings of the scan dialog under a name (inventory.yaml, 'scan_profiles:').
   Passwords are never part of a profile – neither sent nor stored. Choosing a profile fills the dialog; if it starts
   somewhere else than the last scan, YANT offers to archive the current map before the scan replaces it. */
"use strict";

const PRF = { list: [], cur: null, last: null, start0: "", manage: false, go: false, arc: "" };
const prfList = (v) => (Array.isArray(v) ? v : String(v || "").split(/[,;\n]+/)).map((x) => String(x).trim()).filter(Boolean);
// one comparable form for the dialog and for saved profiles
function prfNorm(p) {
  return { scan_mode: p.scan_mode === "ips" ? "ips" : "cdp", seeds: prfList(p.seeds), targets: prfList(p.targets), scope: prfList(p.scope),
    skip_hosts: prfList(p.skip_hosts), target_neighbors: !!p.target_neighbors, max_hops: String(p.max_hops == null ? "" : p.max_hops).trim(),
    read_routing: !!p.read_routing, wlc: String(p.wlc || "").trim(), username: String(p.username || "").trim(), jump_host: String(p.jump_host || "").trim(),
    jump_user: String(p.jump_user || "").trim(), workers: +p.workers || 8, login_protection: p.login_protection || "normal" };
}
const prfForm = () => prfNorm(formBody());                  // prfNorm leaves the passwords out
const prfGet = (name) => PRF.list.find((p) => p.name === name) || null;
const prfSame = (a, b) => JSON.stringify(prfNorm(a)) === JSON.stringify(prfNorm(b));
const prfStart = (p) => { const n = prfNorm(p); return JSON.stringify([n.scan_mode, (n.scan_mode === "ips" ? n.targets : n.seeds).map((x) => x.toLowerCase()).sort()]); };
const prfDay = (iso) => {
  const d = new Date(iso); if (!iso || isNaN(d)) return "";
  return d.toDateString() === new Date().toDateString() ? "today" : d.toLocaleDateString([], { day: "2-digit", month: "2-digit", year: "numeric" });
};
function prfInfo(p) {
  const s = prfNorm(p), n = (k, one, many) => `${k} ${k === 1 ? one : many}`;
  return [s.scan_mode === "ips" ? `IP list, ${n(s.targets.length, "entry", "entries")}` : `Seed ${s.seeds.join(", ") || "–"}`,
    s.scan_mode === "cdp" && s.scope.length ? n(s.scope.length, "network", "networks") : "", s.jump_host ? "jumphost" : "",
    s.read_routing ? "routing on" : "routing off"].filter(Boolean).join(" · ");
}

// ---------------------------------------------------------------- drawing
function prfErr(t) { $("prf-msg").textContent = t || ""; $("prf-msg").hidden = !t; }
function prfDraw() {
  const p = prfGet(PRF.cur), dirty = p && !prfSame(p.settings, prfForm());
  $("prf-sel").innerHTML = `<span>${p ? esc(p.name) : `<span class="muted">${PRF.list.length ? "No profile selected" : "No profiles yet"}</span>`}${dirty ? ' <small class="prf-ch">changed</small>' : ""}</span>${IC.chev || "▾"}`;
  $("prf-save").hidden = !p; $("prf-save").disabled = !dirty;
  $("prf-new").textContent = PRF.list.length ? "Save as new" : "Save as profile";
}
function prfMenu(open) {
  const m = $("prf-menu");
  if (!open) PRF.manage = false;
  m.hidden = !open; $("prf-sel").setAttribute("aria-expanded", open ? "true" : "false");
  if (!open) return;
  m.innerHTML = PRF.manage
    ? PRF.list.map((p, i) => `<div class="prf-it edit"><input data-i="${i}" maxlength="60" value="${esc(p.name)}" aria-label="Profile name" autocomplete="off">
        <button type="button" class="sm" data-ren="${i}">Rename</button><button type="button" class="sm danger-o" data-del="${i}">Delete</button></div>`).join("") +
      `<button type="button" class="prf-it prf-mng" data-done="1"><span></span><span>Done</span></button>`
    : (PRF.list.map((p, i) => `<button type="button" class="prf-it${p.name === PRF.cur ? " on" : ""}" data-pick="${i}"><span>${p.name === PRF.cur ? "✓" : ""}</span>
        <span>${esc(p.name)}<small>${esc(prfInfo(p.settings))}</small></span><small title="Last scan with this profile">${esc(prfDay(p.used))}</small></button>`).join("") ||
        `<p class="muted prf-none">Fill in the dialog once and save it as a profile. Passwords are never stored.</p>`) +
      (PRF.list.length ? `<button type="button" class="prf-it prf-mng" data-mng="1"><span></span><span>Manage profiles</span></button>` : "");
}
$("prf-menu").addEventListener("click", async (e) => {
  const b = e.target.closest("button"); if (!b) return;
  e.stopPropagation();
  const d = b.dataset;
  if (d.pick !== undefined) { const p = PRF.list[+d.pick]; prfMenu(false); return prfApply(p); }
  if (d.mng) { PRF.manage = true; return prfMenu(true); }
  if (d.done) { PRF.manage = false; return prfMenu(true); }
  if (d.ren !== undefined) {
    const p = PRF.list[+d.ren], v = $("prf-menu").querySelector(`input[data-i="${d.ren}"]`).value.trim();
    if (v === p.name) return;
    if (await prfPost({ action: "rename", name: p.name, new_name: v })) { if (PRF.cur === p.name) PRF.cur = (PRF.list.find((x) => x.name.toLowerCase() === v.replace(/\s+/g, " ").toLowerCase()) || {}).name || null; prfDraw(); prfMenu(true); }
  }
  if (d.del !== undefined) {
    const p = PRF.list[+d.del];
    if (!confirm(`Delete the profile “${p.name}”? Scan data and archives stay.`)) return;
    if (await prfPost({ action: "delete", name: p.name })) { if (PRF.cur === p.name) PRF.cur = null; if (!PRF.list.length) PRF.manage = false; prfDraw(); prfMenu(true); }
  }
});
$("prf-menu").addEventListener("keydown", (e) => {      // Enter in a name field renames – without this it would start the scan
  if (e.key !== "Enter" || e.target.tagName !== "INPUT") return;
  e.preventDefault(); e.stopPropagation();
  $("prf-menu").querySelector(`[data-ren="${e.target.dataset.i}"]`).click();
});
$("prf-sel").onclick = (e) => { e.stopPropagation(); prfNameBox(false); prfErr(""); prfMenu($("prf-menu").hidden); };
$("dlg-scan").addEventListener("click", (e) => { if (!e.target.closest("#prf-menu")) prfMenu(false); });
$("dlg-scan").addEventListener("cancel", (e) => { if (!$("prf-menu").hidden) { e.preventDefault(); prfMenu(false); } });      // Esc closes the menu first

// ---------------------------------------------------------------- save
async function prfPost(body) {
  let r, j = {};
  try {
    r = await fetch("/api/scan-profile", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    j = await r.json().catch(() => ({}));
  } catch (e) { prfErr("Server unreachable"); return false; }
  if (!r.ok) { prfErr(j.error || "The profile could not be saved"); return false; }
  PRF.list = j.profiles || []; PRF.last = j.scan_profile || null; prfErr("");
  return true;
}
$("prf-save").onclick = async () => { if (await prfPost({ action: "update", name: PRF.cur, settings: prfForm() })) prfDraw(); };
function prfNameBox(open) { $("prf-name").hidden = !open; if (open) { $("prf-in").value = ""; $("prf-in").focus(); } }
$("prf-new").onclick = () => { prfErr(""); prfNameBox(true); };
$("prf-in-no").onclick = () => { prfNameBox(false); prfErr(""); };
async function prfCreate() {
  const name = $("prf-in").value.trim().replace(/\s+/g, " ");
  if (await prfPost({ action: "create", name, settings: prfForm() })) { PRF.cur = name; prfNameBox(false); prfDraw(); }
}
$("prf-in-ok").onclick = prfCreate;
$("prf-in").onkeydown = (e) => {
  if (e.key === "Enter") { e.preventDefault(); prfCreate(); }          // not "Start scan"
  if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); $("prf-in-no").click(); }
};

// ---------------------------------------------------------------- choose: fill the dialog
function prfApply(p) {
  const s = prfNorm(p.settings), J = (v) => v.join(", ");
  $("f-seeds").value = J(s.seeds); $("f-targets").value = J(s.targets); $("f-scope").value = J(s.scope); $("f-skip").value = J(s.skip_hosts);
  $("f-hops").value = s.max_hops; $("f-tnb").checked = s.target_neighbors; $("f-routing").checked = s.read_routing;
  $("f-wlc").value = s.wlc; $("f-user").value = s.username; $("f-jhost").value = s.jump_host; $("f-juser").value = s.jump_user;
  document.querySelector(`input[name="f-smode"][value="${s.scan_mode}"]`).checked = true;
  $("f-pw").value = $("f-en").value = $("f-jpw").value = "";       // typed for another network
  JTRUST = ""; $("f-jtrust-box").hidden = true;
  document.querySelectorAll("#scan-form .bad").forEach((x) => x.classList.remove("bad"));
  WK_MAX = Math.max(WK_MAX, s.workers); $("f-workers").max = WK_MAX;
  setWorkers(s.workers, !SPEED[s.workers]); setLP(s.login_protection);
  applyScanMode();
  // another network: a quick scan would poll the switches of the current map
  const m = document.querySelector(`input[name="f-mode"][value="${prfStart(s) !== PRF.start0 ? "full" : "quick"}"]`); if (m) m.checked = true;
  PRF.cur = p.name; PRF.go = false; PRF.arc = ""; $("prf-ask").hidden = true;
  prfDraw();
  if (!SET.demo) $(s.username ? "f-pw" : "f-user").focus();
}

// ---------------------------------------------------------------- start: archive the current map first?
function prfNeedsAsk() {
  return !PRF.go && PRF.cur && S.data && S.data.nodes.some((n) => n.managed) && prfStart(prfForm()) !== PRF.start0;
}
const prfOfMap = () => { const p = prfGet(PRF.last); return p && prfStart(p.settings) === PRF.start0 ? p.name : ""; };
function prfAsk() {
  const b = $("prf-ask"), n = S.data.nodes.filter((x) => x.managed).length;
  b.hidden = false;
  b.innerHTML = `<b>This profile starts somewhere else than the last scan.</b><br>The current network map${prfOfMap() ? ` (${esc(prfOfMap())})` : ""} with ${n} polled device${n === 1 ? "" : "s"} will be replaced once the scan has finished. If the scan fails, it stays.
    <div class="prf-askb"><button type="button" class="primary" id="prf-a1">Archive it and scan</button><button type="button" id="prf-a2">Scan without archiving</button><button type="button" id="prf-a3">Cancel</button></div>`;
  const go = () => { PRF.go = true; b.hidden = true; $("scan-form").requestSubmit(); };
  $("prf-a3").onclick = () => { b.hidden = true; };
  $("prf-a2").onclick = () => { PRF.arc = ""; go(); };
  $("prf-a1").onclick = async () => {
    b.querySelectorAll("button").forEach((x) => (x.disabled = true));
    try { await arcFetch(); } catch (e) { b.hidden = true; return msg(`No scan started: ${e.message}`, "err"); }
    const o = arcOpen();        // the server archives the map when the scan has succeeded
    PRF.arc = o ? o.name : `${prfOfMap() || "Network map"} · ${String(S.data.generated || "").slice(0, 10)}`;
    go();
  };
  b.scrollIntoView({ block: "nearest" });
}

// ---------------------------------------------------------------- hooks into the scan dialog (app.js)
(function () {
  const _body = formBody;
  formBody = function () { return Object.assign(_body(), { profile: PRF.cur || "", archive: PRF.arc }); };
  const _open = openScan;
  openScan = async function () {
    await _open();
    PRF.list = SET.profiles || []; PRF.last = SET.scan_profile || null; PRF.cur = PRF.last; PRF.go = false; PRF.arc = ""; PRF.manage = false;
    // where the current map started (it may come from a restored archive); no map: the saved settings
    PRF.start0 = prfStart(S.data && (S.data.seeds || S.data.targets) ? S.data : SET);
    $("prf-ask").hidden = true; prfNameBox(false); prfErr(""); prfMenu(false); prfDraw();
  };
  $("btn-scan").onclick = openScan;
  const _busy = setBusy;
  setBusy = function (b) { _busy(b); ["prf-sel", "prf-new", "prf-save"].forEach((id) => ($(id).disabled = b)); if (!b) prfDraw(); };
  const _sub = $("scan-form").onsubmit;
  $("scan-form").onsubmit = async function (e) {
    e.preventDefault();
    if (!validate()) return;
    if (prfNeedsAsk()) return prfAsk();
    $("prf-ask").hidden = true;
    return _sub.call(this, e);
  };
  ["input", "change", "click"].forEach((ev) => $("sv-full").addEventListener(ev, () => prfDraw()));
})();

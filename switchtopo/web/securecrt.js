/* YANT – Export -> SecureCRT sessions: the polled devices (no APs) as sessions for SecureCRT, with options and a
   preview of the folder tree. The server builds the file (securecrt.py); no passwords. */
"use strict";

const CRT = (() => {
  const d = { folders: "tier", name: "host", host: "ip", user: null, np: false, fmt: "xml", top: "YANT" };
  try { return Object.assign(d, JSON.parse(localStorage.getItem("st.crt") || "{}")); } catch (e) { return d; }
})();
const crtSave = () => { try { localStorage.setItem("st.crt", JSON.stringify(CRT)); } catch (e) { /* private mode */ } };
let crtSeq = 0;

function crtQuery() {
  const p = new URLSearchParams({ folders: CRT.folders, name: CRT.name, host: CRT.host, user: CRT.user || "",
    np: CRT.np ? "1" : "0", top: CRT.top || "YANT" });
  return p.toString();
}

async function openSecureCRT() {
  if (!S.data) return;
  if (CRT.user === null) {          // first time: the username of the scan
    try { const s = await (await fetch("/api/settings")).json(); CRT.user = s.username || ""; } catch (e) { CRT.user = ""; }
  }
  let dlg = $("dlg-crt");
  if (!dlg) {
    dlg = document.createElement("dialog");
    dlg.id = "dlg-crt";
    dlg.className = "wide crt";
    document.body.appendChild(dlg);
  }
  const seg = (k, opts) => `<div class="seg" data-k="${k}">${opts.map(([v, t]) =>
    `<button type="button" data-v="${v}" class="${CRT[k] === v ? "on" : ""}">${t}</button>`).join("")}</div>`;
  dlg.innerHTML = `<h3>SecureCRT sessions</h3>
    <div class="crt-grid">
      <div class="crt-opts">
        <span class="lbl">Folders</span>${seg("folders", [["tier", "by tier"], ["model", "by model"], ["flat", "flat"]])}
        <span class="lbl">Session name</span>${seg("name", [["host", "hostname"], ["host_ip", "hostname (IP)"]])}
        <span class="lbl">Connect to</span>${seg("host", [["ip", "IP address"], ["dns", "hostname (DNS)"]])}
        <span class="lbl">Username</span><input id="crt-user" type="text" maxlength="64" placeholder="none – SecureCRT asks" value="${esc(CRT.user || "")}">
        <span class="lbl">Devices</span><label class="chk"><input type="checkbox" checked disabled> polled</label>
        <span></span><label class="chk"><input type="checkbox" id="crt-np" ${CRT.np ? "checked" : ""}> also seen, not polled (switches, routers, WLCs)</label>
        <span class="lbl">Top folder</span><input id="crt-top" type="text" maxlength="60" value="${esc(CRT.top || "YANT")}">
        <span class="lbl">Format</span>${seg("fmt", [["xml", "XML (Import Settings)"], ["csv", "CSV (import script)"]])}
        <span></span><small id="crt-fmt-hint"></small>
      </div>
      <div class="crt-prev"><div class="crt-ph">Preview</div><div id="crt-tree" class="muted">…</div></div>
    </div>
    <p class="muted crt-note">No passwords are exported. The import adds a folder; your existing SecureCRT sessions stay as they are.</p>
    <div class="row-btn"><span class="grow"></span><button type="button" id="crt-cancel">Cancel</button>
      <button type="button" id="crt-go" class="primary">Export</button></div>`;
  dlg.querySelectorAll(".seg button").forEach((b) => (b.onclick = () => {
    const k = b.parentElement.dataset.k;
    CRT[k] = b.dataset.v;
    b.parentElement.querySelectorAll("button").forEach((x) => x.classList.toggle("on", x === b));
    crtSave(); crtPreview();
  }));
  let t = null;
  const typed = () => { CRT.user = $("crt-user").value.trim(); CRT.top = $("crt-top").value.trim() || "YANT"; crtSave();
    clearTimeout(t); t = setTimeout(crtPreview, 250); };
  $("crt-user").oninput = typed; $("crt-top").oninput = typed;
  $("crt-np").onchange = (e) => { CRT.np = e.target.checked; crtSave(); crtPreview(); };
  $("crt-cancel").onclick = () => dlg.close();
  $("crt-go").onclick = () => {
    const a = document.createElement("a");
    a.href = `/api/securecrt.${CRT.fmt === "csv" ? "csv" : "xml"}?${crtQuery()}`;
    document.body.appendChild(a); a.click(); a.remove();
    dlg.close();
  };
  dlg.showModal();
  crtPreview();
}

async function crtPreview() {
  const seq = ++crtSeq;
  $("crt-fmt-hint").textContent = CRT.fmt === "csv"
    ? "For VanDyke's script ImportArbitraryDataFromFileToSecureCRTSessions (Script → Run)."
    : "In SecureCRT: File → Import Settings, choose the file, import.";
  let p;
  try { p = await (await fetch(`/api/securecrt/preview?${crtQuery()}`)).json(); } catch (e) { return; }
  if (seq !== crtSeq || !$("crt-tree")) return;
  const MAX = 4;
  const ex = p.excluded || {};
  const left = [ex.aps ? `${ex.aps} APs` : "", ex.phones ? `${ex.phones} phones` : "",
    ex.not_polled ? `${ex.not_polled} not polled` : "", ex.no_ip ? `${ex.no_ip} without IP` : ""].filter(Boolean);
  $("crt-tree").innerHTML = `${p.folders.map((f) => `<div class="crt-f">${esc(f.path)} <span class="muted">(${f.sessions.length})</span></div>` +
      f.sessions.slice(0, MAX).map((s) => `<div class="crt-s">${esc(s.name)} <span class="muted">${esc(s.host)}</span></div>`).join("") +
      (f.sessions.length > MAX ? `<div class="crt-s muted">… ${f.sessions.length - MAX} more</div>` : "")).join("")
    || '<div class="muted">No devices</div>'}
    ${left.length ? `<div class="muted crt-ex">Not included: ${esc(left.join(", "))}, end devices</div>` : ""}`;
  $("crt-go").textContent = `Export ${p.count} session${p.count === 1 ? "" : "s"}`;
  $("crt-go").disabled = !p.count;
}

/* "Open SSH" (device card and right-click menu): an ssh:// link – Windows opens it with the program registered for
   SSH links (SecureCRT, PuTTY, WinSCP …). Username: the one of the SecureCRT dialog, else the one of the scan. */
let sshUser = "";
fetch("/api/settings").then((r) => r.json()).then((s) => { sshUser = s.username || ""; }).catch(() => {});
const SSH_TYPES = new Set(["switch", "router", "wlc", "firewall", "stp_switch", "unknown"]);
const canSSH = (n) => !SHARED && !!n && !!n.ip && !String(n.id).startsWith("inf:") && (n.managed ? n.type !== "ap" : SSH_TYPES.has(n.type));
function sshUrl(n) {
  const u = (CRT.user !== null && CRT.user !== undefined && CRT.user !== "" ? CRT.user : sshUser).trim();
  const host = String(n.ip).includes(":") ? `[${n.ip}]` : String(n.ip);
  return `ssh://${u ? encodeURIComponent(u) + "@" : ""}${host}`;
}
function openSSH(n) {
  if (!canSSH(n)) return;
  const a = document.createElement("a");
  a.href = sshUrl(n);
  document.body.appendChild(a); a.click(); a.remove();
}
const SSH_TIP = "Opens an SSH connection with the program Windows uses for ssh:// links (e.g. SecureCRT)";
document.addEventListener("click", (e) => {
  const b = e.target.closest("#side [data-ssh]");
  if (b) openSSH(byId(b.dataset.ssh));
});

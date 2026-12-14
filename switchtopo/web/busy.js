/* YANT – busy indicator: a small bar under the header with what is being done ("Loading network map …",
   "Archiving …", "Exporting to draw.io …") and, where it can be measured, how far it is in % (download of the
   answer, upload of a file, steps of the work in the browser). While only the server works (no measure), the
   bar runs without a number. Shown for every request to the server that takes longer than a moment
   (except the polling during a scan and the saving of positions), and for longer work in the browser (busyRun). */
"use strict";

const BUSY = { n: 0, list: [], timer: null };

// status text per request; null: no indicator (polling, quick saves while dragging)
function busyText(url, method) {
  const u = String(url).replace(/^https?:\/\/[^/]+/, "").split("?")[0];
  const post = method && method.toUpperCase() !== "GET";
  if (/^\/api\/(topology|discover\/status|config\/status|endpoints\/search|layout(\/routing)?$|discover\/skip)/.test(u)) return null;   // topology: load()
  const T = [
    [/^\/api\/archives/, "Loading archives …"],
    [/^\/api\/archive\/restore/, "Opening archive …"],
    [/^\/api\/archive\/export/, "Exporting archive …"],
    [/^\/api\/archive\/import/, "Importing archive …"],
    [/^\/api\/archive\/delete/, "Deleting archive …"],
    [/^\/api\/archive$/, post ? "Archiving the network map …" : "Loading archive …"],
    [/^\/api\/config\/zip/, "Packing running configs …"],
    [/^\/api\/config\/fetch/, "Fetching running configs from the switches …"],
    [/^\/api\/config\/file/, "Loading running config …"],
    [/^\/api\/export\/html/, "Building the HTML file …"],
    [/^\/api\/export\//, "Exporting …"],
    [/^\/api\/layout\/auto/, "Arranging the devices …"],
    [/^\/api\/poe\/refresh/, "Refreshing PoE data …"],
    [/^\/api\/routing\/table/, "Loading routing table …"],
    [/^\/api\/routing\//, "Calculating the path …"],
    [/^\/api\/rescan/, "Starting rescan …"],
    [/^\/api\/discover$/, "Starting scan …"],
    [/^\/api\/discover\/cancel/, "Stopping scan …"],
    [/^\/api\/test/, "Testing the connection …"],
    [/^\/api\/(inventory|settings)/, post ? "Saving settings …" : "Loading settings …"],
    [/^\/api\/logs/, "Loading logs …"],
    [/^\/api\/device-ip\/test/, "Testing the connection …"],
    [/^\/api\/device/, "Saving device data …"],
    [/^\/api\/data\/discard/, "Discarding the network map …"],
    [/^\/api\/data\/wipe/, "Deleting all data …"],
    [/^\/api\/(override|loop)/, "Saving …"],
    [/^\/api\/about/, "Loading …"],
  ];
  const hit = T.find(([rx]) => rx.test(u));
  return hit ? hit[1] : /^\/api\//.test(u) ? (post ? "Saving …" : "Loading …") : null;
}

function busyEl() {
  let el = document.getElementById("busy");
  if (!el) {
    el = document.createElement("div");
    el.id = "busy";
    el.hidden = true;
    el.setAttribute("role", "status");
    el.setAttribute("aria-live", "polite");
    el.innerHTML = '<span class="bz-spin"></span><span class="bz-t"></span><b class="bz-p"></b><i class="bz-bar"></i>';
    if (el.showPopover) el.setAttribute("popover", "manual");      // top layer: also above an open dialog
    document.body.appendChild(el);
  }
  return el;
}
function busyDraw() {
  const el = busyEl();
  const cur = BUSY.list[BUSY.list.length - 1];
  const pop = !!el.showPopover;
  if (!cur) {
    el.hidden = true;
    if (pop && el.matches(":popover-open")) el.hidePopover();
    return;
  }
  el.querySelector(".bz-t").textContent = cur.text + (BUSY.list.length > 1 ? ` (+${BUSY.list.length - 1})` : "");
  const known = cur.pct != null;
  el.querySelector(".bz-p").textContent = known ? `${Math.floor(cur.pct)} %` : "";
  el.classList.toggle("det", known);
  el.querySelector(".bz-bar").style.width = known ? `${cur.pct}%` : "";
  el.hidden = false;
  if (pop) {         // again on top, in case a dialog opened meanwhile
    try { if (el.matches(":popover-open")) el.hidePopover(); el.showPopover(); } catch (e) { /* not supported */ }
  }
}
// start: returns the function that ends it; end.set(pct, text) shows the progress (pct null: not known).
// Shown only after a short moment, so quick actions do not flicker.
function busyStart(text, delay = 250) {
  const item = { text, pct: null };
  BUSY.list.push(item);
  clearTimeout(BUSY.timer);
  BUSY.timer = setTimeout(() => { BUSY.shown = true; busyDraw(); }, delay);
  let ended = false;
  const end = () => {
    if (ended) return;
    ended = true;
    BUSY.list = BUSY.list.filter((x) => x !== item);
    if (!BUSY.list.length) { clearTimeout(BUSY.timer); BUSY.shown = false; }
    busyDraw();
  };
  end.set = (pct, txt) => {
    if (ended) return;
    item.pct = pct == null ? null : Math.max(0, Math.min(100, pct));
    if (txt) item.text = txt;
    if (BUSY.shown) busyDraw();
  };
  return end;
}
// a moment for the browser to paint the bar (between steps of synchronous work)
const busyPaint = () => new Promise((r) => setTimeout(r, 0));

// progress of the download of an answer: onPct(0..100). The server sends X-Body-Length (size before gzip),
// as the browser counts unpacked bytes. Without a size nothing is reported. Resolves when the answer is complete.
function busyTrack(r, onPct) {
  const total = +(r.headers.get("X-Body-Length") || (!r.headers.get("Content-Encoding") && r.headers.get("Content-Length")) || 0);
  const body = r.clone().body;
  if (!body || !total) return r.clone().arrayBuffer().then(() => onPct(100), () => {});
  const rd = body.getReader();
  let got = 0;
  const step = () => rd.read().then(({ done, value }) => {
    if (done) { onPct(100); return; }
    got += value.length;
    onPct(100 * got / total);
    return step();
  });
  return step().catch(() => {});
}

// upload of a file with progress (fetch cannot report it): resolves to {ok, status, json()}
function busyUpload(url, file, headers, text) {
  const end = busyStart(text, 0);
  end.set(0);
  return new Promise((res, rej) => {
    const x = new XMLHttpRequest();
    x.open("POST", url);
    for (const [k, v] of Object.entries(headers || {})) x.setRequestHeader(k, v);
    x.upload.onprogress = (e) => { if (e.lengthComputable) end.set(95 * e.loaded / e.total); };
    x.upload.onload = () => end.set(null, text.replace(/ …$/, "") + " – the server unpacks it …");
    x.onload = () => { end(); res({ ok: x.status >= 200 && x.status < 300, status: x.status, json: async () => JSON.parse(x.responseText || "{}") }); };
    x.onerror = () => { end(); rej(new Error("Upload failed")); };
    x.send(file);
  });
}
// longer work in the browser: show the text first, then run (sync or async); fn gets the progress setter
// (set(pct, text)) for work done in steps
function busyRun(text, fn) {
  const end = busyStart(text, 0);
  BUSY.shown = true;
  return new Promise((res, rej) => setTimeout(async () => {
    try { res(await fn(end.set)); } catch (e) { rej(e); } finally { end(); }
  }, 30));
}

// every request to the server: indicator while it runs
(function busyFetch() {
  const orig = window.fetch.bind(window);
  window.fetch = function (input, init) {
    const url = typeof input === "string" ? input : (input && input.url) || "";
    const method = (init && init.method) || (input && input.method) || "GET";
    const text = busyText(url, method);
    if (!text) return orig(input, init);
    const end = busyStart(text);
    return orig(input, init).then((r) => {
      busyTrack(r, (p) => end.set(p)).then(end, end);   // until the whole answer has arrived (large maps, ZIP files)
      return r;
    }, (e) => { end(); throw e; });
  };
})();

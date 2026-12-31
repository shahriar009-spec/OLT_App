importScripts("config.js");

const ERP = ERP_URL;   // from config.js
const recent = new Map();    // tabId -> { number, at }   (same number again within 60 s is ignored)
const latest = new Map();    // tabId -> id of the newest request (older answers are dropped)
const choices = new Map();   // tabId -> customers list shown in "choose"
let seq = 0;

function show(tabId, payload) {
  chrome.tabs.sendMessage(tabId, { type: "render", payload }, { frameId: 0 }).catch(() => {});
}

function clean(s) {
  return s.replace(/<[^>]*>/g, " ").replace(/&nbsp;/g, " ").replace(/&amp;/g, "&").replace(/&lt;/g, "<")
          .replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#0?39;/g, "'").replace(/\s+/g, " ").trim();
}

// ---- number -> customers, straight from the ERP (uses the browser's ERP login cookie)
async function erpFind(number) {
  const url = ERP + ERP_SEARCH + "?fetch-type=globalSearch&key=clintcontactno&value=" + encodeURIComponent(number);
  const r = await fetch(url, {
    credentials: "include",
    headers: { "X-Requested-With": "XMLHttpRequest", "Accept": "application/json, text/javascript, */*; q=0.01" },
  });
  if ([401, 403, 419].includes(r.status) || /\/login/.test(r.url)) throw new Error("login");
  if (!r.ok) throw new Error("http " + r.status);
  const page = await r.text();
  const found = [], seen = new Set();
  const rows = page.matchAll(/<tr[^>]*class="[^"]*global-search-result-row[^"]*"[^>]*>([\s\S]*?)<\/tr>/gi);
  for (const m of rows) {
    const cells = {};
    for (const c of m[1].matchAll(/<td[^>]*data-label="([^"]+)"[^>]*>([\s\S]*?)<\/td>/gi)) {
      const k = c[1].trim().toLowerCase();
      if (!(k in cells)) cells[k] = clean(c[2]);
    }
    const idm = (cells.id || "").match(/\d+/);
    if (!idm || seen.has(idm[0])) continue;
    seen.add(idm[0]);
    found.push({ id: idm[0], username: cells.username || "", name: cells.name || "",
                 status: cells.status || "", pop: cells.pop || "" });
  }
  if (!found.length && /name=["']password["']/i.test(page)) throw new Error("login");
  found.sort((a, b) => (b.status.toLowerCase() === "enabled") - (a.status.toLowerCase() === "enabled"));
  return found;
}

// ---- ask the OLT app (Info in Short). The app answers as a stream of JSON lines:
//      "partial" lines (ERP details, online status) come first, the last line is the final answer.
async function callApp(body, onPartial) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 150000);
  try {
    const r = await fetch(BRIDGE_URL + "/lookup", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Key": BRIDGE_KEY },
      body: JSON.stringify(body),
      signal: ctl.signal,
    });
    if (r.status === 403) return { state: "error", msg: "Wrong key. Copy the key from .olt_tool\\bridge_key.txt into config.js and reload the extension." };
    const reader = r.body.getReader(), dec = new TextDecoder();
    let buf = "", last = null;
    const take = (line) => {
      line = line.trim();
      if (!line) return;
      let o;
      try { o = JSON.parse(line); } catch (e) { return; }
      if (o.partial) { if (onPartial) onPartial(o); } else last = o;
    };
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let i;
      while ((i = buf.indexOf("\n")) >= 0) { take(buf.slice(0, i)); buf = buf.slice(i + 1); }
    }
    take(buf);
    return last || { state: "error", msg: "The OLT app gave no final answer." };
  } catch (e) {
    return { state: "error", unreachable: !ctl.signal.aborted,
             msg: ctl.signal.aborted ? "The OLT search took too long." : "Cannot reach the OLT app. Is it open?" };
  } finally {
    clearTimeout(timer);
  }
}

async function openCustomer(tabId, id, number, c) {
  const alive = () => latest.get(tabId) === id;
  let card = { state: "ok", number, info: "", note: "Searching the OLT ...",
    customer: { id: c.id, name: c.name, user_id: c.username, area: c.status, pop: c.pop, package: "", expire: "", online: "" } };
  show(tabId, card);                                    // from the browser's own ERP search: instant
  const p = await callApp({ customer_id: c.id }, (part) => {
    card = { ...part, number };                         // full ERP details + online status from the app
    if (alive()) show(tabId, card);
  });
  if (!alive()) return;
  if (p.state === "ok") show(tabId, { ...p, number });
  else show(tabId, { ...card, note: p.unreachable ? "OLT app is closed: Info in Short is not available. Open the app and press Refresh." : (p.msg || "Error") });
}

async function handle(tabId, number, pickId) {
  const id = ++seq;
  latest.set(tabId, id);
  const alive = () => latest.get(tabId) === id;

  if (pickId) {                                   // the person chose one of several customers
    const c = (choices.get(tabId) || []).find((x) => x.id === pickId);
    if (c) return openCustomer(tabId, id, number, c);
    show(tabId, { state: "searching", number });
    const p = await callApp({ customer_id: pickId });
    if (alive()) show(tabId, { ...p, number });
    return;
  }

  show(tabId, { state: "searching", number });
  let list = null;
  try { list = await erpFind(number); } catch (e) { list = null; }
  if (!alive()) return;

  if (list === null) {                            // browser is not logged in to the ERP -> the app does everything
    const p = await callApp({ phone: number }, (part) => { if (alive()) show(tabId, { ...part, number }); });
    if (p.unreachable) p.msg = "The ERP is not logged in in this browser and the OLT app is closed. Log in to the ERP, then press Refresh.";
    if (alive()) show(tabId, { ...p, number });
    return;
  }
  if (list.length === 0) return show(tabId, { state: "none", number });
  if (list.length > 1) {
    choices.set(tabId, list);
    return show(tabId, { state: "choose", customers: list, number });
  }
  openCustomer(tabId, id, number, list[0]);
}

chrome.runtime.onMessage.addListener((msg, sender) => {
  const tabId = sender.tab && sender.tab.id;
  if (tabId == null || !msg) return;
  if (msg.type === "number") {
    const r = recent.get(tabId);
    if (r && r.number === msg.number && Date.now() - r.at < 60000) return;
    recent.set(tabId, { number: msg.number, at: Date.now() });
    handle(tabId, msg.number);
  } else if (msg.type === "refresh") {
    recent.set(tabId, { number: msg.number, at: Date.now() });
    handle(tabId, msg.number);
  } else if (msg.type === "pick") {
    handle(tabId, msg.number, msg.id);
  }
});

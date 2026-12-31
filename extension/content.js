(() => {
  // iHelp: dial box  #MDPhonENumbeR  (main page)  and the User Information popup  #phone  (inside iframe#popupFrame)
  const SELECTORS = ["#MDPhonENumbeR", "#phone"];
  const MOBILE = /^1?(?:(?:\+|00)?88)?01\d{9}$/;   // 01..., 8801..., +8801..., 008801..., and the same with the dial prefix 1 in front (1 01700000000). Spaces, dashes, brackets are removed first.
  let last = "", seen = "";

  function readNumber() {
    for (const sel of SELECTORS) {
      const el = document.querySelector(sel);
      if (el && el.value) {
        const d = el.value.replace(/[\s\-().]/g, "");
        if (MOBILE.test(d)) return d.slice(-11);
      }
    }
    return "";
  }

  function poll() {
    const n = readNumber();
    if (!n) { last = ""; seen = ""; return; }
    if (n === seen && n !== last) {          // the same number on two polls in a row = stable
      last = n;
      try { chrome.runtime.sendMessage({ type: "number", number: n }); } catch (e) {}
    }
    seen = n;
  }
  setInterval(poll, 350);  // same number on 2 polls in a row (0.7 s) = stable

  if (window !== window.top) return;         // the card is drawn in the top page only

  // ---------------- card (Shadow DOM, so iHelp's CSS cannot break it)
  let host = null, root = null, body = null;
  const CSS = `
    :host { all: initial; }
    .card { position: fixed; left: 10px; bottom: 10px; width: 360px; max-height: 70vh; overflow: auto; z-index: 2147483647;
            background: #fff; color: #111827; border: 2px solid #0f766e; border-radius: 8px; box-shadow: 0 6px 24px rgba(0,0,0,.35);
            font: 13px/1.4 Arial, sans-serif; }
    .bar { display: flex; align-items: center; gap: 6px; background: #0f766e; color: #fff; padding: 6px 8px; position: sticky; top: 0; }
    .bar b { flex: 1; font-size: 13px; }
    button { cursor: pointer; border: 0; border-radius: 4px; padding: 3px 8px; font-size: 12px; }
    .bar button { background: #ccfbf1; color: #134e4a; }
    .pad { padding: 8px 10px; }
    .who { font-weight: bold; margin-bottom: 2px; }
    .meta { color: #4b5563; font-size: 12px; margin-bottom: 6px; }
    pre { margin: 0; white-space: pre-wrap; word-break: break-word; font: 12px/1.45 Consolas, monospace; background: #f3f4f6; padding: 6px; border-radius: 4px; }
    .note { color: #b45309; margin-top: 6px; }
    .err { color: #b91c1c; }
    .row { display: block; width: 100%; text-align: left; background: #f0fdfa; border: 1px solid #99f6e4; margin: 4px 0; padding: 6px; }
    .row:hover { background: #ccfbf1; }
  `;

  function ensure() {
    if (host && document.documentElement.contains(host)) return;
    host = document.createElement("div");
    root = host.attachShadow({ mode: "closed" });
    const st = document.createElement("style"); st.textContent = CSS; root.appendChild(st);
    body = document.createElement("div"); body.className = "card"; root.appendChild(body);
    document.documentElement.appendChild(host);
  }
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };

  function frame(title, number, copyText) {
    body.textContent = "";
    const bar = el("div", "bar"); bar.appendChild(el("b", "", title));
    if (number) { const b = el("button", "", "Refresh"); b.onclick = () => chrome.runtime.sendMessage({ type: "refresh", number }); bar.appendChild(b); }
    if (copyText) { const c = el("button", "", "Copy"); c.onclick = () => navigator.clipboard.writeText(copyText).catch(() => {}); bar.appendChild(c); }
    const x = el("button", "", "\u00d7"); x.onclick = () => { host.remove(); host = null; }; bar.appendChild(x);
    body.appendChild(bar);
    const pad = el("div", "pad"); body.appendChild(pad);
    return pad;
  }

  function render(p) {
    ensure();
    const n = p.number || "";
    if (p.state === "searching") {
      frame("OLT Info", null).appendChild(el("div", "", "Searching the ERP and the OLT ... (a few seconds)"));
    } else if (p.state === "none") {
      frame("OLT Info", n).appendChild(el("div", "", "No customer in the ERP has this number."));
    } else if (p.state === "error") {
      frame("OLT Info", n).appendChild(el("div", "err", p.msg || "Error"));
    } else if (p.state === "choose") {
      const pad = frame("Choose the customer", n);
      pad.appendChild(el("div", "meta", (p.customers || []).length + " customers have this number:"));
      (p.customers || []).forEach((c) => {
        const b = el("button", "row", `ID ${c.id}  |  ${c.username}  |  ${c.status || "-"}\n${c.name}  |  ${c.pop}`);
        b.style.whiteSpace = "pre-wrap";
        b.onclick = () => chrome.runtime.sendMessage({ type: "pick", id: c.id, number: n });
        pad.appendChild(b);
      });
    } else if (p.state === "ok") {
      const c = p.customer || {};
      const pad = frame("OLT Info", n, p.info || "");
      pad.appendChild(el("div", "who", `${c.name || "-"}   (ID ${c.id || "-"}, ${c.user_id || "-"})`));
      pad.appendChild(el("div", "meta", [c.area, c.pop, c.package, c.online, c.expire && "Exp " + c.expire].filter(Boolean).join("  |  ")));
      if (p.info) {
        if (p.olt || p.port) pad.appendChild(el("div", "meta", [p.olt, p.port].filter(Boolean).join("  |  ")));
        pad.appendChild(el("pre", "", p.info));
      }
      if (p.note) pad.appendChild(el("div", "note", p.note));
    }
  }

  chrome.runtime.onMessage.addListener((msg) => { if (msg && msg.type === "render") render(msg.payload); });
})();

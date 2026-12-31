"""
iHelp bridge for OLT Finder App  (put this file in the SAME folder as olt_app_m.py)

A tiny local web server, only for the browser extension on THIS PC (127.0.0.1, secret key needed).
The extension sends the caller's number (or a chosen customer ID); the app does what you do by hand:
  number -> ERP customer -> ONU SN -> OLT(s) of the customer's area -> "Info in Short" text -> back to the extension.

Safety: the number is used for the ERP search only; it is never saved or logged. The ERP secret / password is never sent
to the browser (only name, ID, user ID, area, POP, package, expiry, online state and the Info in Short text).
The key is in  ~/.olt_tool/bridge_key.txt  (copy it into the extension's config.js).
"""
import hmac
import json
import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PORT = 8765
KEY_FILE = Path.home() / ".olt_tool" / "bridge_key.txt"
_LOCK = threading.Lock()          # one OLT search at a time


def _on_main(app, fn, timeout=90):
    """Runs fn in the Tk thread (the app's own queue) and waits for the answer."""
    box, ev = {}, threading.Event()

    def run():
        try:
            box["v"] = fn()
        except Exception as e:
            box["e"] = e
        ev.set()

    app.post(run)
    if not ev.wait(timeout):
        raise RuntimeError("the app window did not answer (is a dialog waiting for you?)")
    if "e" in box:
        raise box["e"]
    return box["v"]


def _area_olts(erp, olts, d):
    """Same rule as AI Analyze: OLTs whose name has the customer's area / POP words."""
    area, pop = str(d.get("area") or ""), str(d.get("pop") or "")
    keys = []
    if area.strip():
        tail = area.split("-", 1)[-1]
        keys.append(erp._norm(tail))
        keys += [erp._norm(w) for w in re.split(r"[^A-Za-z0-9]+", tail) if len(w) >= 4]
    keys += [erp._norm(w) for w in re.split(r"[^A-Za-z0-9]+", pop) if len(w) >= 5]
    keys = [k for i, k in enumerate(keys) if k and k not in keys[:i]]
    hit = []
    for k in keys:
        hit = [o for o in olts if k in erp._norm(o["name"])]
        if hit:
            break
    if not hit:
        for k in keys:
            hit = [o for o in olts if erp._fuzzy_name(k, o["name"])]
            if hit:
                break
    return [o for o in hit if o.get("host")]


def _ensure_client(app, F):
    """Builds the ERP client from the saved email / password, without asking and without a first Fetch."""
    erp = app.erp
    if getattr(erp, "client", None) is not None:
        return erp.client

    def make():
        email = app.settings.get(erp._email_key(), "")
        pw = erp.pw
        if email and not pw and F.keyring:
            try:
                pw = F.keyring.get_password(F.ERP_KEYRING, f"{erp.prov_var.get()}:{email}")
            except Exception:
                pw = None
        if not (email and pw):
            return None
        erp.pw = pw
        key = (erp.prov_var.get(), email)
        if erp.client is None or erp.client_key != key:
            erp.client, erp.client_key = F.ERP_PROVIDERS[key[0]](email, pw), key
        return erp.client

    return _on_main(app, make)


def _fmt_online(on):
    """ERP 'online?' answer -> 'Online - 4m' / 'Online' / 'Offline' / '' (not known)."""
    if "client_ip" not in on:
        return ""
    if not on["client_ip"]:
        return "Offline"
    up = str(on.get("uptime") or "").strip()
    return f"Online - {up}" if up else "Online"


def lookup(app, F, req, emit=None):
    """req = {'phone': '01XXXXXXXXX'} or {'customer_id': '12345'}  ->  dict for the extension.
    Speed: the ERP 'online?' check (the slow one: the ERP asks the Mikrotik) runs at the same time as the OLT search,
    and the OLT search reads only the commands that 'Info in Short' needs."""
    emit = emit or (lambda p: None)      # emit(partial) = send a first answer to the extension before the OLT search ends
    erp = app.erp
    client = _ensure_client(app, F)
    if client is None:
        return {"state": "error", "msg": "No saved ERP login. In the OLT app, press Fetch once and choose "
                                         "Yes to 'Save in Windows Credential Manager'."}
    cid = str(req.get("customer_id") or "").strip()
    if not cid:
        found = F.erp_find_by_phone(client, str(req.get("phone") or ""))
        if not found:
            return {"state": "none"}
        if len(found) > 1:
            return {"state": "choose",
                    "customers": [{k: x.get(k, "") for k in ("id", "username", "name", "status", "pop")} for x in found]}
        cid = found[0]["id"]
    elif not re.fullmatch(r"\d{1,10}", cid):
        return {"state": "error", "msg": "bad customer ID"}

    try:
        d = client.lookup(cid, light=True)
    except TypeError:                                  # an older app file without the light lookup
        d = client.lookup(cid)
    page = d.pop("_page", None)
    on, th = {}, None
    cust = {"id": d.get("id", ""), "name": d.get("name", ""), "user_id": d.get("user_id", ""),
            "area": d.get("area", ""), "pop": d.get("pop", ""), "package": d.get("package", ""),
            "expire": d.get("expire", ""), "online": ""}
    out = {"state": "ok", "customer": cust, "info": "", "olt": "", "port": "", "note": ""}

    def show_partial():                                # the ERP part is ready: show it now, the OLT search comes later
        emit({"partial": True, "state": "ok", "customer": dict(cust), "info": "", "olt": "", "port": "",
              "note": "Searching the OLT ..."})
    show_partial()

    if page is not None and hasattr(client, "_online"):
        def ask_online():
            try:
                on.update(client._online(page))
                cust["online"] = _fmt_online(on)       # 'Online - 4m' appears as soon as the ERP answers
                show_partial()
            except Exception:
                on["failed"] = True
        th = threading.Thread(target=ask_online, daemon=True)
        th.start()

    def online_text(wait=12):
        if th is not None:
            th.join(wait)
            return _fmt_online(on)
        return "" if d.get("sum_note") else ("Online" if d.get("client_ip") else "Offline")

    def done():
        cust["online"] = online_text()
        return out

    key, mode = F.olt_clean(str(d.get("onu_mac") or "")), "sn"
    if not key:
        key, mode = F.olt_clean(str(d.get("router_mac") or "")), "mac"
    if not key and th is not None:                     # the live router MAC comes with the online answer
        th.join(12)
        key = F.olt_clean(str(on.get("router_mac") or ""))
    if not key:
        out["note"] = "The ERP has no ONU SN / Router MAC for this customer."
        return done()
    if (mode == "sn" and not F.SN_RE.match(key)) or (mode == "mac" and not F.mac_key(key)):
        out["note"] = f"The {'ONU SN' if mode == 'sn' else 'Router MAC'} from the ERP is not valid: {key}"
        return done()

    def snap():       # Tk values are read in the Tk thread only
        return {"user": app.user_var.get().strip() or F.DEFAULT_USER, "pw": app.get_password(),
                "olts": list(app.olts), "ticked": [o for o in app.selected_olts() if o.get("host")]}
    s = _on_main(app, snap)
    olts = _area_olts(erp, s["olts"], d) or s["ticked"]
    if not olts:
        out["note"] = "No OLT matches the customer's area. Tick the OLT(s) in the app's main window."
        return done()
    if not s["pw"]:
        out["note"] = "The OLT password is needed. Type it in the app, then press Refresh."
        return done()

    st = F.run_search(olts, [key], s["user"], s["pw"], lambda m: None, mode, fast=True)
    hits = [h for h in st.hits if not h.get("pon_only")]
    if not hits:
        why = "; ".join(f"{k}: {v}" for k, v in list(st.errors.items()) + list(st.skipped.items()))[:300]
        out["note"] = f"The ONU {key} was not found on {len(olts)} OLT(s)" + (f" ({why})" if why else "") + "."
        return done()
    h = hits[0]
    lines = [x for x in F.short_info_lines(h) if x.strip() and not x.startswith("--- Info")]
    out["info"] = "\n".join(lines)
    out["olt"] = str(h.get("olt", ""))
    try:
        out["port"] = F.hit_iface(h)
    except Exception:
        pass
    return done()


def _make_handler(app, F, key, port):
    kb = key.encode()
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):            # no logging: numbers must not leave a trace
            pass

        def _send(self, code, obj):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _ok(self):
            k = (self.headers.get("X-Key") or "").encode("utf-8", "ignore")
            return self.headers.get("Host", "") in hosts and hmac.compare_digest(k, kb)

        def do_GET(self):
            if self.path == "/ping" and self._ok():
                self._send(200, {"ok": True})
            else:
                self._send(403, {"state": "error", "msg": "forbidden"})

        def do_POST(self):
            if self.path != "/lookup" or not self._ok():
                self._send(403, {"state": "error", "msg": "forbidden (wrong key?)"})
                return
            try:
                n = int(self.headers.get("Content-Length") or 0)
                req = json.loads(self.rfile.read(min(n, 4096)) or b"{}")
            except Exception:
                self._send(400, {"state": "error", "msg": "bad request"})
                return
            # answer as a stream of JSON lines: "partial" lines (the ERP part, the online status) come first,
            # the last line (without "partial") is the final answer with the OLT 'Info in Short'
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            wl, closed = threading.Lock(), [False]

            def write(obj):
                try:
                    self.wfile.write((json.dumps(obj) + "\n").encode("utf-8"))
                    self.wfile.flush()
                except Exception:
                    pass

            def emit(p):
                with wl:
                    if not closed[0]:
                        write(p)
            with _LOCK:
                try:
                    out = lookup(app, F, req, emit)
                except Exception as e:
                    msg = F.err_text(e) if hasattr(F, "err_text") else str(e)
                    out = {"state": "error", "msg": msg}
            with wl:
                closed[0] = True
                write(out)

    return H


def start(app, F, port=PORT):
    KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    key = KEY_FILE.read_text().strip() if KEY_FILE.exists() else ""
    if not key:
        key = secrets.token_hex(16)
        KEY_FILE.write_text(key)
    try:
        srv = ThreadingHTTPServer(("127.0.0.1", port), _make_handler(app, F, key, port))
    except OSError:
        app.set_status(f"iHelp bridge: port {port} is already used (is the app open twice?). The iHelp card will not work.")
        return None
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    def warm():                                   # log in to the ERP now, so the first call is fast
        try:
            c = _ensure_client(app, F)
            if c is not None and not getattr(c, "logged_in", False):
                c.login()
        except Exception:
            pass
    threading.Thread(target=warm, daemon=True).start()
    app.set_status(f"iHelp bridge is ready on 127.0.0.1:{port}")
    return srv

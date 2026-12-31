"""
OLT Finder App  (one file)
--------------------------
Base app: find an ONU by SN / MAC on BDCOM GPON (Telnet) and Huawei MA5800 (SSH), PON status,
PON monitor, output find bar.

Added features:
  1. "Today Losi" box (top right corner)
       - How many ONUs went down TODAY and are still down (LOSi + Offline). Dying Gasp is not counted.
       - Red = more than 0.  Green = 0.  Grey = not checked yet, or the check failed / not sure.
       - Click the box to see Area (OLT) -> PON -> ONU. It updates every 15 minutes.
  2. Tabs (like a browser): the strip at the top of the window. "+" (or Ctrl+T) opens a new tab = one more complete window of the app (own ticked
       OLTs, Customer box, search and terminal), so you can handle several customers at the same time. The first tab ("OLT App") stays; the
       other tabs close with "x" (or Ctrl+W, or a middle click). The tab shows the customer's name after Fetch. The Today Losi box, the global
       hotkeys and the iHelp bridge are in the first tab only. The "AI Analyze" button is kept but has no function.
  3. Huawei MAC Address (display mac-address port F/S/P ont ID) runs BEFORE 'interface gpon F/S'.
     New mode "PON + ONU (manual)": pick OLT(s), type PON + ONU, see the details (BDCOM and Huawei).
  4. Fixes: Huawei Online / Offline count, Huawei Port Check runs by itself, cleaner output.

  5. Customer (ERP) box: type a Customer ID (or a mobile number: 01XXXXXXXXX / +8801XXXXXXXXX) -> name, user id, area, POP, ONU MAC, Client IP (Online / Offline), last login pass, NAS, logins in 3 min. The ONU MAC goes into the
     search box by itself. Router MAC: BDCOM uses the last 4 digits of whatever you paste (or only 4 typed),
     Huawei needs the full MAC (written xxxx-xxxx-xxxx for the OLT, whatever format you paste).

  6. V.Sol OLT (web page, HTTP/HTTPS - no Telnet/SSH): search by ONU SN/MAC or router MAC, ONU Info / Status / Deregister History /
     Power / MAC / Port, Reboot, manual PON + ONU, PON monitor and Today Losi. The 9 V.Sol OLTs are added by themselves
     (group "V.Sol OLT"). The same user / password as the other OLTs is used for the web login.

  7. Highlighters (button above the output): your own words + colours (LOS, DyingGasp ... any text, any colour, hex code or picker),
     a built-in "Yesterday" row that follows the calendar, and the yellow "Highlight date" (today). Saved in settings.json.
  8. Terminal settings (button above the output): ready themes (Classic = the old look, Ubuntu, Kali, Kali root, Parrot, Parrot root,
     Dracula, Catppuccin), colours, prompt format ({userhost} {user} {olt} {path} {device} {nl}), font, size, cursor. Saved in settings.json.

  9. Customer ID Fetch does NOT open the Token window by itself any more. Press the Token button when you need it.
 10. PON Reboot button (next to Token, restricted): choose BDCOM / Huawei / V.Sol, tick the areas (OLTs), 'All PON' or 'Selective PON'
     (1,3,5-8) per area; the ONUs are rebooted one by one and the window shows area / PON / ONU. Password asked before every run
     (Set / Change / Reset Password; the default password PON_REBOOT_DEFAULT_PASS is in the code and always works in Reset).
 12. EPON OLT (EPON OLTs, Telnet): added by themselves (group "EPON OLT", IP 192.0.2.1 / 192.0.2.2).
     Search by ONU MAC (PON 1..16 one by one), ONU Info / Power / MAC / Reboot, manual PON + ONU. Router MAC search is not possible.
 11. Hotkeys: Ctrl+Alt+W types the user name, Ctrl+Alt+E types the password, in the box where the cursor is
     (search box, User box, any entry, or the terminal line). Texts are in App2.HOTKEYS.
     They also work in ANY other program (Xshell, browser, Notepad ...) while this app is running (Windows, GlobalHotkeys).

 13. WhatsApp (Today Losi window): "Send to WhatsApp" sends the Losi list (Area -> PON -> ONU) of each area (OLT) to the
     WhatsApp group of that area. "WhatsApp setup": gateway address (WAHA, runs on a PC / server) and Area (OLT) -> group name.
     A confirm box shows every area and group before anything is sent. Saved in settings.json ("whatsapp").

 14. Huawei VLAN button (next to PON Reboot, Huawei OLT only): the steps of the PDF 'Huawei Onu VLAN', now in 3 clicks.
     "1. Auto Find": 'display ont autofind all' -> list of connected ONUs (SN + PON). Click the ONU (one ONU is picked by itself).
     Then the app reads 'display ont info summary <PON>' and shows the free ONU IDs: you choose the ONU ID, type the User ID
     (filled from the Customer (ERP) box when it has it).
     "3. Add ONU + VLAN" (one confirm box): by-sn check, ONU ID check, service-port check (this ONU has none yet), ont add, native-vlan, service-port,
     verify. VLAN / service-port / gemport come from the PDF table. If a step fails, a pop-up tells you which one and why.
     Auto Find also checks every found SN: an ONU that is already added is shown red with PON, ONU ID, User ID and state
     (one row for each ONU ID), and can be removed with "Delete selected ONU".
     "Show Summary" (PON number): the full 'display ont info summary <PON>' in a new window + the free ONU IDs.
     "Delete ONU" (PON + ONU ID, confirm box with the ONU's SN / User ID): undo service-port port 0/1/P ont N (config mode; the OLT asks y/n, the app answers y), then ont delete
     (interface gpon 0/1), then verify.

Run:  python OLT_Finder_App.py      (this is the only file you need)
Safety: only 'show' / 'display' commands, reboot/reset only by button + confirm,
        the Huawei VLAN window also sends exact configuration commands (ont add / native-vlan / service-port, and undo service-port / ont delete), confirm box,
        every command is written to ~/.olt_tool/audit.log (without passwords).
"""
import re
import os
import sys
import difflib
import hashlib
import hmac
import bisect
import json
import time
import queue
import socket
import ssl
import getpass
import threading
import atexit
import configparser
import html as html_lib
import http.cookiejar
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, date, timedelta
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

try:
    import tkinter as tk
    from tkinter import ttk, messagebox, simpledialog, filedialog, colorchooser
    import tkinter.font as tkfont
except ImportError:           # headless/test
    tk = None

try:
    import keyring            # optional: to save the password in Windows Credential Manager
except ImportError:
    keyring = None

try:
    import paramiko           # needed for Huawei (SSH)
except ImportError:
    paramiko = None

HOME = Path.home()
# ---------------------------------------------------------------- local configuration (never commit config.json)
def _load_config():
    base = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
    try:
        return json.loads((base / "config.json").read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return {}


CONFIG = _load_config()
ERP_SEARCH = CONFIG.get("erp_search_path", "/search")
ERP_TOKENS = CONFIG.get("erp_token_path", "/tokens/")


DATA_DIR = HOME / ".olt_tool"
OLT_FILE = DATA_DIR / "olts.json"
SETTINGS_FILE = DATA_DIR / "settings.json"
AUDIT_FILE = DATA_DIR / "audit.log"
KEYRING_SERVICE = "olt_finder"
# True: an ONU MAC / SN or Router MAC is searched on ALL selected OLTs (not only until the first hit).
SEARCH_ALL_OLTS = True

MAX_WORKERS = 12              # maximum number of OLTs to log in to at the same time (was 5: every batch of 5 OLTs waited for its slowest one)
DEFAULT_USER = CONFIG.get("default_user", "admin")
SN_RE = re.compile(r"^[A-Za-z0-9:\-_.]{4,32}$")

# PON monitor: LOSi / LOS / LOBi (whole words only, case does not matter)
LOSI_RE = re.compile(r"\b(?:losi?|lobi)\b", re.I)
DYING_RE = re.compile(r"dying[\s_-]*gasp", re.I)
# Huawei ONU Info: the cut ends at the first line matching this (case does not matter)
HW_INFO_END = re.compile(r"fiber\s*router", re.I)
# opt-in 'Dying Gasp check': runs this command for each Offline ONU (title from PROFILES)
CAUSE_RE = re.compile(r"(?i)(?:down\s*-?\s*cause|dereg\w*\s*reason)")
CAUSE_CMD_TITLE = {"huawei": "10 time basic-info", "bdcom": "ONU Info"}
DG_MAX = 30                                # maximum number of ONUs to check the cause for, per PON (slow)
MONITOR_CMD_TITLE = "PON Summary"     # the PROFILES command used to get the ONU list of a PON
MIN_AUTO_SEC = 20                          # shortest auto refresh interval


# ---------------------------------------------------------------- helpers
def err_text(e):
    name = type(e).__name__
    if isinstance(e, ConnectionRefusedError):
        return "connection refused (are the IP/port correct?)"
    if isinstance(e, (socket.timeout, TimeoutError)):
        if str(e) and str(e) != "timed out":
            return f"timeout: {e}"
        return "timeout (cannot reach the OLT or it is not responding)"
    if isinstance(e, socket.gaierror):
        return "could not understand the host/IP"
    if name == "AuthenticationException":
        return "login failed (wrong username/password?)"
    if name == "SSHException":
        return f"SSH error: {e}"
    msg = str(e).splitlines()[0] if str(e) else ""
    return f"{name}: {msg}" if msg else name


def audit(olt_name, cmd):
    try:
        DATA_DIR.mkdir(exist_ok=True)
        with open(AUDIT_FILE, "a", encoding="utf-8") as f:
            f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S}\t{getpass.getuser()}\t{olt_name}\t{cmd}\n")
    except Exception:
        pass


def olt_key(o):
    return f"{o.get('group', '')}/{o['name']}"


def guess_vendor(name):
    n = name.lower()
    if re.search(r"switch|router|firewall|mikrotik|\blan\b|\bwan\b", n):
        return "other"            # not an OLT, not supported by this tool
    if re.search(r"huawei|huwaei", n):
        return "huawei"
    if re.search(r"v[-. ]?sol", n):
        return "vsol"
    if "epon" in n:
        return "epon"
    return "bdcom"


def hex12(text):
    return re.sub(r"[^0-9a-fA-F]", "", str(text)).lower()


# Router MAC typed by the agent: any format is fine (AA:BB:CC:00:11:22, aabb.cc00.1122, AABB-CC00-1122, ccbabd66f01d ...)
_MAC_INPUT = (
    re.compile(r"(?<![0-9a-f])(?:[0-9a-f]{2}[:\-]){5}[0-9a-f]{2}(?![0-9a-f])", re.I),
    re.compile(r"(?<![0-9a-f])[0-9a-f]{4}[.\-:\s][0-9a-f]{4}[.\-:\s][0-9a-f]{4}(?![0-9a-f])", re.I),
    re.compile(r"(?<![0-9a-f])[0-9a-f]{12}(?![0-9a-f])", re.I),
)
# MACs inside an OLT table line (no plain space separator, so a VLAN number can not be mixed in)
_MAC_LINE = (
    re.compile(r"(?<![0-9a-f])[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}(?![0-9a-f])", re.I),    # BDCOM
    re.compile(r"(?<![0-9a-f])[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}(?![0-9a-f])", re.I),        # Huawei
    re.compile(r"(?<![0-9a-f])(?:[0-9a-f]{2}[:\-]){5}[0-9a-f]{2}(?![0-9a-f])", re.I),
)


def mac_of(text):
    """The MAC in the text as 12 lowercase hex digits. '' if there is no valid MAC."""
    t = str(text)
    for rx in _MAC_INPUT:
        m = rx.search(t)
        if m:
            return hex12(m.group(0))
    h = hex12(t)
    return h if len(h) == 12 else ""


def mac_tail4(text):
    """Only a PART of the MAC: 4 to 11 hex digits, for example 'CDC4', 'cd-c4' or '450d.cdc4'
    (BDCOM uses the last 4 of it). Other characters are not allowed. '' if it is not that."""
    t = str(text).strip()
    if not re.fullmatch(r"[0-9a-fA-F][0-9a-fA-F.:\-\s]*", t):
        return ""
    h = hex12(t)
    return h if 4 <= len(h) <= 11 else ""


def mac_key(text):
    """What the agent typed -> 12 hex digits (full MAC, any format) or 4 to 11 hex digits (only a part, the
    end of the MAC). '' if it is neither."""
    return mac_of(text) or mac_tail4(text)


def macs_in_line(line):
    return [hex12(m.group(0)) for rx in _MAC_LINE for m in rx.finditer(str(line))]


def mac_in_line(mac, line):
    """mac = 12 digits (the full MAC must be in the line) or fewer (the line's MAC must END with them)."""
    if not mac:
        return False
    found = macs_in_line(line)
    return (mac in found) if len(mac) == 12 else any(f.endswith(mac) for f in found)


def olt_clean(text):
    """Same as the web app: remove anything inside () and the words Huawei/Bdcom/V.Sol."""
    text = re.sub(r"\([^)]*\)?", " ", str(text))
    text = re.sub(r"(?i)huawei|bdcom|v\.?\s?sol", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def huawei_sn_short(text):
    """'HWTC:4577CE9A' / 'ECOM-9D03FF9B' -> '4577CE9A' / '9D03FF9B' (the web app's h_sn)."""
    parts = [t for t in re.split(r"[:\-\s]+", str(text).strip()) if t]
    return re.sub(r"(?i)^(hwt[a-z]|htwc)", "", parts[-1]).upper() if parts else ""


def sn_variants_bdcom(sn):
    """First the SN as the user typed it; if not found, try HWTC:xxxx / HWTC-xxxx / HWTCxxxx."""
    sn = sn.strip()
    out = [sn]
    m = re.fullmatch(r"([A-Za-z]{4})[:\-]?([0-9A-Fa-f]{8})", sn)
    if m:
        pre, rest = m.group(1).upper(), m.group(2).upper()
        for sep in (":", "-", ""):
            v = f"{pre}{sep}{rest}"
            if v not in out:
                out.append(v)
    return out


def sn_variants_huawei(sn):
    """First the web app's format (last 8 hex), then raw, HWTC-xxxxxxxx, then 16-digit hex."""
    sn = sn.strip()
    out = []
    for v in (huawei_sn_short(sn), sn):
        if v and v not in out:
            out.append(v)
    m = re.fullmatch(r"([A-Za-z]{4})[:\-]?([0-9A-Fa-f]{8})", sn)
    if m:
        pre, rest = m.group(1).upper(), m.group(2).upper()
        for v in (f"{pre}-{rest}", pre.encode().hex().upper() + rest):
            if v not in out:
                out.append(v)
    return out


def natural_key(text):
    return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", str(text))]


def date_variants(text):
    """'26/10/2026', '2026-10-26', '26-10-2026' ... -> every format the OLT output may use.
    Returns None if the text is not a date."""
    t = str(text).strip()
    m = re.fullmatch(r"(\d{1,2})[/\-.](\d{1,2})[/\-.](\d{4})", t)
    if m:
        d, mo, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
    else:
        m = re.fullmatch(r"(\d{4})[/\-.](\d{1,2})[/\-.](\d{1,2})", t)
        if not m:
            return None
        y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
    try:
        dt = date(y, mo, d)
    except ValueError:
        return None
    return [f"{dt:%Y-%m-%d}", f"{dt:%d/%m/%Y}", f"{dt:%d-%m-%Y}", f"{dt:%Y/%m/%d}", f"{dt:%d.%m.%Y}"]


# ---------------------------------------------------------------- vendor profiles
BDCOM_ROW = re.compile(
    r"GPON(?P<slot>\d+)/(?P<pon>\d+):(?P<onu>\d+)\s+(?P<vid>\S+)\s+(?P<model>\S+)"
    r"\s+(?P<sn>\S+)\s+(?P<loid>\S+)"
    r"(?:\s+(?P<status>\S+)\s+(?P<cfg>\S+)\s+(?P<active>\d{4}-\d{2}-\d{2}\s+\S+))?")
BDCOM_IF = re.compile(r"GPON(\d+)/(\d+):(\d+)", re.I)
# One ONT row of Huawei 'display ont info summary': [F/S/P] ONT-ID  SN ...
HUAWEI_ROW = re.compile(r"^\s*(?:(\d+)\s*/\s*(\d+)\s*/\s*(\d+)\s+)?(\d{1,3})\s+([0-9A-Fa-f]{8,16})\b")


def parse_bdcom_sn(out):
    m = BDCOM_ROW.search(out)
    if not m:
        return None
    return {"frame": "", "slot": m.group("slot"), "pon": m.group("pon"), "onu": m.group("onu"),
            "model": m.group("model"), "loid": m.group("loid"), "sn": m.group("sn"),
            "status": m.group("status") or "", "active": m.group("active") or ""}


BDCOM_PORT = re.compile(r"GPON\s*(\d+)/(\d+):(\d+)(?:-(\d+))?", re.I)    # gpon0/2:65-1


def parse_bdcom_mac(out, mac12=""):
    """'show mac address-table | include <last 4>' output.
    mac12 = full MAC (12 digits: the full MAC must be in the line) or only the last 4 digits
    (the MAC in the line must end with them). Returns the PON/ONU port, or
    {'uplink': ...} if the MAC is only on a non-PON port such as tg0/4, or None."""
    uplink, found = None, []
    for line in str(out).splitlines():
        if not mac_in_line(mac12, line):
            continue
        m = BDCOM_PORT.search(line)
        if m:
            if (m.group(1), m.group(2), m.group(3)) not in [k for k, _m in found]:
                found.append(((m.group(1), m.group(2), m.group(3)), m))
            continue
        parts = line.split()
        if uplink is None:
            uplink = {"uplink": parts[-1] if parts else "?",
                      "vlan": parts[0] if parts and parts[0].isdigit() else ""}
    if found:
        m = found[0][1]
        warn = ""
        if len(mac12) < 12 and len(found) > 1:
            warn = (f"{len(found)} different ONUs have a MAC ending with these digits; the first one is shown. "
                    "Type more digits of the MAC to be sure")
        return {"frame": "", "slot": m.group(1), "pon": m.group(2), "onu": m.group(3),
                "uni": m.group(4) or "", "model": "", "loid": "", "sn": "", "status": "", "active": "",
                "warn": warn}
    return uplink


def parse_huawei(out, mac12=""):
    m = re.search(r"F/S/P\s*:\s*(\d+)\s*/\s*(\d+)\s*/\s*(\d+)", out)
    n = re.search(r"ONT-ID\s*:\s*(\d+)", out)
    if not (m and n):
        return None
    st = re.search(r"Run state\s*:\s*(\S+)", out)
    sn = re.search(r"\bSN\s*:\s*(\S+)", out)
    eq = re.search(r"Equipment-ID\s*:\s*(\S+)", out)
    return {"frame": m.group(1), "slot": m.group(2), "pon": m.group(3), "onu": n.group(1),
            "model": eq.group(1) if eq else "", "loid": "", "sn": sn.group(1) if sn else "",
            "status": st.group(1) if st else "", "active": ""}


# one row of 'display location':  SRV-P BUNDLE TYPE MAC  MAC-TYPE  F /S /P  VPI  VCI  VLAN
#   910  -  gpon aabb-cc00-1122 dynamic  0 /1 /9  10  2  1409      (VPI = ONT id)
HW_LOC_ROW = re.compile(
    r"(?P<srv>\d+)\s+(?P<bundle>\S+)\s+(?P<type>[A-Za-z0-9]+)\s+"
    r"(?P<mac>[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4})\s+(?P<mtype>\S+)\s+"
    r"(?P<f>\d+)\s*/\s*(?P<s>\d+)\s*/\s*(?P<p>\d+)\s+(?P<vpi>\d+)\s+(?P<vci>\d+)\s+(?P<vlan>\d+)", re.I)


def parse_huawei_location(out, mac12=""):
    """'display location' output -> PON (F/S/P) and ONT id (VPI). {'uplink': ...} if the MAC is on a non-GPON row."""
    uplink = None
    for line in str(out).splitlines():
        if not mac12 or mac12 not in macs_in_line(line):
            continue
        m = HW_LOC_ROW.search(line)
        if m and m.group("type").lower() == "gpon":
            return {"frame": m.group("f"), "slot": m.group("s"), "pon": m.group("p"), "onu": m.group("vpi"),
                    "model": "", "loid": "", "sn": "", "status": "", "active": ""}
        if uplink is None:
            uplink = {"uplink": re.sub(r"\s+", " ", line.strip()), "vlan": ""}
    return uplink


def bdcom_mac_cmds(mac12):
    last4 = mac12[-4:]
    out = [f"show mac address-table | include {last4.upper()}"]
    if last4.lower() != last4.upper():
        out.append(f"show mac address-table | include {last4.lower()}")
    return out


def huawei_mac_cmds(mac12):
    m = mac12.upper()
    return [f"display location {m[0:4]}-{m[4:8]}-{m[8:12]}"]


# ---------------------------------------------------------------- EPON OLT (vendor manual, Telnet)
# Commands from the vendor manual:
#   show ont info pon<N> all            ONU list of a PON (ONT ID, ONU MAC, Run state ...)
#   show mac-address ont pon<N> <ONU>   MACs learned on an ONU (router MAC)
#   show ont optical-info pon<N> all    power of all ONUs of a PON
#   configure terminal / interface pon<N> / ont reboot <ONU>     (reboot)
# The ONU is known by its MAC (0011.2233.4455), there is no SN. The OLT has no command to find an ONU MAC on
# all PONs, so the search asks PON 1, 2, 3 ... one by one. It does NOT stop at the first hit: every PON is read
# (it stops only at the first PON that gives an error = that PON does not exist).
EPON_GROUP = CONFIG.get("epon_group", "EPON OLT")
EPON_SEED = tuple(tuple(x) for x in CONFIG.get("epon_olts", []))
EPON_MAX_PON = 16                      # the search looks at PON 1 .. EPON_MAX_PON
EPON_ROW = re.compile(
    r"^\s*pon(?P<pon>\d+)\s+(?P<onu>\d+)\s+(?P<mac>[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})\s+(?P<flag>\S+)"
    r"\s+(?P<run>online|offline)\b(?:\s+(?P<cfg>\S+))?(?:\s+(?P<match>\S+))?", re.I | re.M)


def parse_epon_rows(text):
    """'show ont info pon1 all' -> [{pon, onu, mac (12 hex), run, cfg, match}]"""
    return [{"pon": m.group("pon"), "onu": m.group("onu"), "mac": hex12(m.group("mac")),
             "run": m.group("run").lower(), "cfg": m.group("cfg") or "", "match": m.group("match") or ""}
            for m in EPON_ROW.finditer(str(text))]


def epon_find(sh, olt, prof, key, mode, note=None):
    """Search an ONU MAC on PON 1, 2, 3 ... of an EPON OLT. A router MAC can not be searched (see note)."""
    if mode != "sn":
        if note:
            note(f"{olt['name']}: EPON OLT cannot search a router MAC on all PONs (it only has "
                 f"'show mac-address ont pon<N> <ONU>'). Search by ONU MAC, or use PON + ONU (manual).")
        return None
    mac = mac_key(key)
    if len(mac) != 12:
        return None
    hits = []                                          # every PON is looked at: do NOT stop at the first hit
    for pon in range(1, EPON_MAX_PON + 1):
        out = run_show(sh, olt, f"show ont info pon{pon} all")
        if DEV_ERR_RE.search(str(out or "")):          # this PON does not exist -> no more PONs
            break
        for r in parse_epon_rows(out):
            if r["mac"] == mac:
                m = f"{mac[0:4]}.{mac[4:8]}.{mac[8:12]}".upper()
                d = {"frame": "", "slot": "0", "pon": r["pon"], "onu": r["onu"], "model": "", "loid": "",
                     "sn": m, "status": r["run"], "active": ""}
                hits.append(make_hit(olt, key, d, out))
                break                                  # found on this PON: go on with the NEXT PON
    return hits or None                                # a LIST of hits (one per PON that has this MAC), or None


def _epon_trim(out, keep):
    """Keeps the table header and only the rows that keep(line) accepts. If no row matches, the output stays as it is."""
    lines = str(out).splitlines()
    cut = 0
    for i, ln in enumerate(lines[:12]):
        if re.match(r"^\s*=+(?:\s+=+)*\s*$", ln):
            cut = i + 1
    rows = [ln for ln in lines[cut:] if keep(ln)]
    return "\n".join(lines[:cut] + rows) if rows else str(out)


def epon_trim_info(out, hit):
    onu = re.escape(str(hit["onu"]))
    return _epon_trim(out, lambda ln: re.match(rf"^\s*pon\d+\s+{onu}\s", ln, re.I))


def epon_trim_power(out, hit):
    onu = re.escape(str(hit["onu"]))
    return _epon_trim(out, lambda ln: re.match(rf"^\s*{onu}\s", ln))


def huawei_trim_info(out, hit):
    """Huawei 'display ont info F/S/P ID': keep only from the 'F/S/P' line (START) to the END marker line.
    END = the first line that matches HW_INFO_END (default: 'Fiber router'). The END line itself is kept.
    If START is not found the output stays as it is. If END is not found, the cut is made at the next
    dashed separator line after START (or the whole rest of the output if there is none)."""
    try:
        hit["raw_info"] = str(out)            # the full text, for 'Info in Short' (Last up / down time ...)
    except Exception:
        pass
    lines = str(out).splitlines()
    start = next((i for i, ln in enumerate(lines) if re.search(r"F/S/P\s*:", ln)), None)
    if start is None:
        return str(out)
    end = next((i for i in range(start, len(lines)) if HW_INFO_END.search(lines[i])), None)
    if end is None:
        end = next((i - 1 for i in range(start + 1, len(lines)) if re.match(r"^\s*-{10,}\s*$", lines[i])),
                   len(lines) - 1)
    return "\n".join(ln.rstrip() for ln in lines[start:end + 1]).strip("\n")


def apply_epon_seed(olts):
    """EPON OLTs: add them, or fill the IP / port / Telnet / vendor if they are empty
    (an IP that you edited yourself is kept). Returns True if anything changed."""
    changed = False
    for name, host, port in EPON_SEED:
        cur = next((o for o in olts if o.get("name") == name), None)
        if cur is None:
            olts.append({"group": EPON_GROUP, "name": name, "host": host, "port": port,
                         "protocol": "TELNET", "vendor": "epon"})
            changed = True
            continue
        if not cur.get("host"):
            cur.update(host=host, port=port, protocol="TELNET")
            changed = True
        if cur.get("vendor") != "epon":
            cur["vendor"] = "epon"
            changed = True
    return changed


# ---------------------------------------------------------------- V.Sol OLT (web page: no Telnet / SSH)
# V.Sol is used through its web page (HTTP / HTTPS), like a browser. Only pages that READ data are opened;
# the only "write" is the Reboot button (GET onuauthinfo.html?who=1...), and it needs the popup confirm.
# VsolWeb answers the same kind of small commands as the other OLTs ("display vsol ..."), so search, details,
# manual PON+ONU, PON monitor, Today Losi and AI Analyze work with it without extra code.
VSOL_GROUP = "V.Sol OLT"
VSOL_URLS = tuple(tuple(x) for x in CONFIG.get("vsol_urls", []))


def vsol_seed_entries():
    out = []
    for name, url in VSOL_URLS:
        u = urllib.parse.urlsplit(url)
        https = u.scheme.lower() == "https"
        out.append({"group": VSOL_GROUP, "name": name, "host": u.hostname or "",
                    "port": u.port or (443 if https else 80),
                    "protocol": "HTTPS" if https else "HTTP", "vendor": "vsol"})
    return out


def apply_vsol_seed(olts):
    """Adds the V.Sol OLTs above to the list. If the same IP is already in the list (for example an old Xshell
    entry with Telnet), that entry is switched to V.Sol + HTTP/HTTPS instead of adding a second one.
    Returns True if anything changed."""
    changed = False
    for e in vsol_seed_entries():
        cur = next((o for o in olts if o.get("host") == e["host"]), None)
        if cur is None:
            if not any(olt_key(o) == olt_key(e) for o in olts):
                olts.append(dict(e))
                changed = True
            continue
        if cur.get("vendor") != "vsol" or str(cur.get("protocol") or "").upper() not in ("HTTP", "HTTPS"):
            cur.update(vendor="vsol", protocol=e["protocol"], port=e["port"])
            changed = True
    return changed


def olt_proto_problem(olt):
    """'' if the app can use this OLT, else the reason (shown in the 'skipped' list)."""
    vendor = olt.get("vendor", "bdcom")
    proto = str(olt.get("protocol") or "TELNET").upper()
    if vendor == "vsol":
        if proto not in ("HTTP", "HTTPS"):
            return "V.Sol works through its web page: set Protocol to HTTP or HTTPS (Edit OLT)"
        return ""
    if proto not in ("TELNET", "SSH"):
        return f"{proto} is not supported"
    if proto == "SSH" and paramiko is None:
        return "SSH needs 'pip install paramiko'"
    return ""


# --- reading the V.Sol HTML pages
_V_ROW = re.compile(r"<tr\b", re.I)
_V_CELL = re.compile(r"<t[dh]\b[^>]*>", re.I)
_V_CELL_END = re.compile(r"</t[dh]\s*>", re.I)
_V_ONU = re.compile(r"^[A-Za-z]*\s*(\d+)\s*/\s*(\d+)\s*:\s*(\d+)$")        # GPON0/2:5  -> slot 0, pon 2, onu 5
_V_MAC = re.compile(r"^(?:[0-9a-f]{2}[:\-]){5}[0-9a-f]{2}$", re.I)
_V_PORT = re.compile(r"^[A-Za-z]{2,5}\s*\d+(?:/\d+)*$")                       # LAN1


# ======================================================================================
# NOTE FOR WHOEVER EDITS THE V.Sol PARSERS (read this first)
#
# V.Sol OLTs are read from their web pages (VsolWeb), not with Telnet. The pages are HTML tables and the
# parsers below turn each <tr> into a list of cell texts. THE NUMBER OF COLUMNS IS NOT THE SAME ON EVERY OLT
# (it depends on the firmware / page family: onu*.html = older, gpononu*.html = newer).
#
# Problem seen on "Battery goli V.Sol" (2026-11-17):
#   - The ONU status page has ONE MORE column than the other OLTs. parse_vsol_status() used fixed positions
#     (register time = cell 5, deregister time = cell 6, reason = cell 7), so every value moved by one:
#     the "deregister time" showed 0000-00-00 00:00:00 and the "reason" showed a date.
#   - Result: no ONU was classified as LOSi / Dying Gasp (the PON monitor looks for LOS / "Power Off" in the
#     reason), so the monitor showed LOSi (0) while the OLT's web page showed LOSi ONUs.
#   - Fix: parse_vsol_status() now finds the columns by the DATE cells (register time, deregister time, then the
#     reason and the alive time follow the deregister time). It still falls back to the old fixed layout.
#   - The user confirmed that after this fix one OLT shows correct data.
#
# STILL FIXED-POSITION (same risk, but no problem has been seen so far): parse_vsol_auth (status, description,
#   model, profile, mode, SN), parse_vsol_power (Rx / Tx), parse_vsol_ports (link, speed, duplex).
#   parse_vsol_macs and parse_vsol_dereg look at the cell CONTENT (MAC address, pon:onu, date) so they are safe.
#   If a V.Sol OLT shows a wrong SN / status / Rx power, suspect a column shift first and make that parser find
#   its columns by content (like parse_vsol_status), not by position.
#
# HOW TO CHECK A V.Sol OLT: run the command "PON Status Raw (check)" (display vsol pon-raw {pon}). It prints every
#   cell of the status page for each ONU, with the Status of the ONU list in [brackets]. Compare it with the OLT's web page.
# ======================================================================================
def vsol_text(fragment):
    t = re.sub(r"(?is)<(script|style)\b.*?</\1\s*>", " ", str(fragment))
    t = re.sub(r"<[^>]*>", " ", t)
    return re.sub(r"\s+", " ", html_lib.unescape(t)).strip()


def vsol_rows(html):
    """Every <tr> of the page -> list of cell texts (the pages have broken HTML, so no strict parser)."""
    rows = []
    for chunk in _V_ROW.split(str(html))[1:]:
        cells = [vsol_text(_V_CELL_END.split(p, 1)[0]) for p in _V_CELL.split(chunk)[1:]]
        if cells:
            rows.append(cells)
    return rows


def vsol_dt(text):
    """'2026:10:30 5:1:42' -> '2026-10-30 05:01:42'.  '' if there is no date."""
    m = re.search(r"(\d{4})[:\-/](\d{1,2})[:\-/](\d{1,2})\s+(\d{1,2}):(\d{1,2}):(\d{1,2})", str(text))
    return "%04d-%02d-%02d %02d:%02d:%02d" % tuple(int(x) for x in m.groups()) if m else ""


def vsol_reason(text):
    """Deregister reason. 'Power Off' is what the ONU sends when its power goes (= Dying Gasp)."""
    t = str(text or "").strip()
    if t in ("", "-", "--", "N/A"):
        return ""
    return f"Dying Gasp ({t})" if re.search(r"power\s*-?\s*off", t, re.I) else t


def parse_vsol_pons(html):
    return sorted({int(m) for m in re.findall(r"<option[^>]*>\s*PON\s*(\d+)\s*</option>", str(html), re.I)})


def parse_vsol_auth(html):
    # FIXED column positions (see the NOTE above vsol_text): check here first if an OLT shows a wrong SN / status.
    out = []
    for c in vsol_rows(html):
        m = _V_ONU.match(c[0]) if len(c) >= 7 else None
        if m:
            out.append({"slot": m[1], "pon": m[2], "onu": m[3], "status": c[1], "desc": c[2], "model": c[3],
                        "profile": c[4], "mode": c[5], "info": c[6]})
    return out


_V_DATE = re.compile(r"\d{4}[:\-/]\d{1,2}[:\-/]\d{1,2}\s+\d{1,2}:\d{1,2}:\d{1,2}")


def parse_vsol_status(html):
    """ONU status rows. Some OLTs have one more column than others, so the columns after the
    description are found by the two date cells: register time, then deregister time, then the reason, then the alive time."""
    out = []
    for c in vsol_rows(html):
        m = _V_ONU.match(c[0]) if len(c) >= 9 else None
        if not m:
            continue
        dates = [i for i in range(1, len(c)) if _V_DATE.search(c[i])]
        if len(dates) >= 2:
            ri, di = dates[0], dates[1]
        elif len(dates) == 1 and dates[0] >= 6:
            ri, di = None, dates[0]                      # only the deregister time is a date
        else:
            ri, di = 5, 6                                # the old fixed layout
        head = c[1:ri if ri is not None else di]
        admin, omcc, phase, desc = (head + ["", "", "", ""])[:4]
        out.append({"slot": m[1], "pon": m[2], "onu": m[3], "admin": admin, "omcc": omcc, "phase": phase,
                    "desc": desc, "reg": c[ri] if ri is not None else "", "dereg": c[di] if di < len(c) else "",
                    "reason": c[di + 1] if di + 1 < len(c) else "", "alive": c[di + 2] if di + 2 < len(c) else "",
                    "cells": c})
    return out


def parse_vsol_power(html):
    # FIXED column positions (see the NOTE above vsol_text): check here first if an OLT shows a wrong Rx / Tx power.
    out = []
    for c in vsol_rows(html):
        m = _V_ONU.match(c[0]) if len(c) >= 4 else None
        if m:
            out.append({"slot": m[1], "pon": m[2], "onu": m[3], "desc": c[1], "rx": c[2], "tx": c[3]})
    return out


def parse_vsol_macs(html):
    """-> (rows, total the page says). Row: index, vlan, mac, type, pon:onu, gemport:id, [info(SN)].
    The newer 'gpon...' pages have no SN column (info is '' then; VsolWeb fills it from the ONU list)."""
    out = []
    for c in vsol_rows(html):
        if len(c) >= 6 and _V_MAC.match(c[2]) and re.fullmatch(r"\d+:\d+", c[4]):
            pon, onu = c[4].split(":")
            out.append({"vlan": c[1], "mac": c[2].lower().replace("-", ":"), "mac12": hex12(c[2]), "type": c[3],
                        "pon": pon, "onu": onu, "gem": c[5], "info": c[6] if len(c) > 6 else ""})
    m = re.search(r"(\d+)\s*macs?\b", str(html), re.I)
    return out, (int(m.group(1)) if m else 0)


def parse_vsol_ports(html):
    # FIXED column positions (see the NOTE above vsol_text): check here first if an OLT shows a wrong port speed / duplex.
    out = []
    for c in vsol_rows(html):
        if len(c) >= 5 and _V_PORT.match(c[0]) and c[3].lower() in ("up", "down"):
            sp = re.fullmatch(r"(?i)(full|half)[-\s]*(\d+\w*)", c[1])
            out.append({"port": c[0].replace(" ", ""), "link": c[3].lower(), "duplex": sp[1].lower() if sp else "-",
                        "speed": sp[2] if sp else "-", "cfg": c[2], "admin": c[4],
                        "loop": c[5] if len(c) > 5 else "", "maxframe": c[6] if len(c) > 6 else "",
                        "up": c[7] if len(c) > 7 else "", "down": c[8] if len(c) > 8 else ""})
    return out


# --- what the app's parsers read (same shape as the BDCOM / Huawei ones)
def parse_vsol_dereg(html):
    """Deregister history page (onutimetampdetail.html / gpononutimetampdetail.html): rows of
    'Deregister Time | Deregister Reason' -> [('2026-10-30 17:34:21', 'Power Off'), ...] (page order = oldest first)."""
    out = []
    for c in vsol_rows(html):
        if len(c) >= 2:
            t = vsol_dt(c[0])
            if t:                                   # the header row and the other rows have no date: skipped
                out.append((t, c[1]))
    return out


def sn_variants_vsol(sn):
    return [sn.strip()]                  # the matching (HWTC:xxxx, last 8 digits ...) is done inside VsolWeb


def vsol_mac_cmds(mac12):
    return [f"display vsol mac-table {mac12}"]


def _vsol_kv(out):
    d = {}
    for line in str(out).splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            d[k.strip().lower()] = v.strip()
    return d


def parse_vsol_sn(out, mac12=""):
    d = _vsol_kv(out)
    if not (d.get("pon") and d.get("onu-id")):
        return None
    st = d.get("status", "")
    if d.get("reason") and st.lower() != "online":
        st = f"{st} - {d['reason']}"
    warn = ""
    if d.get("matches", "1").isdigit() and int(d["matches"]) > 1:
        warn = (f"{d['matches']} ONUs match this SN on this OLT; the Online one (else the first) is shown. "
                f"Also found: {d.get('also found', '')}. Type more of the SN to be sure")
    return {"frame": "", "slot": d.get("slot", "0") or "0", "pon": d["pon"], "onu": d["onu-id"],
            "model": d.get("model", ""), "loid": d.get("mode", "") == "Loid" and d.get("sn", "") or "",
            "sn": d.get("sn", ""), "status": st, "active": "", "warn": warn}


_VSOL_MAC_LINE = re.compile(r"^\s*(?P<vlan>\S+)\s+(?P<mac>(?:[0-9a-f]{2}:){5}[0-9a-f]{2})\s+(?P<type>\S+)\s+"
                            r"(?P<pon>\d+):(?P<onu>\d+)\s+(?P<gem>\S+)\s*(?P<sn>\S*)", re.I)


def parse_vsol_mac(out, mac12=""):
    found = []
    for line in str(out).splitlines():
        m = _VSOL_MAC_LINE.match(line)
        if m and mac_in_line(mac12, line) and (m["pon"], m["onu"]) not in [k for k, _m in found]:
            found.append(((m["pon"], m["onu"]), m))
    if not found:
        return None
    m = found[0][1]
    warn = ""
    if len(mac12) < 12 and len(found) > 1:
        warn = (f"{len(found)} different ONUs have a MAC ending with these digits; the first one is shown. "
                "Type more digits of the MAC to be sure")
    return {"frame": "", "slot": "0", "pon": m["pon"], "onu": m["onu"], "uni": "", "model": "", "loid": "",
            "sn": m["sn"], "status": "", "active": "", "warn": warn}


def _sn_norm(text):
    return re.sub(r"[^0-9a-z]", "", str(text).lower())


def vsol_sn_match(key, info):
    """key = what the agent typed (HWTC:4577CE9A, 4577CE9A, ECOM-9D03FF9B, 16 hex digits ...), info = SN of the ONU."""
    k, r = _sn_norm(key), _sn_norm(info)
    if not k or not r:
        return False
    if r == k or r.endswith(k):
        return True
    return len(k) > 8 and r.endswith(k[-8:])


class VsolWeb:
    """A 'session' on a V.Sol web page. Has the same run() / close() the Telnet and SSH shells have."""

    def __init__(self, olt, user, pw):
        self.olt, self.user, self.pw = olt, user, pw
        https = str(olt.get("protocol") or "").upper() == "HTTPS"
        port = int(olt.get("port") or (443 if https else 80))
        self.origin = f"{'https' if https else 'http'}://{olt['host']}" + (
            "" if port == (443 if https else 80) else f":{port}")
        self.base = self.origin + "/action/"
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE                       # the OLT has its own certificate
        try:                                                  # old OLT firmware talks old TLS
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        except Exception:
            pass
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1
        except Exception:
            pass
        ctx.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                                  urllib.request.HTTPSHandler(context=ctx))
        self.opener.addheaders = [
            ("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                           "Chrome/120.0 Safari/537.36"),
            ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
            ("Accept-Language", "en-US,en;q=0.9"), ("Connection", "close")]
        self.timeout = 20
        self.cache = {}
        self.pons = []
        self.slot = "0"
        self.gpon = False         # True = the newer pages named gpononuauthinfo.html ... (GET with slotid / portid)

    # ----- http
    def _open(self, page, data=None, referer="main.html"):
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        req = urllib.request.Request(self.base + page, data=body)
        req.add_header("Referer", self.base + referer)
        if body is not None:
            req.add_header("Content-Type", "application/x-www-form-urlencoded")
            req.add_header("Origin", self.origin)
        with self.opener.open(req, timeout=self.timeout) as r:
            html = r.read().decode("utf-8", errors="replace")
        if os.environ.get("VSOL_DEBUG"):                       # set VSOL_DEBUG=1: every page is saved in ~/.olt_tool/vsol_debug
            try:
                d = DATA_DIR / "vsol_debug"
                d.mkdir(parents=True, exist_ok=True)
                (d / (re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{self.olt['host']}_{page}")[:120] + ".html")).write_text(
                    html, encoding="utf-8")
            except Exception:
                pass
        return html

    @staticmethod
    def _is_login(html):
        return bool(re.search(r"<input[^>]+name\s*=\s*[\"']?pass", str(html), re.I))

    def _first_page(self):
        """The ONU list page (it has the PON drop-down) of the page family we are using."""
        if self.gpon:
            return self._open("gpononuauthinfo.html?slotid=0&portid=1&onu_group=0", None, "main.html")
        return self._open("onuauthinfo.html")

    def login(self):
        self._open("login.html", referer="login.html")
        html = self._open("main.html", {"user": self.user, "pass": self.pw, "button": "Login", "who": "100"},
                          referer="login.html")
        if self._is_login(html):
            raise LoginError("login failed (wrong username/password?)")
        # Two page families exist: onuauthinfo.html ... (older) and gpononuauthinfo.html ... (newer, e.g.
        # one model). The menu of the main page tells which one; if it is not clear, try the other one too.
        first = "gpononuauthinfo.html" in html
        self.pons = []
        for gpon in (first, not first):
            self.gpon = gpon
            try:
                page = self._first_page()
            except urllib.error.HTTPError:                     # this page does not exist on this OLT
                continue
            if self._is_login(page):
                raise LoginError("login failed (wrong username/password?)")
            self.pons = parse_vsol_pons(page)
            if self.pons:
                break
        if not self.pons:
            raise RuntimeError("this V.Sol web page looks different from the one the app knows (no PON list found)")

    def _page(self, page, data=None, referer="main.html"):
        html = self._open(page, data, referer)
        if self._is_login(html):                               # the OLT dropped the session: log in once more
            self.login()
            html = self._open(page, data, referer)
            if self._is_login(html):
                raise LoginError("login failed (the OLT keeps asking for the login)")
        return html

    def close(self):
        self.cache.clear()

    # ----- tables (cached for this session)
    def _gp(self, name, pon, group=0):
        return f"{name}?slotid={self.slot}&portid={pon}&onu_group={group}"

    def _gpon_rows(self, name, pon, parser):
        """The newer pages are opened like the browser does: GET name?slotid=..&portid=..&onu_group=..
        One page can hold only ONU 1-64: if it looks cut at 64, the second group is read too."""
        html = self._page(self._gp(name, pon, 0), None, "main.html")
        rows = [r for r in parser(html) if r["pon"] == str(pon)]
        ids = [int(r["onu"]) for r in rows]
        if ids and 60 <= max(ids) <= 64:
            html2 = self._page(self._gp(name, pon, 1), None, "main.html")
            have = {r["onu"] for r in rows}
            rows += [r for r in parser(html2) if r["pon"] == str(pon) and r["onu"] not in have]
        return html, rows

    def auth(self, pon):
        key = ("auth", pon)
        if key not in self.cache:
            if self.gpon:
                _html, rows = self._gpon_rows("gpononuauthinfo.html", pon, parse_vsol_auth)
            else:
                html = self._page("onuauthinfo.html", {"select": pon, "authmode": 0, "searchONU": "", "who": 100,
                                                       "onuid": 0}, "onuauthinfo.html")
                rows = parse_vsol_auth(html)
            bad = [r for r in rows if r["pon"] != str(pon)]
            if bad:
                raise RuntimeError(f"the OLT showed PON {bad[0]['pon']} when PON {pon} was asked")
            if rows:
                self.slot = rows[0]["slot"]
            self.cache[key] = rows
        return self.cache[key]

    def status(self, pon):
        key = ("status", pon)
        if key not in self.cache:
            if self.gpon:
                self.cache[key] = self._gpon_rows("gpononustatusinfo.html", pon, parse_vsol_status)[1]
            else:
                html = self._page("onustatusinfo.html", {"select": pon}, "onustatusinfo.html")
                self.cache[key] = [r for r in parse_vsol_status(html) if r["pon"] == str(pon)]
        return self.cache[key]

    def power(self, pon, group):
        key = ("power", pon, group)
        if key not in self.cache:
            if self.gpon:
                html = self._page(self._gp("gpononuopticalinfo.html", pon, group), None, "main.html")
            else:
                html = self._page("pononuopticalinfo.html", {"pon": pon, "onu_group": group, "who": 100, "onuid": 0},
                                  "pononuopticalinfo.html")
            self.cache[key] = [r for r in parse_vsol_power(html) if r["pon"] == str(pon)]
        return self.cache[key]

    def macs(self, pon=0):
        if self.gpon:
            pon = 0                                            # one page holds all PONs; the callers filter by PON
        key = ("mac", pon)
        if key not in self.cache:
            if self.gpon:
                html = self._page("macinfoPon.html", None, "main.html")
            else:
                html = self._page("macinfoPon.html", {"macport": pon, "who": 100}, "macinfoPon.html")
            self.cache[key] = parse_vsol_macs(html)
        return self.cache[key]

    def ports(self, pon, onu):
        g = "gpon" if self.gpon else ""
        sl = f"slotid={self.slot}&" if self.gpon else ""
        page = f"{g}onuPortBasic.html?{sl}ponid={pon}&onuid={onu}"
        ref = f"{g}onuconfigsrv.html?{sl}ponid={pon}&onuid={onu}&targid={g}onuTcont.html"
        rows = parse_vsol_ports(self._page(page, None, ref))
        if not rows:                                           # open the ONU's config page first (like the browser), retry
            try:
                self._page(ref, None, f"{g}onuauthinfo.html")
            except Exception:
                pass
            rows = parse_vsol_ports(self._page(page, None, ref))
        return rows

    # ----- the commands
    def run(self, cmd, timeout=25, confirm_yes=False):
        self.timeout = max(10, min(int(timeout), 30))
        cmd = str(cmd).strip()
        pat = None
        if " | include " in cmd:
            cmd, pat = cmd.split(" | include ", 1)
        a = cmd.split()
        try:
            if a[:2] == ["vsol", "reboot"] and len(a) == 5 and a[2] == "onu":
                return self._reboot(int(a[3]), int(a[4]))
            if a[:1] != ["display"] or len(a) < 3 or a[1] != "vsol":
                raise ValueError(f"Blocked command: {cmd!r}")
            name, args = a[2], a[3:]
            if name == "find-sn" and len(args) == 1:
                out = self._find_sn(args[0])
            elif name == "mac-table" and len(args) == 1:
                out = self._mac_table(args[0].lower())
            elif name in ("onu-info", "onu-status", "onu-power", "onu-mac", "onu-port", "onu-dereg") and len(args) == 2:
                out = getattr(self, "_" + name.replace("-", "_"))(int(args[0]), int(args[1]))
            elif name in ("pon-inactive", "pon-power", "pon-count", "pon-raw") and len(args) == 1:
                out = getattr(self, "_" + name.replace("-", "_"))(int(args[0]))
            else:
                raise ValueError(f"Unknown V.Sol command: {cmd!r}")
        except (IndexError, ValueError) as e:
            raise ValueError(str(e) or f"Bad command: {cmd!r}")
        if pat:
            out = "\n".join(l for l in out.splitlines() if pat.lower() in l.lower())
        return out

    def _label(self, pon, onu):
        return f"GPON{self.slot}/{pon}:{onu}"

    def _onu_row(self, pon, onu):
        if pon not in self.pons:
            return None
        return next((r for r in self.auth(pon) if r["onu"] == str(onu)), None)

    def _missing(self, pon, onu):
        return None if self._onu_row(pon, onu) else f"(ONU {self._label(pon, onu)} does not exist on this OLT)"

    def _status_row(self, pon, onu):
        return next((r for r in self.status(pon) if r["onu"] == str(onu)), None)

    def _info_lines(self, r):
        return [f"PON         : {r['pon']}", f"ONU-ID      : {r['onu']}", f"Slot        : {r['slot']}",
                f"Status      : {r['status']}", f"Model       : {r['model']}", f"Description : {r['desc']}",
                f"Profile     : {r['profile']}", f"Mode        : {r['mode']}", f"SN          : {r['info']}"]

    def _find_sn(self, key):
        """Looks at ALL PONs (not only until the first match). The ONU that is Online is shown first, else the first one
        found; the other matches (same SN on another PON, an old entry ...) are listed in 'Also found'."""
        hits = []                                              # [(pon, row)]
        for pon in self.pons:
            try:
                rows = [r for r in self.auth(pon) if vsol_sn_match(key, r["info"])]
            except Exception:
                if not hits:
                    raise
                continue                                       # one PON page failed, keep what was already found
            hits += [(pon, r) for r in rows]
        if not hits:
            return "(no ONU with this SN was found on this OLT)"
        pon, r = next((h for h in hits if h[1]["status"].lower() == "online"), hits[0])
        lines = self._info_lines(r)
        if r["status"].lower() != "online":
            s = self._status_row(pon, r["onu"])
            if s and vsol_reason(s["reason"]):
                lines.append(f"Reason      : {vsol_reason(s['reason'])}")
        lines.append(f"Matches     : {len(hits)}")
        others = [h for h in hits if h[1] is not r]
        if others:
            lines.append("Also found  : " + "; ".join(
                f"PON {h[1]['pon']} ONU {h[1]['onu']} ({h[1]['status']}, SN {h[1]['info']})" for h in others))
        return "\n".join(lines)

    def _mac_table(self, mac):
        if not re.fullmatch(r"[0-9a-f]{4,12}", mac):
            raise ValueError("Bad MAC")
        rows, total = self.macs(0)
        hits = [r for r in rows if r["mac12"] == mac or (len(mac) < 12 and r["mac12"].endswith(mac))]
        if self.gpon and len(hits) <= 5:                       # the newer MAC page has no SN column: take it from the ONU list
            for r in hits:
                if not r["info"]:
                    try:
                        o = self._onu_row(int(r["pon"]), int(r["onu"]))
                        r["info"] = (o or {}).get("info", "").replace(" ", "")
                    except Exception:
                        pass
        lines = [f"{r['vlan']:<6} {r['mac']:<18} {r['type']:<8} {r['pon']}:{r['onu']} {r['gem']} {r['info']}".rstrip()
                 for r in hits]
        if total and len(rows) < total:
            lines.append(f"(note: the page showed only {len(rows)} of {total} MACs)")
        return "\n".join(lines) if hits else ("(this MAC is not in the PON MAC table)"
                                              + ("\n" + lines[-1] if lines else ""))

    def _onu_info(self, pon, onu):
        r = self._onu_row(pon, onu)
        if not r:
            return f"(ONU {self._label(pon, onu)} does not exist on this OLT)"
        lines = [f"ONU         : {self._label(pon, onu)}   (PON {pon}, ONU {onu})",
                 f"Run state   : {r['status'].lower()}", f"Description : {r['desc']}", f"Model       : {r['model']}",
                 f"Profile     : {r['profile']}", f"Auth mode   : {r['mode']}", f"SN / Info   : {r['info']}"]
        return "\n".join(lines)

    def _onu_status(self, pon, onu):
        if self._missing(pon, onu):
            return self._missing(pon, onu)
        s = self._status_row(pon, onu)
        if not s:
            return f"(no status data for {self._label(pon, onu)})"
        return "\n".join([f"ONU               : {self._label(pon, onu)}", f"Admin state       : {s['admin']}",
                          f"OMCC state        : {s['omcc']}", f"Phase state       : {s['phase']}",
                          f"Last register     : {vsol_dt(s['reg']) or s['reg']}",
                          f"Last deregister   : {vsol_dt(s['dereg']) or s['dereg']}",
                          f"Deregister reason : {vsol_reason(s['reason']) or '-'}",
                          f"Alive time        : {s['alive']}"])

    def _onu_power(self, pon, onu):
        if self._missing(pon, onu):
            return self._missing(pon, onu)
        r = next((x for x in self.power(pon, (onu - 1) // 64) if x["onu"] == str(onu)), None)
        if not r:
            return f"(no optical data for {self._label(pon, onu)}; the ONU may be offline)"
        return "\n".join([f"ONU                    : {self._label(pon, onu)}",
                          f"Rx optical power(dBm)  : {r['rx']}", f"Tx optical power(dBm)  : {r['tx']}"])

    def _onu_mac(self, pon, onu):
        if self._missing(pon, onu):
            return self._missing(pon, onu)
        rows, total = self.macs(pon)
        hits = [r for r in rows if r["pon"] == str(pon) and r["onu"] == str(onu)]
        if not hits:
            return f"(no MAC learned on {self._label(pon, onu)})"
        lines = [f"MACs learned on {self._label(pon, onu)}:", "VLAN   MAC                Type     Gemport"]
        lines += [f"{r['vlan']:<6} {r['mac']:<18} {r['type']:<8} {r['gem']}" for r in hits]
        return "\n".join(lines)

    def _onu_port(self, pon, onu):
        if self._missing(pon, onu):
            return self._missing(pon, onu)
        ps = self.ports(pon, onu)
        if not ps:
            return f"(no port data for {self._label(pon, onu)}; the ONU may be offline)"
        lines = [f"Port   Link  Speed(Mbps)  Duplex  Config  Admin    Loop     MaxFrame  Upstream / Downstream limit"]
        for p in ps:
            lines.append(f"{p['port']:<6} {p['link']:<5} {p['speed']:<12} {p['duplex']:<7} {p['cfg']:<7} "
                         f"{p['admin']:<8} {p['loop']:<8} {p['maxframe']:<9} {p['up']} / {p['down']}")
        return "\n".join(lines)

    def _onu_dereg(self, pon, onu):
        """Deregister history of one ONU: the time and the reason of the last times it went offline (newest first).
        Older pages : onutimetampdetail.html?ponid=..&onuid=..&select=..
        Newer pages : gpononutimetampdetail.html?slotid=..&ponid=..&onuid=..   (e.g. some models)"""
        if self._missing(pon, onu):
            return self._missing(pon, onu)
        if self.gpon:
            page = f"gpononutimetampdetail.html?slotid={self.slot}&ponid={pon}&onuid={onu}"
            ref = f"gpononustatusinfo.html?slotid={self.slot}&portid={pon}&onu_group={(onu - 1) // 64}"
        else:
            page = f"onutimetampdetail.html?ponid={pon}&onuid={onu}&select={pon}"
            ref = f"onustatusinfo.html?who=100&select={pon}"
        try:
            html = self._page(page, None, ref)
        except urllib.error.HTTPError:
            return "(this V.Sol OLT has no deregister history page)"
        m = re.search(r"pon\s*:\s*(\d+)\s*onu\s*:\s*(\d+)", vsol_text(html), re.I)     # '(Pon:8 Onu:2)' / '(SLOT:0 PON:2 ONU:3)'
        if m and (int(m.group(1)), int(m.group(2))) != (pon, onu):
            raise RuntimeError(f"the OLT showed PON {m.group(1)} ONU {m.group(2)} when PON {pon} ONU {onu} was asked")
        rows = sorted(parse_vsol_dereg(html), reverse=True)
        if not rows:
            return f"(no deregister history for {self._label(pon, onu)})"
        lines = [f"ONU : {self._label(pon, onu)}", f"Deregister history (last {len(rows)}, newest first):",
                 "No  Deregister time      Deregister reason"]
        lines += [f"{i:<3} {t}  {vsol_reason(why) or '-'}" for i, (t, why) in enumerate(rows, 1)]
        return "\n".join(lines)

    def _pon_inactive(self, pon):
        """One line per offline ONU in the same layout as BDCOM's 'inactive-onu' list:
        GPON0/2:5  SN  description  offline  2026-10-30 17:34:21  reason"""
        if pon not in self.pons:
            return ""
        off = [r for r in self.auth(pon) if r["status"].lower() != "online"]
        if not off:
            return ""
        st = {r["onu"]: r for r in self.status(pon)}
        lines = []
        for r in sorted(off, key=lambda x: int(x["onu"])):
            s = st.get(r["onu"], {})
            lines.append(f"GPON{r['slot']}/{pon}:{r['onu']}  {r['info'].replace(' ', '_') or '-'}  "
                         f"{r['desc'].replace(' ', '_') or '-'}  offline  "
                         f"{vsol_dt(s.get('dereg', '')) or '0000-00-00 00:00:00'}  {vsol_reason(s.get('reason', ''))}".rstrip())
        return "\n".join(lines)

    def _pon_raw(self, pon):
        """Check tool: every cell of the ONU status page, next to the Status of the ONU list."""
        if pon not in self.pons:
            return f"(PON {pon} does not exist on this OLT. PONs here: {', '.join(str(p) for p in self.pons)})"
        au = {r["onu"]: r for r in self.auth(pon)}
        lines = [f"PON {pon}: all cells of the status page.  Line = ONU [Status in the ONU list]  cell | cell | ..."]
        for r in sorted(self.status(pon), key=lambda x: int(x["onu"])):
            lines.append(f"GPON{r['slot']}/{pon}:{r['onu']} [{(au.get(r['onu']) or {}).get('status', '?')}]  "
                         + " | ".join(r.get("cells", [])[1:]))
        return "\n".join(lines)

    def _pon_count(self, pon):
        """How many ONUs are on this PON: total / online / offline, and why the offline ones went down."""
        if pon not in self.pons:
            return f"(PON {pon} does not exist on this OLT. PONs here: {', '.join(str(p) for p in self.pons)})"
        rows = self.auth(pon)
        if not rows:
            return f"PON {pon}\nTotal ONU   : 0"
        off = [r for r in rows if r["status"].lower() != "online"]
        on = len(rows) - len(off)
        lines = [f"PON {pon}", f"Total ONU   : {len(rows)}", f"Online      : {on}",
                 f"Offline     : {len(off)}  ({len(off) * 100 / len(rows):.0f}%)"]
        if off:
            try:
                st = {r["onu"]: r for r in self.status(pon)}
                why = {}
                for r in off:
                    k = vsol_reason((st.get(r["onu"]) or {}).get("reason", "")) or "unknown"
                    why[k] = why.get(k, 0) + 1
                lines.append("Offline reason:")
                lines += [f"  {n:<4} {k}" for k, n in sorted(why.items(), key=lambda x: -x[1])]
            except Exception:
                pass                                           # the count above is still right
        ids = sorted({int(r["onu"]) for r in rows})
        spans, a = [], ids[0]
        for prev, nxt in zip(ids, ids[1:] + [None]):           # 1,2,3,5 -> "1-3, 5"
            if nxt != prev + 1:
                spans.append(f"{a}-{prev}" if prev > a else str(a))
                a = nxt
        gaps = ids[-1] - len(ids)
        lines.append(f"ONU-IDs     : {', '.join(spans)}")
        lines.append(f"Highest ID  : {ids[-1]}" + (f"   ({gaps} ID(s) in between are not in the list)" if gaps else ""))
        # full ONU list: ONU ID, Status, Description, Model, Info
        def cell(v):
            return (v or "").replace(" ", "_") or "-"
        table = [("ONU ID", "Status", "Description", "Model", "Info")]
        for r in sorted(rows, key=lambda x: int(x["onu"])):
            table.append((f"GPON{r['slot']}/{pon}:{r['onu']}", cell(r["status"]), cell(r["desc"]),
                          cell(r["model"]), cell(r["info"])))
        w = [max(len(t[i]) for t in table) for i in range(5)]
        lines.append("")
        for t in table:
            lines.append("  ".join(t[i].ljust(w[i]) for i in range(5)).rstrip())
        return "\n".join(lines)

    def _pon_power(self, pon):
        if pon not in self.pons:
            return ""
        lines = []
        for g in (0, 1):
            lines += [f"GPON{r['slot']}/{pon}:{r['onu']}   Rx {r['rx']}   Tx {r['tx']}" for r in self.power(pon, g)]
        return "\n".join(lines) or f"(no optical data on PON {pon})"

    def _reboot(self, pon, onu):
        r = self._onu_row(pon, onu)
        if not r:
            raise ValueError(f"ONU {self._label(pon, onu)} does not exist on this OLT, nothing was rebooted")
        if self.gpon:
            # the Reboot link carries a SessionKey: read it from a fresh ONU list page, never build it by hand
            html = self._page(self._gp("gpononuauthinfo.html", pon, 0), None, "main.html")
            link = ""
            for h in re.findall(r"href\s*=\s*[\"']([^\"']*)[\"']", html, re.I):
                h = re.sub(r"\s+", "", html_lib.unescape(h))
                if not h.lower().startswith("gpononuauthinfo.html?"):
                    continue
                q = urllib.parse.parse_qs(h.split("?", 1)[1])
                if q.get("who") == ["1"] and q.get("portid") == [str(pon)] and q.get("onuid") == [str(onu)]:
                    link = h
                    break
            if not link:
                raise ValueError(f"the Reboot link of {self._label(pon, onu)} was not found on the page, "
                                 "nothing was rebooted")
            self._page(link, None, "main.html")
        else:
            self._page(f"onuauthinfo.html?who=1&ponid={pon}&onuid={onu}", None, "onuauthinfo.html")
        self.cache.clear()
        return f"Reboot command sent to {self._label(pon, onu)} (SN {r['info']}). The ONU will be offline for about 1-2 minutes."



# Placeholders: {frame} {slot} {pon} {onu}. auto=True -> runs as soon as the ONU is found.
PROFILES = {
    "bdcom": {
        "title": "BDCOM GPON",
        "setup": [],
        "paging_off": "terminal length 0",
        "width_cmd": "terminal width 200",       # keeps output from wrapping at 80 columns (ignored if not understood)
        "context": None,
        "find_sn": "show gpon onu-information sn {sn}",
        "sn_variants": sn_variants_bdcom,
        "parse_sn": parse_bdcom_sn,
        "mac_cmds": bdcom_mac_cmds,
        "parse_mac": parse_bdcom_mac,
        "commands": [
            {"title": "ONU Info", "auto": True,
             "cmd": "show gpon interface gpon {slot}/{pon}:{onu} onu basic-info"},
            {"title": "ONU Power", "auto": True,
             "cmd": "show gpon interface gpon {slot}/{pon}:{onu} onu optical-transceiver-diagnosis"},
            {"title": "Check Port", "auto": True,
             "cmd": "show gpon interface gpon {slot}/{pon}:{onu} onu port {uni} state"},
            {"title": "Power in PON",
             "cmd": "show gpon onu-optical-transceiver-diagnosis interface gpon {slot}/{pon}"},
            {"title": "MAC Address", "auto": True,
             "cmd": "show mac address-table interface gpon {slot}/{pon}:{onu}"},
            {"title": "PON Summary",
             "cmd": "show gpon inactive-onu interface gpon {slot}/{pon}"},
            {"title": "PON LOSi",
             "cmd": "show gpon inactive-onu interface gpon {slot}/{pon} | include losi"},
            {"title": "All PON Status", "cmd": "show interface brief"},
            {"title": "PON port open", "cmd": "show interface range gpon {slot}/{pon}"},
            {"title": "ONU Power (OLT side)",
             "cmd": "show gpon optical-transceiver-diagnosis interface gpon {slot}/{pon}:{onu}"},
            {"title": "ONU Description", "cmd": "show gpon onu-description interface gpon {slot}/{pon}"},
            {"title": "ONU VLAN", "cmd": "show running-config interface gpon {slot}/{pon}:{onu}"},
            {"title": "Reboot ONU", "danger": True,
             "cmd": "gpon reboot onu interface gpon {slot}/{pon}:{onu}"},
        ],
    },
    "huawei": {
        "title": "Huawei MA5800",
        "setup": ["config"],                      # login -> enable (auto) -> config
        "paging_off": None,
        "context": "interface gpon {frame}/{slot}",
        "find_sn": "display ont info by-sn {sn}",
        "sn_variants": sn_variants_huawei,
        "parse_sn": parse_huawei,
        "mac_cmds": huawei_mac_cmds,
        "parse_mac": parse_huawei_location,
        "commands": [
            {"title": "ONU Info", "auto": True, "trim": huawei_trim_info,
             "cmd": "display ont info {pon} {onu}"},
            {"title": "ONU Power", "auto": True, "cmd": "display ont optical-info {pon} {onu}"},
            {"title": "10 time basic-info", "auto": True, "cmd": "display ont register-info {pon} {onu}"},
            # global=True: runs in config mode BEFORE 'interface gpon F/S' (it is not an interface command)
            {"title": "MAC Address", "auto": True, "global": True,
             "cmd": "display mac-address port {frame}/{slot}/{pon} ont {onu}"},
            {"title": "Port Check", "auto": True, "cmd": "display ont port state {pon} {onu} eth-port all"},
            {"title": "ONU All Power", "cmd": "display ont optical-info history rx {pon} {onu}"},
            {"title": "PON Summary", "cmd": "display ont info summary {pon}"},
            {"title": "PON LOSi/LOBi", "cmd": "display ont info summary {pon} | include LOSi/LOBi"},
            {"title": "PON Offline ONU", "cmd": "display ont info summary {pon} | include offline"},
            {"title": "PON Board Status", "global": True, "needs_pon": True, "cmd": "display board {frame}/{slot}"},
            {"title": "PON All ONU", "cmd": "display ont info {pon} all"},
            {"title": "PON Port Info", "cmd": "display port info {pon}"},
            {"title": "PON Port State", "needs_pon": True, "cmd": "display port state all"},
            {"title": "Reset ONU", "danger": True, "cmd": "ont reset {pon} {onu}"},
        ],
    },
    "vsol": {
        "title": "V.Sol (web)",
        "setup": [],
        "paging_off": None,
        "context": None,
        "find_sn": "display vsol find-sn {sn}",
        "sn_variants": sn_variants_vsol,
        "parse_sn": parse_vsol_sn,
        "mac_cmds": vsol_mac_cmds,
        "parse_mac": parse_vsol_mac,
        "commands": [
            {"title": "ONU Info", "auto": True, "cmd": "display vsol onu-info {pon} {onu}"},
            {"title": "ONU Power", "auto": True, "cmd": "display vsol onu-power {pon} {onu}"},
            {"title": "ONU Status", "auto": True, "cmd": "display vsol onu-status {pon} {onu}"},
            {"title": "Deregister History", "auto": True, "cmd": "display vsol onu-dereg {pon} {onu}"},
            {"title": "MAC Address", "auto": True, "cmd": "display vsol onu-mac {pon} {onu}"},
            {"title": "Check Port", "auto": True, "cmd": "display vsol onu-port {pon} {onu}"},
            {"title": "Power in PON", "cmd": "display vsol pon-power {pon}"},
            {"title": "PON Summary", "cmd": "display vsol pon-inactive {pon}"},
            {"title": "PON LOSi", "cmd": "display vsol pon-inactive {pon} | include los"},
            {"title": "PON ONU Count", "cmd": "display vsol pon-count {pon}"},
            {"title": "PON Status Raw (check)", "cmd": "display vsol pon-raw {pon}"},
            {"title": "Reboot ONU", "danger": True, "cmd": "vsol reboot onu {pon} {onu}"},
        ],
    },
    "epon": {
        "title": "EPON OLT",
        "setup": [],
        "paging_off": None,
        # reboot only: 'configure terminal' -> 'interface pon<N>' -> 'ont reboot <ONU>', then 'exit' twice.
        # The show commands are "global": they run in the normal (enable) mode, before this context.
        "context": ["configure terminal", "interface pon{pon}"],
        "context_exit": ["exit", "exit"],
        "find_fn": epon_find,
        "find_sn": "show ont info pon{pon} all",
        "sn_variants": lambda k: [k],
        "parse_sn": lambda out: None,
        "mac_cmds": lambda mac12: [],
        "parse_mac": lambda out, mac12="": None,
        "commands": [
            {"title": "ONU Info", "auto": True, "global": True, "trim": epon_trim_info,
             "cmd": "show ont info pon{pon} all"},
            {"title": "ONU Power", "auto": True, "global": True, "trim": epon_trim_power,
             "cmd": "show ont optical-info pon{pon} all"},
            {"title": "MAC Address", "auto": True, "global": True, "cmd": "show mac-address ont pon{pon} {onu}"},
            {"title": "PON All ONU", "global": True, "cmd": "show ont info pon{pon} all"},
            {"title": "Power in PON", "global": True, "cmd": "show ont optical-info pon{pon} all"},
            {"title": "PON Summary", "global": True, "cmd": "show ont info pon{pon} all"},
            {"title": "Reboot ONU", "danger": True, "cmd": "ont reboot {onu}"},
        ],
    },
}

# scope: onu = needs one ONU, pon = needs a PON number, olt = OLT level (needs no number)
_SCOPES = {"Power in PON": "pon", "PON Summary": "pon", "PON LOSi": "pon", "PON port open": "pon",
           "All PON Status": "olt", "PON LOSi/LOBi": "pon", "PON Offline ONU": "pon",
           "ONU Description": "pon", "PON Board Status": "pon", "PON All ONU": "pon",
           "PON Port Info": "pon", "PON Port State": "pon", "PON ONU Count": "pon"}
for _p in PROFILES.values():
    for _c in _p["commands"]:
        _c.setdefault("scope", _SCOPES.get(_c["title"], "onu"))
PON_TITLES = sorted({c["title"] for _p in PROFILES.values() for c in _p["commands"]
                     if c["scope"] in ("pon", "olt")})
# 'What to view' list: every item shows which OLT type it works on  ->  'PON LOSi  (BDCOM, V.Sol)'
_VENDOR_NAME = {"bdcom": "BDCOM", "huawei": "Huawei", "vsol": "V.Sol", "epon": "EPON"}
PON_LABEL_TO_TITLE = {}
for _t in PON_TITLES:
    _v = [_k for _k, _p in PROFILES.items()
          if any(c["title"] == _t and c["scope"] in ("pon", "olt") for c in _p["commands"])]
    _who = "All OLT" if len(_v) == len(PROFILES) else ", ".join(_VENDOR_NAME.get(_k, _k) for _k in _v)
    PON_LABEL_TO_TITLE[f"{_t}  ({_who})"] = _t
PON_LABELS = list(PON_LABEL_TO_TITLE)


def pon_title_of(label):
    """'PON LOSi  (BDCOM, V.Sol)' -> 'PON LOSi' (the real command title)."""
    return PON_LABEL_TO_TITLE.get(label, label)

# Only these kinds of commands are allowed to run
SAFE_CMD = re.compile(
    r"^(?:show|display) [A-Za-z0-9 :/_.\-]+(?: \| include [A-Za-z0-9_\-/]+)?$")
DANGER_CMDS = (re.compile(r"^gpon reboot onu interface gpon \d+/\d+:\d+$"),
               re.compile(r"^ont reset \d+ \d+$"),
               re.compile(r"^vsol reboot onu \d+ \d+$"),
               re.compile(r"^ont reboot \d+$"))                      # EPON (inside 'interface pon<N>')
CTRL_CMD = re.compile(r"^(?:enable|config|quit|interface gpon \d+/\d+|configure terminal|interface pon\d+|exit)$")

# IP/port/protocol known from the seed list (the other IPs will come from the Xshell import)
SEED_INFO = {k: tuple(v) for k, v in CONFIG.get("seed_info", {}).items()}
SEED_OLTS = [(g, list(n)) for g, n in CONFIG.get("seed_olts", [])]


# ---------------------------------------------------------------- OLT list (olts.json / Xshell)
def load_olts():
    try:
        return json.loads(OLT_FILE.read_text(encoding="utf-8"))
    except Exception:
        return []


def save_olts(olts):
    DATA_DIR.mkdir(exist_ok=True)
    OLT_FILE.write_text(json.dumps(olts, indent=2, ensure_ascii=False), encoding="utf-8")


# Wrong IPs that were saved earlier (read wrongly from the PDF screenshot): (OLT name, old IP) -> correct IP
IP_FIXES = {(a, b): c for a, b, c in CONFIG.get("ip_fixes", [])}

# Wrong OLT names that were saved earlier -> correct spelling (the area name in ERP is spelled 'Area-A')
NAME_FIXES = CONFIG.get("name_fixes", {})


def apply_ip_fixes(olts):
    """If olts.json has an old wrong IP, fix it when the app starts. Returns True if anything changed."""
    changed = False
    for o in olts:
        fixed = NAME_FIXES.get(o.get("name"))
        if fixed:
            o["name"] = fixed
            changed = True
        new = IP_FIXES.get((o.get("name"), o.get("host")))
        if new:
            o["host"] = new
            changed = True
    if apply_vsol_seed(olts):                 # V.Sol OLTs (web) are added / switched to HTTP(S) at start
        changed = True
    if apply_epon_seed(olts):                 # EPON OLTs (IP + Telnet + vendor epon)
        changed = True
    return changed


def seed_olts():
    out = []
    for group, names in SEED_OLTS:
        for n in names:
            host, port, proto = SEED_INFO.get(n, ("", 23, "TELNET"))
            out.append({"group": group, "name": n, "host": host, "port": port,
                        "protocol": proto, "vendor": guess_vendor(n)})
    out.extend(vsol_seed_entries())
    return out


def find_xshell_sessions():
    """NetSarang Computer/<version>/Xshell/Sessions folders (newest version first)."""
    bases = [HOME / "Documents", HOME]
    bases += list(HOME.glob("OneDrive*/Documents")) + list(HOME.glob("OneDrive*"))
    for env in ("APPDATA", "LOCALAPPDATA"):
        if os.environ.get(env):
            bases.append(Path(os.environ[env]))
    found = []
    for base in bases:
        try:
            for p in sorted(base.glob("NetSarang Computer/*/Xshell/Sessions"), reverse=True):
                if p.is_dir() and p not in found:
                    found.append(p)
        except Exception:
            pass
    return found


def read_text_auto(path):
    raw = Path(path).read_bytes()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    if raw[:3] == b"\xef\xbb\xbf":
        return raw[3:].decode("utf-8", errors="replace")
    return raw.decode("utf-8", errors="replace")


def parse_xsh(path, root):
    """Reads host/port/protocol from an Xshell session file (.xsh). Passwords are NOT read here."""
    text = read_text_auto(path)
    cp = configparser.ConfigParser(strict=False, interpolation=None)
    try:
        cp.read_string(text)
    except configparser.Error:
        cp = configparser.ConfigParser(strict=False, interpolation=None)
        cp.read_string("[_top]\n" + text)
    sec = next((s for s in cp.sections() if s.upper() == "CONNECTION"), None)
    if not sec:
        return None
    host = cp.get(sec, "Host", fallback="").strip()
    port = cp.get(sec, "Port", fallback="23").strip()
    proto = cp.get(sec, "Protocol", fallback="TELNET").strip().upper()
    rel = str(Path(path).relative_to(root).parent).replace("\\", "/")
    name = Path(path).stem
    return {"group": "All Sessions" if rel == "." else rel, "name": name, "host": host,
            "port": int(port) if port.isdigit() else 23, "protocol": proto,
            "vendor": guess_vendor(name)}


def import_xshell(root):
    root = Path(root)
    olts = []
    for f in sorted(root.rglob("*.xsh")):
        try:
            o = parse_xsh(f, root)
        except Exception:
            o = None
        if o and o["host"]:
            olts.append(o)
    return olts


def import_all(folders):
    """Imports from every folder; if the same group/name appears twice, the first one (newer version) wins."""
    seen, out = set(), []
    for f in folders:
        for o in import_xshell(f):
            k = olt_key(o)
            if k not in seen:
                seen.add(k)
                out.append(o)
    return out


def merge_olts(old, new):
    """Union: old entries stay, new ones are added/updated (a manually edited vendor is kept)."""
    result = {olt_key(o): o for o in old}
    for o in new:
        prev = result.get(olt_key(o))
        if prev and prev.get("vendor"):
            o["vendor"] = prev["vendor"]
        result[olt_key(o)] = o
    return list(result.values())


# ---------------------------------------------------------------- transport (telnet / ssh)
IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
OPT_NAWS = 31
NAWS_COLS, NAWS_ROWS = 200, 50
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
ANSI_LEFT = re.compile(r"\x1b\[(\d*)D")
PROMPT = re.compile(r"(?:^|\n)[\w\-.()/]+[#>]\s*$")
USER_P = re.compile(r"(?:user ?name|login)\s*:\s*$", re.I)
PASS_P = re.compile(r"pass ?word\s*:\s*$", re.I)
FAIL_P = re.compile(r"(fail|incorrect|invalid|denied|bad)", re.I)
MORE = re.compile(r"-{2,}\s*More\s*(?:\([^)]*\))?\s*-{2,}", re.I)
CONFIRM = re.compile(r"(\[y/n\]|\(y/n\)(?:\[[yn]\])?|\[confirm\]|\(yes/no\))\s*[:?]?\s*$", re.I)
CR_PROMPT = re.compile(r"\{\s*<cr>[^}]*\}\s*:\s*$", re.I)


def strip_ansi(text):
    """Turns 'cursor-left' (ESC[nD) into backspace (render_term understands it) and removes other escapes."""
    text = ANSI_LEFT.sub(lambda m: "\b" * int(m.group(1) or 1), text)
    return ANSI.sub("", text)


def render_term(text):
    """Tiny terminal emulator: \\r (start of line) and \\b (backspace) overwrite text.
    If the device repaints a line again and again (garbled text), this fixes it."""
    lines, cur, pos = [], [], 0
    for ch in text:
        if ch == "\n":
            lines.append("".join(cur).rstrip())
            cur, pos = [], 0
        elif ch == "\r":
            pos = 0
        elif ch == "\b":
            pos = max(0, pos - 1)
        elif ch in "\x00\x07\x0b\x0c":
            continue
        else:
            if pos < len(cur):
                cur[pos] = ch
            else:
                cur.append(ch)
            pos += 1
    lines.append("".join(cur).rstrip())
    return "\n".join(lines)


class LoginError(Exception):
    pass


class Shell:
    """Common part of Telnet/SSH: buffer, read_until, run."""

    def __init__(self):
        self.buf = ""

    def _pump(self):
        raise NotImplementedError

    def _write(self, data):
        raise NotImplementedError

    def close(self):
        pass

    def send(self, text):
        self._write((text + "\r\n").encode("utf-8", errors="replace"))

    def read_until(self, patterns, timeout=12):
        """Returns (index, text); on timeout returns (-1, text)."""
        end = time.time() + timeout
        while True:
            for i, p in enumerate(patterns):
                m = p.search(self.buf)
                if m:
                    text, self.buf = self.buf[:m.end()], self.buf[m.end():]
                    return i, text
            if time.time() > end:
                text, self.buf = self.buf, ""
                return -1, text
            self._pump()

    def drain(self, wait=0.6):
        """Reads and discards the banner/warnings that keep arriving after login, until they stop."""
        end = time.time() + wait
        while time.time() < end:
            before = len(self.buf)
            self._pump()
            if len(self.buf) != before:
                end = time.time() + wait
        self.buf = ""

    def run(self, cmd, timeout=25, confirm_yes=False):
        self.send(cmd)
        out = ""
        while True:
            i, text = self.read_until([PROMPT, MORE, CONFIRM, CR_PROMPT], timeout)
            if i == 1:                       # --More-- : press space for the next page
                out += text[:MORE.search(text).start()]
                self._write(b" ")
                continue
            if i == 2:                       # device asked "[y/n]"
                out += text
                if not confirm_yes:
                    self.send("n")
                    raise RuntimeError("the device asked for confirmation, so I cancelled it")
                if re.search(r"yes/no", text, re.I):
                    self.send("yes")
                    out += "\n>>> the app answered 'yes' automatically (you already confirmed in the popup)\n"
                    continue
                # (y/n): press just the 'y' key, like typing it in Xshell (Huawei acts on it at once)
                self._write(b"y")
                out += "\n>>> the app pressed 'y' automatically (you already confirmed in the popup)\n"
                j, t2 = self.read_until([PROMPT, CONFIRM, CR_PROMPT], 4)
                out += t2
                if j == 0:                   # the device accepted it and gave the prompt back
                    break
                if j == 1:                   # asked again -> answer again, with Enter
                    self.send("y")
                else:                        # nothing came back (needs Enter) or a {<cr>} prompt -> Enter
                    self.send("")
                continue
            if i == 3:                       # Huawei "{ <cr>|... }:" -> press Enter
                out += text
                self.send("")
                continue
            out += text
            if i == -1:
                raise TimeoutError(f"No reply to '{cmd}'. Last received: {out[-300:]!r}")
            break
        out = render_term(out)               # fix \r / backspace (garbled text fix)
        lines = out.split("\n")
        head = cmd.strip()[:12]              # remove the echoed command line (one or more)
        while lines and (not lines[0].strip() or head in lines[0]):
            lines = lines[1:]
        if lines and PROMPT.search("\n" + lines[-1]):
            lines = lines[:-1]
        return "\n".join(lines).strip()


class Telnet(Shell):
    def __init__(self, host, port=23, timeout=8):
        super().__init__()
        self.sock = socket.create_connection((host, int(port)), timeout=timeout)
        self.sock.settimeout(1.0)
        self.raw = b""
        self.sock.sendall(bytes([IAC, WILL, OPT_NAWS]))   # we want to send the window size (so output is wider)

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass

    def _write(self, data):
        self.sock.sendall(data)

    def _pump(self):
        try:
            data = self.sock.recv(4096)
        except socket.timeout:
            return
        if not data:
            raise ConnectionError("the OLT closed the connection")
        self._feed(data)

    def _feed(self, data):
        data = self.raw + data
        self.raw = b""
        out = bytearray()
        i, n = 0, len(data)
        while i < n:
            b = data[i]
            if b != IAC:
                out.append(b)
                i += 1
                continue
            if i + 1 >= n:
                self.raw = data[i:]
                break
            cmd = data[i + 1]
            if cmd == IAC:
                out.append(IAC)
                i += 2
            elif cmd in (DO, DONT, WILL, WONT):
                if i + 2 >= n:
                    self.raw = data[i:]
                    break
                opt = data[i + 2]
                if cmd == WILL:
                    self.sock.sendall(bytes([IAC, DO if opt in (1, 3) else DONT, opt]))
                elif cmd == DO:
                    if opt == OPT_NAWS:
                        self.sock.sendall(bytes([IAC, SB, OPT_NAWS, 0, NAWS_COLS, 0, NAWS_ROWS, IAC, SE]))
                    else:
                        self.sock.sendall(bytes([IAC, WONT, opt]))
                i += 3
            elif cmd == SB:
                end = data.find(bytes([IAC, SE]), i + 2)
                if end < 0:
                    self.raw = data[i:]
                    break
                i = end + 2
            else:
                i += 2
        self.buf += strip_ansi(out.decode("utf-8", errors="replace"))


class SSHShell(Shell):
    """For Huawei. Needs paramiko (pip install paramiko). Not tested on a real OLT yet."""

    def __init__(self, host, port, user, pw, timeout=10):
        super().__init__()
        if paramiko is None:
            raise RuntimeError("SSH needs 'pip install paramiko'")
        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            self.client.connect(host, port=int(port), username=user, password=pw, timeout=timeout,
                                banner_timeout=timeout, auth_timeout=timeout,
                                look_for_keys=False, allow_agent=False)
        except (socket.timeout, TimeoutError):
            raise TimeoutError(f"SSH connect timeout: could not connect to {host}:{port} within {timeout}s")
        self.chan = self.client.invoke_shell(term="xterm", width=200, height=1000)

    def close(self):
        for o in (getattr(self, "chan", None), getattr(self, "client", None)):
            try:
                if o:
                    o.close()
            except Exception:
                pass

    def send(self, text):
        # Enter on a real keyboard (Xshell) is only CR. CR+LF made the Huawei read the extra LF as 'Enter' on its
        # "(y/n)[n]:" question = the default 'n', so 'ont reset' was cancelled before the app could answer 'y'.
        self._write((text + "\r").encode("utf-8", errors="replace"))

    def _write(self, data):
        self.chan.send(data)

    def _pump(self):
        if self.chan.recv_ready():
            data = self.chan.recv(4096)
            self.buf += strip_ansi(data.decode("utf-8", errors="replace"))
            return
        if self.chan.closed or self.chan.exit_status_ready():
            raise ConnectionError("the SSH connection was closed")
        time.sleep(0.05)


def device_login(sh, user, pw, ssh=False):
    """Logs in and returns the last prompt text ('>' or '#')."""
    if ssh:
        i, got = sh.read_until([PROMPT], 20)
        if i != 0:
            raise TimeoutError(f"Did not get a prompt after login. The OLT sent: {got[-300:]!r}")
    else:
        i, got = sh.read_until([USER_P, PROMPT], 15)
        if i == 0:
            sh.send(user)
            i, _ = sh.read_until([PASS_P], 10)
            if i != 0:
                raise LoginError("password prompt did not appear")
            sh.send(pw)
            i, _ = sh.read_until([PROMPT, USER_P, FAIL_P], 12)
            if i != 0:
                raise LoginError("login failed (wrong username/password?)")
        elif i != 1:
            raise TimeoutError(f"Did not get a login prompt. The OLT sent: {got[-300:]!r}")
    sh.drain()                                # let the banner/warnings finish
    sh.send("")
    i, txt = sh.read_until([PROMPT], 8)
    if i != 0:
        raise TimeoutError(f"Did not get a prompt after Enter. The OLT sent: {txt[-300:]!r}")
    return txt


def post_login(sh, olt, prof, pw, prompt):
    if prompt.rstrip().endswith(">"):         # user mode -> enable
        audit(olt["name"], "enable")
        sh.send("enable")
        i, _ = sh.read_until([PASS_P, PROMPT], 8)
        if i == 0:
            sh.send(pw)
            sh.read_until([PROMPT], 8)
    for cmd in prof.get("setup", []):
        run_ctl(sh, olt, cmd)
    for key in ("paging_off", "width_cmd"):
        if prof.get(key):
            try:
                sh.run(prof[key])
            except Exception:
                pass


def run_ctl(sh, olt, cmd):
    if not CTRL_CMD.match(cmd):
        raise ValueError(f"Blocked command: {cmd!r}")
    audit(olt["name"], cmd)
    return sh.run(cmd)


# Read-only query. The Huawei OLT asks "Are you sure to query MAC address location ? (y/n)[n]:" and may be slow.
LOCATION_CMD = re.compile(r"^display location [0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}$")


def run_show(sh, olt, cmd, allow_danger=False):
    timeout = 25
    if SAFE_CMD.match(cmd):
        confirm = bool(LOCATION_CMD.match(cmd))      # only this query gets an automatic 'y'
        if confirm or cmd.strip() == "show interface brief":      # long outputs (a whole OLT) need more than 25 s
            timeout = 150
    elif allow_danger and any(r.match(cmd) for r in DANGER_CMDS):
        confirm = True
    else:
        raise ValueError(f"Blocked command: {cmd!r} (only show/display and the reboot/reset buttons are allowed)")
    audit(olt["name"], cmd)
    return sh.run(cmd, timeout=timeout, confirm_yes=confirm)


def open_session(olt, user, pw):
    vendor = olt.get("vendor", "bdcom")
    prof = PROFILES[vendor]
    if vendor == "vsol":                      # V.Sol: web page, no Telnet/SSH
        sh = VsolWeb(olt, user, pw)
        try:
            sh.login()
        except Exception:
            sh.close()
            raise
        return sh, prof
    ssh = str(olt.get("protocol") or "TELNET").upper() == "SSH"
    sh = SSHShell(olt["host"], olt.get("port", 22), user, pw) if ssh else Telnet(olt["host"], olt.get("port", 23))
    try:
        prompt = device_login(sh, user, pw, ssh=ssh)
        post_login(sh, olt, prof, pw, prompt)
    except Exception:
        sh.close()
        raise
    return sh, prof


# ---------------------------------------------------------------- search logic
class SearchState:
    def __init__(self, keys, multi=False):
        """multi=True: an ONU MAC / SN or Router MAC is searched on ALL selected OLTs,
        even after it was found on the first one (every OLT that has it gives its own result)."""
        self.lock = threading.Lock()
        self.multi = multi
        self.all_keys = list(keys)
        self.pending = set(keys)
        self.hits = []
        self.searched = []
        self.skipped = {}
        self.errors = {}
        self.notes = {}

    def add_note(self, key, text):
        with self.lock:
            lst = self.notes.setdefault(key, [])
            if text not in lst:
                lst.append(text)

    def remaining(self):
        """Keys that are still NOT found anywhere."""
        with self.lock:
            return sorted(self.pending)

    def to_search(self):
        """Keys the next OLT has to look for (all of them in multi mode)."""
        with self.lock:
            return sorted(set(self.all_keys)) if self.multi else sorted(self.pending)

    def found_keys(self):
        with self.lock:
            return {h.get("sn_input") for h in self.hits}

    def claim(self, key, hit):
        with self.lock:
            if self.multi:
                self.pending.discard(key)
                self.hits.append(hit)
                return True
            if key in self.pending:
                self.pending.discard(key)
                self.hits.append(hit)
                return True
            return False


def fmt_args(h):
    return {"frame": h.get("frame", ""), "slot": h["slot"], "pon": h["pon"], "onu": h["onu"],
            "uni": h.get("uni") or "1"}


def fill(c, h):
    return c["cmd"].format(**fmt_args(h))


def ctx_cmds(prof, h):
    """The command(s) that enter the ONU's context (Huawei: one, EPON: two). [] if there is none."""
    ctx = prof.get("context")
    if not ctx:
        return []
    return [c.format(**fmt_args(h)) for c in ([ctx] if isinstance(ctx, str) else ctx)]


def find_key(sh, olt, prof, key, mode, note=None):
    """key = ONU SN (mode 'sn') or Router MAC (mode 'mac'). Returns a hit dict or None.
    note(text) is called when a MAC is seen only on an uplink / non-PON port."""
    if prof.get("find_fn"):                   # EPON: its own search (no SN, the ONU MAC is searched PON by PON)
        return prof["find_fn"](sh, olt, prof, key, mode, note)
    if mode == "sn":
        for v in prof["sn_variants"](key):
            out = run_show(sh, olt, prof["find_sn"].format(sn=v))
            d = prof["parse_sn"](out)
            if d:
                return make_hit(olt, key, d, out)
    else:
        mac = mac_key(key)                    # 12 digits (any format) or only the last 4
        if not mac:
            return None
        if len(mac) < 12 and olt.get("vendor") == "huawei":
            if note:
                note(f"{olt['name']}: Huawei needs the full router MAC (12 digits). "
                     f"Only {len(mac)} digits were given, so this OLT was skipped")
            return None
        for cmd in prof["mac_cmds"](mac):
            out = run_show(sh, olt, cmd)
            d = prof["parse_mac"](out, mac)
            if d and d.get("uplink"):
                if note:
                    note(f"{olt['name']}: this MAC is only on '{d['uplink']}'"
                         + (f" (VLAN {d['vlan']})" if d.get("vlan") else "")
                         + " - an uplink / non-PON port, so the router is not behind this OLT")
                break
            if d:
                return make_hit(olt, key, d, out)
    return None


def make_hit(olt, key, d, raw):
    return {"olt": olt["name"], "group": olt.get("group", ""), "sn_input": key,
            "sn_device": d["sn"] or key, "frame": d["frame"], "slot": d["slot"], "pon": d["pon"],
            "onu": d["onu"], "model": d["model"], "loid": d["loid"], "status": d["status"],
            "active": d["active"], "uni": d.get("uni", ""), "vendor": olt.get("vendor", "bdcom"),
            "warn": d.get("warn", ""), "olt_cfg": olt, "raw": raw, "details": []}


def run_in_context(sh, olt, prof, hit, items):
    """items: [(command_dict, allow_danger)]. On Huawei, first enters 'interface gpon F/S', then quits at the end."""
    ctx, entered, results = prof.get("context"), False, []

    def one(i, c, danger):
        cmd = fill(c, hit)
        try:
            out = run_show(sh, olt, cmd, allow_danger=danger)
        except Exception as e:
            out = f"(error: {err_text(e)})"
        if c.get("trim") and not str(out).startswith("(error:"):
            try:
                out = c["trim"](out, hit)
            except Exception:
                pass
        results.append((i, c["title"], cmd, out))

    items = list(items)
    try:
        for i, (c, danger) in enumerate(items):          # 1) commands that run before 'interface gpon F/S'
            if c.get("global"):
                one(i, c, danger)
        if ctx and any(not c.get("global") for c, _d in items):
            entered = True
            for cc in ctx_cmds(prof, hit):
                run_ctl(sh, olt, cc)
        for i, (c, danger) in enumerate(items):          # 2) the rest, inside the interface
            if not c.get("global"):
                one(i, c, danger)
    finally:
        if entered:
            for q in (prof.get("context_exit") or ["quit"]):
                try:
                    run_ctl(sh, olt, q)
                except Exception:
                    break
    results.sort(key=lambda r: r[0])
    return [(t, cmd, out) for _i, t, cmd, out in results]


SHORT_INFO_CMDS = {"ONU Info", "ONU Power", "ONU Status", "MAC Address", "Check Port", "Port Check"}   # what 'Info in Short' reads


# ---------------------------------------------------------------- kept sessions (search -> button clicks)
# After a search the session of the OLT that HAS the ONU is kept for a short time. The next click on a command button
# (ONU Power, Port Check, Reboot ...) reuses it instead of logging in again. Telnet / SSH only (not the V.Sol web page).
HIT_SESSION_IDLE = 120                  # seconds a kept session may sit idle
_HIT_SESS = {}                          # olt_key -> (shell, last used time, user)
_HIT_LOCK = threading.Lock()            # guards _HIT_SESS and _HIT_OLT_LOCKS
_HIT_OLT_LOCKS = {}                     # olt_key -> one command at a time on a kept session


def _hit_olt_lock(olt):
    with _HIT_LOCK:
        return _HIT_OLT_LOCKS.setdefault(olt_key(olt), threading.Lock())


def _hit_close(sh):
    try:
        sh.close()
    except Exception:
        pass


def _hit_sweep():
    """Close kept sessions that were idle for too long (called every time a session is kept or taken)."""
    now, old = time.time(), []
    with _HIT_LOCK:
        for k, (sh, t, _u) in list(_HIT_SESS.items()):
            if now - t >= HIT_SESSION_IDLE:
                old.append(_HIT_SESS.pop(k)[0])
    for sh in old:
        _hit_close(sh)


def hit_session_close_all():
    with _HIT_LOCK:
        old = [v[0] for v in _HIT_SESS.values()]
        _HIT_SESS.clear()
    for sh in old:
        _hit_close(sh)


atexit.register(hit_session_close_all)


def hit_session_take(olt, user, pw):
    """-> (shell, profile). The kept session when it is the same user, fresh, and answers an Enter with a prompt;
    otherwise a new login. The session is removed from the keep list while it is used."""
    _hit_sweep()
    with _HIT_LOCK:
        ent = _HIT_SESS.pop(olt_key(olt), None)
    if ent:
        sh, t, u = ent
        ok = u == user and time.time() - t < HIT_SESSION_IDLE
        if ok:
            try:
                sh.buf = ""
                sh.send("")
                ok = sh.read_until([PROMPT], 3)[0] == 0
            except Exception:
                ok = False
        if ok:
            return sh, PROFILES[olt.get("vendor", "bdcom")]
        _hit_close(sh)
    return open_session(olt, user, pw)


def hit_session_keep(olt, sh, user, clean):
    """clean=True: keep the session for the next click. Anything else (an error, a V.Sol web session) closes it."""
    if sh is None:
        return
    if not clean or not isinstance(sh, Shell):
        _hit_close(sh)
        return
    with _HIT_LOCK:
        prev = _HIT_SESS.get(olt_key(olt))
        _HIT_SESS[olt_key(olt)] = (sh, time.time(), user)
    if prev and prev[0] is not sh:
        _hit_close(prev[0])
    _hit_sweep()


def search_on_olt(olt, state, user, pw, status=lambda s: None, mode="sn", fast=False):
    """fast=True: only the automatic commands that 'Info in Short' needs (used by the iHelp card)."""
    name = olt["name"]
    if not state.to_search():
        return
    vendor = olt.get("vendor", "bdcom")
    prof = PROFILES.get(vendor)
    proto = str(olt.get("protocol") or "TELNET").upper()
    if not olt.get("host"):
        state.skipped[name] = "no IP given"
        return
    if not prof:
        state.skipped[name] = f"commands for vendor '{vendor}' are not added yet"
        return
    problem = olt_proto_problem(olt)
    if problem:
        state.skipped[name] = problem
        return
    sh, keep = None, False
    try:
        status(f"{name}: connecting...")
        sh, prof = open_session(olt, user, pw)
        pon_cache = {}                                   # PON list per PON: many ONUs of one PON read it only once
        for key in state.to_search():
            status(f"{name}: searching for {key}...")
            found = find_key(sh, olt, prof, key, mode, note=lambda t, k=key: state.add_note(k, t))
            for hit in (found if isinstance(found, list) else [found] if found else []):     # EPON may give several (one per PON)
                if not state.claim(key, hit):
                    continue
                status(f"{name}: found {key}, getting details...")
                autos = [(c, False) for c in prof["commands"]
                         if c.get("auto") and (not fast or c["title"] in SHORT_INFO_CMDS)]
                hit["details"].extend(run_in_context(sh, olt, prof, hit, autos))
                if vendor in ("bdcom", "huawei", "vsol") and not hit.get("pon_only"):      # the PON list, for 'Info in Short' (LOSi / Dying Gasp today)
                    _pc = next((c for c in prof["commands"] if c["title"] == "PON Summary"), None)
                    _pk = (hit.get("frame"), hit.get("slot"), hit.get("pon"))
                    if _pk in pon_cache:
                        hit["pon_raw"] = pon_cache[_pk]
                    elif _pc:
                        try:
                            hit["pon_raw"] = pon_cache[_pk] = run_in_context(sh, olt, prof, hit, [(_pc, False)])[0][2]
                        except Exception:
                            pass
                # keep this session for the next button click only when every command of it ended normally
                keep = all(not str(d[2]).startswith("(error:") for d in hit["details"])
        with state.lock:
            state.searched.append(name)
    except Exception as e:
        state.errors[name] = err_text(e)
        keep = False
    finally:
        hit_session_keep(olt, sh, user, keep)         # keep = False (no hit / error): closed at once, as before


def _tracked_search(olt, state, user, pw, status, mode, fast=False):
    """search_on_olt + a small message when this OLT is finished (the live progress panel reads it)."""
    name = olt["name"]
    try:
        search_on_olt(olt, state, user, pw, status, mode, fast)
    finally:
        word = "fail" if name in state.errors else "skip" if name in state.skipped else "done"
        status(f"{name}: \x00{word}")


def run_search(olts, keys, user, pw, status=lambda s: None, mode="sn", fast=False):
    state = SearchState(keys, multi=(mode in ("sn", "mac") and SEARCH_ALL_OLTS))
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        futures = [ex.submit(_tracked_search, o, state, user, pw, status, mode, fast) for o in olts]
        for f in futures:
            f.result()
    return state


def run_for_hit(h, c, user, pw):
    """Button click: logs in again to the OLT of that ONU and runs one command. -> (cmd, output)"""
    olt = h["olt_cfg"]
    with _hit_olt_lock(olt):                            # one command at a time on the kept session of this OLT
        sh, prof = hit_session_take(olt, user, pw)
        clean = False
        try:
            title, cmd, out = run_in_context(sh, olt, prof, h, [(c, bool(c.get("danger")))])[0]
            clean = not str(out).startswith("(error:")
        finally:
            hit_session_keep(olt, sh, user, clean)
    return cmd, out


# The device printed an error instead of data (wrong number, unknown command, ONU does not exist ...)
DEV_ERR_RE = re.compile(r"(?im)unknown command|invalid input|incomplete command|ambiguous command|"
                        r"unrecognized command|^\s*%|failure:|does not exist|not exist|no such")


def looks_bad(out):
    out = str(out or "").strip()
    return (not out) or out.startswith("(error:") or bool(DEV_ERR_RE.search(out))


def parse_pon_onu(vendor, text):
    """BDCOM: '7 48', '0/7 48', '0/7:48'.   Huawei: '0/1/7 12', '0/1/7:12'.
    Words like gpon / pon / onu / ont are allowed and ignored. -> dict(frame, slot, pon, onu)"""
    t = re.sub(r"(?i)gpon|pon|onu|ont", " ", str(text))
    t = re.sub(r"\s+", " ", t).strip()
    if vendor == "huawei":
        m = re.fullmatch(r"(\d+)\s*/\s*(\d+)\s*/\s*(\d+)\s*[ :,]\s*(\d+)", t)
        if not m:
            raise ValueError("For Huawei enter F/S/P and the ONT id, for example 0/1/7 12")
        return {"frame": m[1], "slot": m[2], "pon": m[3], "onu": m[4]}
    m = re.fullmatch(r"(?:(\d+)\s*/\s*)?(\d+)\s*[ :,]\s*(\d+)", t)
    if not m:
        raise ValueError("For BDCOM enter the PON and the ONU id, for example 7 48 or 0/7:48")
    return {"frame": "", "slot": m[1] or "0", "pon": m[2], "onu": m[3]}


def run_manual_onu(olts, pairs, user, pw, status=lambda s: None):
    """You choose the OLT(s) and give PON + ONU numbers. No SN is needed.
    For each pair it runs the same 'auto' commands that run after an ONU is found."""
    st = {"hits": [], "skipped": {}, "errors": {}, "done": []}
    lock = threading.Lock()

    def work(olt):
        name = olt["name"]
        vendor = olt.get("vendor", "bdcom")
        prof = PROFILES.get(vendor)
        proto = str(olt.get("protocol") or "TELNET").upper()
        if not olt.get("host"):
            st["skipped"][name] = "no IP given"
            return
        if not prof:
            st["skipped"][name] = f"commands for vendor '{vendor}' are not added yet"
            return
        problem = olt_proto_problem(olt)
        if problem:
            st["skipped"][name] = problem
            return
        todo = []
        for p in pairs:
            try:
                todo.append((p, parse_pon_onu(vendor, p)))
            except ValueError as e:
                st["skipped"][f"{name}  [{p}]"] = str(e)
        if not todo:
            return
        autos = [(c, False) for c in prof["commands"] if c.get("auto")]
        sh = None
        try:
            status(f"{name}: connecting...")
            sh, prof = open_session(olt, user, pw)
            for p, d in todo:
                label = f"PON {d['pon']}  ONU {d['onu']}"
                status(f"{name}: {label}...")
                hit = {"olt": name, "group": olt.get("group", ""), "sn_input": label, "sn_device": label,
                       "frame": d["frame"], "slot": d["slot"], "pon": d["pon"], "onu": d["onu"],
                       "model": "", "loid": "", "status": "", "active": "", "vendor": vendor,
                       "olt_cfg": olt, "raw": "", "details": []}
                hit["details"].extend(run_in_context(sh, olt, prof, hit, autos))
                outs = [o for _t, _c, o in hit["details"]]
                if outs and all(looks_bad(o) for o in outs):
                    hit["status"] = "no data - check the PON/ONU number"
                else:
                    for o in outs:
                        m = re.search(r"Run state\s*:\s*(\S+)", o)
                        if not m and vendor == "epon":
                            m = re.search(r"\b(online|offline)\b", o, re.I)
                        if m:
                            hit["status"] = m.group(1)
                            break
                with lock:
                    st["hits"].append(hit)
            st["done"].append(name)
        except Exception as e:
            st["errors"][name] = err_text(e)
        finally:
            if sh:
                sh.close()

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        for f in [ex.submit(work, o) for o in olts]:
            f.result()
    return st


def parse_pon(vendor, text):
    """BDCOM: '7' or '0/7'.  Huawei: '0/1/7' (frame/slot/port)."""
    t = str(text).strip().lower().replace("gpon", "").strip()
    if vendor == "huawei":
        m = re.fullmatch(r"(\d+)\s*/\s*(\d+)\s*/\s*(\d+)", t)
        if not m:
            raise ValueError("For Huawei enter F/S/P, for example 0/1/7")
        return {"frame": m.group(1), "slot": m.group(2), "pon": m.group(3)}
    m = re.fullmatch(r"(?:(\d+)\s*/\s*)?(\d+)", t)
    if not m:
        raise ValueError("For BDCOM enter a PON number, for example 7 or 0/7")
    return {"frame": "", "slot": m.group(1) or "0", "pon": m.group(2)}


def run_pon_status(olts, pons, title, user, pw, status=lambda s: None):
    """Runs the command for the given PON numbers on the selected OLTs. No ONU is needed."""
    state = {"rows": [], "skipped": {}, "errors": {}, "done": []}
    lock = threading.Lock()

    def work(olt):
        name = olt["name"]
        vendor = olt.get("vendor", "bdcom")
        prof = PROFILES.get(vendor)
        proto = str(olt.get("protocol") or "TELNET").upper()
        if not olt.get("host"):
            state["skipped"][name] = "no IP given"
            return
        if not prof:
            state["skipped"][name] = f"commands for vendor '{vendor}' are not added yet"
            return
        problem = olt_proto_problem(olt)
        if problem:
            state["skipped"][name] = problem
            return
        c = next((c for c in prof["commands"] if c["title"] == title and c["scope"] in ("pon", "olt")), None)
        if not c:
            have = [x["title"] for x in prof["commands"] if x["scope"] in ("pon", "olt")]
            state["skipped"][name] = (f"'{title}' command does not exist for this vendor ({PROFILES[vendor]['title']}). "
                                      f"Choose one of these in 'What to view': {', '.join(have)}")
            return
        needs_pon = bool(c.get("needs_pon")) or "{pon}" in c["cmd"]
        sh = None
        try:
            status(f"{name}: connecting...")
            sh, prof = open_session(olt, user, pw)
            for p in (pons if needs_pon else [""]):
                row = {"olt": name, "group": olt.get("group", ""), "sn_input": f"PON {p}" if needs_pon else "(OLT level)",
                       "sn_device": f"PON {p}" if needs_pon else "(OLT level)", "frame": "", "slot": "0",
                       "pon": "", "onu": "", "model": "", "loid": "", "status": "", "active": "",
                       "vendor": olt.get("vendor", "bdcom"), "olt_cfg": olt, "raw": "", "details": [],
                       "pon_only": True}
                try:
                    if needs_pon:
                        row.update(parse_pon(row["vendor"], p))
                    status(f"{name}: {title} ({p or 'all'})...")
                    row["details"].extend(run_in_context(sh, olt, prof, row, [(c, False)]))
                except Exception as e:
                    row["details"].append((title, "-", f"(error: {err_text(e)})"))
                with lock:
                    state["rows"].append(row)
            state["done"].append(name)
        except Exception as e:
            state["errors"][name] = err_text(e)
        finally:
            if sh:
                sh.close()

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        for f in [ex.submit(work, o) for o in olts]:
            f.result()
    return state


# ---------------------------------------------------------------- PON monitor (LOSi / Offline / Online)
def classify_pon(vendor, text, pon_label):
    """Splits the ONU list of a PON (text) into groups. Each group is {key: line}.
       LOSi    = offline ONUs whose line has LOSi / LOS / LOBi.
       Offline = all offline ONUs (whatever the cause; LOSi and Dying Gasp ones are also here, and shown separately too).
       Dying   = ONUs whose cause says Dying Gasp.
       Online  = online ONUs (Huawei only; the BDCOM inactive list has no online ONUs).
       Inactive (internal, used for the diff) = LOSi + Offline.
       Key = the ONU's id, so refreshes can be compared."""
    inactive, losi, online, dying = {}, {}, {}, {}
    for raw in str(text).splitlines():
        line = raw.rstrip()
        low = line.lower()
        if not line.strip():
            continue
        if vendor == "huawei":
            m = HUAWEI_ROW.match(line)
            if m:
                key = f"{pon_label}:{m.group(4)}"
            elif ((LOSI_RE.search(line) or "offline" in low or "online" in low)
                  and "total" not in low and "---" not in line):
                key = re.sub(r"\s+", " ", line.strip())      # if the format does not match, the line itself is the key
            else:
                continue
            if re.search(r"\bonline\b", low):
                online[key] = line
                continue
        else:
            m = BDCOM_IF.search(line)
            if not m:
                continue
            key = f"{m.group(1)}/{m.group(2)}:{m.group(3)}"
        inactive[key] = line
        if LOSI_RE.search(line):
            losi[key] = line
        elif DYING_RE.search(line):
            dying[key] = line
    offline = dict(inactive)                 # all offline ONUs (LOSi / Dying Gasp / any other cause)
    return {"LOSi": losi, "Offline": offline, "Dying": dying, "Online": online, "Inactive": inactive,
            "has_online": vendor == "huawei", "causes": {}, "dg_checked": False}


def monitor_diff(cats, prev_cats):
    """Compares with the previous refresh. -> (new inactive, recovered) key sets."""
    if not prev_cats:
        return set(), set()
    cur, prev = set(cats["Inactive"]), set(prev_cats["Inactive"])
    return cur - prev, prev - cur


def extract_cause(text):
    """Returns the last 'down cause' / 'dying gasp' line from an ONU's detail output. '' if none."""
    lines = [l.strip() for l in str(text).splitlines() if l.strip()]
    hits = [l for l in lines if CAUSE_RE.search(l) or DYING_RE.search(l)]
    return hits[-1] if hits else ""


def apply_causes(cats, causes):
    """If a cause says Dying Gasp, move that ONU from Offline to the Dying group."""
    cats["causes"] = dict(causes)
    cats["dg_checked"] = True
    for k, cause in causes.items():
        if k in cats["Offline"] and DYING_RE.search(cause):
            cats["Dying"][k] = cats["Offline"][k]


def run_pon_monitor(olts, pons, user, pw, status=lambda s: None, check_dg=False):
    """Logs in once per OLT, runs one command for every PON, and splits into LOSi/Offline/Dying/Online.
    If check_dg=True, it checks the cause of the Offline ONUs (max DG_MAX) with a separate command to find Dying Gasp."""
    out = {"rows": [], "skipped": {}, "errors": {}, "done": []}
    lock = threading.Lock()

    def work(olt):
        name = olt["name"]
        vendor = olt.get("vendor", "bdcom")
        prof = PROFILES.get(vendor)
        proto = str(olt.get("protocol") or "TELNET").upper()
        if not olt.get("host"):
            out["skipped"][name] = "no IP given"
            return
        if not prof:
            out["skipped"][name] = f"commands for vendor '{vendor}' are not added yet"
            return
        problem = olt_proto_problem(olt)
        if problem:
            out["skipped"][name] = problem
            return
        c = next((c for c in prof["commands"] if c["title"] == MONITOR_CMD_TITLE), None)
        if not c:
            out["skipped"][name] = f"'{MONITOR_CMD_TITLE}' command does not exist"
            return
        sh = None
        try:
            status(f"{name}: connecting...")
            sh, prof = open_session(olt, user, pw)
            for p in pons:
                row = {"olt": name, "olt_key": olt_key(olt), "vendor": vendor, "pon_in": p,
                       "cats": None, "error": "", "raw": ""}
                ctx = {"frame": "", "slot": "0", "pon": "", "onu": ""}
                try:
                    ctx.update(parse_pon(vendor, p))
                    label = (f"{ctx['frame']}/{ctx['slot']}/{ctx['pon']}" if ctx["frame"]
                             else f"{ctx['slot']}/{ctx['pon']}")
                    row["pon_label"] = label
                    status(f"{name}: checking PON {label}...")
                    text = run_in_context(sh, olt, prof, ctx, [(c, False)])[0][2]
                    row["raw"] = text
                    if text.startswith("(error:"):
                        row["error"] = text
                    else:
                        row["cats"] = classify_pon(vendor, text, label)
                        if check_dg:
                            cc = next((x for x in prof["commands"]
                                       if x["title"] == CAUSE_CMD_TITLE.get(vendor)), None)
                            todo = [k for k in sorted(row["cats"]["Offline"], key=natural_key)
                                    if k not in row["cats"]["LOSi"] and k not in row["cats"]["Dying"]
                                    and ":" in k and k.rsplit(":", 1)[-1].isdigit()][:DG_MAX]
                            causes = {}
                            for k in (todo if cc else []):
                                status(f"{name}: PON {label} checking the cause for ONU {k.rsplit(':', 1)[-1]}...")
                                octx = dict(ctx, onu=k.rsplit(":", 1)[-1])
                                try:
                                    causes[k] = extract_cause(run_in_context(sh, olt, prof, octx, [(cc, False)])[0][2])
                                except Exception:
                                    pass
                            apply_causes(row["cats"], causes)
                except Exception as e:
                    row["error"] = f"(error: {err_text(e)})"
                with lock:
                    out["rows"].append(row)
            out["done"].append(name)
        except Exception as e:
            out["errors"][name] = err_text(e)
        finally:
            if sh:
                sh.close()

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        for f in [ex.submit(work, o) for o in olts]:
            f.result()
    return out


def hit_iface(h):
    if h.get("pon_only"):
        if not h.get("pon"):
            return "(OLT level)"
        return f"{h['frame']}/{h['slot']}/{h['pon']}" if h.get("frame") else f"GPON{h['slot']}/{h['pon']}"
    if h.get("frame"):
        return f"{h['frame']}/{h['slot']}/{h['pon']}  ONT {h['onu']}"
    return f"GPON{h['slot']}/{h['pon']}:{h['onu']}"


_SN_IN_TEXT = re.compile(r"(?im)^[ \t]*(?:ONU[\s_-]*)?(?:SN(?:[ \t]*/[ \t]*Info)?|Serial(?:[\s_-]*(?:No\.?|Number))?)(?:[ \t]*[:=][ \t]*|[ \t]{2,})(\S[^\n]*)$")


def _sn_from_info(out):
    """The SN in the 'ONU Info' output.  Huawei: 'SN : 4857544300000001 (HWTC-00000001)',  V.Sol: 'SN / Info : HWTC 00000001',
    BDCOM: 'SN: ...', BDCOM GPON basic-info: 'Serial number      HWTC:00000002 (4857544300000002)' (no colon, 2+ spaces).  Text in () is dropped, spaces inside the SN are removed."""
    m = _SN_IN_TEXT.search(str(out))
    if not m:
        return ""
    v = re.sub(r"\([^)]*\)?", " ", m.group(1)).strip()
    v = re.sub(r"[ \t]+", "", v)
    return v if re.fullmatch(r"[0-9A-Za-z:\-]{8,24}", v) else ""


def onu_sn_of_hit(h):
    """The ONU SN of a result, for the ERP search.  First the 'ONU Info' output of the OLT (it is the
    device's own SN), then sn_device.  A search by PON + ONU only has a label there, and a search by router MAC can
    have the router MAC there: those are not used."""
    for title, _cmd, out in h.get("details", []):
        if str(title).lower().startswith("onu info"):
            v = _sn_from_info(out)
            if v:
                return v
    sd = str(h.get("sn_device") or "").strip()
    if re.fullmatch(r"[A-Za-z]{4}[:\-]?[0-9A-Fa-f]{8}|[0-9A-Fa-f]{16}", sd):
        return sd
    return ""


def erp_hit_lines(h):
    """ID + Username lines of a result.  h['erp'] = None (not asked yet) / {'state': 'busy'} /
    {'state': 'ok', 'found': [..]} / {'state': 'none'} / {'state': 'error', 'msg': ..}"""
    e = h.get("erp")
    pad = "          "
    if not e:
        return []
    st = e.get("state")
    if st == "busy":
        return ["ID        : searching in the ERP ...", "Username  : searching in the ERP ..."]
    if st == "ok":
        f = e["found"]
        ids = " | ".join(x["id"] for x in f)
        users = " | ".join(x["username"] for x in f)
        out = [f"ID        : {ids}", f"Username  : {users}"]
        if len(f) > 1:
            out.append(f"Matches   : {len(f)} customers in the ERP match this ONU SN:")
            for i, x in enumerate(f, 1):
                out.append(f"  {i}) ID {x['id']}   Username {x['username']}   Status {x.get('status') or '-'}   POP {x['pop'] or '-'}   ONU SN {x['onu_sn']}")
        return out
    why = {"none": "", "nosn": "  (the ONU SN could not be read from the OLT)"}.get(st, f"  (ERP: {e.get('msg', '')})")
    return [f"ID        : Not Found{why}", f"Username  : Not Found"]


def _fld(text, *names):
    """Value of a 'Name : value' line, or a 'Name    value' line (2+ spaces, BDCOM style). Names are regexes. '' if none."""
    for n in names:
        m = re.search(rf"^[ \t]*{n}[ \t]*(?::|[ \t]{{2,}})[ \t]*(\S.*?)[ \t]*$", str(text or ""), re.I | re.M)
        if m:
            return m.group(1)
    return ""


_DT = r"\d{4}-\d\d-\d\d[ \t]+\d\d:\d\d:\d+"
_BD_ROW = re.compile(rf"^[ \t]*(\d+)[ \t]+({_DT})(?:[ \t]+({_DT}))?(?:[ \t]+(\S.*?))?[ \t]*$", re.M)


def _dt_parse(t):
    try:
        return datetime.strptime(re.sub(r"\s+", " ", t.strip()), "%Y-%m-%d %H:%M:%S")
    except Exception:
        return None


def _span_text(a, b):
    sec = int((b - a).total_seconds())
    if sec < 0:
        return "-"
    d, r = divmod(sec, 86400)
    h, r = divmod(r, 3600)
    return f"{d} day(s), {h} hour(s), {r // 60} minute(s)"


def bdcom_history(text):
    """BDCOM ONU Info table:  Seq  Active Time  Deactive Time  Deactive Reason  (newest = the LAST row).
    The last row has no Deactive Time while the ONU is online (its Active Time is the last time it came up);
    then the Deactive Time / Reason shown are those of the last row that has one.
    -> dict(online, active, deactive, reason, duration) or None if the table is not in the text."""
    rows = _BD_ROW.findall(str(text or ""))
    if not rows:
        return None
    last = rows[-1]
    online = not last[2]
    done = next((r for r in reversed(rows) if r[2]), None)
    now = None
    m = re.search(rf"current[ \t]+time[ \t]*:[ \t]*({_DT})", str(text), re.I)
    if m:
        now = _dt_parse(m.group(1))
    dur = "-"
    if online:
        a = _dt_parse(last[1])
        dur = _span_text(a, now or datetime.now()) if a else "-"
    return {"online": online, "active": last[1], "deactive": done[2] if done else "-",
            "reason": (done[3] if done and done[3] else "-"), "duration": dur}


def _short_status(h, info_text):
    st = str(h.get("status") or "").strip()
    if not st:
        st = _fld(info_text, r"(?:Phase|Run|Oper(?:ation)?|ONU)[ \t]+state")
    low = st.lower()
    if low in ("online", "working", "up", "active"):
        return "Online"
    if low in ("offline", "down", "inactive") or low.startswith("los") or low.startswith("dying"):
        return "Offline" if low in ("offline", "down", "inactive") else st
    return st or "-"


def pon_today_counts(h, today=None):
    """LOSi and Dying Gasp ONUs of the PON of this result that went down today (this ONU is counted too).
    From h['pon_raw'] (read at search time). BDCOM and Huawei only. -> (losi, dying_gasp) or None."""
    out, v = h.get("pon_raw"), h.get("vendor")
    if v == "vsol" and out is not None and not str(out).strip():
        return 0, 0                       # V.Sol: no offline ONU on this PON (its list is empty)
    if not out or v not in ("bdcom", "huawei", "vsol") or looks_bad(out):
        return None
    if v == "huawei":
        entries = parse_huawei_summary(out, f"{h.get('frame')}/{h.get('slot')}/{h.get('pon')}")
    else:
        entries = parse_bdcom_inactive(out)
    today = today or date.today()
    losi = sum(1 for e in entries if is_counted(e, today))
    dg = sum(1 for e in entries if e["state"] == "offline" and e["down"] and e["down"].date() == today and is_dying(e))
    return losi, dg


def short_info_lines(h):
    """'--- Info in Short ---' block: status, Rx power, router MAC, port, and the up / down times (they differ per vendor)."""
    v = h.get("vendor")
    if v not in ("huawei", "bdcom", "vsol") or not h.get("details"):
        return []
    info = h.get("raw_info") or find_detail(h, "ONU Info")
    stat = find_detail(h, "ONU Status")                       # V.Sol: times are here
    bd = bdcom_history(info) if v == "bdcom" else None
    st = _short_status(h, info)
    if bd and st in ("-", ""):
        st = "Online" if bd["online"] else "Offline"
    rows = [("Status", st)]

    pw = parse_power(v, find_detail(h, "ONU Power"))
    rows.append(("Rx Power", "-" if pw is None else f"{pw} dBm" + ("" if check_power(pw)["status"] == "ok" else "  (out of range)")))

    mo = find_detail(h, "MAC Address")
    macs = [] if looks_bad(mo) else list(dict.fromkeys(m.lower() for m in parse_macs(mo)))
    rows.append(("Mac Address", ", ".join(macs) if macs else "-"))

    po = find_detail(h, "Check Port", "Port Check")
    ports = [] if looks_bad(po) else parse_port(v, po)
    if ports:
        rows.append(("Port", "   ".join(
            f"{p['port']}: {p['link']}" + (f" ({p['speed']} Mbps)" if p["link"] == "up" and str(p["speed"]).isdigit() else "")
            for p in ports)))
    else:
        rows.append(("Port", "-"))

    if v == "huawei":
        rows += [("ONT online duration", _fld(info, r"ONT[ \t]+online[ \t]+duration") or "-"),
                 ("Last up time", _fld(info, r"Last[ \t]+up[ \t]+time") or "-"),
                 ("Last down time", _fld(info, r"Last[ \t]+down[ \t]+time") or "-"),
                 ("Last down cause", _fld(info, r"Last[ \t]+down[ \t]+cause") or "-")]
    elif v == "vsol":
        rows += [("Alive Time", _fld(stat, r"Alive[ \t]+time") or "-"),
                 ("Last register", _fld(stat, r"Last[ \t]+register") or "-"),
                 ("Last deregister", _fld(stat, r"Last[ \t]+deregister") or "-"),
                 ("Deregister reason", _fld(stat, r"Deregister[ \t]+reason") or "-")]
    elif bd:                                                   # bdcom: from the history table
        rows += [("Online Duration", bd["duration"]), ("Active Time", bd["active"]),
                 ("Deactive Time", bd["deactive"]), ("Deactive Reason", bd["reason"])]
    else:                                                      # bdcom, 'Name   value' style output
        rows += [("Online Duration", _fld(info, r"(?:Online|Alive)[ \t]+(?:duration|time)") or "-"),
                 ("Active Time", _fld(info, r"Active[ \t]+time") or "-"),
                 ("Deactive Time", _fld(info, r"Deactive[ \t]+time") or "-"),
                 ("Deactive Reason", _fld(info, r"Deactive[ \t]+reas\w*") or "-")]
    if v in ("bdcom", "huawei", "vsol"):                       # all LOSi / Dying Gasp ONUs of this PON today
        pc = pon_today_counts(h)
        rows += [("PON LOSi today", "-" if pc is None else str(pc[0])),
                 ("PON Dying Gasp today", "-" if pc is None else str(pc[1]))]
    w = max(len(k) for k, _ in rows)
    return ["", "--- Info in Short ---"] + [f"{k:<{w}} : {val}" for k, val in rows]


def hit_text(h):
    lines = [f"Input     : {h['sn_input']}" + (f"  (device SN: {h['sn_device']})" if h["sn_device"] != h["sn_input"] else ""),
             f"OLT       : {h['olt']}  [{PROFILES[h['vendor']]['title']}]",
             f"Interface : {hit_iface(h)}",
             f"PON       : {h['pon'] or '-'}"]
    if not h.get("pon_only"):
        lines.append(f"ONU       : {h['onu']}")
    if h.get("uni"):
        lines.append(f"ONU port  : {h['uni']}   (the router MAC was learned on this ONU port)")
    if h.get("model"):
        lines.append(f"Model     : {h['model']}")
    if h.get("loid"):
        lines.append(f"LOID      : {h['loid']}")
    if h.get("status"):
        lines.append(f"Status    : {h['status']}" + (f"   (active time: {h['active']})" if h.get("active") else ""))
    if h.get("warn"):
        lines.append(f"Warning   : {h['warn']}")
    if not h.get("pon_only"):
        lines += erp_hit_lines(h)
        lines += short_info_lines(h)
    for title, cmd, out in h.get("details", []):
        lines += ["", f"--- {title}   ({cmd}) ---", out or "(no output)"]
    return "\n".join(lines)


# ---------------------------------------------------------------- settings
def load_settings():
    try:
        return json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_settings(d):
    try:
        DATA_DIR.mkdir(exist_ok=True)
        SETTINGS_FILE.write_text(json.dumps(d, indent=2), encoding="utf-8")
    except Exception:
        pass


# ---------------------------------------------------------------- highlighters + terminal theme
TODAY_COLOR = "#facc15"                      # the 'Highlight date' (today) - always yellow
NEW_COLORS = ["#a7f3d0", "#bfdbfe", "#ddd6fe", "#fecdd3", "#fde68a", "#99f6e4"]   # only the starting colour of a new row
DEFAULT_HIGHLIGHTERS = [
    {"text": "LOS", "color": "#fca5a5", "auto": ""},
    {"text": "DyingGasp", "color": "#fdba74", "auto": ""},
    {"text": "Yesterday (auto date)", "color": "#fbcfe8", "auto": "yesterday"},
]

THEMES = {
    "classic": {"name": "Classic (current)", "bg": "#111111", "fg": "#e6e6e6", "user": "#4ade80", "path": "#4ade80", "sym": "#4ade80",
                "cmd": "#fde68a", "symBold": True, "tpl": "{device} ", "cursor": "line", "font": "Consolas", "size": 10,
                "tags": {"head": "#93c5fd", "ok": "#86efac", "back": "#86efac", "err": "#f87171", "new": "#fde047", "newbg": "#422006"}},
    "ubuntu": {"name": "Ubuntu", "bg": "#300a24", "fg": "#ffffff", "user": "#8ae234", "path": "#729fcf", "sym": "#ffffff",
               "cmd": "#ffffff", "symBold": False, "tpl": "{userhost}:{path}$ ", "cursor": "block", "font": "Ubuntu Mono", "size": 11},
    "kali": {"name": "Kali Linux", "bg": "#15181e", "fg": "#e6e6e6", "user": "#5aa0ff", "path": "#ffffff", "sym": "#3d6bdc",
             "cmd": "#ffffff", "symBold": True, "tpl": "\u250c\u2500\u2500({user}\u327f{olt})-[{path}]{nl}\u2514\u2500$ ",
             "cursor": "block", "font": "Ubuntu Mono", "size": 11},
    "kaliroot": {"name": "Kali (root)", "bg": "#15181e", "fg": "#e6e6e6", "user": "#f87171", "path": "#ffffff", "sym": "#3d6bdc",
                 "cmd": "#ffffff", "symBold": True, "tpl": "\u250c\u2500\u2500({user}\u327f{olt})-[{path}]{nl}\u2514\u2500# ",
                 "cursor": "block", "font": "Ubuntu Mono", "size": 11},
    "parrot": {"name": "Parrot OS", "bg": "#0f1a1f", "fg": "#e6e6e6", "user": "#22d3ee", "path": "#4ade80", "sym": "#ef4444",
               "cmd": "#ffffff", "symBold": False, "tpl": "\u250c\u2500[{user}@{olt}]\u2500[{path}]{nl}\u2514\u2500\u2500\u257c $ ",
               "cursor": "block", "font": "Ubuntu Mono", "size": 11},
    "parrotroot": {"name": "Parrot (root)", "bg": "#0f1a1f", "fg": "#e6e6e6", "user": "#f87171", "path": "#4ade80", "sym": "#ef4444",
                   "cmd": "#ffffff", "symBold": False, "tpl": "\u250c\u2500[{user}@{olt}]\u2500[{path}]{nl}\u2514\u2500\u2500\u257c # ",
                   "cursor": "block", "font": "Ubuntu Mono", "size": 11},
    "dracula": {"name": "Dracula", "bg": "#282a36", "fg": "#f8f8f2", "user": "#50fa7b", "path": "#bd93f9", "sym": "#f8f8f2",
                "cmd": "#f1fa8c", "symBold": False, "tpl": "{userhost}:{path}$ ", "cursor": "thick", "font": "Cascadia Code", "size": 11},
    "catppuccin": {"name": "Catppuccin", "bg": "#1e1e2e", "fg": "#cdd6f4", "user": "#a6e3a1", "path": "#89b4fa", "sym": "#cdd6f4",
                   "cmd": "#f9e2af", "symBold": False, "tpl": "{userhost}:{path}$ ", "cursor": "thick", "font": "Cascadia Code", "size": 11},
    "tokyonight": {"name": "Tokyo Night", "bg": "#1a1b26", "fg": "#c0caf5", "user": "#9ece6a", "path": "#7aa2f7", "sym": "#bb9af7",
                   "cmd": "#e0af68", "symBold": True, "tpl": "\u250c\u2500[{userhost}]\u2500[{path}]{nl}\u2514\u2500$ ",
                   "cursor": "block", "font": "Cascadia Code", "size": 11},
    "gruvbox": {"name": "Gruvbox", "bg": "#282828", "fg": "#ebdbb2", "user": "#b8bb26", "path": "#83a598", "sym": "#fe8019",
                "cmd": "#fabd2f", "symBold": True, "tpl": "{userhost}:{path}$ ", "cursor": "block", "font": "Cascadia Code", "size": 11},
    "nord": {"name": "Nord", "bg": "#2e3440", "fg": "#d8dee9", "user": "#a3be8c", "path": "#88c0d0", "sym": "#81a1c1",
             "cmd": "#ebcb8b", "symBold": False, "tpl": "{userhost}:{path}$ ", "cursor": "thick", "font": "Cascadia Code", "size": 11},
    "onedark": {"name": "One Dark", "bg": "#282c34", "fg": "#abb2bf", "user": "#98c379", "path": "#61afef", "sym": "#c678dd",
                "cmd": "#e5c07b", "symBold": True, "tpl": "\u250c\u2500[{userhost}]\u2500[{path}]{nl}\u2514\u2500$ ",
                "cursor": "block", "font": "Cascadia Code", "size": 11},
    "matrix": {"name": "Matrix", "bg": "#000a00", "fg": "#00ff41", "user": "#00ff41", "path": "#00cc33", "sym": "#00ff41",
               "cmd": "#b6ffb6", "symBold": True, "tpl": "{userhost}:{path}# ", "cursor": "block", "font": "Consolas", "size": 11},
}
COLOR_ROWS = [("bg", "Background"), ("fg", "Text"), ("user", "Prompt user@host"), ("path", "Prompt path (~)"),
              ("sym", "Prompt symbols"), ("cmd", "Typed command")]
CURSORS = [("block", "Block"), ("line", "Thin line"), ("thick", "Thick line")]
FONT_FALLBACKS = ["Consolas", "Cascadia Mono", "Lucida Console", "DejaVu Sans Mono", "Courier New"]
TOKEN_RE = re.compile(r"\{(userhost|user|olt|path|device|nl)\}")

# ---------------------------------------------------------------- coloured output (like Kali / Ubuntu / Parrot)
# The text of the output box is coloured by rules: meaning (Online = green, Offline / LOS / Dying Gasp = red,
# Rx power inside -24..-11.8 dBm = green, outside = red) and syntax (IP, MAC, PON interface, date / time, SN, numbers).
# The colours follow the theme (S["pal"]). Switch: Terminal settings > "Colour the output text" (S["outColor"]).
OUT_BOLD = ("head", "bad")                  # kinds written in bold
RX_GOOD = (-24.0, -11.8)                    # Rx power (dBm): green inside this
RX_WARN = (-27.0, -8.0)                     # yellow between GOOD and these limits, red outside
OUT_BADGES = True                           # Online / Offline / LOS / Dying Gasp get a solid coloured background
BADGE_RULES = [(re.compile(r"(?i)\bdying[\s_-]*gasp\b"), "bd_dying"), (re.compile(r"(?i)\boffline\b"), "bd_off"),
               (re.compile(r"(?i)\blos\b"), "bd_los"), (re.compile(r"(?i)\bonline\b"), "bd_on")]
BADGE_COLORS = {"bd_on": "#22c55e", "bd_los": "#ef4444", "bd_off": "#eab308", "bd_dying": "#f97316"}
LINK_KINDS = ("sn", "mac", "iface", "cid")  # words in the output you can click
OUT_COLOR_MAX = 300000                      # longer output is left uncoloured (keeps the app fast)


def _pal(head, label, bad, good, warn, ip, mac, iface, time_, sn, num):
    return {"head": head, "label": label, "bad": bad, "good": good, "warn": warn, "ip": ip, "mac": mac,
            "iface": iface, "time": time_, "sn": sn, "num": num}


OUT_PALETTES = {
    "classic": _pal("#93c5fd", "#7dd3fc", "#f87171", "#86efac", "#fbbf24", "#67e8f9", "#c4b5fd", "#fde68a", "#9ca3af", "#f9a8d4", "#fdba74"),
    "ubuntu": _pal("#729fcf", "#fcaf3e", "#ef2929", "#8ae234", "#fce94f", "#34e2e2", "#ad7fa8", "#e9b96e", "#babdb6", "#ff9fdc", "#fcaf3e"),
    "kali": _pal("#5aa0ff", "#8ab4ff", "#ff5f5f", "#5fd75f", "#ffd75f", "#00d7d7", "#af87ff", "#ffaf5f", "#8a93a6", "#ff87d7", "#ffaf5f"),
    "kaliroot": _pal("#5aa0ff", "#8ab4ff", "#ff5f5f", "#5fd75f", "#ffd75f", "#00d7d7", "#af87ff", "#ffaf5f", "#8a93a6", "#ff87d7", "#ffaf5f"),
    "parrot": _pal("#22d3ee", "#82aaff", "#ff5370", "#4ade80", "#facc15", "#2dd4bf", "#c792ea", "#ffcb6b", "#7f9aa6", "#f78c6c", "#ffcb6b"),
    "parrotroot": _pal("#22d3ee", "#82aaff", "#ff5370", "#4ade80", "#facc15", "#2dd4bf", "#c792ea", "#ffcb6b", "#7f9aa6", "#f78c6c", "#ffcb6b"),
    "dracula": _pal("#bd93f9", "#8be9fd", "#ff5555", "#50fa7b", "#f1fa8c", "#8be9fd", "#ff79c6", "#ffb86c", "#6272a4", "#ff79c6", "#ffb86c"),
    "catppuccin": _pal("#89b4fa", "#74c7ec", "#f38ba8", "#a6e3a1", "#f9e2af", "#89dceb", "#cba6f7", "#fab387", "#7f849c", "#f5c2e7", "#fab387"),
    "tokyonight": _pal("#7aa2f7", "#7dcfff", "#f7768e", "#9ece6a", "#e0af68", "#2ac3de", "#bb9af7", "#ff9e64", "#565f89", "#bb9af7", "#ff9e64"),
    "gruvbox": _pal("#83a598", "#8ec07c", "#fb4934", "#b8bb26", "#fabd2f", "#8ec07c", "#d3869b", "#fe8019", "#928374", "#d3869b", "#fe8019"),
    "nord": _pal("#88c0d0", "#81a1c1", "#bf616a", "#a3be8c", "#ebcb8b", "#8fbcbb", "#b48ead", "#d08770", "#616e88", "#b48ead", "#d08770"),
    "onedark": _pal("#61afef", "#56b6c2", "#e06c75", "#98c379", "#e5c07b", "#56b6c2", "#c678dd", "#d19a66", "#5c6370", "#c678dd", "#d19a66"),
    "matrix": _pal("#00ff41", "#00cc33", "#ff3b3b", "#00ff41", "#d7ff3f", "#00e5a0", "#7dff9a", "#b6ffb6", "#2f7d3f", "#7dff9a", "#b6ffb6"),
}
OUT_LIGHT = _pal("#1d4ed8", "#0369a1", "#b91c1c", "#15803d", "#b45309", "#0e7490", "#6d28d9", "#9a3412", "#6b7280", "#be185d", "#c2410c")


OUT_KINDS = [("good", "Online / Up / Rx power OK"), ("bad", "Offline / LOS / Dying Gasp / Rx power bad"),
             ("warn", "Warning / unknown / half duplex"), ("head", "Headings  --- title ---"),
             ("label", "Labels  (Run state :)"), ("iface", "PON / ONU interface"), ("ip", "IP address"),
             ("mac", "MAC address"), ("time", "Date / time"), ("sn", "ONU SN"), ("num", "Numbers  (dBm, Mbps, %)")]
OUT_SAMPLES = {"good": "online  up  -21.3 dBm", "bad": "offline  LOS  Dying Gasp", "warn": "Warning: half duplex",
               "head": "--- ONU Power ---", "label": "Run state", "iface": "GPON0/2:5   0/1/7", "ip": "192.0.2.33",
               "mac": "aabb-cc00-1122", "time": "2026-10-30 17:34:21", "sn": "HWTC:4577CE9A", "num": "1000 Mbps  95%"}
OUT_STYLES = [("normal", "Normal"), ("bold", "Bold"), ("italic", "Italic"), ("bolditalic", "Bold italic"),
              ("highlight", "Highlight")]
OUT_STYLE_DEFAULT = {k: ("bold" if k in OUT_BOLD else "normal") for k, _l in OUT_KINDS}


def clean_oc_over(data):
    """The saved changes of the output colours {kind: {"color": '#rrggbb', "style": ...}} -> only valid entries."""
    out = {}
    if isinstance(data, dict):
        for kind, o in data.items():
            if kind not in OUT_STYLE_DEFAULT or not isinstance(o, dict):
                continue
            c, st = parse_hex(str(o.get("color", ""))), o.get("style")
            item = {}
            if c:
                item["color"] = c
            if st in dict(OUT_STYLES):
                item["style"] = st
            if item:
                out[kind] = item
    return out


def clean_oc_custom(data):
    """Your own words [{"text", "color", "style"}] -> only valid rows (the order is kept: row i = tag oc_cu<i>)."""
    out = []
    if isinstance(data, list):
        for r in data:
            if isinstance(r, dict):
                st = r.get("style")
                out.append({"text": str(r.get("text", ""))[:80], "color": parse_hex(str(r.get("color", ""))) or "#fde68a",
                            "style": st if st in dict(OUT_STYLES) else "bold"})
    return out[:50]


def clean_oc_yd(data):
    """The 'Yesterday (auto date)' row {"on", "color", "style"}. Default: on, pink, highlight (the old Highlighters default)."""
    d = data if isinstance(data, dict) else {}
    st = d.get("style")
    return {"on": d["on"] if isinstance(d.get("on"), bool) else True,
            "color": parse_hex(str(d.get("color", ""))) or "#fbcfe8",
            "style": st if st in dict(OUT_STYLES) else "highlight"}


def merge_old_highlighters(settings, S):
    """One time only: the rows of the old Highlighters window move into 'Your own text' (style Highlight) and the
    'Yesterday' row. Returns True if something was done (then the theme settings must be saved)."""
    if settings.get("hl_merged"):
        return False
    settings["hl_merged"] = True
    rows = settings.get("highlighters")
    if isinstance(rows, list):
        have = {r["text"].strip().lower() for r in S["ocCustom"]}
        found_yd = False
        for r in rows:
            if not isinstance(r, dict):
                continue
            col = parse_hex(str(r.get("color", ""))) or "#fde68a"
            if r.get("auto") == "yesterday":
                S["ocYesterday"], found_yd = {"on": True, "color": col, "style": "highlight"}, True
                continue
            text = str(r.get("text", "")).strip()
            if text and text.lower() not in have:
                S["ocCustom"].append({"text": text, "color": col, "style": "highlight"})
                have.add(text.lower())
        if not found_yd:                                     # you had deleted the Yesterday row
            S["ocYesterday"] = dict(clean_oc_yd(S.get("ocYesterday")), on=False)
    return True


def output_palette(S):
    """Colours of the output kinds for this terminal theme (a light background gets the dark colours), then your changes."""
    if text_color_for(S["bg"]) != "#ffffff":
        pal = dict(OUT_LIGHT)
    else:
        pal = dict(OUT_PALETTES.get(S.get("pal"), OUT_PALETTES["classic"]))
    for kind, o in clean_oc_over(S.get("ocOver")).items():
        if o.get("color"):
            pal[kind] = o["color"]
    return pal


def output_styles(S):
    """{kind: normal / bold / italic / bolditalic / highlight}"""
    sty = dict(OUT_STYLE_DEFAULT)
    for kind, o in clean_oc_over(S.get("ocOver")).items():
        if o.get("style"):
            sty[kind] = o["style"]
    return sty


def _rx_kind(m):
    try:
        v = float(m.group(1))
    except ValueError:
        return "num"
    if RX_GOOD[0] <= v <= RX_GOOD[1]:                      # the same limits as the AI Analyze rule check
        return "good"
    if RX_WARN[0] <= v < RX_GOOD[0] or RX_GOOD[1] < v <= RX_WARN[1]:
        return "warn"                                      # a little weak or a little strong: still works, watch it
    return "bad"


# (regex, kind or function(match) -> kind, group). Earlier rules win when two rules want the same characters.
OUT_RULES = [
    (re.compile(r"(?m)^[ \t]*(?:-{3,}|={3,}).*$"), "head", 0),                                   # --- title ---   === title ===
    (re.compile(r"(?i)\bcustomer\s*(?:id)?\s*[:=#]\s*(\d{3,8})\b"), "cid", 1),                   # Customer ID : 34554
    (re.compile(r"(?i)\brx[^\n:=]{0,28}?[:=]\s*(-?\d+(?:\.\d+)?)"), _rx_kind, 1),               # Rx optical power(dBm) : -21.3
    (re.compile(r"(?i)\brx\s+(-?\d{1,2}\.\d+)\b"), _rx_kind, 1),                                 # V.Sol: GPON0/2:5  Rx -21.3  Tx -2.1
    (re.compile(r"(?m)^[ \t]*([A-Za-z][A-Za-z0-9 /()._\-]{1,34}?)[ \t]*:(?=\s|$)"), "label", 1),   # "Run state :"
    (re.compile(r"(?i)\bGPON\d+/\d+(?::\d+)?\b|\b\d{1,3}/\d{1,3}/\d{1,3}\b"), "iface", 0),
    (re.compile(r"(?<![0-9a-f])(?:[0-9a-f]{4}[.\-]){2}[0-9a-f]{4}(?![0-9a-f])|(?<![0-9a-f:])(?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?![0-9a-f:])", re.I), "mac", 0),
    (re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])"), "ip", 0),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}(?:[ T]\d{1,2}:\d{2}:\d{2})?\b|\b\d{2}[-/]\d{2}[-/]\d{4}(?: \d{1,2}:\d{2}:\d{2})?\b|\b\d{1,2}:\d{2}:\d{2}\b"), "time", 0),
    (re.compile(r"\b[A-Z]{4}[:\-]?(?=[0-9A-F]{8}\b)(?=[A-F]*\d)[0-9A-F]{8}\b|\b(?=[0-9A-F]*\d)(?=[0-9A-F]*[A-F])[0-9A-F]{16}\b"), "sn", 0),
    (re.compile(r"(?<![\w.])-?\d+(?:\.\d+)?\s?(?:dBm|[KMG]bps|%)"), "num", 0),
    (re.compile(r"(?i)\b(?:offline|inactive|losi?|lobi|dying[\s_-]*gasp|power[\s-]*off|failed|failure|error|fault|"
                r"deregist\w*|not exist|does not exist|unknown command|invalid input|disabled|blocked|denied|timeout|"
                r"down(?!\s*(?:time|cause|stream)))\b"), "bad", 0),
    (re.compile(r"(?i)\b(?:online|active|working|normal|success(?:ful(?:ly)?)?|enabled|connected|full|ok|"
                r"up(?!\s*(?:time|stream)))\b"), "good", 0),
    (re.compile(r"(?i)\b(?:warning|warn|half|multiple|matches|not found|skipped|check|unknown|n/a|weak)\b"), "warn", 0),
]


def output_spans(text, limit=20000, custom=(), yesterday=()):
    """-> [(start, end, kind)] offsets in text. No two spans overlap. Your own words (custom) win over the built-in rules;
    their kind is 'cu<row number>'."""
    taken = bytearray(len(text))
    spans = []
    for i, row in enumerate(custom):
        word = str(row.get("text", "")).strip()
        if not word:
            continue
        for m in re.finditer(re.escape(word), text, re.I):
            a, b = m.span()
            if b <= a or any(taken[a:b]):
                continue
            taken[a:b] = b"\x01" * (b - a)
            spans.append((a, b, f"cu{i}"))
            if len(spans) >= limit:
                return spans
    for v in yesterday:                                      # yesterday's date in every format the OLT may use
        for m in re.finditer(re.escape(v), text, re.I):
            a, b = m.span()
            if b <= a or any(taken[a:b]):
                continue
            taken[a:b] = b"\x01" * (b - a)
            spans.append((a, b, "yd"))
    if OUT_BADGES:
        for rx, kind in BADGE_RULES:
            for m in rx.finditer(text):
                a, b = m.span()
                if b <= a or any(taken[a:b]):
                    continue
                taken[a:b] = b"\x01" * (b - a)
                spans.append((a, b, kind))
    for rx, kind, grp in OUT_RULES:
        for m in rx.finditer(text):
            a, b = m.span(grp)
            if a < 0 or b <= a or any(taken[a:b]):
                continue
            taken[a:b] = b"\x01" * (b - a)
            spans.append((a, b, kind(m) if callable(kind) else kind))
            if len(spans) >= limit:
                return spans
    return spans


def parse_hex(text):
    """'#fbcfe8', 'fbcfe8', '#f00', 'f00' -> '#rrggbb' (lower case). Wrong code -> None."""
    m = re.fullmatch(r"#?([0-9a-fA-F]{3}|[0-9a-fA-F]{6})", (text or "").strip())
    if not m:
        return None
    h = m.group(1).lower()
    if len(h) == 3:
        h = "".join(c * 2 for c in h)
    return "#" + h


def text_color_for(bg):
    """black text on light colours, white text on dark colours"""
    r, g, b = int(bg[1:3], 16), int(bg[3:5], 16), int(bg[5:7], 16)
    return "#111111" if (0.299 * r + 0.587 * g + 0.114 * b) > 150 else "#ffffff"


def blend(c1, c2, t):
    a = [int(c1[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(c2[i:i + 2], 16) for i in (1, 3, 5)]
    return "#%02x%02x%02x" % tuple(round(a[i] + (b[i] - a[i]) * t) for i in range(3))


def marker_colors(col):
    """Highlight style = like a real marker pen: the full colour is the background, the text turns black / white to stay readable.
    returns (text colour, background colour)"""
    return text_color_for(col), col


def load_highlighters(settings):
    """The rows of the Highlighters window (text / colour / auto). First run -> the 3 default rows."""
    data = settings.get("highlighters")
    if not isinstance(data, list):
        return [dict(r) for r in DEFAULT_HIGHLIGHTERS]
    return [{"text": str(r.get("text", "")), "color": parse_hex(str(r.get("color", ""))) or "#fde68a",
             "auto": str(r.get("auto", ""))} for r in data if isinstance(r, dict)]


def load_term_theme(settings):
    """-> (theme key or '' when customised, settings dict S). First run -> Classic, which is the old look."""
    S = {k: v for k, v in THEMES["classic"].items() if k != "name"}
    S["outColor"], S["pal"], S["ocOver"], S["ocCustom"] = True, "classic", {}, []
    S["ocYesterday"] = clean_oc_yd(None)
    theme = "classic"
    data = settings.get("terminal_theme")
    if isinstance(data, dict):
        theme = str(data.get("theme", ""))
        saved = data.get("settings")
        saved = saved if isinstance(saved, dict) else {}
        for k, _label in COLOR_ROWS:
            v = parse_hex(str(saved.get(k, "")))
            if v:
                S[k] = v
        if isinstance(saved.get("tpl"), str):
            S["tpl"] = saved["tpl"]
        if saved.get("cursor") in dict(CURSORS):
            S["cursor"] = saved["cursor"]
        if isinstance(saved.get("font"), str) and saved["font"].strip():
            S["font"] = saved["font"].strip()
        if isinstance(saved.get("size"), int) and not isinstance(saved.get("size"), bool):
            S["size"] = max(8, min(20, saved["size"]))
        if isinstance(saved.get("symBold"), bool):
            S["symBold"] = saved["symBold"]
        if isinstance(saved.get("outBold"), bool):
            S["outBold"] = saved["outBold"]
        if theme not in THEMES:
            theme = ""
        if isinstance(saved.get("outColor"), bool):
            S["outColor"] = saved["outColor"]
        S["ocOver"] = clean_oc_over(saved.get("ocOver"))
        S["ocCustom"] = clean_oc_custom(saved.get("ocCustom"))
        S["ocYesterday"] = clean_oc_yd(saved.get("ocYesterday"))
        pal = saved.get("pal")
        S["pal"] = pal if pal in OUT_PALETTES else (theme if theme in OUT_PALETTES else "classic")
    if theme != "classic":
        S.pop("tags", None)                                  # only Classic keeps the old fixed output colours
    return theme, S


def output_tag_colors(S):
    """Colours of the output tags (headings, ok, error, new/back in PON monitor). Classic = the old fixed colours,
    every other theme: they follow the theme's own colours, so the whole output looks like that theme."""
    if S.get("tags"):
        return S["tags"]
    dark = text_color_for(S["bg"]) == "#ffffff"
    return {"head": S["path"], "ok": S["user"], "back": S["user"], "err": "#f87171" if dark else "#b91c1c",
            "new": S["user"], "newbg": blend(S["bg"], S["user"], 0.25)}


def prompt_parts(tpl, user, olt, path, device):
    """The Prompt format -> [(text, tag), ...]. Tokens: {userhost} {user} {olt} {path} {device} {nl}. Other text stays as typed."""
    out, last = [], 0

    def lit(t):
        if t:
            out.append((t, "p_sym"))
    for m in TOKEN_RE.finditer(tpl):
        lit(tpl[last:m.start()])
        k = m.group(1)
        if k == "nl":
            out.append(("\n", "p_sym"))
        else:
            val = {"userhost": f"{user}@{olt}", "user": user, "olt": olt, "path": path, "device": device}[k]
            out.append((val, "p_path" if k == "path" else "p_user"))
        last = m.end()
    lit(tpl[last:])
    return out


# ---------------------------------------------------------------- GUI
_TextBase = tk.Text if tk else object


class TermText(_TextBase):
    """The black output box. It is also the terminal: the prompt is the LAST LINE of the box, you type there
    and press Enter. Everything above the prompt is read-only.
    The program sets: prompt_fn() -> prompt text, on_enter(text), on_tab(), on_updown(step), on_escape(),
    on_keyrelease(event)."""

    def __init__(self, master, **kw):
        kw.setdefault("insertbackground", "#e6e6e6")        # white cursor on the black background
        kw.setdefault("insertwidth", 2)
        kw.setdefault("padx", 12)                           # breathing room around the text, like a real terminal window
        kw.setdefault("pady", 8)
        kw.setdefault("spacing1", 1)                        # a little line spacing
        kw.setdefault("spacing3", 2)
        kw.setdefault("highlightthickness", 0)
        kw.setdefault("bd", 0)
        super().__init__(master, **kw)
        self.banner_fn = None                               # () -> [(text, tag), ...]  neofetch-style welcome banner
        self.pending_banner = False
        self.busy = False                                   # a command is running: typing is blocked
        self._has_prompt = False
        self.prompt_fn = lambda: "OLT> "
        self.parts_fn = None                                # () -> [(text, tag), ...]  the themed prompt (may have several lines)
        self.on_enter = self.on_tab = self.on_updown = self.on_escape = self.on_keyrelease = None
        self.tag_config("p_user", foreground="#4ade80", font=("Consolas", 10, "bold"))    # real colours / fonts: restyle()
        self.tag_config("p_path", foreground="#4ade80", font=("Consolas", 10, "bold"))
        self.tag_config("p_sym", foreground="#4ade80", font=("Consolas", 10, "bold"))
        self.tag_config("cmd", foreground="#fde68a")
        self.mark_set("pline", "1.0")                        # start of the prompt line
        self.mark_set("pstart", "1.0")                       # start of what you type (right after the prompt)
        self.mark_gravity("pline", "left")
        self.mark_gravity("pstart", "left")
        self.bind("<Key>", self._key)
        self.bind("<KeyRelease>", self._keyrelease)
        self.bind("<<Paste>>", self._paste)
        self.bind("<<Cut>>", self._cut)
        self.bind("<<PasteSelection>>", lambda e: "break")

    # ----- the prompt
    def delete(self, index1, index2=None):
        """Whoever clears the whole box (new search, other row selected ...) gets the prompt back afterwards."""
        if str(index1) == "1.0" and index2 in ("end", "end-1c"):
            self._has_prompt = False
            if self.on_escape:
                self.on_escape()                             # close the suggestion list
            self.after_idle(self._prompt_idle)
        return super().delete(index1, index2)

    def _prompt_idle(self):
        try:
            if not self._has_prompt:
                self.show_prompt()
        except Exception:
            pass

    def show_prompt(self):
        if self._has_prompt:
            return
        if self.pending_banner:
            self.pending_banner = False
            if self.index("end-1c") == "1.0" and self.banner_fn:
                try:
                    for text, tag in self.banner_fn():
                        self.insert("end-1c", text, ("banner", tag) if tag else ("banner",))
                except Exception:
                    pass
        if self.index("end-1c") != "1.0" and self.get("end-2c", "end-1c") != "\n":
            self.insert("end-1c", "\n")
        self.mark_set("pline", "end-1c")
        self.mark_gravity("pline", "left")
        try:
            parts = list(self.parts_fn()) if self.parts_fn else [(str(self.prompt_fn()), "p_sym")]
        except Exception:
            parts = [("OLT> ", "p_sym")]
        for text, tag in parts:                              # the prompt may have SEVERAL lines ({nl})
            self.insert("end-1c", text, (tag,))
        self.mark_set("pstart", "end-1c")
        self.mark_gravity("pstart", "left")
        self.mark_set("insert", "end-1c")
        self._has_prompt = True

    def set_banner_theme(self, name):
        """The banner says which theme is on. When the theme changes, update that one word (the banner is not drawn again)."""
        try:
            rg = self.tag_ranges("bn_theme")
            if not rg:
                return
            start, end = str(rg[0]), str(rg[1])
            if self.get(start, end) == name:
                return
            self.insert(end, name, ("banner", "bn_theme"))
            self.delete(start, end)
        except Exception:
            pass

    def restyle(self, S, fnt, fnt_b):
        """Terminal settings changed: background, text, cursor and the prompt / typed-command tags. The prompt is drawn again."""
        self.configure(bg=S["bg"], fg=S["fg"], insertbackground=S["fg"],
                       selectbackground=blend(S["bg"], S["fg"], 0.35), selectforeground=S["fg"])
        self.configure(font=fnt_b if S.get("outBold") else fnt)      # all output text: the Text colour + bold or normal
        self.configure(insertwidth={"block": fnt.measure("0"), "line": 2, "thick": 4}.get(S["cursor"], 2))
        self.tag_config("p_user", foreground=S["user"], font=fnt_b)
        self.tag_config("p_path", foreground=S["path"], font=fnt_b)
        self.tag_config("p_sym", foreground=S["sym"], font=fnt_b if S["symBold"] else fnt)
        self.tag_config("cmd", foreground=S["cmd"])
        t = output_tag_colors(S)
        for i, col in enumerate((S["user"], S["path"], S["sym"], S["cmd"], t["ok"], t["err"], t["head"], S["fg"])):
            self.tag_config(f"bn_c{i}", foreground=col)      # neofetch colour blocks
        self.tag_config("bn_logo", foreground=S["path"], font=fnt_b)
        self.tag_config("bn_key", foreground=S["user"], font=fnt_b)
        self.tag_config("bn_dim", foreground=blend(S["bg"], S["fg"], 0.5))
        self.tag_config("banner", elide=False)                            # marker tag of the welcome banner (no style of its own)
        self.tag_lower("banner")
                                    # headings, ok, errors ... follow the theme too
        self.tag_config("head", foreground=t["head"])
        self.tag_config("ok", foreground=t["ok"])
        self.tag_config("back", foreground=t["back"])
        self.tag_config("err", foreground=t["err"])
        self.tag_config("new", foreground=t["new"], background=t["newbg"])
        sty, self._oc_fonts = output_styles(S), {}
        entries = [(k, c, sty.get(k, "normal")) for k, c in output_palette(S).items()]
        entries += [(f"cu{i}", r["color"], r["style"]) for i, r in enumerate(clean_oc_custom(S.get("ocCustom")))]
        yd = clean_oc_yd(S.get("ocYesterday"))
        if yd["on"]:
            entries.append(("yd", yd["color"], yd["style"]))
        entries.append(("cid", output_palette(S)["sn"], "bold"))
        for kind, col in BADGE_COLORS.items():                 # status badges: solid background, bold text
            self.tag_config("oc_" + kind, foreground=text_color_for(col), background=col, font=fnt_b)
            self.tag_lower("oc_" + kind)
        for kind, col, st in entries:                          # coloured output (IP, MAC, Online / Offline, your words ...)
            name = "oc_" + kind
            cfg = {"foreground": col, "font": "", "background": ""}
            if st == "bold":
                cfg["font"] = fnt_b
            elif st in ("italic", "bolditalic"):
                f = (fnt_b if st == "bolditalic" else fnt).copy()
                f.configure(slant="italic")
                self._oc_fonts[kind] = f                       # keep a reference, Tk needs the font alive
                cfg["font"] = f
            elif st == "highlight":
                cfg["foreground"], cfg["background"] = marker_colors(col)
            self.tag_config(name, **cfg)
            self.tag_lower(name)
        self.refresh_prompt()

    def input_text(self):
        return self.get("pstart", "end-1c") if self._has_prompt else ""

    def refresh_prompt(self):
        """The prompt text changed (other OLT ticked ...): write it again, keep what you already typed."""
        if not self._has_prompt or self.busy:
            return
        typed = self.input_text()
        self.delete("pline", "end-1c")
        self._has_prompt = False
        self.show_prompt()
        if typed:
            self.set_input(typed)

    def set_input(self, text):
        if not self._has_prompt:
            return
        self.delete("pstart", "end-1c")
        self.insert("end-1c", text, ("cmd",))
        self.mark_set("insert", "end-1c")
        self.see("insert")

    def content_text(self):
        """The text of the box WITHOUT the prompt line (used by Copy result)."""
        start = "1.0"
        try:
            rg = self.tag_ranges("banner")
            if rg:
                start = str(rg[-1])                           # the welcome banner is not part of a result
        except Exception:
            pass
        return self.get(start, "pline" if self._has_prompt else "end-1c").strip()

    def begin_command(self):
        """Enter was pressed and the command is being sent: freeze the typed line."""
        self.tag_add("cmd", "pstart", "end-1c")
        self.insert("end-1c", "\n")
        self._has_prompt = False
        self.busy = True

    def end_command(self, out_text, tag=None):
        """The command finished: show its output, then a new prompt."""
        self.busy = False
        if out_text:
            self.insert("end-1c", str(out_text).rstrip("\n") + "\n", (tag,) if tag else ())
        self._has_prompt = False
        self.show_prompt()
        self.see("end")

    def newline_prompt(self):
        """Enter on an empty line: just a new prompt."""
        self.insert("end-1c", "\n")
        self._has_prompt = False
        self.show_prompt()
        self.see("end")

    def append_segments(self, segs, scroll="top"):
        """Writes new output at the BOTTOM of the box (above a fresh prompt). Everything that was already in the box
        stays. What you had typed after the prompt is kept.  segs = [(text, tags), ...].
        scroll: 'top' = the new block starts at the top of the view (if it is long), 'end' = jump to the prompt."""
        had_prompt = self._has_prompt and not self.busy
        typed = ""
        if had_prompt:
            typed = self.input_text()
            self.delete("pline", "end-1c")               # take the prompt line away for a moment
            self._has_prompt = False
        if self.index("end-1c") != "1.0" and self.get("end-2c", "end-1c") != "\n":
            self.insert("end-1c", "\n")
        if self.index("end-1c") != "1.0":
            self.insert("end-1c", "\n", ())              # one empty line between two blocks
        start = self.index("end-1c")
        for text, tags in segs:
            if text:
                self.insert("end-1c", text, tuple(tags))
        if not self.busy:
            self.show_prompt()
            if typed:
                self.set_input(typed)
        if scroll == "top":
            self.keep_view_at(start)
        elif scroll == "keep":
            pass                                         # leave the view where it is
        else:
            self.see("end")

    # ----- keep the view at the start of the newest block (not at the bottom)
    def keep_view_at(self, index):
        """The view starts at the first line of the new block. Tk lays out a long text a little later and can then move
        the view to the bottom, so the view is set again after the layout is done. A scroll / click / key of the user
        stops this at once (he is reading now)."""
        if not getattr(self, "_blk_bound", False):
            self._blk_bound = True
            for ev in ("<MouseWheel>", "<Button-1>", "<Key>"):
                self.bind(ev, self._blk_user, add="+")
        self.mark_set("blkstart", index)
        self.mark_gravity("blkstart", "left")
        self._blk_tok = getattr(self, "_blk_tok", 0) + 1
        self._blk_live = True
        tok = self._blk_tok
        try:
            self.update_idletasks()
        except Exception:
            pass
        self.yview("blkstart")
        for ms in (1, 120, 400):
            self.after(ms, lambda t=tok: self._blk_apply(t))

    def _blk_user(self, _e=None):
        self._blk_tok = getattr(self, "_blk_tok", 0) + 1
        self._blk_live = False

    def _blk_apply(self, tok):
        if tok != getattr(self, "_blk_tok", 0):
            return
        try:
            self.yview("blkstart")
        except Exception:
            pass

    def reapply_view(self):
        """Called when the window layout changed (for example the progress strip went away)."""
        if getattr(self, "_blk_live", False):
            self._blk_apply(getattr(self, "_blk_tok", 0))

    def append_output(self, text, tag=None, scroll="top"):
        self.append_segments([(str(text).rstrip("\n") + "\n", (tag,) if tag else ())], scroll)

    # ----- keyboard
    def _can_type(self):
        return self._has_prompt and not self.busy

    def _key(self, e):
        ks = e.keysym
        if ks in ("Shift_L", "Shift_R", "Control_L", "Control_R", "Alt_L", "Alt_R", "Caps_Lock", "Num_Lock",
                  "Win_L", "Win_R", "Prior", "Next"):
            return None
        printable = bool(e.char) and e.char >= " " and e.char != "\x7f"
        if (e.state & 0x4) and not printable:                # Ctrl+key (AltGr letters are printable, so they pass)
            # allowed: copy / select all / find / paste / cut / move
            return None if ks.lower() in ("c", "a", "f", "v", "x", "left", "right", "home", "end") else "break"
        if ks == "Escape":
            if self.on_escape:
                self.on_escape()
            return "break"
        if ks in ("Return", "KP_Enter"):
            if self._can_type() and self.on_enter:
                self.on_enter(self.input_text())
            return "break"
        if ks in ("Tab", "ISO_Left_Tab"):
            if self._can_type() and self.on_tab:
                self.on_tab()
            return "break"
        if ks in ("Up", "Down"):
            if self._can_type() and self.on_updown:
                self.on_updown(-1 if ks == "Up" else 1)
                return "break"
            return None
        sel = self.tag_ranges("sel")
        if ks in ("BackSpace", "Delete"):
            if not self._can_type():
                return "break"
            if sel:
                return None if self.compare(sel[0], ">=", "pstart") else "break"
            return "break" if self.compare("insert", "<=" if ks == "BackSpace" else "<", "pstart") else None
        if ks == "Left":
            return "break" if (self._has_prompt and self.compare("insert", "==", "pstart")) else None
        if ks == "Home" and self._has_prompt and self.compare("insert", ">=", "pline"):
            self.mark_set("insert", "pstart")
            return "break"
        if ks == "End" and self._has_prompt and self.compare("insert", ">=", "pline"):
            self.mark_set("insert", "end-1c")
            return "break"
        if printable:                                        # a normal character
            if not self._can_type():
                return "break"
            if self.compare("insert", "<", "pstart"):        # cursor is in the old text -> jump to the prompt
                self.tag_remove("sel", "1.0", "end")
                self.mark_set("insert", "end-1c")
            elif sel and self.compare(sel[0], "<", "pstart"):
                self.tag_remove("sel", "1.0", "end")
        return None

    def _keyrelease(self, e):
        if self._can_type():
            self.tag_add("cmd", "pstart", "end-1c")          # what you type has the 'Typed command' colour
            if self.on_keyrelease:
                self.on_keyrelease(e)

    def _paste(self, e):
        if not self._can_type():
            return "break"
        try:
            txt = self.clipboard_get()
        except Exception:
            return "break"
        txt = " ".join(txt.replace("\r", "").split("\n")).strip()      # one line only
        if txt:
            if self.compare("insert", "<", "pstart"):
                self.mark_set("insert", "end-1c")
            sel = self.tag_ranges("sel")
            if sel and self.compare(sel[0], ">=", "pstart"):
                self.delete(sel[0], sel[1])
            self.insert("insert", txt)
            self.see("insert")
        return "break"

    def _cut(self, e):
        sel = self.tag_ranges("sel")
        if self._can_type() and sel and self.compare(sel[0], ">=", "pstart"):
            return None
        return "break"


class TerminalSettingsWindow:
    """The 'Terminal settings' window: ready themes, 6 colours, prompt format, font + size, cursor. Saved by the app."""

    def __init__(self, app):
        self.app = app
        self._syncing = False
        self.theme_btns, self.col_ui = {}, {}
        self.w = w = tk.Toplevel(app)
        w.title("Terminal settings")
        w.transient(app)
        w.resizable(False, False)

        tk.Label(w, text="Ready theme", fg="#555").pack(anchor="w", padx=10, pady=(6, 1))
        tf = tk.Frame(w)
        tf.pack(fill="x", padx=10)
        for i, (key, t) in enumerate(THEMES.items()):
            b = tk.Button(tf, text=t["name"], width=15, command=lambda k=key: self.pick_theme(k))
            b.grid(row=i // 4, column=i % 4, padx=3, pady=3)
            self.theme_btns[key] = b

        tk.Label(w, text="Colours", fg="#555").pack(anchor="w", padx=10, pady=(7, 1))
        cf = tk.Frame(w)
        cf.pack(fill="x", padx=10)
        for key, label in COLOR_ROWS:
            r = tk.Frame(cf)
            r.pack(fill="x", pady=1)
            tk.Label(r, text=label, width=20, anchor="w").pack(side="left")
            sw = tk.Button(r, width=6, relief="raised", command=lambda k=key: self.pick_color(k))
            sw.pack(side="left", padx=8)
            hv = tk.StringVar()
            he = tk.Entry(r, textvariable=hv, width=10)
            he.pack(side="left")
            hv.trace_add("write", lambda *_, k=key: self.hex_changed(k))
            self.col_ui[key] = (sw, hv, he)

        tk.Label(w, text="Prompt format   ({userhost} {user} {olt} {path} {device}, {nl} = new line)", fg="#555").pack(
            anchor="w", padx=10, pady=(7, 1))
        self.tpl_var = tk.StringVar()
        tk.Entry(w, textvariable=self.tpl_var, width=58).pack(anchor="w", padx=10)
        self.tpl_var.trace_add("write", lambda *_: self.tpl_changed())
        tk.Label(w, text="{user} = the User box, {olt} = the OLT, {path} = ~ (or the mode, e.g. config), "
                         "{device} = the OLT's own prompt", fg="#777").pack(anchor="w", padx=10)

        tk.Label(w, text="Font   (if it is not installed, a fallback is used)        Size", fg="#555").pack(
            anchor="w", padx=10, pady=(7, 1))
        ff = tk.Frame(w)
        ff.pack(fill="x", padx=10)
        self.font_var = tk.StringVar()
        cb = ttk.Combobox(ff, textvariable=self.font_var, values=self.mono_fonts(), width=30)
        cb.pack(side="left")
        cb.bind("<<ComboboxSelected>>", lambda e: self.font_changed())
        cb.bind("<Return>", lambda e: self.font_changed())
        cb.bind("<FocusOut>", lambda e: self.font_changed())
        self.size_var = tk.IntVar()
        sp = tk.Spinbox(ff, from_=8, to=20, width=5, textvariable=self.size_var, command=self.size_changed)
        sp.pack(side="left", padx=10)
        sp.bind("<Return>", lambda e: self.size_changed())

        tk.Label(w, text="Cursor", fg="#555").pack(anchor="w", padx=10, pady=(7, 1))
        cu = tk.Frame(w)
        cu.pack(fill="x", padx=10)
        self.cursor_var = tk.StringVar()
        for key, label in CURSORS:
            tk.Radiobutton(cu, text=label, value=key, variable=self.cursor_var,
                           command=self.cursor_changed).pack(side="left", padx=(0, 12))

        self.bold_var = tk.BooleanVar()
        tk.Checkbutton(w, text="Bold output text   (the output uses the Text colour, the font and size above)",
                       variable=self.bold_var, command=self.bold_changed).pack(anchor="w", padx=10, pady=(6, 0))
        tk.Button(w, text="Output colours / styles ...", command=app.open_out_colors).pack(anchor="w", padx=10, pady=(4, 0))
        self.color_var = tk.BooleanVar()
        tk.Checkbutton(w, text="Colour the output text   (Online / Offline / LOS, Rx power, IP, MAC, PON, date ...)",
                       variable=self.color_var, command=self.color_changed).pack(anchor="w", padx=10, pady=(2, 0))

        bottom = tk.Frame(w)
        bottom.pack(fill="x", padx=10, pady=8)
        tk.Label(bottom, text="Saved automatically", fg="#555").pack(side="left")
        tk.Button(bottom, text="Close", width=10, command=w.destroy).pack(side="right")

        self.sync_ui()
        w.geometry(f"+{app.winfo_x() + 120}+{app.winfo_y() + 60}")

    @property
    def S(self):
        return self.app.theme_S

    def alive(self):
        try:
            return bool(self.w.winfo_exists())
        except Exception:
            return False

    def lift(self):
        self.w.lift()

    def mono_fonts(self):
        app = self.app
        if getattr(app, "_mono_cache", None) is None:
            out = []
            for f in sorted(app.tfamilies):
                if f.startswith("@"):
                    continue
                try:
                    if tkfont.Font(root=app, family=f, size=10).metrics("fixed"):
                        out.append(f)
                except tk.TclError:
                    pass
            app._mono_cache = out
        return app._mono_cache

    def mark_theme_buttons(self):
        for key, b in self.theme_btns.items():
            if b.winfo_exists():
                b.configure(relief="sunken" if key == self.app.theme_key else "raised")

    def sync_ui(self):
        """Fill the window from the app's settings."""
        self._syncing = True
        try:
            for key, _label in COLOR_ROWS:
                sw, hv, he = self.col_ui[key]
                sw.configure(bg=self.S[key], activebackground=self.S[key])
                hv.set(self.S[key])
                he.configure(bg="white")
            self.tpl_var.set(self.S["tpl"])
            self.font_var.set(self.S["font"])
            self.size_var.set(self.S["size"])
            self.cursor_var.set(self.S["cursor"])
            self.bold_var.set(bool(self.S.get("outBold", False)))
            self.color_var.set(bool(self.S.get("outColor", True)))
        finally:
            self._syncing = False
        self.mark_theme_buttons()

    def customised(self):
        self.app.theme_key = ""
        self.mark_theme_buttons()

    def pick_theme(self, key):
        keep = bool(self.S.get("outColor", True))                # the colour switch is yours, a theme does not change it
        keep_over = dict(self.S.get("ocOver") or {})             # so are your changes of the output colours / styles
        keep_cust = list(self.S.get("ocCustom") or [])           # and your own words
        keep_yd = clean_oc_yd(self.S.get("ocYesterday"))         # and the Yesterday row
        self.app.theme_key = key
        self.app.theme_S = {k: v for k, v in THEMES[key].items() if k != "name"}
        self.app.theme_S["outColor"], self.app.theme_S["pal"], self.app.theme_S["ocOver"] = keep, key, keep_over
        self.app.theme_S["ocCustom"], self.app.theme_S["ocYesterday"] = keep_cust, keep_yd
        self.sync_ui()
        self.app.theme_apply()
        self.app.theme_save()

    def set_color(self, key, value, from_hex=False):
        self.S[key] = value
        self.customised()
        sw, hv, he = self.col_ui[key]
        sw.configure(bg=value, activebackground=value)
        if not from_hex:
            self._syncing = True
            hv.set(value)
            self._syncing = False
            he.configure(bg="white")
        self.app.theme_apply()
        self.app.theme_save()

    def pick_color(self, key):
        _rgb, hexv = colorchooser.askcolor(color=self.S[key], parent=self.w, title="Choose colour")
        if hexv:
            self.set_color(key, hexv.lower())

    def hex_changed(self, key):
        if self._syncing:
            return
        sw, hv, he = self.col_ui[key]
        v = parse_hex(hv.get())
        if v is None:
            he.configure(bg="#fecaca")                       # wrong code: red box, the colour stays as it was
            return
        he.configure(bg="white")
        if v != self.S[key]:
            self.set_color(key, v, from_hex=True)

    def tpl_changed(self):
        if self._syncing:
            return
        self.S["tpl"] = self.tpl_var.get()
        self.customised()
        self.app.out.refresh_prompt()
        self.app.theme_save()

    def font_changed(self):
        if self._syncing:
            return
        name = self.font_var.get().strip()
        if name and name != self.S["font"]:
            self.S["font"] = name
            self.customised()
            self.app.theme_apply()
            self.app.theme_save()

    def size_changed(self):
        if self._syncing:
            return
        try:
            size = max(8, min(20, int(self.size_var.get())))
        except (tk.TclError, ValueError):
            return
        if size != self.S["size"]:
            self.S["size"] = size
            self.customised()
            self.app.theme_apply()
            self.app.theme_save()

    def bold_changed(self):
        if self._syncing:
            return
        self.S["outBold"] = bool(self.bold_var.get())
        self.customised()
        self.app.theme_apply()
        self.app.theme_save()

    def color_changed(self):
        if self._syncing:
            return
        self.S["outColor"] = bool(self.color_var.get())
        self.app.theme_apply()
        self.app.theme_save()

    def cursor_changed(self):
        if self._syncing:
            return
        self.S["cursor"] = self.cursor_var.get()
        self.customised()
        self.app.theme_apply()
        self.app.theme_save()


class OutputColorsWindow:
    """The 'Output colours' window: for every kind of coloured text choose the colour (picker or hex) and the style
    (normal / bold / italic / bold italic / highlight). Saved in settings.json, kept when the theme changes."""

    def __init__(self, app):
        self.app = app
        self._syncing = False
        self.ui = {}
        self.w = w = tk.Toplevel(app)
        w.title("Output colours")
        w.resizable(True, True)                              # drag the edges, or use the maximize button
        w.minsize(560, 320)
        bottom = tk.Frame(w)                                 # the bottom bar stays visible when the window is small
        bottom.pack(side="bottom", fill="x", padx=10, pady=10)
        holder = tk.Frame(w)
        holder.pack(side="top", fill="both", expand=True)
        vsb = ttk.Scrollbar(holder, orient="vertical")
        vsb.pack(side="right", fill="y")
        cv = tk.Canvas(holder, highlightthickness=0, yscrollcommand=vsb.set)
        cv.pack(side="left", fill="both", expand=True)
        vsb.configure(command=cv.yview)
        body = tk.Frame(cv)
        body_id = cv.create_window((0, 0), window=body, anchor="nw")
        body.bind("<Configure>", lambda e: cv.configure(scrollregion=cv.bbox("all")))
        cv.bind("<Configure>", lambda e: cv.itemconfigure(body_id, width=e.width))   # the content follows the width

        def wheel(e):
            try:
                if e.widget.winfo_toplevel() is w and body.winfo_reqheight() > cv.winfo_height():
                    cv.yview_scroll(-1 if e.delta > 0 else 1, "units")
            except Exception:
                pass
        w.bind("<MouseWheel>", wheel)
        for fr in (cv, body):
            fr.bind("<MouseWheel>", wheel)
        self._cv, self._body = cv, body
        tk.Label(body, text="Choose the colour and the style of each kind of text in the output. "
                         "The Sample column shows how it looks.", fg="#555", anchor="w").pack(fill="x", padx=10, pady=(10, 4))
        g = tk.Frame(body)
        g.pack(fill="x", padx=10)
        for c, t in enumerate(("What", "Colour", "Hex", "Style", "Sample", "")):
            tk.Label(g, text=t, fg="#555", anchor="w").grid(row=0, column=c, sticky="w", padx=4)
        self.style_names = [label for _k, label in OUT_STYLES]
        for i, (kind, label) in enumerate(OUT_KINDS, 1):
            tk.Label(g, text=label, anchor="w", width=38).grid(row=i, column=0, sticky="w", padx=4, pady=2)
            sw = tk.Button(g, width=6, relief="raised", command=lambda k=kind: self.pick(k))
            sw.grid(row=i, column=1, padx=4)
            hv = tk.StringVar()
            he = tk.Entry(g, textvariable=hv, width=9)
            he.grid(row=i, column=2, padx=4)
            hv.trace_add("write", lambda *_, k=kind: self.hex_changed(k))
            sv = tk.StringVar()
            cb = ttk.Combobox(g, textvariable=sv, values=self.style_names, state="readonly", width=11)
            cb.grid(row=i, column=3, padx=4)
            cb.bind("<<ComboboxSelected>>", lambda e, k=kind: self.style_changed(k))
            sample = tk.Label(g, text=OUT_SAMPLES[kind], anchor="w", width=26, padx=6)
            sample.grid(row=i, column=4, padx=4, sticky="w")
            tk.Button(g, text="Reset", command=lambda k=kind: self.reset(k)).grid(row=i, column=5, padx=4)
            self.ui[kind] = (sw, hv, he, sv, sample)
        yf = tk.Frame(body)
        yf.pack(fill="x", padx=10, pady=(10, 0))
        self.yd_on = tk.BooleanVar()
        tk.Checkbutton(yf, text="Yesterday's date  (follows the calendar)", variable=self.yd_on, command=self.yd_toggle,
                       width=34, anchor="w").pack(side="left")
        self.yd_sw = tk.Button(yf, width=6, relief="raised", command=self.yd_pick)
        self.yd_sw.pack(side="left", padx=4)
        self.yd_hv = tk.StringVar()
        self.yd_he = tk.Entry(yf, textvariable=self.yd_hv, width=9)
        self.yd_he.pack(side="left", padx=4)
        self.yd_hv.trace_add("write", lambda *_: self.yd_hex())
        self.yd_sv = tk.StringVar()
        cbx = ttk.Combobox(yf, textvariable=self.yd_sv, values=self.style_names, state="readonly", width=11)
        cbx.pack(side="left", padx=4)
        cbx.bind("<<ComboboxSelected>>", lambda e: self.yd_style())
        self.yd_sample = tk.Label(yf, width=26, anchor="w", padx=6)
        self.yd_sample.pack(side="left", padx=4)
        tk.Label(body, text="Your own text  (any word you want to see coloured in the output; case does not matter. "
                         "Your words win over the built-in colours)", fg="#555", anchor="w").pack(fill="x", padx=10, pady=(12, 2))
        self.cust_frame = tk.Frame(body)
        self.cust_frame.pack(fill="x", padx=10)
        self.crows = []
        tk.Button(body, text="+ Add own text", command=self.add_custom).pack(anchor="w", padx=10, pady=(4, 0))
        self.draw_custom()
        tk.Button(bottom, text="Reset built-in colours", command=self.reset_all).pack(side="left")
        tk.Label(bottom, text="Saved automatically.  Switch it all on / off: Terminal settings > Colour the output text",
                 fg="#555").pack(side="left", padx=8)
        tk.Button(bottom, text="Close", width=10, command=w.destroy).pack(side="right")
        self.sync()
        w.update_idletasks()                                 # start size = the content (the window can be made bigger or smaller)
        ww = min(body.winfo_reqwidth() + vsb.winfo_reqwidth() + 4, w.winfo_screenwidth() - 80)
        hh = min(body.winfo_reqheight() + bottom.winfo_reqheight() + 24, w.winfo_screenheight() - 140)
        w.geometry(f"{ww}x{hh}+{app.winfo_x() + 140}+{app.winfo_y() + 80}")

    @property
    def S(self):
        return self.app.theme_S

    def alive(self):
        try:
            return bool(self.w.winfo_exists())
        except Exception:
            return False

    def lift(self):
        self.w.lift()

    def sample_font(self, style):
        S, app = self.S, self.app
        f = tkfont.Font(root=app, family=app.theme_family(S["font"]), size=S["size"])
        if style in ("bold", "bolditalic"):
            f.configure(weight="bold")
        if style in ("italic", "bolditalic"):
            f.configure(slant="italic")
        return f

    def sync(self):
        """Fill the window from the app's settings (also called when the theme changes)."""
        if not self.alive():
            return
        S = self.S
        self.sync_custom()
        self.sync_yd()
        pal, sty = output_palette(S), output_styles(S)
        names = dict(OUT_STYLES)
        self._fonts = []
        self._syncing = True
        try:
            for kind, _label in OUT_KINDS:
                sw, hv, he, sv, sample = self.ui[kind]
                col, st = pal[kind], sty[kind]
                sw.configure(bg=col, activebackground=col)
                if parse_hex(hv.get()) != col:                  # do not rewrite the box while you are typing a code
                    hv.set(col)
                he.configure(bg="white")
                sv.set(names[st])
                f = self.sample_font(st)
                self._fonts.append(f)
                sample.configure(font=f, **(dict(zip(("fg", "bg"), marker_colors(col))) if st == "highlight" else dict(fg=col, bg=S["bg"])))
        finally:
            self._syncing = False

    # ----- yesterday's date
    def sync_yd(self):
        S, y = self.S, clean_oc_yd(self.S.get("ocYesterday"))
        self._syncing = True
        try:
            self.yd_on.set(y["on"])
            self.yd_sw.configure(bg=y["color"], activebackground=y["color"])
            if parse_hex(self.yd_hv.get()) != y["color"]:
                self.yd_hv.set(y["color"])
            self.yd_he.configure(bg="white")
            self.yd_sv.set(dict(OUT_STYLES)[y["style"]])
            self._yfont = self.sample_font(y["style"])
            self.yd_sample.configure(text=f"{date.today() - timedelta(days=1):%d/%m/%Y}", font=self._yfont,
                                     **(dict(zip(("fg", "bg"), marker_colors(y["color"]))) if y["style"] == "highlight" else dict(fg=y["color"], bg=S["bg"])))
        finally:
            self._syncing = False

    def yd_set(self, **kw):
        self.S["ocYesterday"] = dict(clean_oc_yd(self.S.get("ocYesterday")), **kw)
        self.app.theme_apply()
        self.app.theme_save()

    def yd_toggle(self):
        if not self._syncing:
            self.yd_set(on=bool(self.yd_on.get()))

    def yd_pick(self):
        _rgb, hexv = colorchooser.askcolor(color=clean_oc_yd(self.S.get("ocYesterday"))["color"], parent=self.w,
                                           title="Choose colour")
        if hexv:
            self.yd_set(color=hexv.lower())

    def yd_hex(self):
        if self._syncing:
            return
        v = parse_hex(self.yd_hv.get())
        if v is None:
            self.yd_he.configure(bg="#fecaca")
            return
        self.yd_he.configure(bg="white")
        if v != clean_oc_yd(self.S.get("ocYesterday"))["color"]:
            self.yd_set(color=v)

    def yd_style(self):
        if self._syncing:
            return
        key = next((k for k, label in OUT_STYLES if label == self.yd_sv.get()), None)
        if key:
            self.yd_set(style=key)

    # ----- your own words
    @property
    def rows(self):
        return self.S.setdefault("ocCustom", [])

    def draw_custom(self):
        for ch in self.cust_frame.winfo_children():
            ch.destroy()
        self.crows = []
        for row in self.rows:
            self.draw_crow(row)
        self.sync_custom()

    def draw_crow(self, row):
        f = tk.Frame(self.cust_frame)
        f.pack(fill="x", pady=2)
        tv = tk.StringVar(value=row["text"])
        tk.Entry(f, textvariable=tv, width=24).pack(side="left")
        sw = tk.Button(f, width=6, relief="raised")
        sw.pack(side="left", padx=6)
        hv = tk.StringVar(value=row["color"])
        he = tk.Entry(f, textvariable=hv, width=9)
        he.pack(side="left")
        sv = tk.StringVar()
        cb = ttk.Combobox(f, textvariable=sv, values=self.style_names, state="readonly", width=11)
        cb.pack(side="left", padx=6)
        sample = tk.Label(f, width=18, anchor="w", padx=6)
        sample.pack(side="left")
        tk.Button(f, text="Delete", command=lambda: self.cdelete(row)).pack(side="left", padx=(6, 0))
        sw.configure(command=lambda: self.cpick(row))
        tv.trace_add("write", lambda *_: self.ctext(row, tv))
        hv.trace_add("write", lambda *_: self.chex(row, hv, he))
        cb.bind("<<ComboboxSelected>>", lambda e: self.cstyle(row, sv))
        self.crows.append({"row": row, "sw": sw, "hv": hv, "he": he, "sv": sv, "sample": sample})

    def sync_custom(self):
        S, names = self.S, dict(OUT_STYLES)
        self._cfonts = []
        self._syncing = True
        try:
            for c in self.crows:
                row = c["row"]
                col, st = row["color"], row["style"]
                c["sw"].configure(bg=col, activebackground=col)
                if parse_hex(c["hv"].get()) != col:
                    c["hv"].set(col)
                c["he"].configure(bg="white")
                c["sv"].set(names[st])
                f = self.sample_font(st)
                self._cfonts.append(f)
                c["sample"].configure(text=row["text"].strip() or "(your text)", font=f,
                                      **(dict(zip(("fg", "bg"), marker_colors(col))) if st == "highlight" else dict(fg=col, bg=S["bg"])))
        finally:
            self._syncing = False

    def add_custom(self):
        self.rows.append({"text": "", "color": NEW_COLORS[len(self.rows) % len(NEW_COLORS)], "style": "bold"})
        self.draw_custom()
        self.app.theme_apply()
        self.app.theme_save()

    def cdelete(self, row):
        if row in self.rows:
            self.rows.remove(row)
        self.draw_custom()
        self.app.theme_apply()
        self.app.theme_save()

    def ctext(self, row, var):
        if self._syncing:
            return
        row["text"] = var.get()
        self.sync_custom()                                  # the Sample shows the new text
        self.app.theme_save()
        self.app.refresh_find()                             # colour the output again with the new word

    def cpick(self, row):
        _rgb, hexv = colorchooser.askcolor(color=row["color"], parent=self.w, title="Choose colour")
        if hexv:
            row["color"] = hexv.lower()
            self.app.theme_apply()
            self.app.theme_save()

    def chex(self, row, hv, he):
        if self._syncing:
            return
        v = parse_hex(hv.get())
        if v is None:
            he.configure(bg="#fecaca")                      # wrong code: red box, the colour stays as it was
            return
        he.configure(bg="white")
        if v != row["color"]:
            row["color"] = v
            self.app.theme_apply()
            self.app.theme_save()

    def cstyle(self, row, sv):
        if self._syncing:
            return
        key = next((k for k, label in OUT_STYLES if label == sv.get()), None)
        if key:
            row["style"] = key
            self.app.theme_apply()
            self.app.theme_save()

    def apply(self, kind, color=None, style=None):
        item = self.S.setdefault("ocOver", {}).setdefault(kind, {})
        if color:
            item["color"] = color
        if style:
            item["style"] = style
        self.app.theme_apply()                              # restyles the tags and calls sync() of this window
        self.app.theme_save()

    def pick(self, kind):
        cur = output_palette(self.S)[kind]
        _rgb, hexv = colorchooser.askcolor(color=cur, parent=self.w, title="Choose colour")
        if hexv:
            self.apply(kind, color=hexv.lower())

    def hex_changed(self, kind):
        if self._syncing:
            return
        sw, hv, he, sv, sample = self.ui[kind]
        v = parse_hex(hv.get())
        if v is None:
            he.configure(bg="#fecaca")                      # wrong code: red box, the colour stays as it was
            return
        he.configure(bg="white")
        if v != output_palette(self.S)[kind]:
            self.apply(kind, color=v)

    def style_changed(self, kind):
        if self._syncing:
            return
        key = next((k for k, label in OUT_STYLES if label == self.ui[kind][3].get()), None)
        if key:
            self.apply(kind, style=key)

    def reset(self, kind):
        self.S.setdefault("ocOver", {}).pop(kind, None)
        self.app.theme_apply()
        self.app.theme_save()

    def reset_all(self):
        self.S["ocOver"] = {}
        self.app.theme_apply()
        self.app.theme_save()


_Base = tk.Frame if tk else object      # one PAGE of a tab (the window itself is TabHost, at the end of this file)

DEFAULT_HEADS = (("sn", "Input"), ("olt", "OLT"), ("intf", "Interface (PON:ONU)"),
                 ("model", "Model"), ("state", "Status"))
MONITOR_HEADS = (("sn", "PON"), ("olt", "OLT"), ("intf", "LOSi / Offline / Online"),
                 ("model", "Change"), ("state", "Updated"))


class LivePanel:
    """A small strip above the terminal while a search runs: which OLT is working now, how many are finished,
    how long it takes. It hides itself a few seconds after the search ends."""
    SPIN = "|/-\\"

    def __init__(self, app, parent, before):
        self.app, self.before = app, before
        self.frame = tk.Frame(parent)
        self.txt = tk.Text(self.frame, height=2, wrap="none", relief="flat", bd=0, highlightthickness=0,
                           state="disabled", cursor="arrow", takefocus=0)
        self.txt.pack(fill="x")
        self.rows, self.tick, self.job, self.hide_job = {}, 0, None, None
        self.t_start, self.label, self.finished, self.shown = 0.0, "Search", True, False

    def style(self):
        S, pal = self.app.theme_S, output_palette(self.app.theme_S)
        self.txt.configure(bg=S["bg"], fg=S["fg"], font=self.app.tfnt, padx=8, pady=3)
        for tag, col in (("head", pal["head"]), ("run", pal["label"]), ("ok", pal["good"]),
                         ("fail", pal["bad"]), ("dim", blend(S["bg"], S["fg"], 0.5))):
            self.txt.tag_config(tag, foreground=col)

    def start(self, olts, label="Search"):
        for j in (self.hide_job, self.job):
            if j:
                try:
                    self.frame.after_cancel(j)
                except Exception:
                    pass
        self.rows = {o["name"]: {"state": "wait", "msg": "waiting", "t0": None, "t1": None} for o in olts}
        self.t_start, self.label, self.finished, self.tick = time.time(), label, False, 0
        self.style()
        if not self.shown:
            self.frame.pack(fill="x", before=self.before)
            self.shown = True
        self.render()
        self.job = self.frame.after(150, self.animate)

    def animate(self):
        if self.finished:
            return
        self.tick += 1
        self.render()
        self.job = self.frame.after(150, self.animate)

    def update(self, text):
        name = next((n for n in self.rows if text.startswith(n + ": ")), None)
        if name is None:
            return
        msg, r, now = text[len(name) + 2:], self.rows[name], time.time()
        if r["state"] in ("ok", "fail", "skip"):
            return
        if msg.startswith("\x00"):                           # this OLT is finished
            r["state"] = {"done": "ok", "fail": "fail", "skip": "skip"}.get(msg[1:], "ok")
            r["t0"] = r["t0"] or now
            r["t1"] = now
            return
        if r["state"] == "wait":
            r["state"], r["t0"] = "run", now
        r["msg"] = msg

    def finish(self, errors=None, skipped=None):
        errors, skipped, now = errors or {}, skipped or {}, time.time()
        for name, r in self.rows.items():
            if r["state"] in ("ok", "fail", "skip"):
                continue
            r["state"] = "fail" if name in errors else "skip" if name in skipped else "ok"
            r["t0"] = r["t0"] or now
            r["t1"] = now
        for name, r in self.rows.items():
            if name in errors:
                r["state"], r["msg"] = "fail", str(errors[name])
            elif name in skipped:
                r["state"], r["msg"] = "skip", str(skipped[name])
        self.finished = True
        self.render()
        self.hide_job = self.frame.after(3000, self.hide)

    def abort(self):
        self.finished = True
        self.hide()

    def hide(self):
        if self.shown:
            self.frame.pack_forget()
            self.shown = False
            try:                                          # the terminal got taller: keep the view where the details start
                self.app.out.after_idle(self.app.out.reapply_view)
            except Exception:
                pass

    def render(self):
        rows, now = self.rows, time.time()
        n = lambda st: sum(1 for r in rows.values() if r["state"] == st)
        ok, fail, skip, run, wait = n("ok"), n("fail"), n("skip"), n("run"), n("wait")
        spin, lines = self.SPIN[self.tick % 4], []
        if self.finished:
            lines.append((f"Done:  {ok} ok,  {fail} failed,  {skip} skipped   ({int(now - self.t_start)}s)", "head"))
            for name, r in [x for x in rows.items() if x[1]["state"] == "fail"][:4]:
                lines.append((f"  \u2718 {name}   {r['msg']}", "fail"))
        else:
            lines.append((f"{spin} {self.label}:  {ok + fail + skip}/{len(rows)} finished,  {run} running   "
                          f"({int(now - self.t_start)}s)", "head"))
            for name, r in [x for x in rows.items() if x[1]["state"] == "run"][:6]:
                lines.append((f"  {spin} {name}   {r['msg']}   {int(now - r['t0'])}s", "run"))
            if run > 6 or wait:
                lines.append((f"  ... {max(run - 6, 0)} more running, {wait} waiting", "dim"))
        t = self.txt
        t.configure(state="normal", height=len(lines))
        t.delete("1.0", "end")
        for i, (text, tag) in enumerate(lines):
            t.insert("end", text + ("\n" if i < len(lines) - 1 else ""), tag)
        t.configure(state="disabled")

    def summary_lines(self):
        """Lines for the summary in the terminal: time per OLT (all if few OLTs, else the failed and the 5 slowest)."""
        done = [(n, r) for n, r in self.rows.items() if r["t0"] and r["t1"] and r["state"] != "skip"]
        if not done:
            return []
        if len(done) > 12:
            slow = sorted(done, key=lambda x: x[1]["t1"] - x[1]["t0"], reverse=True)[:5]
            done = [x for x in done if x[1]["state"] == "fail"] + [x for x in slow if x[1]["state"] != "fail"]
        out = ["", "Time per OLT:"]
        for name, r in done:
            mark = "\u2714" if r["state"] == "ok" else "\u2718"
            secs = r["t1"] - r["t0"]
            out.append(f"  {mark} {name}   {secs:.1f}s")
        return out


class App(_Base):
    def __init__(self, host, primary=True):
        self.host, self.is_primary = host, primary
        super().__init__(host.body)
        self.settings = host.settings                 # the same dict in every tab
        self.init_term_theme()
        self.q = queue.Queue()
        self.pw = None
        self.busy = False
        self.details = {}
        self.hit_by_item = {}
        self.act_btns = []
        self.mon_detail = {}      # colored detail of a monitor row
        self.snap = {}            # result of the previous refresh (for comparing)
        self.last_monitor = None
        self.auto_job = None
        self.matches = []         # matches of the find bar
        self.cur_match = -1
        self.maxed = False        # is 'Maximize output' on?
        self.tree_h = 40          # the table is now inside the terminal: only the button row is left in this pane
        self.row_vals = {}        # item -> the 5 texts of its result row (the hidden table is only a data store)
        self.row_tag_item = {}    # text tag of a result line in the terminal -> item
        self.item_row_tag = {}    # item -> text tag
        self._row_n = 0
        self._hint_done = False
        self.olts = load_olts()
        if not self.olts:
            self.first_run()
        if apply_ip_fixes(self.olts):
            save_olts(self.olts)
        last = set(self.settings.get("selected", []))
        self.vars = {olt_key(o): tk.BooleanVar(value=olt_key(o) in last) for o in self.olts}
        self.build_ui()
        self.rebuild_list()
        self.after(100, self.poll)                    # Ctrl+F is bound by the window (TabHost), it opens the find bar of the shown tab

    def set_tab_title(self, text):
        """The name of the customer is shown on the tab (the first tab keeps 'OLT App')."""
        try:
            tab = next((x for x in self.host.tabs if x.page is self), None)
            if tab is not None and not self.is_primary:
                tab.set_title(text)
        except Exception:
            pass

    def active_page(self):
        """The page of the tab that is shown now (keys that are bound to the whole program go to it)."""
        cur = getattr(self.host, "cur", None)
        return cur.page if cur is not None else self

    def first_run(self):
        olts = import_all(find_xshell_sessions())
        self.olts = olts or seed_olts()
        save_olts(self.olts)

    def on_close(self):
        try:
            self.settings["left_w"] = int(self.panes.sash_coord(0)[0])
        except Exception:
            pass
        save_settings(self.settings)
        self.cancel_auto()
        self.destroy()

    def build_ui(self):
        # a divider between left and right that you can drag (resize the panels as you like)
        self.panes = tk.PanedWindow(self, orient="horizontal", sashwidth=8, sashrelief="raised", bd=0)
        self.panes.pack(fill="both", expand=True)

        left = tk.Frame(self.panes, width=360)
        left.pack_propagate(False)
        self.panes.add(left, minsize=230, width=360, padx=8, pady=8)
        tk.Label(left, text="Select area / OLT", font=("Segoe UI", 11, "bold")).pack(anchor="w")
        self.filter_var = tk.StringVar()
        self.filter_var.trace_add("write", lambda *_: self.rebuild_list())
        tk.Entry(left, textvariable=self.filter_var).pack(fill="x", pady=4)
        btns = tk.Frame(left)
        btns.pack(fill="x")
        tk.Button(btns, text="Select all", command=lambda: self.set_all(True)).pack(side="left")
        tk.Button(btns, text="Clear", command=lambda: self.set_all(False)).pack(side="left", padx=4)
        tk.Button(btns, text="Edit list", command=self.edit_list).pack(side="left")
        tk.Button(btns, text="Edit OLT", command=self.edit_selected).pack(side="left", padx=4)
        btns2 = tk.Frame(left)
        btns2.pack(fill="x", pady=(2, 0))
        tk.Button(btns2, text="Import from Xshell (auto)", command=self.do_import).pack(side="left")
        tk.Button(btns2, text="Choose folder", command=self.import_folder).pack(side="left", padx=4)
        tk.Button(btns2, text="Default OLT list", command=self.load_defaults).pack(side="left")
        self.count_lbl = tk.Label(left, text="", anchor="w", fg="#555")
        self.count_lbl.pack(fill="x")

        wrap = tk.Frame(left, bd=1, relief="sunken")
        wrap.pack(fill="both", expand=True)
        self.canvas = tk.Canvas(wrap, highlightthickness=0)
        sb = tk.Scrollbar(wrap, command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)
        self.list_frame = tk.Frame(self.canvas)
        self.win = self.canvas.create_window((0, 0), window=self.list_frame, anchor="nw")
        self.list_frame.bind("<Configure>",
                             lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(self.win, width=e.width))
        self.canvas.bind("<Enter>", lambda e: self.canvas.bind_all("<MouseWheel>", self.on_wheel))
        self.canvas.bind("<Leave>", lambda e: self.canvas.unbind_all("<MouseWheel>"))

        right = tk.Frame(self.panes)
        self.panes.add(right, minsize=560, stretch="always", padx=4, pady=8)

        # ---- one vertical divider holds three panes: upper part (mode, input, search, status),
        # table + action buttons, and the terminal. Drag either divider to give the terminal as much
        # room as you like. 'Maximize output' hides the first two panes, 'Restore' brings them back
        # at their default size.
        self.vpanes = tk.PanedWindow(right, orient="vertical", sashwidth=8, sashrelief="raised", bd=0)
        self.vpanes.pack(fill="both", expand=True)
        self.upper = tk.Frame(self.vpanes)
        up = self.upper
        # Status line and the Search row are packed FIRST (side=bottom) so they always keep their space:
        # if the pane is ever too small, the input box shrinks instead of the Search button disappearing.
        self.status = tk.Label(up, text="Ready.", anchor="w", fg="#555")
        self.status.pack(side="bottom", fill="x", pady=(6, 2))
        row = tk.Frame(up)
        row.pack(side="bottom", fill="x")
        modes = tk.Frame(up)
        modes.pack(side="top", anchor="w")
        self.mode_var = tk.StringVar(value="sn")
        for text, val in (("ONU MAC / SN", "sn"), ("Router MAC", "mac"),
                          ("PON status", "pon"), ("PON monitor (LOSi / Offline / Online)", "monitor"),
                          ("PON + ONU (manual)", "onu")):
            tk.Radiobutton(modes, text=text, variable=self.mode_var, value=val,
                           command=self.update_mode).pack(side="left", padx=(0, 10))
        self.input_lbl = tk.Label(up, text="", font=("Segoe UI", 11, "bold"))
        self.input_lbl.pack(anchor="w")
        self.sn_text = tk.Text(up, height=3, font=("Consolas", 11))      # small by default: it scrolls if you paste more lines
        self.sn_text.pack(fill="x", pady=4)

        self.pon_row = tk.Frame(up)
        tk.Label(self.pon_row, text="What to view:").pack(side="left")
        self.pon_cmd_var = tk.StringVar(value=next((l for l, t in PON_LABEL_TO_TITLE.items() if t == "PON Summary"), PON_LABELS[0]))
        ttk.Combobox(self.pon_row, textvariable=self.pon_cmd_var, values=PON_LABELS,
                     state="readonly", width=40).pack(side="left", padx=6)
        tk.Label(self.pon_row, text="(All PON Status needs no PON number. Huawei: write 0/1/7)", fg="#555").pack(side="left")

        self.mon_row = tk.Frame(up)
        self.auto_var = tk.BooleanVar(value=False)
        self.auto_sec = tk.StringVar(value="30")
        tk.Checkbutton(self.mon_row, text="Auto refresh, every", variable=self.auto_var,
                       command=self.schedule_auto).pack(side="left")
        tk.Spinbox(self.mon_row, from_=MIN_AUTO_SEC, to=600, increment=10, width=5,
                   textvariable=self.auto_sec).pack(side="left", padx=3)
        tk.Label(self.mon_row, text="sec").pack(side="left")
        tk.Button(self.mon_row, text="Reset baseline", command=self.reset_baseline).pack(side="left", padx=8)
        self.dg_var = tk.BooleanVar(value=False)
        tk.Checkbutton(self.mon_row, text="Dying Gasp check (slow)", variable=self.dg_var).pack(side="left")
        tk.Label(self.mon_row, text="Search = Refresh.  [NEW] newly inactive,  [BACK] recovered",
                 fg="#555").pack(side="left")

        self.search_btn = tk.Button(row, text="Search", width=14, command=self.start_search,
                                    bg="#2563eb", fg="white")
        self.search_btn.pack(side="left")
        tk.Label(row, text="  User:").pack(side="left")
        self.user_var = tk.StringVar(value=self.settings.get("user", DEFAULT_USER))
        tk.Entry(row, textvariable=self.user_var, width=14).pack(side="left")
        tk.Button(row, text="Set password", command=self.set_password).pack(side="left", padx=6)
        tk.Button(row, text="Copy result", command=self.copy_result).pack(side="left")
        self.vpanes.add(self.upper, minsize=60, stretch="never")
        # the upper pane grows by itself whenever its content needs more room (ERP box, mode rows, DPI scaling ...)
        self.upper.bind("<Configure>", lambda e: self.after_idle(self.fit_upper_grow), add="+")
        for _d in (150, 600, 1500):
            self.after(_d, self.fit_upper)

        # ---- table + action buttons, then the output / terminal
        # the button row lives INSIDE the upper pane now (no third pane any more), so it can never be squeezed / stretched
        self.tree_frame = tk.Frame(self.upper)
        self.tree_frame.pack(side="bottom", fill="x", before=self.status)
        self.act_frame = tk.Frame(self.tree_frame)
        self.act_frame.pack(side="bottom", fill="x")
        cols = tuple(c for c, _ in DEFAULT_HEADS)
        self.tree = ttk.Treeview(self.tree_frame, columns=cols, show="headings", height=4)
        for c, t in DEFAULT_HEADS:
            self.tree.heading(c, text=t)
        for c, w in (("sn", 150), ("olt", 220), ("intf", 150), ("model", 100), ("state", 140)):
            self.tree.column(c, width=w)
        self.tree.tag_configure("changed", background="#fde68a")
        self.tree.tag_configure("err", foreground="#b91c1c")
        # The table is NOT shown any more: its rows are written into the terminal (see term_result_block).
        # The Treeview stays hidden as the data store (selection, row -> ONU), so the buttons, ERP, Token, AI Analyze,
        # PON Reboot and the terminal target keep working as before.
        orig_insert = self.tree.insert

        def insert(parent, index, iid=None, **kw):
            item = orig_insert(parent, index, iid=iid, **kw)
            self.row_vals[item] = tuple(str(v) for v in kw.get("values", ()))      # exact texts (Treeview turns 0012 into 12)
            return item
        self.tree.insert = insert
        self.tree.bind("<<TreeviewSelect>>", self.on_select)

        self.out_frame = tk.Frame(self.vpanes)
        head = tk.Frame(self.out_frame)
        head.pack(fill="x")
        tk.Button(head, text="Find (Ctrl+F)", command=self.open_find).pack(side="left")
        self.max_btn = tk.Button(head, text="Maximize output", command=self.toggle_max)
        self.max_btn.pack(side="left", padx=6)
        tk.Label(head, text="   Highlight date:").pack(side="left")
        self.hl_var = tk.StringVar(value=date.today().strftime("%d/%m/%Y"))
        tk.Entry(head, textvariable=self.hl_var, width=12).pack(side="left")
        self.hl_var.trace_add("write", lambda *_: self.refresh_find())
        tk.Button(head, text="Today", command=self.find_today).pack(side="left", padx=4)
        tk.Button(head, text="Terminal settings", bg="#dbeafe", activebackground="#bfdbfe",
                  command=self.open_term_settings).pack(side="left", padx=2)
        tk.Button(head, text="Output colours", bg="#dbeafe", activebackground="#bfdbfe",
                  command=self.open_out_colors).pack(side="left", padx=2)
        tk.Button(head, text="Clear", bg="#fee2e2", activebackground="#fecaca",
                  command=self.clear_terminal).pack(side="left", padx=2)
        self.hl_count = tk.Label(head, text="", fg="#555")
        self.hl_count.pack(side="left", padx=4)

        # find bar (shown with Ctrl+F)
        self.find_bar = tk.Frame(self.out_frame, bg="#f3f4f6")
        self.find_var = tk.StringVar()
        tk.Label(self.find_bar, text="Find:", bg="#f3f4f6").pack(side="left", padx=(4, 2))
        self.find_entry = tk.Entry(self.find_bar, textvariable=self.find_var, width=28)
        self.find_entry.pack(side="left")
        self.find_entry.bind("<Return>", lambda e: self.find_next(step=1))
        self.find_entry.bind("<Shift-Return>", lambda e: self.find_next(step=-1))
        self.find_entry.bind("<Escape>", self.close_find)
        self.find_var.trace_add("write", lambda *_: self.refresh_find())
        tk.Button(self.find_bar, text="Prev", command=lambda: self.find_next(step=-1)).pack(side="left", padx=(6, 0))
        tk.Button(self.find_bar, text="Next", command=lambda: self.find_next(step=1)).pack(side="left")
        tk.Button(self.find_bar, text="Today", command=self.find_today).pack(side="left", padx=6)
        self.find_count = tk.Label(self.find_bar, text="", bg="#f3f4f6", fg="#555")
        self.find_count.pack(side="left", padx=4)
        tk.Button(self.find_bar, text="X", command=self.close_find).pack(side="right", padx=4)

        self.outf = tk.Frame(self.out_frame)
        self.outf.pack(fill="both", expand=True)
        self.live_panel = LivePanel(self, self.out_frame, self.outf)      # live progress while a search runs
        self.out = TermText(self.outf, font=self.tfnt, bg=self.theme_S["bg"], fg=self.theme_S["fg"], wrap="none")
        ys = tk.Scrollbar(self.outf, command=self.out.yview)
        xs = tk.Scrollbar(self.outf, orient="horizontal", command=self.out.xview)
        self.out.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        self.outf.rowconfigure(0, weight=1)
        self.outf.columnconfigure(0, weight=1)
        self.out.grid(row=0, column=0, sticky="nsew")
        ys.grid(row=0, column=1, sticky="ns")
        xs.grid(row=1, column=0, sticky="ew")
        self.out.bind("<Button-1>", self.on_term_click, add="+")             # click a result line = select that row
        self.out.bind("<Double-Button-1>", self.on_term_dclick)             # double-click = show its details below
        # the output box is also the terminal (keys are handled inside TermText)
        self.out.tag_config("head", foreground="#93c5fd")
        self.out.tag_config("new", foreground="#fde047", background="#422006")
        self.out.tag_config("back", foreground="#86efac")
        self.out.tag_config("ok", foreground="#86efac")
        self.out.tag_config("err", foreground="#f87171")
        # the find tags are created last, so they stay on top of all other tags
        self.out.tag_config("find", background="#facc15", foreground="#000000")
        self.out.tag_config("findcur", background="#fb923c", foreground="#000000")
        self.theme_apply()                                   # colours / font / cursor of the terminal (Terminal settings)
        self.vpanes.add(self.out_frame, minsize=120, stretch="always")
        self.vpanes.bind("<Configure>", self._schedule_fix_layout, add="+")      # window resized / maximized
        self.vpanes.bind("<B1-Motion>", self._schedule_fix_layout, add="+")      # dragging the divider
        self.vpanes.bind("<ButtonRelease-1>", lambda e: self.after(10, self.fix_layout), add="+")
        for _d in (300, 900, 2000):
            self.after(_d, self.fix_layout)

        self.update_mode()
        w = self.settings.get("left_w")
        if w:
            self.after(200, lambda: self.place_sash(w))

    @staticmethod
    def _out_key(e):
        """Let the arrows, Page Up/Down, Home/End and Ctrl+C / Ctrl+A / Ctrl+F work. Block all typing."""
        if e.keysym in ("Up", "Down", "Left", "Right", "Prior", "Next", "Home", "End"):
            return None
        if (e.state & 0x4) and e.keysym.lower() in ("c", "a", "f"):
            return None
        return "break"

    def place_sash(self, x):
        try:
            self.panes.sash_place(0, int(x), 0)
        except Exception:
            pass

    # ----- output: find / highlight / maximize
    def open_find(self, _=None):
        if not self.find_bar.winfo_ismapped():
            self.find_bar.pack(fill="x", before=self.outf)
        self.find_entry.focus_set()
        self.find_entry.select_range(0, "end")
        self.refresh_find()
        return "break"

    def close_find(self, _=None):
        self.find_var.set("")
        self.find_bar.pack_forget()
        self.refresh_find()
        return "break"

    def find_today(self):
        self.find_var.set("")
        self.hl_var.set(date.today().strftime("%d/%m/%Y"))
        self.refresh_find()

    def refresh_find(self):
        """Highlights in the output. If the Find box has text, only that text is highlighted. Otherwise: your Highlighters
        (top row first), the Yesterday row (auto date) and the 'Highlight date' (yellow)."""
        out = self.out
        self.colorize_output()
        out.tag_remove("find", "1.0", "end")
        out.tag_remove("findcur", "1.0", "end")
        for tag in out.tag_names():
            if tag.startswith("hl_"):
                out.tag_remove(tag, "1.0", "end")
        q = self.find_var.get().strip()
        hl = self.hl_var.get().strip()
        found = []
        rules = []
        if q:
            cnt = tk.IntVar()
            for p in (date_variants(q) or [q]):
                start = "1.0"
                while True:
                    idx = out.search(p, start, stopindex="end", nocase=True, count=cnt)
                    if not idx or cnt.get() <= 0:
                        break
                    end = f"{idx}+{cnt.get()}c"
                    out.tag_add("find", idx, end)
                    found.append((idx, end))
                    start = end
        else:
            rules = self.highlight_rules(hl)
            found = self.paint_rules(rules)
        found.sort(key=lambda m: tuple(int(x) for x in m[0].split(".")))
        out.tag_raise("find")                                # the find tags always stay on top of the highlighter colours
        out.tag_raise("findcur")
        self.matches = found
        self.cur_match = -1
        if q:
            self.find_count.config(text=f"{len(found)} found" if found else "not found")
            self.hl_count.config(text="(highlighting the text in the Find box)")
            if found:
                self.goto_match(0)
        else:
            msg = f"{len(found)} highlighted" if found else ("nothing found" if rules else "")
            self.find_count.config(text=msg)
            self.hl_count.config(text=msg)

    def colorize_output(self):
        """Colours the text of the output box with the rules above (meaning + syntax). The prompt line is not touched.
        The Highlighters and the Find colours are painted afterwards and stay on top."""
        out = self.out
        for tag in out.tag_names():
            if tag.startswith(("oc_", "lk_")):
                out.tag_remove(tag, "1.0", "end")
        if not self.theme_S.get("outColor", True):
            return
        full = out.get("1.0", "pline" if out._has_prompt else "end-1c")
        if not full or len(full) > OUT_COLOR_MAX:
            return
        starts = [0] + [m.end() for m in re.finditer("\n", full)]

        def idx(off):
            i = bisect.bisect_right(starts, off) - 1
            return f"{i + 1}.{off - starts[i]}"
        yd = clean_oc_yd(self.theme_S.get("ocYesterday"))
        yesterday = date_variants((date.today() - timedelta(days=1)).strftime("%d/%m/%Y")) if yd["on"] else []
        for a, b, kind in output_spans(full, custom=clean_oc_custom(self.theme_S.get("ocCustom")), yesterday=yesterday):
            out.tag_add("oc_" + kind, idx(a), idx(b))
            if kind in LINK_KINDS:
                out.tag_add("lk_" + kind, idx(a), idx(b))

    def highlight_rules(self, hl):
        """[(text, colour, tag)] in priority order: your Highlighters, then the Highlight date (yellow, tag 'find')."""
        rules = []                                           # your words + Yesterday are in Output colours now
        if hl:
            for v in (date_variants(hl) or [hl]):
                rules.append((v, TODAY_COLOR, "find"))
        return rules

    def paint_rules(self, rules):
        """Colours the output. The first rule that gets a place keeps it (no overlapping). Returns [(start, end), ...]."""
        out = self.out
        full = out.get("1.0", "end-1c")
        starts = [0] + [m.end() for m in re.finditer("\n", full)]

        def idx(off):
            i = bisect.bisect_right(starts, off) - 1
            return f"{i + 1}.{off - starts[i]}"
        taken = bytearray(len(full))
        found = []
        for text, color, tag in rules:
            tg = tag or "hl_" + color
            if tag is None:
                out.tag_config(tg, background=color, foreground=text_color_for(color))
            for m in re.finditer(re.escape(text), full, re.I):
                a, b = m.span()
                if b > a and not any(taken[a:b]):
                    taken[a:b] = b"\x01" * (b - a)
                    i1, i2 = idx(a), idx(b)
                    out.tag_add(tg, i1, i2)
                    found.append((i1, i2))
        return found

    # ----- Highlighters + terminal theme (settings are saved in settings.json)
    def init_term_theme(self):
        self.theme_key, self.theme_S = load_term_theme(self.settings)
        if merge_old_highlighters(self.settings, self.theme_S):  # the old Highlighters now live in Output colours
            self.theme_save()
        self.tfamilies = set(tkfont.families(self))
        fam = self.theme_family(self.theme_S["font"])
        self.tfnt = tkfont.Font(root=self, family=fam, size=self.theme_S["size"])
        self.tfnt_b = tkfont.Font(root=self, family=fam, size=self.theme_S["size"], weight="bold")
        self.theme_win = self.oc_win = None
        self._mono_cache = None

    def theme_family(self, name):
        if name in self.tfamilies:
            return name
        for f in FONT_FALLBACKS:
            if f in self.tfamilies:
                return f
        return tkfont.nametofont("TkFixedFont").actual("family")

    def theme_apply(self):
        S = self.theme_S
        fam = self.theme_family(S["font"])
        self.tfnt.configure(family=fam, size=S["size"])
        self.tfnt_b.configure(family=fam, size=S["size"])
        self.out.restyle(S, self.tfnt, self.tfnt_b)
        self.out.set_banner_theme(THEMES.get(self.theme_key, {}).get("name", "Custom"))
        lb = getattr(self, "term_lb", None)
        if lb is not None:
            lb.configure(font=self.tfnt)
        try:
            self.colorize_output()                               # the text that is already on screen
        except Exception:
            pass
        w = getattr(self, "oc_win", None)
        if w is not None and w.alive():
            w.sync()

    def theme_save(self):
        self.settings["terminal_theme"] = {"theme": self.theme_key, "settings": dict(self.theme_S)}
        save_settings(self.settings)

    def open_out_colors(self):
        if self.oc_win is not None and self.oc_win.alive():
            self.oc_win.lift()
        else:
            self.oc_win = OutputColorsWindow(self)

    def open_term_settings(self):
        if self.theme_win is not None and self.theme_win.alive():
            self.theme_win.lift()
        else:
            self.theme_win = TerminalSettingsWindow(self)

    def goto_match(self, i):
        if not self.matches:
            return
        i %= len(self.matches)
        self.cur_match = i
        self.out.tag_remove("findcur", "1.0", "end")
        a, b = self.matches[i]
        self.out.tag_add("findcur", a, b)
        self.out.see(a)
        self.find_count.config(text=f"{i + 1} / {len(self.matches)}")

    def find_next(self, step=1):
        if self.matches:
            self.goto_match(self.cur_match + step)
        return "break"

    def toggle_max(self):
        if not self.maxed:
            self.vpanes.forget(self.upper)
            self.max_btn.config(text="Restore")
            self.maxed = True
        else:
            # back to the default layout (the sizes you dragged are not kept)
            self.vpanes.add(self.upper, before=self.out_frame, minsize=60, stretch="never")
            self.max_btn.config(text="Maximize output")
            self.maxed = False
            self.after_idle(self.fit_upper)

    def fit_upper_grow(self):
        """Only GROW the upper pane when its content is cut off (never shrinks what you dragged)."""
        if self.maxed or not hasattr(self, "upper"):
            return
        try:
            self.upper.update_idletasks()
            need = self.upper.winfo_reqheight()
            if self.upper.winfo_height() < need - 1:
                self.vpanes.paneconfigure(self.upper, height=need)
        except Exception:
            pass

    def fit_upper(self):
        """Give the upper pane exactly the height its widgets need (after a mode change / restore)."""
        if self.maxed or not hasattr(self, "upper"):
            return
        try:
            self.upper.update_idletasks()
            self.vpanes.paneconfigure(self.upper, height=self.upper.winfo_reqheight())
        except Exception:
            pass
        self.after_idle(self.fix_layout)

    def fix_layout(self):
        """The upper pane can never be smaller than its widgets need (dragging the divider up just snaps back),
        and it never keeps spare empty height: everything else belongs to the terminal."""
        if self.maxed or not hasattr(self, "upper"):
            return
        try:
            vp = self.vpanes
            vp.update_idletasks()
            total = vp.winfo_height()
            if total < 250:
                return
            sw = int(vp.cget("sashwidth"))
            need = self.upper.winfo_reqheight()
            cur = vp.sash_coord(0)[1]
            want = need
            if cur > need:                      # user made it taller on purpose: keep it, but leave the terminal 150 px
                want = min(cur, max(need, total - sw - 150))
            if abs(cur - want) > 1:
                vp.sash_place(0, 0, int(want))
        except Exception:
            pass

    def _schedule_fix_layout(self, _e=None):
        if getattr(self, "_fix_job", None):
            try:
                self.after_cancel(self._fix_job)
            except Exception:
                pass
        self._fix_job = self.after(60, self.fix_layout)

    def update_mode(self):
        mode = self.mode_var.get()
        texts = {
            "sn": "ONU MAC / SN (one per line)",
            "mac": "Router MAC (one per line). Any format. BDCOM uses the last 4 digits (you can type only 4). Huawei needs the full MAC",
            "pon": "PON number (one per line).  BDCOM: 7 or 0/7   Huawei: 0/1/7",
            "monitor": "PON number (one per line).  BDCOM: 7 or 0/7   Huawei: 0/1/7",
            "onu": "PON and ONU (one pair per line).  BDCOM: 7 48 or 0/7:48   Huawei: 0/1/7 12 or 0/1/7:12",
        }
        self.input_lbl.config(text=texts[mode])
        for fr in (self.pon_row, self.mon_row):
            fr.pack_forget()
        if mode == "pon":
            self.pon_row.pack(fill="x", after=self.sn_text)
        elif mode == "monitor":
            self.mon_row.pack(fill="x", after=self.sn_text)
        else:
            self.cancel_auto()
        if hasattr(self, "search_btn"):
            self.search_btn.config(text="Search / Refresh" if mode == "monitor" else "Search")
        if hasattr(self, "tree"):
            for c, t in (MONITOR_HEADS if mode == "monitor" else DEFAULT_HEADS):
                self.tree.heading(c, text=t)
            self.tree.column("intf", width=250 if mode == "monitor" else 150)
        self.fit_upper()

    def on_wheel(self, e):
        self.canvas.yview_scroll(int(-e.delta / 120), "units")

    # ----- area list
    def rebuild_list(self):
        for w in self.list_frame.winfo_children():
            w.destroy()
        q = self.filter_var.get().strip().lower()
        groups = {}
        for o in self.olts:
            if q and q not in f"{o['name']} {o.get('group', '')}".lower():
                continue
            groups.setdefault(o.get("group", ""), []).append(o)
        for g, items in groups.items():
            gv = tk.BooleanVar(value=all(self.vars[olt_key(o)].get() for o in items))
            tk.Checkbutton(self.list_frame, text=f"{g}  ({len(items)})", variable=gv, anchor="w",
                           font=("Segoe UI", 10, "bold"),
                           command=lambda items=items, gv=gv: self.toggle_group(items, gv)
                           ).pack(fill="x", anchor="w")
            for o in items:
                note = ""
                if not o.get("host"):
                    note = "   (no IP)"
                elif o.get("vendor") not in PROFILES:
                    note = f"   ({o.get('vendor')}: not supported yet)"
                tk.Checkbutton(self.list_frame, text=o["name"] + note, variable=self.vars[olt_key(o)],
                               anchor="w", command=self.update_count).pack(fill="x", anchor="w", padx=(20, 0))
        self.update_count()

    def toggle_group(self, items, gv):
        for o in items:
            self.vars[olt_key(o)].set(gv.get())
        self.update_count()

    def set_all(self, val):
        q = self.filter_var.get().strip().lower()
        for o in self.olts:
            if not q or q in f"{o['name']} {o.get('group', '')}".lower():
                self.vars[olt_key(o)].set(val)
        self.rebuild_list()

    def selected_olts(self):
        return [o for o in self.olts if self.vars[olt_key(o)].get()]

    def update_count(self):
        self.count_lbl.config(text=f"Selected: {len(self.selected_olts())} / {len(self.olts)} OLT")

    def apply_new(self, new, label):
        self.olts = merge_olts(self.olts, new)
        save_olts(self.olts)
        old = {k: v.get() for k, v in self.vars.items()}
        self.vars = {olt_key(o): tk.BooleanVar(value=old.get(olt_key(o), False)) for o in self.olts}
        self.rebuild_list()
        self.set_status(f"{label}: {len(new)} added/updated. Total {len(self.olts)}.")

    def do_import(self):
        folders = find_xshell_sessions()
        if not folders:
            messagebox.showinfo(
                "Xshell import",
                "Could not find the Xshell session folder automatically.\n\n"
                "In Xshell: File > Open Session Folder. Then give the path of the folder that opens using 'Choose folder'.")
            return
        new = import_all(folders)
        if not new:
            messagebox.showwarning("Import", "Could not find any .xsh sessions in:\n" + "\n".join(map(str, folders)))
            return
        self.apply_new(new, "Xshell import (" + ", ".join(p.parts[-3] for p in folders) + ")")

    def import_folder(self):
        d = filedialog.askdirectory(title="Select the Xshell Sessions folder")
        if not d:
            return
        new = import_xshell(d)
        if not new:
            messagebox.showwarning("Import", f"Could not find any .xsh sessions in:\n{d}")
            return
        self.apply_new(new, "Folder import")

    def load_defaults(self):
        self.apply_new(seed_olts(), "Default OLT list")

    def edit_list(self):
        save_olts(self.olts)
        messagebox.showinfo("Edit list",
                            f"The file will open. Edit it and save, then restart the app.\n\n{OLT_FILE}\n\n"
                            f"vendor: bdcom / huawei / vsol / epon,  protocol: TELNET / SSH (V.Sol: HTTP / HTTPS),  put the IP in host.")
        try:
            os.startfile(OLT_FILE)
        except Exception:
            pass

    def edit_selected(self):
        """Tick one OLT to change its IP / port / protocol / vendor inside the app."""
        sel = self.selected_olts()
        if len(sel) != 1:
            messagebox.showinfo("Edit OLT", "Tick exactly one OLT, then click 'Edit OLT'.")
            return
        o = sel[0]
        win = tk.Toplevel(self)
        win.title(f"Edit: {o['name']}")
        win.transient(self)
        win.grab_set()
        tk.Label(win, text=o["name"], font=("Segoe UI", 10, "bold")).grid(
            row=0, column=0, columnspan=2, sticky="w", padx=8, pady=(8, 4))
        host_v = tk.StringVar(value=str(o.get("host", "")))
        port_v = tk.StringVar(value=str(o.get("port", "")))
        proto_v = tk.StringVar(value=str(o.get("protocol") or "TELNET").upper())
        vend_v = tk.StringVar(value=str(o.get("vendor", "bdcom")))
        tk.Label(win, text="Host / IP").grid(row=1, column=0, sticky="w", padx=8, pady=3)
        tk.Entry(win, textvariable=host_v, width=28).grid(row=1, column=1, padx=8)
        tk.Label(win, text="Port").grid(row=2, column=0, sticky="w", padx=8, pady=3)
        tk.Entry(win, textvariable=port_v, width=28).grid(row=2, column=1, padx=8)
        tk.Label(win, text="Protocol").grid(row=3, column=0, sticky="w", padx=8, pady=3)
        ttk.Combobox(win, textvariable=proto_v, values=("TELNET", "SSH", "HTTP", "HTTPS"), state="readonly",
                     width=26).grid(row=3, column=1, padx=8)
        tk.Label(win, text="Vendor").grid(row=4, column=0, sticky="w", padx=8, pady=3)
        ttk.Combobox(win, textvariable=vend_v, values=("bdcom", "huawei", "vsol", "epon", "other"),
                     state="readonly", width=26).grid(row=4, column=1, padx=8)

        def save():
            port = port_v.get().strip()
            if not port.isdigit():
                messagebox.showwarning("Port", "Enter only a number for the port (for example 22 or 23).", parent=win)
                return
            o.update({"host": host_v.get().strip(), "port": int(port),
                      "protocol": proto_v.get(), "vendor": vend_v.get()})
            save_olts(self.olts)
            self.rebuild_list()
            self.set_status(f"{o['name']}: {o['host']}:{o['port']} ({o['protocol']}) saved.")
            win.destroy()

        tk.Button(win, text="Save", width=10, command=save).grid(row=5, column=1, sticky="e", padx=8, pady=8)

    # ----- password
    def set_password(self):
        user = self.user_var.get().strip() or DEFAULT_USER
        pw = simpledialog.askstring("Password", f"Password for '{user}':", show="*", parent=self)
        if not pw:
            return False
        self.pw = pw
        if keyring and messagebox.askyesno("Save?", "Save in Windows Credential Manager? (so you do not need to enter it next time)"):
            try:
                keyring.set_password(KEYRING_SERVICE, user, pw)
            except Exception:
                pass
        return True

    def get_password(self):
        if self.pw:
            return self.pw
        user = self.user_var.get().strip() or DEFAULT_USER
        if keyring:
            try:
                saved = keyring.get_password(KEYRING_SERVICE, user)
                if saved:
                    self.pw = saved
                    return saved
            except Exception:
                pass
        return self.pw if self.set_password() else None

    # ----- search
    def set_status(self, text):
        self.status.config(text=text)

    def post(self, fn, *args):
        self.q.put((fn, args))

    def poll(self):
        try:
            if not self.winfo_exists():                # the tab was closed: stop the loop
                return
        except Exception:
            return
        try:
            while True:
                fn, args = self.q.get_nowait()
                fn(*args)
        except queue.Empty:
            pass
        self.after(100, self.poll)

    def _reset_erp_scroll(self):
        self._erp_scrolled = False

    def progress_cb(self, s):
        """Called from the search threads: 'OLT name: what it does now'. Goes to the live panel and the status line."""
        self.post(self.live_panel.update, s)
        if "\x00" not in s:
            self.post(self.set_status, s)

    def start_search(self):
        if self.busy:
            return
        olts = self.selected_olts()
        if not olts:
            messagebox.showinfo("Area", "Select at least one area/OLT.")
            return
        mode = self.mode_var.get()
        pon_like = mode in ("pon", "monitor")
        keys = []
        for line in self.sn_text.get("1.0", "end").splitlines():
            line = olt_clean(line)
            if not line:
                continue
            if mode == "sn" and not SN_RE.match(line):
                messagebox.showwarning("ONU SN", f"This SN is not valid: {line!r}\n(only letters/numbers and : - _ . are allowed)")
                return
            if pon_like and not re.fullmatch(r"(?i)(?:gpon\s*)?\d+(?:\s*/\s*\d+){0,2}", line):
                messagebox.showwarning("PON", f"This PON is not valid: {line!r}\n(for example 7, 0/7, or 0/1/7 for Huawei)")
                return
            if mode == "onu" and not re.fullmatch(
                    r"(?i)(?:gpon\s*)?\d+(?:\s*/\s*\d+){0,2}\s*(?:onu|ont)?\s*[\s:,]\s*\d+", line):
                messagebox.showwarning("PON + ONU", f"This is not valid: {line!r}\n"
                                       "(BDCOM: 7 48 or 0/7:48     Huawei: 0/1/7 12 or 0/1/7:12)")
                return
            if mode == "mac" and not mac_key(line):
                messagebox.showwarning("Router MAC", f"This MAC is not valid: {line!r}\n"
                                       "(give the full MAC, 12 hex digits in any format, or only its last 4 to 11 digits)")
                return
            if line not in keys:
                keys.append(line)
        pon_title = pon_title_of(self.pon_cmd_var.get())
        olt_level = mode == "pon" and any(c["title"] == pon_title and c["scope"] == "olt"
                                          for pr in PROFILES.values() for c in pr["commands"])
        if not keys and not olt_level:
            messagebox.showinfo("Input", "Enter a PON number." if pon_like else
                                "Enter a PON and an ONU number." if mode == "onu" else "Enter an ONU SN / MAC.")
            return
        pw = self.get_password()
        if not pw:
            return
        user = self.user_var.get().strip() or DEFAULT_USER
        self.settings.update({"user": user, "selected": [olt_key(o) for o in olts]})
        save_settings(self.settings)

        self.clear_terminal()                                # a new search starts on a clean terminal (old results are removed)
        if mode == "monitor":
            self.last_monitor = (olts, keys, user)
            self.run_monitor(*self.last_monitor)
            return

        self.busy = True
        self.search_btn.config(state="disabled")
        self.tree.delete(*self.tree.get_children())
        self.details.clear()
        self.hit_by_item.clear()
        self.mon_detail.clear()
        self.refresh_actions(None)
        self.refresh_find()                                  # the terminal was cleared above; new results go here
        self.set_status(f"Searching on {len(olts)} OLT(s)...")
        self._reset_erp_scroll()
        self.live_panel.start(olts)

        def worker():
            try:
                if mode == "pon":
                    pstate = run_pon_status(olts, keys, pon_title, user, pw, self.progress_cb)
                    self.post(self.show_pon_results, pstate, len(olts))
                    return
                if mode == "onu":
                    mstate = run_manual_onu(olts, keys, user, pw, self.progress_cb)
                    self.post(self.show_manual_results, mstate, len(olts))
                    return
                state = run_search(olts, keys, user, pw, self.progress_cb, mode)
                self.post(self.show_results, state, keys, len(olts))
            except Exception as e:
                self.post(self.search_failed, err_text(e))

        threading.Thread(target=worker, daemon=True).start()

    def search_failed(self, msg):
        self.live_panel.abort()
        self.busy = False
        self.search_btn.config(state="normal")
        self.set_status(f"Error: {msg}")

    # ----- ERP: ID + username of every found ONU (read only; works only in the app that has the ERP box)
    def erp_attach_all(self):
        erp = getattr(self, "erp", None)
        if erp is None:
            return
        pairs = [(it, h) for it, h in self.hit_by_item.items() if not h.get("pon_only") and h.get("erp") is None]
        if not pairs:
            return
        for it, h in pairs:
            h["erp"] = {"state": "busy"}
            self.details[it] = hit_text(h)
        self.erp_redraw(None)
        client = erp.bulk_client()                       # asks for the ERP login only if it is missing
        if client is None:
            for it, h in pairs:
                h["erp"] = {"state": "error", "msg": "ERP login not given"}
                self.details[it] = hit_text(h)
            self.erp_redraw(None)
            return
        audit("ERP", f"ONU SN lookup of {len(pairs)} result(s)")        # only the number

        def worker():
            for it, h in pairs:
                sn = onu_sn_of_hit(h)
                try:
                    if not sn:
                        res = {"state": "nosn"}
                    else:
                        found = erp_find_by_onu(client, sn)
                        res = {"state": "ok", "found": found} if found else {"state": "none"}
                except ErpError as e:
                    res = {"state": "error", "msg": str(e)}
                except Exception as e:
                    res = {"state": "error", "msg": err_text(e)}
                self.post(self.erp_set_hit, it, h, res)
                if res["state"] == "error":
                    if "login failed" in res["msg"]:
                        self.post(self.erp_reset_login)
                    # the ERP is not reachable / not logged in: do not try the next ONUs one by one
                    for it2, h2 in pairs[pairs.index((it, h)) + 1:]:
                        self.post(self.erp_set_hit, it2, h2, res)
                    break
                time.sleep(0.1)

        threading.Thread(target=worker, daemon=True).start()

    def erp_reset_login(self):
        erp = getattr(self, "erp", None)
        if erp is not None:
            erp.pw, erp.client = None, None

    def erp_set_hit(self, item, h, res):
        h["erp"] = res
        if item in self.details:
            self.details[item] = hit_text(h)
        if res.get("state") != "busy":                       # the answer is written below, the old output stays
            lines = erp_hit_lines(h)
            if lines:
                # the ERP lines come later: they are added at the bottom and do NOT move the view
                self.out.append_segments([(f"ERP   {h['sn_input']}   ({h['olt']})\n", ("head",)),
                                          ("\n".join(lines) + "\n", ())], scroll="keep")
                self.refresh_find()

    def erp_redraw(self, item):
        """Nothing to redraw: the terminal is never rewritten (new text is only added at the bottom)."""
        return

    def show_results(self, state, keys, n_olts):
        self.busy = False
        self.search_btn.config(state="normal")
        self.live_panel.finish(state.errors, state.skipped)
        summary = [f"{n_olts} OLT(s) were selected; searched {len(state.searched)} of them successfully."]
        if state.skipped:
            summary += ["", "Skipped:"] + [f"  - {k}: {v}" for k, v in state.skipped.items()]
        if state.errors:
            summary += ["", "Errors:"] + [f"  - {k}: {v}" for k, v in state.errors.items()]
        summary += self.live_panel.summary_lines()
        if state.remaining():                                # MAC / SN not found: tell about the losi / dying gasp commands
            summary += ["", "Tip: not found. To see the ONUs that went down recently, type in this terminal:",
                        "  losi 30min      losi 60min      losi 120min",
                        "  dying gasp 30min      dying gasp 120min",
                        "  (the ONU MAC list comes first, then the ERP ID and Username)"]
        summary_text = "\n".join(summary)

        for h in state.hits:
            item = self.tree.insert("", "end", values=(
                h["sn_input"], h["olt"], f"PON {h['pon']} : ONU {h['onu']}", h["model"],
                "Found" + (f" ({h['status']})" if h.get("status") else "")
                + (" - CHECK: several MAC matches" if h.get("warn") else "")))
            self.details[item] = hit_text(h)
            self.hit_by_item[item] = h
        for key in state.remaining():
            notes = state.notes.get(key, [])
            extra = ("\n\nSeen, but not on a PON:\n" + "\n".join(f"  - {n}" for n in notes)) if notes else ""
            item = self.tree.insert("", "end", values=(key, "-", "-", "-",
                                                       "Not found (seen on uplink)" if notes else "Not found"))
            self.details[item] = f"'{key}' was not found on any of the selected OLTs.{extra}"
        self.term_result_block("Search", summary_text)
        self.set_status(f"Done. Found: {len(state.found_keys())} / {len(keys)}"
                        + (f" ({len(state.hits)} results on different OLTs)" if len(state.hits) > len(state.found_keys()) else ""))
        self.erp_attach_all()
        self.select_first_row()

    def show_pon_results(self, st, n_olts):
        self.busy = False
        self.search_btn.config(state="normal")
        self.live_panel.finish(st["errors"], st["skipped"])
        summary = [f"{n_olts} OLT(s) were selected; logged in to {len(st['done'])} of them."]
        if st["skipped"]:
            summary += ["", "Skipped:"] + [f"  - {k}: {v}" for k, v in st["skipped"].items()]
        if st["errors"]:
            summary += ["", "Errors:"] + [f"  - {k}: {v}" for k, v in st["errors"].items()]
        summary += self.live_panel.summary_lines()
        summary_text = "\n".join(summary)
        for h in st["rows"]:
            failed = any(o.startswith("(error:") for _, _, o in h["details"])
            item = self.tree.insert("", "end", values=(
                h["sn_input"], h["olt"], h["pon"] and f"PON {h['pon']}" or "-", "", "Error" if failed else "OK"))
            self.details[item] = hit_text(h)
            self.hit_by_item[item] = h
        self.term_result_block("PON status", summary_text)
        self.set_status(f"Done. {len(st['rows'])} result(s).")
        self.select_first_row()

    def show_manual_results(self, st, n_olts):
        self.busy = False
        self.search_btn.config(state="normal")
        self.live_panel.finish(st["errors"], st["skipped"])
        summary = [f"{n_olts} OLT(s) were selected; logged in to {len(st['done'])} of them."]
        if st["skipped"]:
            summary += ["", "Skipped:"] + [f"  - {k}: {v}" for k, v in st["skipped"].items()]
        if st["errors"]:
            summary += ["", "Errors:"] + [f"  - {k}: {v}" for k, v in st["errors"].items()]
        summary += self.live_panel.summary_lines()
        summary_text = "\n".join(summary)
        hits = sorted(st["hits"], key=lambda h: (h["olt"], natural_key(f"{h['frame']}/{h['slot']}/{h['pon']}"),
                                                int(h["onu"])))
        for h in hits:
            item = self.tree.insert("", "end", values=(
                h["sn_input"], h["olt"], f"PON {h['pon']} : ONU {h['onu']}", h["model"],
                h["status"] or "Details"))
            self.details[item] = hit_text(h)
            self.hit_by_item[item] = h
        self.term_result_block("PON + ONU", summary_text)
        self.set_status(f"Done. {len(hits)} ONU(s) shown.")
        self.erp_attach_all()
        self.select_first_row()

    # ----- PON monitor
    def run_monitor(self, olts, pons, user):
        if self.busy:
            return
        self.busy = True
        self.search_btn.config(state="disabled")
        self.set_status(f"Running PON monitor on {len(olts)} OLT(s)...")
        self.live_panel.start(olts, "PON monitor")
        pw = self.pw
        check_dg = self.dg_var.get()

        def worker():
            try:
                st = run_pon_monitor(olts, pons, user, pw, self.progress_cb,
                                     check_dg=check_dg)
                self.post(self.show_monitor_results, st, len(olts))
            except Exception as e:
                self.post(self.search_failed, err_text(e))

        threading.Thread(target=worker, daemon=True).start()

    def show_monitor_results(self, st, n_olts):
        self.busy = False
        self.search_btn.config(state="normal")
        self.live_panel.finish(st.get("errors"), st.get("skipped"))
        now = datetime.now()
        stamp = now.strftime("%H:%M:%S")
        before = self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        self.details.clear()
        self.hit_by_item.clear()
        self.mon_detail.clear()
        self.refresh_actions(None)

        tot_new = tot_back = 0
        rows = sorted(st["rows"], key=lambda r: (r["olt"], natural_key(r.get("pon_label", r["pon_in"]))))
        for r in rows:
            iid = f"{r['olt_key']}|{r['pon_in']}"
            label = r.get("pon_label", r["pon_in"])
            if r["error"] or not r["cats"]:
                item = self.tree.insert("", "end", iid=iid, tags=("err",),
                                        values=(label, r["olt"], "-", "-", "Error"))
                self.mon_detail[item] = [(r["error"] or "(no data)", "err")]
                continue
            cats = r["cats"]
            prev = self.snap.get(iid)
            new_keys, back_keys = monitor_diff(cats, prev["cats"] if prev else None)

            when = f"updated {stamp}, " + (f"previous {prev['time']:%H:%M:%S}" if prev else "baseline (first run)")
            detail = [(f"{r['olt']}    PON {label}    ({when})", "head"), ("", "")]
            for cat, title in (("LOSi", "LOSi / LOS / LOBi"), ("Offline", "Offline (all, including LOSi/DG)"),
                               ("Dying", "Dying Gasp"), ("Online", "Online")):
                if cat == "Online" and not cats["has_online"]:
                    detail.append(("=== Online: the BDCOM inactive list does not show online ONUs ===", "head"))
                    detail.append(("", ""))
                    continue
                items = cats[cat]
                detail.append((f"=== {title} ({len(items)}) ===", "head"))
                if not items:
                    if cat == "Dying" and not cats.get("dg_checked"):
                        detail.append(("  (no ONUs. The summary does not include causes; tick 'Dying Gasp check' "
                                       "to see the cause of the Offline ONUs)", "ok"))
                    else:
                        detail.append(("  (no ONUs)", "ok"))
                for key in sorted(items, key=natural_key):
                    is_new = bool(prev) and cat != "Online" and key not in prev["cats"].get(cat, {})
                    cause = cats.get("causes", {}).get(key)
                    txt = items[key].strip() + (f"    <- cause: {cause}" if cause else "")
                    detail.append((("[NEW] " if is_new else "      ") + txt,
                                   "new" if is_new else ""))
                detail.append(("", ""))
            if back_keys:
                detail.append((f"=== BACK / recovered, no longer in the list ({len(back_keys)}) ===", "head"))
                for key in sorted(back_keys, key=natural_key):
                    detail.append(("[BACK] " + prev["cats"]["Inactive"][key].strip(), "back"))
                detail.append(("", ""))
            detail.append(("=== Raw device data ===", "head"))
            detail.append((r.get("raw") or "(nothing)", ""))

            online_txt = str(len(cats["Online"])) if cats["has_online"] else "-"
            counts = (f"LOSi {len(cats['LOSi'])} | Offline {len(cats['Offline'])} "
                      f"| DG {len(cats['Dying'])} | Online {online_txt}")
            change = f"+{len(new_keys)} / -{len(back_keys)}" if prev else "baseline"
            tags = ("changed",) if (new_keys or back_keys) else ()
            item = self.tree.insert("", "end", iid=iid, tags=tags,
                                    values=(label, r["olt"], counts, change, stamp))
            self.mon_detail[item] = detail
            self.snap[iid] = {"cats": cats, "time": now}
            tot_new += len(new_keys)
            tot_back += len(back_keys)

        summary = [f"{n_olts} OLT(s) were selected; logged in to {len(st['done'])} of them."]
        if st["skipped"]:
            summary += ["", "Skipped:"] + [f"  - {k}: {v}" for k, v in st["skipped"].items()]
        if st["errors"]:
            summary += ["", "Errors:"] + [f"  - {k}: {v}" for k, v in st["errors"].items()]
        kids = self.tree.get_children()
        show_sum = bool(st["skipped"] or st["errors"] or not kids)
        self.term_result_block("PON monitor", "\n".join(summary) if show_sum else "")
        if kids:
            pick = next((i for i in before if i in kids), kids[0])
            self.tree.selection_set(pick)
            self.mark_row(pick)
            self.on_select(None)
            if n_olts == 1:                     # ONE OLT selected: the details come by themselves (no double-click needed)
                for k in list(kids)[:5]:        # (at most 5 PONs, so the terminal does not get too long)
                    self.show_item_details(k, scroll="keep")
            # more than one OLT: only the table; double-click a line to see its details

        note = ""
        if st["errors"] and not st["rows"]:
            self.auto_var.set(False)            # login failed on every OLT -> stop retrying so accounts do not get locked
            note = "  (login failed, auto refresh turned off)"
        elif any("login failed" in v for v in st["errors"].values()):
            self.auto_var.set(False)
            note = "  (wrong password, auto refresh turned off)"
        self.set_status(f"Refresh {stamp}: {len(rows)} PON(s).  New inactive +{tot_new},  recovered -{tot_back}"
                        f"  |  errors {len(st['errors'])}, skipped {len(st['skipped'])}{note}")
        self.schedule_auto()

    def reset_baseline(self):
        self.snap.clear()
        self.set_status("Baseline reset. The next refresh will become the new baseline.")

    def cancel_auto(self):
        if self.auto_job:
            try:
                self.after_cancel(self.auto_job)
            except Exception:
                pass
            self.auto_job = None

    def schedule_auto(self):
        self.cancel_auto()
        if self.mode_var.get() == "monitor" and self.auto_var.get() and self.last_monitor:
            try:
                sec = max(MIN_AUTO_SEC, int(self.auto_sec.get()))
            except ValueError:
                sec = 30
            self.auto_job = self.after(sec * 1000, self.auto_tick)

    def auto_tick(self):
        self.auto_job = None
        if not (self.auto_var.get() and self.mode_var.get() == "monitor" and self.last_monitor):
            return
        if self.busy:
            self.schedule_auto()
            return
        self.run_monitor(*self.last_monitor)

    # ----- per-ONU action buttons (depend on the vendor)
    def refresh_actions(self, h):
        for b in self.act_btns:
            b.destroy()
        self.act_btns = []
        if not h:
            return
        for c in PROFILES[h["vendor"]]["commands"]:
            if c.get("auto"):
                continue
            if h.get("pon_only") and c["scope"] == "onu":
                continue
            b = tk.Button(self.act_frame, text=c["title"], state="disabled" if self.busy else "normal",
                          fg="#b91c1c" if c.get("danger") else "black",
                          command=lambda c=c: self.run_action(c))
            b.pack(side="left", padx=2, pady=2)
            self.act_btns.append(b)

    def set_actions(self, enabled):
        for b in self.act_btns:
            b.config(state="normal" if enabled else "disabled")

    def on_select(self, _):
        """A row was selected: only the buttons and the terminal target change. The terminal text is NOT touched."""
        sel = self.tree.selection()
        if not sel:
            return
        item = sel[0]
        self.refresh_actions(None if item in self.mon_detail else self.hit_by_item.get(item))
        self.mark_row(item)
        try:
            self.out.refresh_prompt()                        # the prompt shows the OLT of the selected row
        except Exception:
            pass

    # ----- the result table lives INSIDE the terminal (old output stays, new output goes below, Clear wipes it)
    def term_table_segments(self, iids):
        cols = ("sn", "olt", "intf", "model", "state")
        heads = [str(self.tree.heading(c, "text")) for c in cols]
        rows = []
        for i in iids:
            cells = list(self.row_vals.get(i, ()))[:5]
            cells += [""] * (5 - len(cells))
            rows.append((i, cells))
        w = [max([len(heads[k])] + [len(r[k]) for _, r in rows]) for k in range(5)]

        def line(cells):
            return "  ".join(cells[k].ljust(w[k]) for k in range(4)) + "  " + cells[4]
        head = line(heads)
        segs = [(head + "\n", ("head",)), ("-" * len(head) + "\n", ("head",))]
        for i, cells in rows:
            self._row_n += 1
            tag = f"trow{self._row_n}"
            self.row_tag_item[tag] = i
            self.item_row_tag[i] = tag
            tags = ["trow", tag]
            try:
                tt = self.tree.item(i, "tags")
            except Exception:
                tt = ()
            if "changed" in tt:
                tags.append("new")
            if "err" in tt:
                tags.append("err")
            segs.append((line(cells) + "\n", tuple(tags)))
        return segs

    def term_result_block(self, title, summary_text=""):
        """Writes the results of a search into the terminal: a header, the table, and the summary. Nothing is erased."""
        iids = list(self.tree.get_children())
        segs = [(f"==== {title}   {datetime.now():%H:%M:%S} ====\n", ("head",))]
        if iids:
            segs += self.term_table_segments(iids)
            if not self._hint_done:
                segs.append(("(click a result line = select it for the buttons / terminal;  double-click = show its details here)\n",
                             ("head",)))
                self._hint_done = True
        if summary_text:
            segs.append(("\n" + summary_text + "\n", ()))
        self.out.append_segments(segs)
        self.refresh_find()

    def hit_details_text(self, h):
        e = h.get("erp")
        if isinstance(e, dict) and e.get("state") == "busy":       # the ERP lines come later, as their own block
            h = dict(h)
            h["erp"] = None
        return hit_text(h)

    def show_item_details(self, item, scroll="top"):
        """Adds the details of one result row at the bottom of the terminal.
        scroll='keep': the view stays where it is (used for the first row after a search)."""
        if item in self.mon_detail:
            segs = [(text + "\n", (tag,) if tag else ()) for text, tag in self.mon_detail[item]]
        else:
            h = self.hit_by_item.get(item)
            text = self.hit_details_text(h) if h else self.details.get(item, "")
            title = f"== {h['sn_input']}   {h['olt']}   {hit_iface(h)} ==" if h else "== details =="
            segs = [(title + "\n", ("head",)), (text.rstrip("\n") + "\n", ())]
        self.out.append_segments(segs, scroll=scroll)
        self.refresh_find()

    def select_first_row(self):
        kids = self.tree.get_children()
        if kids:
            self.select_row(kids[0])
            self.show_item_details(kids[0], scroll="keep")       # the view stays at the start of the search block

    def select_row(self, item):
        self.tree.selection_set(item)
        self.on_select(None)

    def mark_row(self, item):
        """Colours the line of the selected row in the terminal."""
        try:
            self.out.tag_remove("rowcur", "1.0", "end")
            tag = self.item_row_tag.get(item)
            rng = self.out.tag_ranges(tag) if tag else ()
            if rng:
                self.out.tag_config("rowcur", background=blend(self.theme_S["bg"], "#3b82f6", 0.35))
                self.out.tag_add("rowcur", rng[0], rng[1])
                self.out.tag_lower("rowcur")
        except Exception:
            pass

    def _row_at(self, e):
        try:
            for tg in self.out.tag_names(self.out.index(f"@{e.x},{e.y}")):
                if tg in self.row_tag_item:
                    return self.row_tag_item[tg]
        except Exception:
            pass
        return None

    def on_term_click(self, e):
        item = self._row_at(e)
        if item is None:
            return
        if not self.tree.exists(item):
            self.set_status("This line is from an older search. Search again to use its buttons.")
            return
        self.select_row(item)

    def on_term_dclick(self, e):
        item = self._row_at(e)
        if item is None:
            return None                                      # not a result line: normal double-click (select word)
        if self.tree.exists(item):
            self.select_row(item)
            self.show_item_details(item)
        else:
            self.set_status("This line is from an older search. Search again to see its details.")
        return "break"

    def clear_terminal(self):
        """The ONLY thing that wipes the terminal (the Clear button, or typing  clear  /  cls  in it)."""
        hide = getattr(self, "term_hide", None)
        if hide:
            hide()
        for tg in list(self.row_tag_item):
            try:
                self.out.tag_delete(tg)
            except Exception:
                pass
        self.row_tag_item.clear()
        self.item_row_tag.clear()
        self._hint_done = False
        self.out.pending_banner = True                        # welcome banner again after Clear
        self.out.delete("1.0", "end")                         # TermText brings the prompt back by itself
        self.refresh_find()
        self.set_status("Terminal cleared.")

    def run_action(self, c):
        sel = self.tree.selection()
        h = self.hit_by_item.get(sel[0]) if sel else None
        if not h or self.busy:
            messagebox.showinfo("ONU", "First select a 'Found' ONU row.")
            return
        if c.get("danger"):
            ok = messagebox.askyesno(
                c["title"],
                f"Do you want to run {c['title']}?\n\nInput : {h['sn_input']}\nOLT   : {h['olt']}\n"
                f"Port  : {hit_iface(h)}\n\nThe customer's internet will be down for a while.",
                icon="warning", default="no")
            if not ok:
                return
        pw = self.get_password()
        if not pw:
            return
        user = self.user_var.get().strip() or DEFAULT_USER
        item = sel[0]
        self.busy = True
        self.set_actions(False)
        self.set_status(f"Running {c['title']} ({h['olt']})...")

        def worker():
            try:
                cmd, out = run_for_hit(h, c, user, pw)
            except Exception as e:
                cmd, out = fill(c, h), f"(error: {err_text(e)})"
            self.post(self.action_done, item, h, c, cmd, out)

        threading.Thread(target=worker, daemon=True).start()

    def action_done(self, item, h, c, cmd, out):
        self.busy = False
        h["details"].append((c["title"], cmd, out))
        self.details[item] = hit_text(h)
        self.set_status(f"{c['title']} finished.")
        self.set_actions(True)
        self.out.append_segments([(f"--- {c['title']}   ({cmd})   [{h['olt']}   {hit_iface(h)}] ---\n", ("head",)),
                                  ((out or "(no output)").rstrip("\n") + "\n", ())])     # added below, nothing is erased
        self.refresh_find()

    def copy_result(self):
        try:
            text = self.out.get("sel.first", "sel.last")      # selected text first, else everything
        except tk.TclError:
            text = self.out.content_text()
        if text:
            self.clipboard_clear()
            self.clipboard_append(text)
            self.set_status("Copied.")


# ======================================================================================
# PART 2.  Today Losi + fixes (uses the base app above)
# ======================================================================================
import os
import re
import sys
import json
import time
import threading
from datetime import datetime, date
from concurrent.futures import ThreadPoolExecutor

F = sys.modules[__name__]        # the base app is in this same file

try:
    import tkinter as tk
    from tkinter import ttk, messagebox, simpledialog
except ImportError:            # headless / tests
    tk = None

_NEED = ("App", "PROFILES", "Shell", "open_session", "run_ctl", "run_show", "olt_key", "err_text",
         "keyring", "KEYRING_SERVICE", "load_settings", "save_settings", "paramiko",
         "MAX_WORKERS", "DEFAULT_USER")
_missing = [n for n in _NEED if not hasattr(F, n)]
if _missing:
    raise SystemExit("olt_finder.py is missing: " + ", ".join(_missing) +
                     "\nPut your latest olt_finder.py in the same folder as olt_app.py.")

WATCH_PONS = range(0, 26)               # PON 0 to 25
REFRESH_MS = 15 * 60 * 1000             # 15 minutes
POWER_MIN, POWER_MAX = -24.0, -12.0     # Rx power must be between these (dBm)

LOSI_RE = re.compile(r"\b(?:losi?|lobi)\b", re.I)
DYING_RE = re.compile(r"dying[\s_-]*gasp", re.I)
HW_DT = r"(?:\d{2}-\d{2}-\d{4}|\d{4}-\d{2}-\d{2})\s+\d{2}:\d{2}:\d{2}(?:[+-]\d{2}:\d{2})?"
# Huawei 'display ont info summary' 2nd table:  ONT-ID  state  last up time  last down time  last down cause
HW_STATE_ROW = re.compile(r"^\s*(?P<id>\d{1,3})\s+(?P<state>online|offline)\s+(?P<up>" + HW_DT +
                          r"|-)\s+(?P<down>" + HW_DT + r"|-)\s*(?P<cause>.*?)\s*$", re.I)
HW_SN_ROW = re.compile(r"^\s*(?P<id>\d{1,3})\s+(?P<sn>[0-9A-Fa-f]{8,16})\s+\S+")
# when the columns are not as expected (a blank LOID ...): the id, the SN and the time are read one by one
BD_ID = re.compile(r"GPON(?P<slot>\d+)/(?P<pon>\d+):(?P<onu>\d+)(?:[ \t]+(?P<sn>\S+))?", re.I)
DT_ANY = re.compile(r"(?P<dt>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})")
# BDCOM 'show gpon inactive-onu interface gpon 0/4' row
BD_ROW = re.compile(r"GPON(?P<slot>\d+)/(?P<pon>\d+):(?P<onu>\d+)\s+(?P<sn>\S+)\s+(?P<loid>\S+)\s+"
                    r"(?P<state>\S+)\s+(?P<dt>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s*(?P<cause>.*?)\s*$", re.I)


# ======================================================================================
# Part A.  Fixes for olt_finder.py (applied when this file starts)
# ======================================================================================
def parse_dt(text):
    t = re.sub(r"[+-]\d{2}:\d{2}$", "", str(text).strip())
    for fmt in ("%d-%m-%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(t, fmt)
        except ValueError:
            pass
    return None


def parse_bdcom_inactive(text):
    out = []
    for line in str(text).splitlines():
        m = BD_ROW.search(line)
        if m:
            out.append({"key": f"{m['slot']}/{m['pon']}:{m['onu']}", "pon_label": f"{m['slot']}/{m['pon']}",
                    "onu": m["onu"], "sn": m["sn"], "state": "offline", "down": parse_dt(m["dt"]),
                    "cause": m["cause"].strip(), "line": line.rstrip(), "loose": False})
            continue
        m = BD_ID.search(line)                 # not the usual columns: do not drop the ONU, read what is there
        if not m:
            continue
        d = DT_ANY.search(line, m.end())
        out.append({"key": f"{m['slot']}/{m['pon']}:{m['onu']}", "pon_label": f"{m['slot']}/{m['pon']}",
                    "onu": m["onu"], "sn": m["sn"] or "", "state": "offline",
                    "down": parse_dt(d["dt"]) if d else None,
                    "cause": line[d.end():].strip() if d else "", "line": line.rstrip(), "loose": True})
    return out


def parse_huawei_summary(text, label):
    """Reads only the second table (the one that says online / offline)."""
    lines = str(text).splitlines()
    sn_map = {}
    for line in lines:
        m = HW_SN_ROW.match(line)
        if m:
            sn_map[m["id"]] = m["sn"]
    out = []
    for line in lines:
        m = HW_STATE_ROW.match(line)
        if not m:
            continue
        cause = m["cause"].strip()
        if cause in ("-", "--"):
            cause = ""
        out.append({"key": f"{label}:{m['id']}", "pon_label": label, "onu": m["id"],
                    "sn": sn_map.get(m["id"], ""), "state": m["state"].lower(),
                    "down": parse_dt(m["down"]), "cause": cause, "line": line.rstrip()})
    return out


def is_dying(e):
    return bool(DYING_RE.search(e["cause"]) or DYING_RE.search(e["line"]))


def is_losi(e):
    """The down cause (or the line) says LOSi / LOS / LOBi (whole words, any case)."""
    return bool(LOSI_RE.search(e["cause"]) or LOSI_RE.search(e["line"]))


def is_counted(e, today):
    """Down now, went down today, and the cause is LOSi / LOS / LOBi (Dying Gasp and every other cause are not counted)."""
    return (e["state"] == "offline" and e["down"] is not None
            and e["down"].date() == today and is_losi(e) and not is_dying(e))


def classify_huawei(text, label):
    """Same result shape as olt_finder.classify_pon, but correct for Huawei."""
    inactive, losi, online, dying = {}, {}, {}, {}
    for e in parse_huawei_summary(text, label):
        if e["state"] == "online":
            online[e["key"]] = e["line"]
            continue
        inactive[e["key"]] = e["line"]
        if LOSI_RE.search(e["cause"]):
            losi[e["key"]] = e["line"]
        elif is_dying(e):
            dying[e["key"]] = e["line"]
    return {"LOSi": losi, "Offline": dict(inactive), "Dying": dying, "Online": online,
            "Inactive": inactive, "has_online": True, "causes": {}, "dg_checked": True}


_JUNK = re.compile(r"^\s*\{\s*<cr>[^}]*\}\s*:\s*$")
_PROMPT_LINE = re.compile(r"^[\w\-.()/]+[#>]\s*$")


def install_patches():
    # 1. cleaner output
    orig_run = F.Shell.run
    if not getattr(orig_run, "_cleaned", False):
        def run(self, cmd, *a, **k):
            out = orig_run(self, cmd, *a, **k)
            lines = [l for l in out.split("\n") if not _JUNK.match(l)]
            while lines and (not lines[-1].strip() or _PROMPT_LINE.match(lines[-1].strip())):
                lines.pop()
            return "\n".join(lines).strip()
        run._cleaned = True
        F.Shell.run = run

    # 2. Huawei online / offline count
    orig_classify = getattr(F, "classify_pon", None)
    if orig_classify is not None and not getattr(orig_classify, "_fixed", False):
        def classify(vendor, text, pon_label):
            if vendor == "huawei":
                return classify_huawei(text, pon_label)
            return orig_classify(vendor, text, pon_label)
        classify._fixed = True
        F.classify_pon = classify

    hw = F.PROFILES.get("huawei")
    if hw:
        # 3. Huawei Port Check runs by itself
        for c in hw["commands"]:
            if c["title"] == "Port Check":
                c["auto"] = True
        # 4. warn when a short SN matches more than one ONU
        orig_parse = hw["parse_sn"]
        if not getattr(orig_parse, "_multi", False):
            def parse(out):
                d = orig_parse(out)
                if d:
                    n = len(re.findall(r"F/S/P\s*:", out))
                    if n > 1:
                        d["status"] = f"{d.get('status') or 'found'} - {n} matches, using the first"
                return d
            parse._multi = True
            hw["parse_sn"] = parse


# ======================================================================================
# Part B.  Today Losi: collect, count, box state
# ======================================================================================
def eligible_olts(olts):
    out = []
    for o in olts:
        if not o.get("host") or o.get("vendor") not in ("bdcom", "huawei", "vsol"):
            continue
        if F.olt_proto_problem(o):
            continue
        out.append(o)
    return out


def olt_host_key(o):
    return str(o.get("host", "")).strip().lower()


def uniq_by_host(olts):
    """The same OLT (same IP) may be in the list more than once (different folder / name): keep only the first of each."""
    seen, out = set(), []
    for o in olts:
        h = olt_host_key(o)
        if h in seen:
            continue
        seen.add(h)
        out.append(o)
    return out


def scan_olt(olt, user, pw, pons=WATCH_PONS, clock=False):
    """Logs in once, reads the inactive ONU list of every PON. Returns a result dict."""
    vendor = olt.get("vendor", "bdcom")
    res = {"name": olt["name"], "key": F.olt_key(olt), "vendor": vendor, "entries": [],
           "error": "", "pon_errors": 0, "notes": [], "skew": None}
    cmd_t = next((c["cmd"] for c in F.PROFILES[vendor]["commands"] if c["title"] == "PON Summary"), None)
    if not cmd_t:
        res["error"] = "no 'PON Summary' command for this vendor"
        return res
    sh, entered, fails = None, False, 0
    try:
        sh, _prof = F.open_session(olt, user, pw)
        if clock:                                          # OLT clock - PC clock (used by the 'losi' terminal command)
            _ck = {"huawei": "display time", "bdcom": "show clock"}.get(vendor)
            if _ck:
                try:
                    _now = parse_olt_clock(F.run_show(sh, olt, _ck))
                    if _now:
                        res["skew"] = _now - datetime.now()
                except Exception:
                    pass
        if vendor == "huawei":
            F.run_ctl(sh, olt, "interface gpon 0/1")      # frame 0, slot 1 always
            entered = True
        for pon in pons:
            cmd = cmd_t.format(frame="0", slot="1" if vendor == "huawei" else "0", pon=pon, onu="")
            try:
                text = F.run_show(sh, olt, cmd)
                fails = 0
            except Exception:
                res["pon_errors"] += 1
                res["notes"].append(f"PON {pon}: the command failed (timeout / connection)")
                fails += 1
                if fails >= 3:                              # the connection is probably dead
                    res["notes"].append(f"Stopped at PON {pon}: 3 commands failed in a row, the later PONs were NOT checked")
                    break
                continue
            if vendor == "huawei":
                found = parse_huawei_summary(text, f"0/1/{pon}")
            else:
                found = parse_bdcom_inactive(text)
            if vendor == "huawei":
                seen = len(re.findall(r"(?im)^\s*\d{1,3}\s+(?:online|offline)\b", text))
            else:
                seen = sum(1 for ln in text.splitlines() if re.search(r"GPON\d+/\d+:\d+", ln, re.I))
            odd = []                                    # rows the app could not read properly
            if vendor == "huawei":
                got = {e["onu"] for e in found}
                for ln in text.splitlines():
                    mm = re.match(r"(?i)^\s*(\d{1,3})\s+(?:online|offline)\b", ln)
                    if mm and mm.group(1) not in got:
                        odd.append(ln.strip())
            else:
                odd = [e["line"].strip() for e in found if e.get("loose") and e["down"] is None]
            if seen > len(found) or odd:                # some rows were not understood by the parser
                res["pon_errors"] += 1
                res["notes"].append(f"PON {pon}: {len(odd) or seen - len(found)} row(s) could not be read"
                                    + (f", e.g. {odd[0][:100]}" if odd else ""))
            for e in found:
                e["pon"] = pon
            res["entries"].extend(found)
        if entered:
            try:
                F.run_ctl(sh, olt, "quit")
            except Exception:
                pass
    except Exception as e:
        res["error"] = F.err_text(e)
    finally:
        if sh:
            sh.close()
    return res


# ======================================================================================
# Terminal command 'losi':  which ONUs went LOSi / Dying Gasp in the last 30 sec / 120 sec ... or on a date
# ======================================================================================
_MONTHS = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}


def parse_olt_clock(text):
    """'display time' (Huawei) / 'show clock' (BDCOM) -> naive datetime of the OLT, or None when it is not understood.
    Understands 2026-11-30 10:12:33+06:00, 10:12:33 UTC Mon Nov 30 2026, *10:12:33.456 UTC Mon Nov 30 2026, 30 Nov 2026 10:12:33."""
    t = str(text or "")
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})[ T]+(\d{1,2}):(\d{2}):(\d{2})", t)
    try:
        if m:
            return datetime(*[int(x) for x in m.groups()])
        tm = re.search(r"(\d{1,2}):(\d{2}):(\d{2})", t)
        if not tm:
            return None
        mon = "|".join(_MONTHS)
        d = re.search(rf"\b({mon})[a-z]*\.?\s+(\d{{1,2}})\s*,?\s+(\d{{4}})\b", t, re.I)
        if d:
            month, day, year = _MONTHS[d.group(1).lower()], int(d.group(2)), int(d.group(3))
        else:
            d = re.search(rf"\b(\d{{1,2}})\s+({mon})[a-z]*\.?\s+(\d{{4}})\b", t, re.I)
            if not d:
                return None
            day, month, year = int(d.group(1)), _MONTHS[d.group(2).lower()], int(d.group(3))
        return datetime(year, month, day, int(tm.group(1)), int(tm.group(2)), int(tm.group(3)))
    except ValueError:
        return None


_LOSI_CMD = re.compile(r"(?i)^\s*(losi|lobi|los|onu[\s_-]*los\w*|dg|dying[\s_-]*gasp|dying)\b[\s:,-]*(.*)$")


def parse_losi_cmd(text):
    """'losi 30min' / 'dying gasp 120min' / 'dg 1hour' -> ('LOSi' or 'Dying Gasp', rest of the text). None = not this command."""
    m = _LOSI_CMD.match(str(text or ""))
    if not m:
        return None
    w = m.group(1).lower()
    return ("Dying Gasp" if w.startswith(("dg", "dying")) else "LOSi"), m.group(2).strip()


def parse_losi_when(text):
    """What the user typed -> ('secs', n) | ('date', date) | ('rel_day', 0 or -1). Raises ValueError with a help text.
    30 / 30sec / 120sec / 2min / 1hour  ->  the last N seconds.   12/11/2026 (day/month/year), today, yesterday  ->  a day."""
    t = re.sub(r"\s+", " ", str(text or "").strip().lower())
    if t in ("today", "aj", "aaj"):
        return ("rel_day", 0)
    if t in ("yesterday", "kal"):
        return ("rel_day", -1)
    m = re.fullmatch(r"(\d{1,2})\s*[/.\-]\s*(\d{1,2})\s*[/.\-]\s*(\d{4}|\d{2})", t)
    if m:
        y = int(m.group(3))
        try:
            return ("date", date(y + 2000 if y < 100 else y, int(m.group(2)), int(m.group(1))))
        except ValueError:
            raise ValueError(f"'{text}' is not a real date (use day/month/year, for example 12/11/2026).")
    m = re.fullmatch(r"(\d{4})-(\d{1,2})-(\d{1,2})", t)
    if m:
        try:
            return ("date", date(int(m.group(1)), int(m.group(2)), int(m.group(3))))
        except ValueError:
            raise ValueError(f"'{text}' is not a real date (use day/month/year, for example 12/11/2026).")
    m = re.fullmatch(r"(\d+)\s*(s|sec|secs|second|seconds|m|min|mins|minute|minutes|h|hr|hrs|hour|hours)?", t)
    if m:
        n, unit = int(m.group(1)), (m.group(2) or "s")
        n *= 3600 if unit.startswith("h") else 60 if unit.startswith("m") else 1
        if n <= 0:
            raise ValueError("The time must be more than 0 seconds.")
        if n > 7 * 86400:
            raise ValueError("Too long for a time. Type a date instead, for example 12/11/2026.")
        return ("secs", n)
    raise ValueError(f"I did not understand '{text}'.")


def losi_fmt_secs(n):
    if n % 3600 == 0:
        return f"{n // 3600} hour" + ("s" if n > 3600 else "")
    if n % 60 == 0 and n >= 120:
        return f"{n // 60} min"
    return f"{n} sec"


def losi_report(results, when, t0, skipped=None, want=None, collect=None):
    """results = scan_olt(..., clock=True) results.  when = parse_losi_when().  t0 = PC time when Enter was pressed.
    -> text for the terminal: Area (OLT) -> PON -> ONU, only LOSi / Dying Gasp."""
    kind, val = when
    if kind == "secs":
        title = f"the last {losi_fmt_secs(val)}"
    elif kind == "date":
        title = f"date {val:%d/%m/%Y}"
    else:
        title = "today" if val == 0 else "yesterday"
    what = {"LOSi": "LOSi", "Dying Gasp": "Dying Gasp"}.get(want, "LOSi / Dying Gasp")
    lines = [f"=== {what}  -  {title} ==="]
    total = {"LOSi": 0, "Dying Gasp": 0}
    for r in sorted(results, key=lambda r: natural_key(r["name"])):
        head = f"--- {r['name']} ---"
        if r.get("error"):
            lines += [head, f"  ERROR: {r['error']}"]
            continue
        skew = r.get("skew")
        now_olt = t0 + (skew if skew is not None else timedelta(0))
        lo, day = None, None
        if kind == "secs":
            lo = now_olt - timedelta(seconds=val)
        elif kind == "date":
            day = val
        else:
            day = now_olt.date() + timedelta(days=val)
        rows = []
        for e in r["entries"]:
            d = e.get("down")
            if d is None:
                continue
            if day is not None:
                if d.date() != day:
                    continue
            elif d < lo:
                continue
            dg = is_dying(e)
            if not (dg or is_losi(e)):
                continue
            pon_no = int((re.findall(r"\d+", str(e.get("pon_label", "0"))) or ["0"])[-1])
            try:
                onu_no = int(e["onu"])
            except (TypeError, ValueError):
                onu_no = 0
            cause_kind = "Dying Gasp" if dg else "LOSi"
            if want and cause_kind != want:
                continue
            rows.append((pon_no, onu_no, d, cause_kind, e))
        rows.sort(key=lambda x: (x[0], x[1]))
        n_l = sum(1 for x in rows if x[3] == "LOSi")
        n_d = len(rows) - n_l
        total["LOSi"] += n_l
        total["Dying Gasp"] += n_d
        cnt = f"{want} {len(rows)}" if want else f"LOSi {n_l}  |  Dying Gasp {n_d}"
        lines.append(head + (f"   {cnt}" if rows else "   none"))
        for pon_no, onu_no, d, cause, e in rows:
            if collect is not None:
                collect.append({"olt": r["name"], "pon": e.get("pon_label", ""), "onu": e["onu"],
                                "sn": e.get("sn") or "", "cause": cause})
            state = "offline" if e.get("state") == "offline" else "back online"
            lines.append(f"  PON {e.get('pon_label', ''):<7} ONU {e['onu']:<4} {cause:<10} SN {e.get('sn') or '-':<18}"
                         f"down {d:%Y-%m-%d %H:%M:%S}  {state}")
        for n in r.get("notes", []):
            lines.append(f"  note: {n}")
        if kind == "secs" or kind == "rel_day":
            if skew is None:
                lines.append("  note: the OLT clock could not be read, the PC time was used")
            elif abs(skew.total_seconds()) > 5:
                s_ = int(abs(skew.total_seconds()))
                lines.append(f"  note: the OLT clock is {s_} sec {'ahead of' if skew.total_seconds() > 0 else 'behind'} "
                             f"this PC - the time was corrected for it")
    for name, why in (skipped or {}).items():
        lines += [f"--- {name} ---", f"  skipped: {why}"]
    lines.append(f"Total: {want} {total[want]}" if want else f"Total: LOSi {total['LOSi']}  |  Dying Gasp {total['Dying Gasp']}")
    if any(r.get("vendor") != "huawei" for r in results):
        lines.append("BDCOM / V.Sol list only the ONUs that are still offline. Huawei also lists an ONU that went down and came back.")
    return "\n".join(lines)


def run_losi_window(olts, user, pw, when, t0, skipped=None, status=lambda s: None, want=None, collect=None):
    """Checks the OLTs (a few at a time, one login each, every PON) and returns the report text."""
    lock, done = threading.Lock(), [0]

    def work(o):
        r = scan_olt(o, user, pw, clock=True)
        with lock:
            done[0] += 1
            status(f"LOSi / Dying Gasp: {done[0]} of {len(olts)} OLT(s) checked ...")
        return r

    with ThreadPoolExecutor(max_workers=F.MAX_WORKERS) as ex:
        results = list(ex.map(work, olts))
    return losi_report(results, when, t0, skipped, want, collect)


def run_round(olts, user, pw, status=lambda s: None, today=None):
    """Checks all OLTs (a few at a time). Returns the counted result."""
    t0 = time.time()
    today = today or date.today()
    results, done = [], [0]
    lock = threading.Lock()

    stop = threading.Event()                    # set when a login fails, so other OLTs are not tried

    def work(o):
        if stop.is_set():
            r = {"name": o["name"], "key": F.olt_key(o), "vendor": o.get("vendor", ""), "entries": [],
                 "error": "skipped (login failed on another OLT)", "pon_errors": 0, "notes": []}
        else:
            r = scan_olt(o, user, pw)
            if "login failed" in r["error"]:
                stop.set()
        with lock:
            done[0] += 1
            status(f"Checking OLTs... {done[0]} of {len(olts)}")
        return r

    with ThreadPoolExecutor(max_workers=F.MAX_WORKERS) as ex:
        results = list(ex.map(work, olts))

    return summarize(results, today, time.time() - t0, len(olts))


def summarize(results, today, seconds, n_olts, when=None):
    """Counts the scan results for one date. The raw results are kept, so the date can be
    changed later without logging in to the OLTs again."""
    out_olts, total, dg, checked, partial, failed = [], 0, 0, 0, 0, []
    for r in results:
        if r["error"]:
            failed.append((r["name"], r["error"]))
            out_olts.append({"name": r["name"], "count": 0, "pons": {}, "error": r["error"]})
            continue
        checked += 1
        if r["pon_errors"]:
            partial += 1
        pons = {}
        for e in r["entries"]:
            if is_counted(e, today):
                pons.setdefault(e["pon_label"], []).append(e)
            elif e["state"] == "offline" and e["down"] and e["down"].date() == today and is_dying(e):
                dg += 1
        n = sum(len(v) for v in pons.values())
        total += n
        out_olts.append({"name": r["name"], "count": n, "pons": pons, "error": "",
                         "partial": bool(r["pon_errors"]), "notes": list(r.get("notes", []))})
    wrong_pw = any("login failed" in err for _, err in failed)
    return {"today": today, "time": when or datetime.now(), "seconds": seconds, "total": total,
            "dg": dg, "checked": checked, "partial": partial, "failed": failed, "olts": out_olts,
            "wrong_pw": wrong_pw, "n_olts": n_olts, "raw": results}


def parse_user_date(text):
    """dd/mm/yyyy, dd-mm-yyyy, dd.mm.yyyy or yyyy-mm-dd -> date, or None."""
    t = str(text).strip()
    for fmt in ("%d/%m/%Y", "%d-%m-%Y", "%d.%m.%Y", "%Y-%m-%d", "%Y/%m/%d"):
        try:
            return datetime.strptime(t, fmt).date()
        except ValueError:
            pass
    return None


def box_state(res):
    """-> (color, main text, small text). Green only means: I checked and found zero."""
    if res is None:
        return "grey", "Today Losi : -", "Not updated yet"
    if res["wrong_pw"]:
        return "grey", "Today Losi : -", "Wrong password. Auto update stopped."
    stamp = res["time"].strftime("%H:%M")
    if res["today"] != date.today():
        stamp = "still down now. Updated " + stamp
    bad = len(res["failed"]) + res["partial"]
    if res["checked"] == 0:
        return "grey", "Today Losi : -", f"No OLT could be checked ({len(res['failed'])} failed)"
    if res["total"] > 0:
        return "red", f"Today Losi : {res['total']}", f"{stamp[0].upper() + stamp[1:] if stamp.startswith('still') else 'Updated ' + stamp}" + (f" | {bad} OLT problem" if bad else "")
    if bad:
        return "grey", "Today Losi : 0", f"Not sure: {bad} OLT problem. {stamp if stamp.startswith('still') else 'Updated ' + stamp}"
    return "green", "Today Losi : 0", (stamp[0].upper() + stamp[1:] if stamp.startswith("still") else f"Updated {stamp}")


def fmt_secs(sec):
    sec = int(sec)
    return f"{sec // 60}m {sec % 60}s" if sec >= 60 else f"{sec}s"


# ======================================================================================
# Part C.  Rx power / port / MAC parsers (used by 'Info in Short')
# ======================================================================================
def find_detail(hit, *titles):
    for title, _cmd, out in hit.get("details", []):
        if title in titles:
            return out
    return ""


def parse_power(vendor, text):
    """Returns Rx power in dBm (float) or None."""
    text = str(text or "")
    if vendor == "epon":                    # row: ONT-ID MAC  Voltage  Tx  Rx  Bias  Temp
        m = re.search(r"[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\s+-?\d+(?:\.\d+)?\s+-?\d+(?:\.\d+)?\s+(-?\d+(?:\.\d+)?)",
                      text, re.I)
        return float(m.group(1)) if m else None
    if vendor in ("huawei", "vsol"):
        m = re.search(r"Rx optical power\(dBm\)\s*:\s*(-?\d+(?:\.\d+)?)", text, re.I)
        return float(m.group(1)) if m else None
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if re.search(r"rx\s*power", line, re.I):
            cols = line.split()
            idx = next((j for j, c in enumerate(cols) if re.search(r"rxpower", c, re.I)), None)
            for row in lines[i + 1:]:
                if re.match(r"\s*gpon", row, re.I):
                    vals = row.split()
                    if idx is not None and idx < len(vals):
                        try:
                            return float(vals[idx])
                        except ValueError:
                            return None
                    break
    return None


def parse_port(vendor, text):
    """Returns a list of ports: {port, link, speed, duplex}."""
    text = str(text or "")
    ports = []
    if vendor == "vsol":                    # lines: LAN1  up  100  full  auto ...
        for line in text.splitlines():
            m = re.match(r"^\s*([A-Za-z]*\d+)\s+(up|down)\s+(\d+\w*|-)\s+(full|half|-)\b", line, re.I)
            if m:
                ports.append({"port": m.group(1), "link": m.group(2).lower(),
                              "speed": m.group(3), "duplex": m.group(4).lower()})
        return ports
    if vendor == "huawei":
        for line in text.splitlines():
            m = re.match(r"^\s*\d+\s+(\d+)\s+(\S+)\s+(\d+|-)\s+(full|half|-)\s+(up|down)\b", line, re.I)
            if m:
                ports.append({"port": m.group(1), "link": m.group(5).lower(),
                              "speed": m.group(3), "duplex": m.group(4).lower()})
        return ports
    m = re.search(r"uni-port\s+(\d+)\s+(up|down)", text, re.I)
    if m:
        sp = re.search(r"(\d+)\s*Mbps\s*(Full|Half)", text, re.I)
        ports.append({"port": m.group(1), "link": m.group(2).lower(),
                      "speed": sp.group(1) if sp else "", "duplex": sp.group(2).lower() if sp else ""})
    return ports


def parse_macs(text):
    """BDCOM: xxxx.xxxx.xxxx   Huawei: xxxx-xxxx-xxxx   (also xx:xx:xx:xx:xx:xx)"""
    t = str(text or "")
    return (re.findall(r"\b[0-9a-f]{4}[.\-][0-9a-f]{4}[.\-][0-9a-f]{4}\b", t, re.I)
            + re.findall(r"\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b", t, re.I))


def check_power(v):
    if v is None:
        return {"status": "unknown", "text": "Rx power: not found in the output."}
    if v < POWER_MIN:
        return {"status": "bad", "text": f"Rx power {v} dBm is too weak (it must be -12 to -24)."}
    if v > POWER_MAX:
        return {"status": "bad", "text": f"Rx power {v} dBm is too strong (it must be -12 to -24)."}
    return {"status": "ok", "text": f"Rx power {v} dBm is OK (-12 to -24)."}


def check_port(vendor, ports):
    if not ports:
        return {"status": "unknown", "text": "Port state: not found in the output.", "warn": []}
    warn = []
    for p in ports:
        if p["speed"].isdigit() and int(p["speed"]) < 100:
            warn.append(f"Port {p['port']} speed is only {p['speed']} Mbps. Check the cable.")
        if p["duplex"] == "half":
            warn.append(f"Port {p['port']} is half duplex. Check the cable.")
    if vendor in ("huawei", "vsol"):
        ups = [p for p in ports if p["link"] == "up"]
        if ups:
            p = ups[0]
            return {"status": "ok", "warn": warn,
                    "text": f"Port {p['port']} is up ({p['speed']} Mbps, {p['duplex']})."}
        return {"status": "bad", "warn": warn, "text": "All ports are down."}
    p = next((x for x in ports if x["port"] == "1"), ports[0])
    if p["link"] == "up":
        return {"status": "ok", "warn": warn, "text": f"Port {p['port']} is up ({p['speed']} Mbps, {p['duplex']})."}
    return {"status": "bad", "warn": warn, "text": f"Port {p['port']} is down."}



# ======================================================================================
# Part D.  Screens
# ======================================================================================
GREY, RED, GREEN = "#6b7280", "#dc2626", "#16a34a"
COLORS = {"grey": GREY, "red": RED, "green": GREEN}


from datetime import timedelta


# ======================================================================================
# Part WA.  WhatsApp: send the Losi list of each area (OLT) to the WhatsApp group of that area
#   A small gateway program (WAHA) is logged in to one WhatsApp number (QR code, one time).
#   This app only sends a plain HTTP request to the gateway (no extra Python package needed).
# ======================================================================================
import random as _random

WA_DEFAULT = {"url": "http://localhost:3000", "session": "default", "api_key": "", "map": {}}
WA_CHUNK = 3500              # characters in one message (longer lists are cut into more messages)
WA_PAUSE = (2.0, 4.0)        # seconds to wait between two messages (many fast messages can get a number blocked)


def wa_cfg(settings):
    cfg = dict(WA_DEFAULT)
    cfg.update(settings.get("whatsapp") or {})
    if not isinstance(cfg.get("map"), dict):
        cfg["map"] = {}
    return cfg


class WaError(Exception):
    pass


class WaGateway:
    """WAHA (WhatsApp HTTP API) client: group name -> group id, and send a text."""

    def __init__(self, cfg):
        self.url = str(cfg.get("url") or "").strip().rstrip("/")
        self.session = str(cfg.get("session") or "default").strip() or "default"
        self.key = str(cfg.get("api_key") or "").strip()
        self.groups = None                                   # group name -> id, loaded once
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))      # the gateway is local: no proxy

    def _call(self, method, path, body=None, timeout=30):
        if not self.url:
            raise WaError("The gateway address is empty (WhatsApp setup).")
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(self.url + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        req.add_header("Accept", "application/json")
        if self.key:
            req.add_header("X-Api-Key", self.key)
        try:
            with self.opener.open(req, timeout=timeout) as r:
                raw = r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            try:
                detail = e.read().decode("utf-8", "replace")[:200]
            except Exception:
                detail = ""
            raise WaError(f"The gateway answered HTTP {e.code}. {detail}".strip())
        except urllib.error.URLError as e:
            raise WaError(f"Cannot reach the gateway at {self.url} ({e.reason}). Is it running?")
        except (socket.timeout, TimeoutError):
            raise WaError("The gateway did not answer in time.")
        try:
            return json.loads(raw) if raw.strip() else {}
        except ValueError:
            return {}

    def load_groups(self, force=False):
        if self.groups is not None and not force:
            return self.groups
        data = self._call("GET", f"/api/{urllib.parse.quote(self.session)}/groups", timeout=60)
        if isinstance(data, dict):
            data = data.get("groups") or data.get("data") or []
        groups = {}
        for g in (data if isinstance(data, list) else []):
            if not isinstance(g, dict):
                continue
            gid = g.get("id")
            if isinstance(gid, dict):
                gid = gid.get("_serialized") or f"{gid.get('user', '')}@{gid.get('server', 'g.us')}"
            meta = g.get("groupMetadata") if isinstance(g.get("groupMetadata"), dict) else {}
            name = g.get("name") or g.get("subject") or meta.get("subject")
            if gid and name:
                groups[str(name).strip()] = str(gid)
        self.groups = groups
        return groups

    def chat_id(self, group):
        g = str(group).strip()
        if g.endswith("@g.us"):                              # the real group id can be typed instead of the name
            return g
        groups = self.load_groups()
        if g in groups:
            return groups[g]
        low = {k.casefold(): v for k, v in groups.items()}
        if g.casefold() in low:
            return low[g.casefold()]
        raise WaError(f"Group '{g}' was not found in this WhatsApp number "
                      "(is the number a member of the group? Check the exact name with 'Load groups').")

    def send_text(self, group, text):
        cid = self.chat_id(group)
        self._call("POST", "/api/sendText", {"session": self.session, "chatId": cid, "text": text})


def wa_split(text, limit=WA_CHUNK):
    """Cuts a long text into messages at line ends."""
    parts, cur = [], ""
    for line in text.split("\n"):
        if cur and len(cur) + len(line) + 1 > limit:
            parts.append(cur.rstrip("\n"))
            cur = ""
        cur += line + "\n"
    if cur.strip():
        parts.append(cur.rstrip("\n"))
    return parts


def wa_area_text(o, day, when):
    """The message of one area (OLT): PON -> ONU list. Only the ONU number, the down time and the SN."""
    past = day != date.today()
    lines = [f"*{o['name']}*",
             f"{'Losi' if past else 'Today Losi'} {day:%d/%m/%Y}   (updated {when:%H:%M})",
             f"Total ONU down: {o['count']}", ""]
    for label in sorted(o["pons"], key=natural_key):
        es = o["pons"][label]
        lines.append(f"*PON {label}*  ({len(es)})")
        for e in sorted(es, key=lambda x: int(x["onu"])):
            lines.append(f"  ONU {e['onu']}  -  {e['down']:%H:%M}" + (f"  -  {e['sn']}" if e.get("sn") else ""))
        lines.append("")
    return "\n".join(lines).strip()


class WaSetupWindow:
    """Gateway address + 'Area (OLT) -> WhatsApp group name' table."""

    def __init__(self, app):
        self.app = app
        cfg = wa_cfg(app.settings)
        win = self.win = tk.Toplevel(app)
        win.title("WhatsApp setup")
        win.geometry("640x640")
        win.transient(app)
        top = tk.Frame(win)
        top.pack(fill="x", padx=10, pady=(10, 4))
        self.url_var = tk.StringVar(value=cfg["url"])
        self.ses_var = tk.StringVar(value=cfg["session"])
        self.key_var = tk.StringVar(value=cfg["api_key"])
        for r, (label, var, show) in enumerate((("Gateway address", self.url_var, ""),
                                                ("Session name", self.ses_var, ""),
                                                ("API key (if any)", self.key_var, "*"))):
            tk.Label(top, text=label, anchor="w").grid(row=r, column=0, sticky="w", pady=2)
            tk.Entry(top, textvariable=var, show=show, width=46).grid(row=r, column=1, sticky="we", padx=8)
        top.columnconfigure(1, weight=1)
        bar = tk.Frame(win)
        bar.pack(fill="x", padx=10, pady=(2, 0))
        self.load_btn = tk.Button(bar, text="Load groups (test connection)", command=self.load_groups)
        self.load_btn.pack(side="left")
        self.stat = tk.StringVar(value="Press 'Load groups' to test the gateway and to get the group names.")
        tk.Label(win, textvariable=self.stat, anchor="w", justify="left", wraplength=600,
                 fg="#374151").pack(fill="x", padx=10, pady=(4, 6))
        tk.Label(win, text="Area (OLT)   \u2192   WhatsApp group name   (empty = nothing is sent for that area)",
                 anchor="w", font=("Segoe UI", 9, "bold")).pack(fill="x", padx=10)
        wrap = tk.Frame(win)
        wrap.pack(fill="both", expand=True, padx=10, pady=6)
        cv = tk.Canvas(wrap, highlightthickness=0)
        sb = tk.Scrollbar(wrap, command=cv.yview)
        cv.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        cv.pack(side="left", fill="both", expand=True)
        inner = tk.Frame(cv)
        cv.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda e: cv.configure(scrollregion=cv.bbox("all")))
        self.vars, self.combos = {}, []
        names = sorted({o["name"] for o in eligible_olts(app.olts)}, key=natural_key)
        for r, name in enumerate(names):
            tk.Label(inner, text=name, anchor="w", width=34).grid(row=r, column=0, sticky="w", pady=1)
            v = self.vars[name] = tk.StringVar(value=str(cfg["map"].get(name, "")))
            cb = ttk.Combobox(inner, textvariable=v, values=[], width=42)
            cb.grid(row=r, column=1, sticky="w", padx=6)
            self.combos.append(cb)
        bot = tk.Frame(win)
        bot.pack(fill="x", padx=10, pady=(0, 10))
        tk.Button(bot, text="Close", command=win.destroy).pack(side="right")
        tk.Button(bot, text="Save", bg="#16a34a", fg="white", command=self.save).pack(side="right", padx=6)

    def cfg_now(self):
        return {"url": self.url_var.get(), "session": self.ses_var.get(), "api_key": self.key_var.get()}

    def load_groups(self):
        gw = WaGateway(self.cfg_now())
        self.load_btn.config(state="disabled")
        self.stat.set("Connecting to the gateway ...")

        def work():
            try:
                groups = sorted(gw.load_groups(force=True), key=str.casefold)
                self.app.post(self.groups_done, groups, "")
            except Exception as e:
                self.app.post(self.groups_done, [], str(e) if isinstance(e, WaError) else err_text(e))
        threading.Thread(target=work, daemon=True).start()

    def groups_done(self, groups, err):
        try:
            if not self.win.winfo_exists():
                return
            self.load_btn.config(state="normal")
            if err:
                self.stat.set("Error: " + err)
                return
            for cb in self.combos:
                cb.config(values=groups)
            self.stat.set(f"Connected. {len(groups)} WhatsApp group(s) found. Pick the group of each area from the lists "
                          "(or type the name), then press Save.")
        except Exception:
            pass

    def save(self):
        mp = {n: v.get().strip() for n, v in self.vars.items() if v.get().strip()}
        cfg = self.cfg_now()
        cfg["url"] = cfg["url"].strip() or WA_DEFAULT["url"]
        cfg["session"] = cfg["session"].strip() or WA_DEFAULT["session"]
        cfg["map"] = mp
        self.app.settings["whatsapp"] = cfg
        save_settings(self.app.settings)
        self.app.set_status(f"WhatsApp setup saved ({len(mp)} area(s) have a group).")
        self.win.destroy()


class TodayBox:
    """Small box in the top right corner."""

    def __init__(self, app):
        self.app = app
        self.result = None
        self.running = False
        self.job = None
        self.win = None
        self.tree = None
        self.day = None                         # None = today (follows the real date), or a chosen date
        self.date_var = tk.StringVar(app, value=f"{date.today():%d/%m/%Y}")
        self.frame = tk.Frame(app, bd=2, relief="ridge", width=150, height=108, bg=GREY)
        self.frame.pack_propagate(False)
        self.daybar = tk.Frame(self.frame, bg=GREY)
        self.prev = tk.Label(self.daybar, text="\u25c0", bg=GREY, fg="white")
        self.title = tk.Label(self.daybar, bg=GREY, fg="white")
        self.next = tk.Label(self.daybar, text="\u25b6", bg=GREY, fg="white")
        self.main = tk.Label(self.frame, bg=GREY, fg="white")
        self.sub = tk.Label(self.frame, bg=GREY, fg="white")
        self.btn = tk.Button(self.frame, text="Refresh", command=self.refresh)
        # cross (top-right): click it and the box becomes a tiny square with only the number; click the square to get it back
        self.cross = tk.Label(self.frame, text="\u2715", bg=GREY, fg="white", cursor="hand2")
        self.cross.place(relx=1.0, x=-3, y=1, anchor="ne")
        self.cross.bind("<Button-1>", lambda e: self.minimize())
        self.minimized = False
        self.mini = tk.Label(app, text="-", bd=2, relief="ridge", bg=GREY, fg="white", width=4, padx=4, pady=1,
                             font=("Segoe UI", 14, "bold"), cursor="hand2")
        self.mini.bind("<Button-1>", lambda e: self.restore())
        self.prev.pack(side="left", padx=(0, 4))
        self.title.pack(side="left")
        self.next.pack(side="left", padx=(4, 0))
        self.daybar.pack(pady=(14, 0))
        self.main.pack(pady=(2, 0))
        self.sub.pack()
        self.btn.pack(side="bottom", pady=3)
        # small grip in the bottom-left corner: drag it to make the box bigger or smaller
        self.grip = tk.Label(self.frame, text="\u25e3", bg=GREY, fg="white")
        for cur in ("size_ne_sw", "bottom_left_corner", "fleur", "hand2"):     # first one this PC accepts
            try:
                self.grip.config(cursor=cur)
                break
            except tk.TclError:
                continue
        self.grip.place(relx=0.0, rely=1.0, anchor="sw")
        self.grip.bind("<ButtonPress-1>", self._grip_press)
        self.grip.bind("<B1-Motion>", self._grip_drag)
        self.grip.bind("<ButtonRelease-1>", self._grip_release)
        for w in (self.frame, self.main, self.sub, self.daybar):
            w.bind("<Button-1>", self.open_window)
            w.config(cursor="hand2")
        self.prev.bind("<Button-1>", lambda e: self.shift(-1))      # one day back
        self.next.bind("<Button-1>", lambda e: self.shift(1))       # one day forward
        self.title.bind("<Button-1>", self.ask_date)                # click the date to type one
        for w in (self.prev, self.next, self.title):
            w.config(cursor="hand2")
        try:
            w0, h0 = int(app.settings.get("box_w", 150)), int(app.settings.get("box_h", 108))
        except (TypeError, ValueError):
            w0, h0 = 150, 108
        self.set_size(w0, h0)
        self.frame.place(relx=1.0, x=-14, y=8, anchor="ne")
        self.frame.lift()
        self.paint("grey", "Today Losi : -", "Not updated yet")
        if app.settings.get("box_mini"):                    # it was left small last time
            self.minimize(save=False)

    # ---- small mode (cross button): only the number is shown
    def minimize(self, save=True):
        self.minimized = True
        self.frame.place_forget()
        self.mini.place(relx=1.0, x=-14, y=8, anchor="ne")
        self.mini.lift()
        if save:
            self.app.settings["box_mini"] = True
            F.save_settings(self.app.settings)

    def restore(self, save=True):
        self.minimized = False
        self.mini.place_forget()
        self.frame.place(relx=1.0, x=-14, y=8, anchor="ne")
        self.frame.lift()
        if save:
            self.app.settings["box_mini"] = False
            F.save_settings(self.app.settings)

    # ---- size (drag the corner grip)
    MIN_W, MIN_H, MAX_W, MAX_H = 130, 108, 560, 420

    def set_size(self, w, h, limit=False):
        max_w = self.MAX_W
        if limit and self.app.winfo_width() > 300:
            max_w = min(self.MAX_W, self.app.winfo_width() - 40)
        w = int(min(max(w, self.MIN_W), max_w))
        h = int(min(max(h, self.MIN_H), self.MAX_H))
        self.w, self.h = w, h
        self.frame.config(width=w, height=h)
        s = min(3.0, max(0.85, min(w / 150, h / 108)))        # text grows with the box
        self.prev.config(font=("Segoe UI", max(8, int(9 * s))))
        self.next.config(font=("Segoe UI", max(8, int(9 * s))))
        self.title.config(font=("Segoe UI", max(8, int(9 * s))))
        self.main.config(font=("Segoe UI", max(10, int(12 * s)), "bold"), wraplength=w - 14)
        self.sub.config(font=("Segoe UI", max(7, int(8 * s))), wraplength=w - 14)
        self.btn.config(font=("Segoe UI", max(8, int(8 * s))))
        self.grip.config(font=("Segoe UI", max(8, int(9 * s))))
        self.cross.config(font=("Segoe UI", max(8, int(9 * s)), "bold"))

    def _grip_press(self, e):
        self._rs = (e.x_root, e.y_root, self.w, self.h)

    def _grip_drag(self, e):
        x0, y0, w0, h0 = self._rs
        self.set_size(w0 - (e.x_root - x0), h0 + (e.y_root - y0), limit=True)   # left = wider, down = taller

    def _grip_release(self, _e):
        self.app.settings["box_w"], self.app.settings["box_h"] = self.w, self.h
        F.save_settings(self.app.settings)

    # ---- date (None = today)
    def cur_day(self):
        return self.day or date.today()

    def set_day(self, d):
        if d > date.today():
            messagebox.showinfo("Date", "This date is in the future. Choose today or an older date.")
            return False
        self.day = None if d == date.today() else d
        self.date_var.set(f"{d:%d/%m/%Y}")
        if self.result and self.result.get("raw") is not None:      # count again from the last scan (no login)
            self.result = summarize(self.result["raw"], self.cur_day(), self.result["seconds"],
                                    self.result["n_olts"], self.result["time"])
            self.paint(*box_state(self.result))
            self.fill_window()
        else:
            self.paint("grey", "Today Losi : -", "Not updated yet")
        return True

    def shift(self, days):
        self.set_day(self.cur_day() + timedelta(days=days))

    def ask_date(self, _=None):
        s = simpledialog.askstring("Date", "Type a date (dd/mm/yyyy):",
                                   initialvalue=f"{self.cur_day():%d/%m/%Y}", parent=self.app)
        if s:
            self.go_date(s)

    def go_date(self, text=None):
        d = parse_user_date(self.date_var.get() if text is None else text)
        if d is None:
            messagebox.showwarning("Date", "I could not read this date.\nUse dd/mm/yyyy, for example 25/10/2026.")
            return
        self.set_day(d)

    def paint(self, color, main, sub):
        c = COLORS[color]
        if self.day:
            main = main.replace("Today Losi", "Losi")
        for w in (self.frame, self.daybar, self.prev, self.next, self.title, self.main, self.sub, self.grip, self.cross):
            w.config(bg=c)
        num = main.rsplit(":", 1)[-1].strip()                # small mode shows only the number
        self.mini.config(bg=c, text=num if num.isdigit() else "-")
        self.title.config(text=("Date  " if self.day else "Today  ") + f"{self.cur_day():%d/%m/%Y}")
        self.main.config(text=main)
        self.sub.config(text=sub)

    # ---- running
    def watch_list(self):
        elig = eligible_olts(self.app.olts)
        keys = self.app.settings.get("watch")
        if keys is None:
            return uniq_by_host(elig)
        keys = set(keys)
        return uniq_by_host([o for o in elig if F.olt_key(o) in keys])      # one OLT is never scanned twice

    def start(self):
        if not (self.app.pw or self.app.get_password()):
            self.paint("grey", "Today Losi : -", "Set the password, then click Refresh")
            return
        self.refresh()
        self.app.after(30000, self.start_pon)     # a little later, so both do not log in at the same moment

    def start_pon(self):
        """The PON monitor starts by itself when the app opens."""
        if PON_MONITOR.stop is None and self.app.pw:     # not if it was already started (or stopped) by hand
            PON_MONITOR.start(self.app, self.app.user_var.get().strip() or DEFAULT_USER, self.app.pw)
            audit("PON Monitor", "started with the app")

    def stop(self):
        if self.job:
            try:
                self.app.after_cancel(self.job)
            except Exception:
                pass
            self.job = None

    def refresh(self):
        if self.running:
            return
        pw = self.app.pw or self.app.get_password()
        if not pw:
            self.paint("grey", "Today Losi : -", "Password needed. Click Refresh.")
            return
        olts = self.watch_list()
        if not olts:
            self.paint("grey", "Today Losi : -", "No OLT to check. Use 'Choose OLTs'.")
            return
        user = self.app.user_var.get().strip() or F.DEFAULT_USER
        self.stop()
        self.running = True
        self.btn.config(state="disabled")
        self.sub.config(text=f"Checking {len(olts)} OLT(s)...")

        def work():
            try:
                res = run_round(olts, user, pw, lambda s: self.app.post(lambda: self.sub.config(text=s)),
                                today=self.day)
            except Exception as e:
                res = None
                self.app.post(self.failed, F.err_text(e))
                return
            self.app.post(self.done, res)

        threading.Thread(target=work, daemon=True).start()

    def failed(self, msg):
        self.running = False
        self.btn.config(state="normal")
        self.paint("grey", "Today Losi : -", f"Error: {msg}"[:60])
        self.job = self.app.after(REFRESH_MS, self.refresh)

    def done(self, res):
        self.running = False
        self.btn.config(state="normal")
        if res["today"] != self.cur_day():                  # the date was changed while the scan was running
            res = summarize(res["raw"], self.cur_day(), res["seconds"], res["n_olts"], res["time"])
        self.result = res
        self.paint(*box_state(res))
        self.fill_window()
        if res["wrong_pw"]:
            self.app.pw = None                      # stop. Do not try again with a wrong password.
        else:
            self.job = self.app.after(REFRESH_MS, self.refresh)

    # ---- details window
    def open_window(self, _=None):
        if self.win is not None and self.win.winfo_exists():
            self.win.lift()
            self.fill_window()
            return
        win = self.win = tk.Toplevel(self.app)
        win.title("Today Losi")
        win.geometry("880x560")
        self.head_var = tk.StringVar()
        tk.Label(win, textvariable=self.head_var, justify="left", anchor="w",
                 font=("Segoe UI", 10)).pack(fill="x", padx=10, pady=(10, 4))
        bar = tk.Frame(win)
        bar.pack(fill="x", padx=10)
        tk.Button(bar, text="Refresh", command=self.refresh).pack(side="left")
        tk.Button(bar, text="Choose OLTs", command=self.choose_olts).pack(side="left", padx=6)
        tk.Button(bar, text="Expand all", command=lambda: self.expand(True)).pack(side="left")
        tk.Button(bar, text="Collapse all", command=lambda: self.expand(False)).pack(side="left", padx=6)
        self.erp_btn = tk.Button(bar, text="ERP ID / Username", bg="#0f766e", fg="white", command=self.erp_all)
        self.erp_btn.pack(side="left", padx=(0, 6))
        tk.Label(bar, text="    Date:").pack(side="left")
        de = tk.Entry(bar, textvariable=self.date_var, width=11)
        de.pack(side="left")
        de.bind("<Return>", lambda _e: self.go_date())
        tk.Button(bar, text="Go", command=self.go_date).pack(side="left", padx=3)
        tk.Button(bar, text="Today", command=lambda: self.set_day(date.today())).pack(side="left")
        bar2 = tk.Frame(win)
        bar2.pack(fill="x", padx=10, pady=(6, 0))
        self.wa_btn = tk.Button(bar2, text="Send to WhatsApp", bg="#16a34a", fg="white", command=self.wa_send)
        self.wa_btn.pack(side="left")
        tk.Button(bar2, text="WhatsApp setup", command=self.wa_setup).pack(side="left", padx=6)
        tk.Label(bar2, text="   (select an area row = send only that area;  nothing selected = all areas)",
                 fg="#6b7280").pack(side="left")
        wrap = tk.Frame(win)
        wrap.pack(fill="both", expand=True, padx=10, pady=8)
        t = self.tree = ttk.Treeview(wrap, columns=("count", "time", "reason", "sn", "cid", "cuser"), show="tree headings")
        t.heading("#0", text="Area (OLT) / PON / ONU")
        t.heading("count", text="Count")
        t.heading("time", text="Down time")
        t.heading("reason", text="Reason")
        t.heading("sn", text="SN")
        t.heading("cid", text="ERP ID")
        t.heading("cuser", text="ERP Username")
        t.column("#0", width=300, minwidth=300, stretch=False)
        t.column("count", width=70, minwidth=70, anchor="center", stretch=False)
        t.column("time", width=100, minwidth=100, stretch=False)
        t.column("reason", width=200, minwidth=120, stretch=False)
        t.column("sn", width=150, minwidth=150, stretch=False)
        t.column("cid", width=80, minwidth=80, stretch=False)
        t.column("cuser", width=190, minwidth=190, stretch=True)
        t.bind("<Double-1>", self.tree_dclick)              # double click a cell with text = select it (to copy); on an ONU name = find that one customer
        t.bind("<Motion>", self.tree_motion)                # text cursor over text
        t.tag_configure("olt", background="#fee2e2")
        t.tag_configure("err", foreground="#b91c1c")
        sb = tk.Scrollbar(wrap, command=t.yview)
        xsb = tk.Scrollbar(wrap, orient="horizontal", command=t.xview)     # side scroll: long ERP ID / username lists
        t.configure(yscrollcommand=lambda *a: (self.cell_close(), sb.set(*a)), xscrollcommand=lambda *a: (self.cell_close(), xsb.set(*a)))
        xsb.pack(side="bottom", fill="x")
        sb.pack(side="right", fill="y")
        t.pack(fill="both", expand=True)
        self.fill_window()

    def fill_window(self):
        if not (self.win is not None and self.win.winfo_exists()):
            return
        self.cell_close()
        t, res = self.tree, self.result
        t.delete(*t.get_children())
        self.item_sn = {}
        if not res:
            self.head_var.set("No data yet. Click Refresh.")
            return
        past = res["today"] != date.today()
        self.head_var.set(
            f"Date: {res['today']:%d/%m/%Y}      {'Losi' if past else 'Today Losi'}: {res['total']}      "
            f"(Dying Gasp that day, not counted: {res['dg']})\n"
            + ("Past date: shows ONUs that went down on this date and are still down now.\n" if past else "") +
            f"Updated {res['time']:%H:%M:%S}, took {fmt_secs(res['seconds'])}.      "
            f"OLTs checked: {res['checked']}   failed: {len(res['failed'])}   partly checked: {res['partial']}")
        for o in sorted(res["olts"], key=lambda x: (-x["count"], x["name"])):
            if o["error"]:
                t.insert("", "end", text=o["name"], values=("failed", "", o["error"], ""), tags=("err",))
                continue
            if o["count"] == 0:
                continue
            top = t.insert("", "end", text=o["name"], values=(o["count"], "", "", ""), tags=("olt",))
            for label in sorted(o["pons"], key=F.natural_key if hasattr(F, "natural_key") else str):
                es = o["pons"][label]
                pon = t.insert(top, "end", text=f"PON {label}", values=(len(es), "", "", ""))
                for e in sorted(es, key=lambda x: int(x["onu"])):
                    cid, cuser = self.erp_cached(e["sn"])
                    it = t.insert(pon, "end", text=f"ONU {e['onu']}",
                                  values=("", e["down"].strftime("%H:%M:%S"), e["cause"] or "-", e["sn"], cid, cuser))
                    if e["sn"]:
                        self.item_sn[it] = e["sn"]
        if not t.get_children():
            t.insert("", "end", text="No ONU is down on this date.", values=("", "", "", ""))
        self.autosize_cols()

    # ---- text cursor over the text + double click = select the text of that cell (then Ctrl+C copies it)
    _COLS = ("count", "time", "reason", "sn", "cid", "cuser")

    def _cell_text(self, row, col):
        t = self.tree
        try:
            if col == "#0":
                return str(t.item(row, "text"))
            return str(t.set(row, self._COLS[int(col[1:]) - 1]))
        except Exception:
            return ""

    def tree_motion(self, e):
        t = self.tree
        cur = ""
        try:
            if t.identify_region(e.x, e.y) in ("cell", "tree"):
                row, col = t.identify_row(e.y), t.identify_column(e.x)
                if row and self._cell_text(row, col).strip():
                    cur = "xterm"
        except Exception:
            pass
        try:
            if str(t.cget("cursor")) != cur:
                t.configure(cursor=cur)
        except Exception:
            pass

    def tree_dclick(self, e):
        t = self.tree
        try:
            region = t.identify_region(e.x, e.y)
            row, col = t.identify_row(e.y), t.identify_column(e.x)
        except Exception:
            return None
        if region == "cell" and row:
            txt = self._cell_text(row, col)
            if txt.strip():
                self.cell_select(row, col, txt, e.x)
                return "break"
        self.erp_one(e)                                      # an ONU name (or an empty cell): find that one customer, as before
        return None

    def cell_select(self, row, col, txt, x):
        """Puts a read-only text box over the cell, with the word under the mouse selected (an ID, a username, an SN ...)."""
        self.cell_close()
        t = self.tree
        bb = t.bbox(row, col)
        if not bb:
            return
        bx, by, bw, bh = bb
        ent = tk.Entry(t, font=tkfont.nametofont("TkDefaultFont"), bd=0, highlightthickness=1,
                       highlightcolor="#3b82f6", highlightbackground="#3b82f6", readonlybackground="#fffbe6",
                       selectbackground="#3b82f6", selectforeground="white")
        ent.insert(0, txt)
        ent.config(state="readonly")
        ent.place(x=bx, y=by, width=bw, height=bh)
        self._cell_ent = ent
        try:
            pos = ent.index(f"@{max(0, x - bx - 2)}")
        except Exception:
            pos = 0
        a, b = 0, len(txt)
        for m in re.finditer(r"[^\s|]+", txt):              # one word (an ID, a name); IDs are separated by  |
            if m.start() <= pos <= m.end():
                a, b = m.start(), m.end()
                break
        ent.select_range(a, b)
        ent.icursor(b)
        ent.focus_set()
        ent.bind("<Escape>", lambda _e: self.cell_close())
        ent.bind("<Return>", lambda _e: self.cell_close())
        ent.bind("<FocusOut>", lambda _e: self.cell_close())
        self.app.set_status("Selected. Press Ctrl+C to copy.  (Esc = close)")

    def cell_close(self):
        ent = getattr(self, "_cell_ent", None)
        self._cell_ent = None
        if ent is not None:
            try:
                ent.destroy()
            except Exception:
                pass

    def autosize_cols(self):
        """Make every column as wide as its longest text, so nothing is cut. If the total is wider than the window,
        the horizontal scrollbar at the bottom is used."""
        t = self.tree
        if t is None:
            return
        try:
            if not t.winfo_exists():
                return
            f = tkfont.nametofont("TkDefaultFont")
        except Exception:
            return
        mins = {"count": 70, "time": 100, "reason": 120, "sn": 150, "cid": 80, "cuser": 190}
        heads = {"count": "Count", "time": "Down time", "reason": "Reason", "sn": "SN", "cid": "ERP ID", "cuser": "ERP Username"}
        need = {c: max(m, f.measure(heads[c]) + 30) for c, m in mins.items()}
        need0 = 300

        def walk(parent, depth):
            nonlocal need0
            for it in t.get_children(parent):
                need0 = max(need0, f.measure(str(t.item(it, "text"))) + 40 + 20 * (depth + 1))
                for c in mins:
                    w = f.measure(str(t.set(it, c))) + 20
                    need[c] = max(need[c], min(w, 600 if c == "reason" else 4000))
                walk(it, depth + 1)
        walk("", 0)
        t.column("#0", width=need0, minwidth=need0, stretch=False)
        for c in mins:
            t.column(c, width=need[c], minwidth=need[c], stretch=(c == "cuser"))

    def autosize_later(self):
        if getattr(self, "_as_pending", False) or self.tree is None:
            return
        self._as_pending = True

        def go():
            self._as_pending = False
            self.autosize_cols()
        try:
            self.tree.after_idle(go)
        except Exception:
            self._as_pending = False

    # ---- ERP: ONU SN -> customer ID + username (reads only; contact / address are never read)
    erp_cache = {}                                   # normal SN -> (ID text, username text); kept while the app runs
    erp_busy = False

    def erp_cached(self, sn):
        v = TodayBox.erp_cache.get(_erp_sn_norm(sn))
        return v if v else ("", "")

    def erp_set_row(self, item, sn, found):
        ids = " | ".join(f["id"] for f in found) if found else "not found"
        users = " | ".join(f["username"] for f in found) if found else "-"
        TodayBox.erp_cache[_erp_sn_norm(sn)] = (ids, users)
        try:
            if self.tree is not None and self.tree.exists(item):
                self.tree.set(item, "cid", ids)
                self.tree.set(item, "cuser", users)
                self.autosize_later()
        except Exception:
            pass

    def erp_all(self):
        """Finds the ERP customer of every ONU row that has no ID yet (one by one, a few per second)."""
        if self.erp_busy:
            return
        todo = [(it, sn) for it, sn in getattr(self, "item_sn", {}).items() if _erp_sn_norm(sn) not in TodayBox.erp_cache]
        if not todo:
            self.app.set_status("ERP: every ONU in the list already has its ID (or 'not found').")
            return
        self.erp_run(todo)

    def erp_one(self, _e=None):
        sel = self.tree.selection()
        if not sel or sel[0] not in getattr(self, "item_sn", {}) or self.erp_busy:
            return
        sn = self.item_sn[sel[0]]
        TodayBox.erp_cache.pop(_erp_sn_norm(sn), None)       # ask again for this one
        self.erp_run([(sel[0], sn)])

    def erp_run(self, todo):
        client = self.app.erp.bulk_client()
        if client is None:
            return
        self.erp_busy = True
        self.erp_btn.config(state="disabled")
        app = self.app
        audit("ERP", f"ONU SN lookup of {len(todo)} ONU")      # only the number, never the SNs / names

        def worker():
            err = ""
            for n, (item, sn) in enumerate(todo, 1):
                try:
                    found = erp_find_by_onu(client, sn)
                except ErpError as e:
                    err = str(e)
                    break
                except Exception as e:
                    err = err_text(e)
                    break
                app.post(self.erp_set_row, item, sn, found)
                app.post(app.set_status, f"ERP: {n} of {len(todo)} ONU done")
                time.sleep(0.15)                                # be gentle with the ERP
            app.post(self.erp_end, err)

        threading.Thread(target=worker, daemon=True).start()

    def erp_end(self, err):
        self.erp_busy = False
        try:
            self.erp_btn.config(state="normal")
        except Exception:
            pass
        if err:
            if "login failed" in err:
                self.app.erp.pw, self.app.erp.client = None, None      # the next click asks for the password again
            self.app.set_status("ERP: " + err)
            messagebox.showwarning("ERP", err, parent=self.win or self.app)
        else:
            self.app.set_status("ERP: ID and username lookup finished.")

    def expand(self, flag):
        def walk(item):
            self.tree.item(item, open=flag)
            for c in self.tree.get_children(item):
                walk(c)
        for i in self.tree.get_children():
            walk(i)

    # ---- WhatsApp: send the list of each area to the group of that area (manual button + confirm box)
    wa_busy = False

    def wa_setup(self):
        WaSetupWindow(self.app)

    def wa_send(self):
        if self.wa_busy:
            return
        res = self.result
        if not res:
            messagebox.showinfo("WhatsApp", "No data yet. Click Refresh first.", parent=self.app)
            return
        cfg = wa_cfg(self.app.settings)
        names = set()                                        # areas of the selected rows (top row of each selection)
        for it in (self.tree.selection() if self.tree is not None else ()):
            top = it
            while self.tree.parent(top):
                top = self.tree.parent(top)
            names.add(self.tree.item(top, "text"))
        areas = [o for o in res["olts"] if not o["error"] and o["count"] > 0 and (not names or o["name"] in names)]
        if not areas:
            messagebox.showinfo("WhatsApp", "There is no area with a down ONU to send.", parent=self.app)
            return
        gmap = cfg["map"]
        ready = [(o, str(gmap.get(o["name"], "")).strip()) for o in areas]
        skipped = [o["name"] for o, g in ready if not g]
        ready = [(o, g) for o, g in ready if g]
        if not ready:
            if messagebox.askyesno("WhatsApp", "No WhatsApp group is set for these area(s).\n\nOpen 'WhatsApp setup' now?",
                                   parent=self.app):
                self.wa_setup()
            return
        lines = [f"   {o['name']}   \u2192   {g}      ({o['count']} ONU)" for o, g in ready]
        msg = ("Send the Losi list to WhatsApp?\n\n" + "\n".join(lines) +
               (("\n\nNo group set, these areas are skipped:\n   " + "\n   ".join(skipped)) if skipped else "") +
               "\n\nThe messages go out from the WhatsApp number that is logged in to the gateway.")
        if not messagebox.askyesno("WhatsApp - confirm", msg, icon="question", default="no", parent=self.app):
            return
        gw = WaGateway(cfg)
        jobs = [(o["name"], g, wa_split(wa_area_text(o, res["today"], res["time"]))) for o, g in ready]
        self.wa_busy = True
        try:
            self.wa_btn.config(state="disabled")
        except Exception:
            pass
        self.app.set_status(f"WhatsApp: sending to {len(jobs)} group(s) ...")

        def work():
            ok, bad, first = [], [], True
            for name, group, parts in jobs:
                try:
                    for p in parts:
                        if not first:
                            time.sleep(_random.uniform(*WA_PAUSE))
                        first = False
                        gw.send_text(group, p)
                    audit("WhatsApp", f"Losi list sent: {name} -> {group} ({len(parts)} message)")
                    ok.append(name)
                except Exception as e:
                    bad.append((name, str(e) if isinstance(e, WaError) else err_text(e)))
            self.app.post(self.wa_done, ok, bad, skipped)
        threading.Thread(target=work, daemon=True).start()

    def wa_done(self, ok, bad, skipped):
        self.wa_busy = False
        try:
            self.wa_btn.config(state="normal")
        except Exception:
            pass
        self.app.set_status(f"WhatsApp: {len(ok)} sent, {len(bad)} failed, {len(skipped)} skipped.")
        text = f"Sent: {len(ok)} area(s)."
        if bad:
            text += "\n\nFailed:\n   " + "\n   ".join(f"{n}: {e}" for n, e in bad)
        if skipped:
            text += "\n\nSkipped (no group set):\n   " + "\n   ".join(skipped)
        (messagebox.showwarning if bad else messagebox.showinfo)("WhatsApp", text, parent=self.app)

    def choose_olts(self, key="watch", done=None):
        elig = eligible_olts(self.app.olts)
        cur = self.app.settings.get(key)
        cur = set(cur) if cur is not None else {F.olt_key(o) for o in elig}
        groups = {}                                           # the same IP in the list twice = ONE line here
        for o in elig:
            groups.setdefault(olt_host_key(o), []).append(o)
        shown = [g[0] for g in groups.values()]
        win = tk.Toplevel(self.app)
        win.title("OLTs to check")
        win.geometry("540x600")
        win.transient(self.app)
        wrap = tk.Frame(win)
        wrap.pack(fill="both", expand=True, padx=8, pady=8)
        cv = tk.Canvas(wrap, highlightthickness=0)
        sb = tk.Scrollbar(wrap, command=cv.yview)
        cv.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        cv.pack(side="left", fill="both", expand=True)
        inner = tk.Frame(cv)
        cv.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda e: cv.configure(scrollregion=cv.bbox("all")))
        vars_ = {}
        for o in shown:
            k = F.olt_key(o)
            dup = groups[olt_host_key(o)]
            vars_[k] = tk.BooleanVar(value=any(F.olt_key(x) in cur for x in dup))
            extra = f"   [same IP: {', '.join(x['name'] for x in dup[1:])}]" if len(dup) > 1 else ""
            tk.Checkbutton(inner, text=f"{o['name']}   ({o['vendor']}){extra}", variable=vars_[k], anchor="w").pack(fill="x", anchor="w")
        info = tk.Label(win, text="", justify="left", anchor="w", wraplength=500, fg="#6b7280")
        info.pack(fill="x", padx=8)
        bar = tk.Frame(win)
        bar.pack(fill="x", padx=8, pady=(4, 8))
        tk.Button(bar, text="Select all", command=lambda: [v.set(True) for v in vars_.values()]).pack(side="left")
        tk.Button(bar, text="Clear", command=lambda: [v.set(False) for v in vars_.values()]).pack(side="left", padx=6)
        act_btn = tk.Button(bar, text="Select Active OLTs", bg="#16a34a", fg="white")
        act_btn.pack(side="left")

        def port_of(o):
            try:
                return int(o.get("port"))
            except (TypeError, ValueError):
                proto = str(o.get("protocol") or "TELNET").upper()
                return {"SSH": 22, "TELNET": 23, "HTTPS": 443, "HTTP": 80}.get(proto, 23)

        def reachable(o):
            try:
                socket.create_connection((str(o["host"]).strip(), port_of(o)), timeout=3).close()
                return True
            except Exception:
                return False

        def active_done(res):
            try:
                if not win.winfo_exists():
                    return
            except Exception:
                return
            act_btn.config(state="normal", text="Select Active OLTs")
            down = []
            for o, ok in res:
                vars_[F.olt_key(o)].set(ok)
                if not ok:
                    down.append(o["name"])
            info.config(text=f"Active: {len(res) - len(down)} of {len(res)} OLT(s) selected (each OLT once)."
                        + (f"\nNot reachable, not selected: {', '.join(down)}" if down else ""),
                        fg="#16a34a" if not down else "#b45309")

        def pick_active():
            act_btn.config(state="disabled", text="Checking ...")
            info.config(text=f"Checking {len(shown)} OLT(s) ...", fg="#6b7280")
            app = self.app

            def work():
                with ThreadPoolExecutor(max_workers=20) as ex:
                    oks = list(ex.map(reachable, shown))
                app.post(active_done, list(zip(shown, oks)))
            threading.Thread(target=work, daemon=True).start()

        act_btn.config(command=pick_active)

        def save():
            self.app.settings[key] = [k for k, v in vars_.items() if v.get()]
            F.save_settings(self.app.settings)
            win.destroy()
            (done or self.refresh)()
        tk.Button(bar, text="Save and refresh", command=save).pack(side="right")




# Suggestions for the Terminal. {frame} {slot} {pon} {onu} are filled from the selected ONU.
TERM_COMMANDS = {
    "huawei": [
        "display ont info {pon} {onu}", "display ont info by-sn ", "display ont info summary {pon}",
        "display ont info summary {pon} | include offline", "display ont info summary {pon} | include LOSi/LOBi",
        "display ont optical-info {pon} {onu}", "display ont optical-info history rx {pon} {onu}",
        "display ont register-info {pon} {onu}", "display ont port state {pon} {onu} eth-port all",
        "display ont version {pon} {onu}", "display ont wan-info {pon} {onu}",
        "display mac-address port {frame}/{slot}/{pon} ont {onu}", "display location ",
        "display service-port port {frame}/{slot}/{pon} ont {onu}", "display ont alarm-state {pon} {onu}",
        "display board 0", "display version", "display current-configuration",
        "ont reset {pon} {onu}", "reset {pon} {onu}", "interface gpon {frame}/{slot}", "quit", "enable", "config", "losi", "losi 30min", "losi 60min", "losi 120min",
        "dying gasp 30min", "dying gasp 60min", "dying gasp 120min"],
    "bdcom": [
        "show gpon onu-information sn ", "show gpon interface gpon {slot}/{pon}:{onu} onu basic-info",
        "show gpon interface gpon {slot}/{pon}:{onu} onu optical-transceiver-diagnosis",
        "show gpon interface gpon {slot}/{pon}:{onu} onu port 1 state",
        "show gpon onu-optical-transceiver-diagnosis interface gpon {slot}/{pon}",
        "show gpon inactive-onu interface gpon {slot}/{pon}",
        "show gpon inactive-onu interface gpon {slot}/{pon} | include losi",
        "show mac address-table", "show mac address-table | include ",
        "show mac address-table interface gpon {slot}/{pon}:{onu}",
        "show interface brief", "show interface range gpon {slot}/{pon}", "show running-config", "show version",
        "gpon reboot onu interface gpon {slot}/{pon}:{onu}", "terminal length 0", "quit", "enable", "config", "losi", "losi 30min", "losi 60min", "losi 120min",
        "dying gasp 30min", "dying gasp 60min", "dying gasp 120min"],
    "epon": [
        "show ont info pon{pon} all", "show ont optical-info pon{pon} all", "show mac-address ont pon{pon} {onu}",
        "configure terminal", "interface pon{pon}", "ont reboot {onu}", "exit", "enable"],
}
# Commands that can cut the customer's service: the Terminal asks once before sending them.
TERM_RISKY = re.compile(r"(?i)^(?:undo|delete|shutdown|reboot|reload|erase|format|factory|reset|clear|no"
                        r"|ont (?:reset|delete|reboot)|gpon reboot)\b")


def live_exchange(sh, olt, cmd, waiting):
    """Sends one thing to an open session and reads until the device gives the prompt back or asks y/n.
    waiting=True means the device asked y/n before, so cmd is the answer (a single 'y' / 'n' is pressed
    like a key, as in Xshell).  Returns (text, device_is_waiting_for_y_n)."""
    audit(olt["name"], f"[terminal] {cmd}")
    key = cmd.lower() in ("y", "n")
    if key:
        cmd = cmd.lower()
        sh._write(cmd.encode())
    else:
        sh.send(cmd)
    out, enter_sent, first = "", False, (4 if key else 25)
    while True:
        i, text = sh.read_until([PROMPT, MORE, CONFIRM, CR_PROMPT], first)
        first = 25
        if i == 1:                                   # --More-- : next page
            out += text[:MORE.search(text).start()]
            sh._write(b" ")
            continue
        out += text
        if i == 3:                                   # Huawei {<cr>} -> Enter
            sh.send("")
            continue
        if i == -1 and key and not enter_sent:       # the device did not react to the key -> it wants Enter
            sh.send("")
            enter_sent = True
            continue
        waiting_now = (i == 2)
        break
    lines = [l for l in render_term(out).split("\n") if not _JUNK.match(l)]
    if not key and lines and cmd[:12] in lines[0]:
        lines = lines[1:]                            # remove the echoed command
    text = "\n".join(lines).strip()
    if i == -1:
        text += "\n(no more output from the device)"
    return text, waiting_now


_Base = F.App if tk else object


# ======================================================================================
# PART 3.  ERP customer lookup:  Customer ID  ->  name, user id, area, POP, ONU MAC
#   * It only READS. Nothing is ever written to the ERP.
#   * Only the fields in ERP_FIELDS are kept. The contact number, the address and customer's
#     other private data are thrown away at once: never shown, never saved, never logged.
#   * The one exception (asked for by the support team): the customer's 'Secret' is shown as 'Pass'
#     on the screen of the Customer box. It is kept in memory only: never saved, never written to the audit log.
#   * The ERP email is saved in settings.json. The ERP password is saved only in Windows Credential
#     Manager (keyring) and only if you agree. The login session (cookie) stays in memory.
#   * A NEW ERP = one new class like WebErpNew (a login + a lookup) and one line in ERP_PROVIDERS.
# ======================================================================================
ERP_KEYRING = "olt_finder_erp"
ERP_FIELDS = ("id", "name", "user_id", "area", "pop", "onu_mac", "router_mac",
              "pon_type", "pon_no", "package", "expire",
              "login_pass", "nas", "logins_3min", "last_login", "att_note", "att_remarks",   # from the login-attempts page
              "att_total", "att_last_remark",                                   # all rows of that table + Remarks of the newest row
              "client_ip", "sum_note")                                           # from the summary page


class ErpError(Exception):
    """A short message that is safe to show on the screen (no password, no cookie)."""


class ErpClient:
    """Base class of an ERP. lookup() must return a dict with exactly the ERP_FIELDS keys (text, '' if unknown)."""
    title = "ERP"

    def __init__(self, email, password):
        self.email, self.password = email, password

    def lookup(self, customer_id):
        raise NotImplementedError


class WebErpBase(ErpClient):
    """Shared plumbing of the ISP ERP: HTTP session with cookies, redirects, CSRF token."""
    BASE = CONFIG.get("erp_base_url", "https://erp.example.com")
    TIMEOUT = 20
    ATT_WINDOW_SEC = 180            # "logins in the last 3 minutes"
    CLOCK_SHIFT_MIN = 0             # minutes to ADD to the ERP time to get this PC's time (0 = same clock / same time zone)
    UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/120.0 Safari/537.36")

    def __init__(self, email, password):
        super().__init__(email, password)
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.logged_in = False

    # ----- low level
    def _open(self, path, data=None, headers=None):
        """-> (final url, status, text). Redirects are followed. HTTP errors are returned, not raised."""
        h = {"User-Agent": self.UA, "Accept-Language": "en-US,en;q=0.9"}
        h.update(headers or {})
        body = urllib.parse.urlencode(data).encode("utf-8") if data is not None else None
        req = urllib.request.Request(self.BASE + path, data=body, headers=h)
        if body is not None:
            req.add_header("Content-Type", "application/x-www-form-urlencoded")
        try:
            with self.opener.open(req, timeout=self.TIMEOUT) as r:
                return r.geturl(), r.status, r.read(3_000_000).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            try:
                txt = e.read(200_000).decode("utf-8", errors="replace")
            except Exception:
                txt = ""
            return e.geturl(), e.code, txt
        except urllib.error.URLError as e:
            raise ErpError(f"cannot reach the ERP ({e.reason})")
        except (socket.timeout, TimeoutError):
            raise ErpError("the ERP did not answer (timeout)")

    @staticmethod
    def _csrf(page):
        for rx in (r'<input[^>]*name=["\']_token["\'][^>]*value=["\']([^"\']+)',
                   r'<input[^>]*value=["\']([^"\']+)["\'][^>]*name=["\']_token["\']',
                   r'<meta[^>]*name=["\']csrf-token["\'][^>]*content=["\']([^"\']+)'):
            m = re.search(rx, page, re.I)
            if m:
                return html_lib.unescape(m.group(1))
        return ""


class WebErpNew(WebErpBase):
    """The NEW ISP ERP.  Everything about one customer is on ONE page, so there are only
    two requests (both GET, nothing is ever written to the ERP):
      1) GET <details path>?type=id&search=<id>   (HTML page: name, user id, manager, POP, package,
         expiry, PON no, ONU SN, and the 'Login Attempts' table)
      2) GET <details path>?fetch-type=ethernetUserData&username=..&ip=..   (JSON: online / offline,
         the Mikrotik is asked live; the username and ip are taken from the page of step 1)
    Never used: the page's own write endpoints (state-change, extend-expiry, inline-update, diagnostics/fix ...)."""
    title = "ISP ERP (new)"
    LOGIN_PATH = CONFIG.get("erp_login_path", "/login")
    DETAILS = CONFIG.get("erp_details_path", "/customer-details")

    # ----- login
    def login(self):
        self.logged_in = False
        _u, st, page = self._open(self.LOGIN_PATH)
        token = self._csrf(page)
        if st >= 400 or not token:
            raise ErpError("the ERP login page did not give a security token (did the ERP change?)")
        url, st, _page = self._open(self.LOGIN_PATH, {"_token": token, "email": self.email, "password": self.password},
                                    {"Referer": self.BASE + self.LOGIN_PATH, "Origin": self.BASE})
        if st == 419:
            raise ErpError("the ERP login page expired, try again")
        if st >= 400:
            raise ErpError(f"the ERP login gave an error (HTTP {st})")
        if urllib.parse.urlparse(url).path.rstrip("/") == self.LOGIN_PATH:
            raise ErpError("ERP login failed (wrong email / password?)")
        self.logged_in = True

    def _fetch(self, path, ajax=False):
        """GET a page as the logged-in user and return its text. If the session ended, logs in again ONE time."""
        for _attempt in (1, 2):
            if not self.logged_in:
                self.login()
            h = {"Referer": self.BASE + self.DETAILS}
            if ajax:
                h.update({"Accept": "application/json, text/javascript, */*; q=0.01", "X-Requested-With": "XMLHttpRequest"})
            url, st, txt = self._open(path, headers=h)
            if not (st in (401, 419) or urllib.parse.urlparse(url).path.rstrip("/") == self.LOGIN_PATH):
                if st == 404:
                    raise ErpError("the ERP has no such page / customer (HTTP 404)")
                if st >= 400:
                    raise ErpError(f"the ERP gave an error (HTTP {st})")
                return txt
            self.logged_in = False                   # session ended: log in again and retry once
        raise ErpError("the ERP session could not be restored (check the ERP login)")

    # ----- reading the page
    @staticmethod
    def _text(s):
        return html_lib.unescape(re.sub(r"\s+", " ", re.sub(r"(?s)<[^>]*>", " ", s or ""))).strip()

    @classmethod
    def _labels(cls, page):
        """label -> value of every '<th>Label</th><td>value</td>' and '<td><strong>Label</strong></td><td>value</td>' row
        (first one wins). Only a few of them are picked afterwards; the rest (contact, NID, address, secret) is dropped."""
        out = {}
        for rx in (r"(?is)<th[^>]*>\s*([^<]{1,60}?)\s*</th>\s*<td[^>]*>(.*?)</td>",
                   r"(?is)<td[^>]*>\s*<strong>\s*([^<]{1,60}?)\s*</strong>\s*</td>\s*<td[^>]*>(.*?)</td>"):
            for m in re.finditer(rx, page):
                k = cls._text(m.group(1)).rstrip(":").lower()
                if k and k not in out:
                    out[k] = cls._text(m.group(2))
        return out

    def _attempts(self, page):
        """The 'Login Attempts' table of the page -> pass, NAS, time of the newest attempt + attempts in the last 3 min."""
        i = page.find('data-section-key="login_attempts"')
        if i < 0:
            raise ErpError("the 'Login Attempts' box is not on the ERP page (hidden by Customize Layout?)")
        j = page.find("data-section-key=", i + 20)
        sec = page[i: j if j > 0 else len(page)]
        rows = []
        for tr in re.findall(r"(?is)<tr[^>]*>(.*?)</tr>", sec):
            tds = [self._text(x) for x in re.findall(r"(?is)<td[^>]*>(.*?)</td>", tr)]
            if len(tds) >= 6:                         # DateTime, User ID, Password, MAC, Remarks, Mikrotik
                rows.append(tds)
        shift, now = timedelta(minutes=self.CLOCK_SHIFT_MIN), datetime.now()
        dated = []
        for r in rows:
            try:
                dated.append((datetime.strptime(r[0][:19], "%Y-%m-%d %H:%M:%S") + shift, r))
            except ValueError:
                pass
        newest = max(dated, key=lambda p: p[0])[1] if dated else (rows[0] if rows else None)
        recent = sum(1 for t, _r in dated if -60 <= (now - t).total_seconds() <= self.ATT_WINDOW_SEC)
        if newest is None:
            return {"login_pass": "", "nas": "", "logins_3min": "0", "last_login": "", "att_remarks": "",
                    "att_total": "0", "att_last_remark": ""}
        # 'Remarks' of the attempts of the last 3 minutes (used only to decide auth_failed; never saved to disk)
        remarks = sorted({r[4] for t, r in dated if -60 <= (now - t).total_seconds() <= self.ATT_WINDOW_SEC and r[4]})
        return {"login_pass": newest[2], "nas": newest[5], "logins_3min": str(recent), "last_login": newest[0][:19],
                "att_remarks": "; ".join(remarks)[:200],
                "att_total": str(len(rows)), "att_last_remark": str(newest[4])[:120]}

    def _online(self, page):
        """-> ({'client_ip': ..., 'router_mac': ...}). Online = an IP, Offline = ''. Asks the ERP (which asks the Mikrotik)."""
        m = re.search(r"fetch-type=ethernetUserData(?:\\u0026|&amp;|&)username=([^\"'\\&]*)(?:\\u0026|&amp;|&)ip=([0-9.]*)", page)
        if not m:
            raise ErpError("the ERP page has no connection-status link")
        q = f"{self.DETAILS}?fetch-type=ethernetUserData&username={urllib.parse.quote(urllib.parse.unquote(m.group(1)))}&ip={m.group(2)}"
        try:
            data = json.loads(self._fetch(q, ajax=True))
        except ValueError:
            raise ErpError("the ERP connection status was not in a known format")
        status = str(data.get("status", "")).lower() if isinstance(data, dict) else ""
        if status == "cannot_connect":
            raise ErpError("the ERP cannot connect to the NAS")
        if status not in ("online", "offline"):
            raise ErpError(str(data.get("message") or "the ERP gave no connection status")[:80])
        ud = data.get("userData") if isinstance(data.get("userData"), dict) else {}
        ip = str(ud.get("IP Address") or "").strip() if status == "online" else ""
        up = ""                                    # how long the user is online ('Uptime' / 'Session Uptime' ... in the ERP's data)
        if status == "online":
            for src in (ud, data if isinstance(data, dict) else {}):
                for k, v in src.items():
                    if re.search(r"up\s*[-_ ]?\s*time", str(k), re.I) and isinstance(v, (str, int, float)):
                        up = str(v).strip()
                        break
                if up:
                    break
            if up.lower() in ("null", "none", "-", "0"):
                up = ""
        return {"client_ip": "" if ip.lower() in ("null", "none", "-", "0.0.0.0") else ip,
                "router_mac": str(ud.get("MAC Address") or "").strip() if status == "online" else "",
                "uptime": up}

    # ----- tokens of one customer (read only)
    @classmethod
    def _token_rows(cls, page):
        """The token table of the ERP -> newest first: date, token_id, code, desc, status, closed, remarks."""
        m = re.search(r"(?is)<tbody[^>]*>(.*?)</tbody>", page)
        rows = []
        for tr in re.findall(r"(?is)<tr[^>]*>(.*?)</tr>", m.group(1) if m else page):
            cells = re.findall(r"(?is)<td[^>]*>(.*?)</td>", tr)
            if len(cells) < 8:                     # header / 'no token' row
                continue
            t = [cls._text(c) for c in cells]

            def attr(name):
                mm = re.search(r'(?is)data-%s="([^"]*)"' % name, cells[7])
                return html_lib.unescape(mm.group(1)).strip() if mm else ""
            solved, closing = attr("solved-remarks"), attr("closing-remarks")
            if solved or closing:                  # the full text is in the attributes (the cell only shows a cut)
                remarks = "   ".join(x for x in (f"Solved: {solved}" if solved else "",
                                                 f"Closing: {closing}" if closing else "") if x)
            else:
                remarks = "" if t[7] in ("-", "") else t[7]
            rows.append({"date": t[0], "token_id": t[1], "code": t[2], "desc": t[3], "status": t[5],
                         "closed": "" if t[6] in ("-", "") else t[6], "remarks": remarks,
                         "assigned": "" if t[4] in ("-", "") else t[4], "closed_by": "", "created_by": "", "created_date": "", "address": "",
                         "username": ""})
        rows.sort(key=lambda r: r["date"], reverse=True)
        return rows

    @classmethod
    def _token_detail(cls, page):
        """The token page (<token path><id>) -> Closed By, Created By, Created Date, Assigned To, Address (the phone number is never read).
        Created By / Created Date = the 'By:' and the time of the 'Created' step in the Process Tracker (the page has no such line)."""
        def f(label):
            m = re.search(r"(?is)<p[^>]*>\s*<strong>\s*%s\s*:?\s*</strong>(.*?)</p>" % label, page)
            return cls._text(m.group(1)) if m else ""

        def created():                         # (who, when) of the 'Created' step
            for blk in re.findall(r"(?is)<li\b[^>]*>(.*?)</li>", page):
                if re.search(r"(?is)timeline-title[^>]*>\s*Created\s*<", blk):
                    m = re.search(r"(?is)By:\s*<strong>(.*?)</strong>", blk)
                    d = re.search(r"\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}", blk)
                    return (cls._text(m.group(1)) if m else ""), (d.group(0) if d else "")
            return "", ""
        cby, cdate = created()
        parts = [x.strip() for x in f(r"Customer").split(",")]
        return {"closed_by": f(r"Closed\s+By"), "created_by": cby, "created_date": cdate, "assigned": f(r"Assigned\s+To"),
                "address": f(r"Address"), "username": parts[1] if len(parts) >= 3 else ""}

    def tokens(self, customer_id, limit=2):
        """The latest `limit` tokens of the customer (+ Closed By / Created By / Created Date / Assigned To / Address from each token page). GET only."""
        cid = str(customer_id).strip()
        if not re.fullmatch(r"\d{1,10}", cid):
            raise ErpError("the customer ID must be a number")
        page = self._fetch(f"{self.DETAILS}?fetch-type=tokenDetails&id={cid}&page=1&search=", ajax=True)
        rows = self._token_rows(page)[:limit]
        for r in rows:
            if not re.fullmatch(r"\d{6,30}", r["token_id"]):
                continue
            try:
                d = self._token_detail(self._fetch(f"{ERP_TOKENS}{r['token_id']}"))
            except ErpError:                       # the list is still shown, only these columns stay empty
                continue
            r["closed_by"], r["created_by"], r["created_date"] = d["closed_by"], d["created_by"], d["created_date"]
            r["address"], r["username"] = d["address"], d["username"]
            r["assigned"] = d["assigned"] or r["assigned"]
            time.sleep(0.1)                        # be gentle with the ERP
        return rows

    # ----- lookup
    def lookup(self, customer_id, light=False):
        """light=True (iHelp card): skips the login attempts and the online check and adds the page as '_page', so the
        caller can run _online(page) at the same time as the OLT search."""
        cid = str(customer_id).strip()
        if not re.fullmatch(r"\d{1,10}", cid):
            raise ErpError("the customer ID must be a number")
        page = self._fetch(f"{self.DETAILS}?type=id&search={cid}")
        m = re.search(r'cd-id-badge">\s*(\d+)\s*<', page)
        if not m or m.group(1) != cid:
            raise ErpError(f"customer {cid} was not found in the ERP")
        L = self._labels(page)

        def s(*names):
            for n in names:
                for k, v in L.items():
                    if k == n.lower() or k.startswith(n.lower()):
                        return v
            return ""
        um = re.search(r'cd-user-badge">\s*([^<]*?)\s*<', page)
        user_id = html_lib.unescape(um.group(1)) if um else s("PPPoE ID")

        att = {"login_pass": "", "nas": "", "logins_3min": "", "last_login": "", "att_note": "", "att_remarks": "",
               "att_total": "", "att_last_remark": ""}
        try:
            if not light:
                att.update(self._attempts(page))
        except ErpError as e:
            att["att_note"] = str(e)
        # "Pass" shown in the Customer box = the customer's "Secret" (PPPoE password) of the Technical Info box
        # (asked for by the support team). Screen only: never saved, never written to the audit log.
        att["login_pass"] = s("Secret")

        summ = {"client_ip": "", "sum_note": ""}       # if this fails we say "unknown", never "Offline"
        live_mac = ""
        try:
            if not light:
                on = self._online(page)
                summ["client_ip"], live_mac = on["client_ip"], on["router_mac"]
        except ErpError as e:
            summ["sum_note"] = str(e)

        # a fixed list of fields: nothing else of the page (phone, NID, address ...) is kept, except the Secret shown as Pass
        return {**att, **summ, **({"_page": page} if light else {}), "id": cid, "name": s("Name"), "user_id": user_id,
                "area": s("Manager Name"), "pop": s("POP Name"), "onu_mac": s("ONU SN Number"),
                "router_mac": s("Client Router MAC") or live_mac, "pon_type": "",
                "pon_no": s("PON No"), "package": s("Package"),
                "expire": (re.search(r"\d{4}-\d{2}-\d{2}", s("Expiry Date")) or [""])[0]}


def _erp_sn_norm(text):
    """'HWTC:00000001' / 'hwtc-2af0736f' -> 'HWTC00000001' (letters and digits only, upper case)."""
    return re.sub(r"[^0-9A-Za-z]", "", str(text or "")).upper()


def erp_find_by_onu(client, sn):
    """ONU SN / MAC -> [{'id','username','name','status','pop','onu_sn'}, ...] (empty list = not in the ERP).
    Only the LAST 6 characters of the SN are searched in the ERP (any SN / MAC format works, Huawei's long SN too).
    Every customer whose ERP ONU SN ends with them is returned.
    Reads only: GET <search path>?fetch-type=globalSearch&key=onu_mac&value=<last 6>
    The contact number and the address of the answer are never read (see ERP_FIELDS rule)."""
    tail = _erp_sn_norm(sn)[-6:]
    if len(tail) < 6:
        return []
    page = client._fetch(f"{ERP_SEARCH}?fetch-type=globalSearch&key=onu_mac&value={urllib.parse.quote(tail)}",
                         ajax=True)
    found = []
    for tr in re.findall(r'(?is)<tr[^>]*class="[^"]*global-search-result-row[^"]*"[^>]*>(.*?)</tr>', page):
        cells = {}
        for lab, val in re.findall(r'(?is)<td[^>]*data-label="([^"]+)"[^>]*>(.*?)</td>', tr):
            cells.setdefault(lab.strip().lower(), client._text(val))
        sn_cell = cells.get("onu sl number", "")
        # the ERP search is 'contains': keep real matches. The whole cell ends with the tail, OR one word of the cell does
        # (the ERP cell can have a note after the SN, e.g. 'a0782b onu collect').
        if not (_erp_sn_norm(sn_cell).endswith(tail)
                or any(_erp_sn_norm(w).endswith(tail) for w in sn_cell.split())):
            continue
        cid = (re.search(r"\d+", cells.get("id", "")) or [""])[0]
        found.append({"id": cid, "username": cells.get("username", ""), "name": cells.get("name", ""),
                      "status": cells.get("status", ""), "pop": cells.get("pop", ""),
                      "onu_sn": cells.get("onu sl number", "")})
    # Enabled customers first (the live user), then the Disabled ones; inside each group the ERP order is kept
    found.sort(key=lambda x: 0 if str(x.get("status", "")).strip().lower() == "enabled" else 1)
    return found


def erp_phone_norm(text):
    """'01700-000000' / '+8801700000000' / '8801700000000' -> '01700000000'.  '' if it is not a Bangladesh mobile number.
    (A 10 digit number is NOT taken as a mobile number: it is a Customer ID.)"""
    d = re.sub(r"[\s\-().]", "", str(text or ""))
    return d[-11:] if re.fullmatch(r"(?:\+?88)?01\d{9}", d) else ""


def erp_find_by_phone(client, phone):
    """Mobile number -> [{'id','username','name','status','pop'}, ...] (empty list = not in the ERP).
    Reads only: GET <search path>?fetch-type=globalSearch&key=clintcontactno&value=<11 digit number>
    Only ID / Username / Status / Name / POP of the answer are kept. The Contact and the Address cells are never read.
    The number is used for the search only: never saved, never written to the audit log."""
    num = erp_phone_norm(phone)
    if not num:
        raise ErpError("type a mobile number like 01XXXXXXXXX")
    page = client._fetch(f"{ERP_SEARCH}?fetch-type=globalSearch&key=clintcontactno&value={urllib.parse.quote(num)}",
                         ajax=True)
    found, seen = [], set()
    for tr in re.findall(r'(?is)<tr[^>]*class="[^"]*global-search-result-row[^"]*"[^>]*>(.*?)</tr>', page):
        cells = {}
        for lab, val in re.findall(r'(?is)<td[^>]*data-label="([^"]+)"[^>]*>(.*?)</td>', tr):
            cells.setdefault(lab.strip().lower(), client._text(val))
        cid = (re.search(r"\d+", cells.get("id", "")) or [""])[0]
        if not cid or cid in seen:
            continue
        seen.add(cid)
        found.append({"id": cid, "username": cells.get("username", ""), "name": cells.get("name", ""),
                      "status": cells.get("status", ""), "pop": cells.get("pop", "")})
    found.sort(key=lambda x: 0 if str(x.get("status", "")).strip().lower() == "enabled" else 1)   # Enabled first
    return found


# Only the new ISP ERP is supported (the old ERP was removed).
ERP_PROVIDERS = {"new": WebErpNew}


def erp_text(d):
    """The customer as 4 short lines for the screen."""
    pon = " ".join(x for x in (d["pon_type"], f"PON {d['pon_no']}" if d["pon_no"] else "") if x)
    exp = d["expire"]
    if exp:
        try:
            if datetime.strptime(exp[:10], "%Y-%m-%d").date() < date.today():
                exp += "  (EXPIRED)"
        except ValueError:
            pass
    lines = [f"{d['name'] or '-'}    user: {d['user_id'] or '-'}    (ID {d['id']})",
             f"Area: {d['area'] or '-'}      POP: {d['pop'] or '-'}",
             f"{pon or '-'}      ONU MAC: {d['onu_mac'] or '-'}"
             + (f"      Router MAC: {d['router_mac']}" if d["router_mac"] else "")]
    extra = "      ".join(x for x in (f"Package: {d['package']}" if d["package"] else "",
                                     f"Expires: {exp}" if exp else "") if x)
    if extra:
        lines.append(extra)
    if d.get("sum_note"):
        lines.append(f"Clientip: unknown ({d['sum_note']})")
    elif d.get("client_ip"):
        lines.append(f"Clientip: {d['client_ip']} (Online)")
    else:
        lines.append("Clientip: Offline")
    if d.get("att_note"):
        lines.append(f"Login attempts: {d['att_note']}")
    else:
        lines.append(f"Pass: {d.get('login_pass') or '-'}      NAS: {d.get('nas') or '-'}      "
                     f"Logins in last 3 min: {d.get('logins_3min') or '0'}      "
                     f"Attempts listed: {d.get('att_total') or '0'}"
                     + (f"      (last login: {d['last_login']}" + (f" - {d['att_last_remark']}" if d.get("att_last_remark") else "") + ")"
                        if d.get("last_login") else ""))
    return "\n".join(lines)


class TokenGrid(tk.Frame if tk else object):
    """A table whose cells wrap long text (like Excel 'Wrap text'). Drag a column border (in the header or at the
    right edge of a cell) to change the column width; drag the bottom edge of a cell to change the row height.
    Row heights fit the text by themselves until you drag a row."""
    HEAD = (("Creation Date", 140), ("Token Code", 110), ("Description", 380), ("Status", 80),
            ("Closing Date", 140), ("Closed By", 120), ("Created By", 120), ("Created Date", 140), ("Assigned To", 110), ("Address", 260), ("Remarks", 300))
    MIN_W, MIN_H = 50, 26
    LINE = "#d1d5db"                       # thin light grid lines

    def __init__(self, master):
        super().__init__(master)
        self.colw = [w for _t, w in self.HEAD]
        self.rows = []                      # {"cells": [(frame, text)], "h": px, "manual": bool}
        self.heads = []
        self.font = tkfont.Font(family="Segoe UI", size=10)
        self.fontb = tkfont.Font(family="Segoe UI", size=10, weight="bold")
        self.ls = self.font.metrics("linespace")
        cv = self.cv = tk.Canvas(self, highlightthickness=0)
        ysb = tk.Scrollbar(self, orient="vertical", command=cv.yview)
        xsb = tk.Scrollbar(self, orient="horizontal", command=cv.xview)
        cv.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)
        xsb.pack(side="bottom", fill="x")
        ysb.pack(side="right", fill="y")
        cv.pack(side="left", fill="both", expand=True)
        self.inner = tk.Frame(cv, bg=self.LINE)
        cv.create_window((0, 0), window=self.inner, anchor="nw")
        self.inner.bind("<Configure>", lambda e: cv.configure(scrollregion=cv.bbox("all")))
        for w in (cv, self.inner):
            self._wheel(w)
        for i, (text, _w) in enumerate(self.HEAD):
            cell = tk.Frame(self.inner, width=self.colw[i], height=28, bg="#e5e7eb")
            cell.pack_propagate(False)
            cell.grid(row=0, column=i, padx=1, pady=1)
            tk.Label(cell, text=text, bg="#e5e7eb", font=self.fontb, anchor="w", padx=4).pack(fill="both", expand=True)
            self._col_handle(cell, i, "#e5e7eb")
            self.heads.append(cell)

    def _wheel(self, w):
        w.bind("<MouseWheel>", lambda e: (self.cv.yview_scroll(-1 if e.delta > 0 else 1, "units"), "break")[1])
        w.bind("<Shift-MouseWheel>", lambda e: (self.cv.xview_scroll(-1 if e.delta > 0 else 1, "units"), "break")[1])

    # ----- resizing
    def _col_handle(self, cell, i, bg="white"):
        h = tk.Frame(cell, width=4, bg=bg, cursor="sb_h_double_arrow")      # same colour as the cell: not seen, only the cursor changes
        h.place(relx=1.0, rely=0.0, relheight=1.0, anchor="ne")
        h.lift()
        h.bind("<ButtonPress-1>", lambda e: setattr(self, "_drag", (e.x_root, self.colw[i])))
        h.bind("<B1-Motion>", lambda e: self.set_col(i, self._drag[1] + e.x_root - self._drag[0]))

    def _row_handle(self, cell, r, bg="white"):
        h = tk.Frame(cell, height=4, bg=bg, cursor="sb_v_double_arrow")
        h.place(relx=0.0, rely=1.0, relwidth=1.0, anchor="sw")
        h.lift()
        h.bind("<ButtonPress-1>", lambda e: setattr(self, "_drag", (e.y_root, r["h"])))
        h.bind("<B1-Motion>", lambda e: self.set_row(r, self._drag[1] + e.y_root - self._drag[0]))

    def set_col(self, i, w):
        self.colw[i] = max(self.MIN_W, int(w))
        self.heads[i].config(width=self.colw[i])
        for r in self.rows:
            r["cells"][i][0].config(width=self.colw[i])
        self.fit_rows()

    def set_row(self, r, h):
        r["manual"] = True                  # you chose this height: it is not changed by itself any more
        r["h"] = max(self.MIN_H, int(h))
        for f, _t in r["cells"]:
            f.config(height=r["h"])

    def _sim_lines(self, text, width):
        """How many lines the text needs in a cell `width` pixels wide (word wrap; a word longer than the line is cut)."""
        width = max(20, int(width))
        total = 0
        for para in str(text).split("\n"):
            lines, cur = 1, ""
            for w in para.split(" "):
                trial = (cur + " " + w) if cur else w
                if self.font.measure(trial) <= width:
                    cur = trial
                    continue
                if cur:
                    lines += 1
                while len(w) > 1 and self.font.measure(w) > width:       # one very long word
                    k = 1
                    while k < len(w) and self.font.measure(w[:k + 1]) <= width:
                        k += 1
                    w = w[k:]
                    lines += 1
                cur = w
            total += lines
        return total

    def fit_rows(self):
        """Every row that you did not drag gets exactly the height its wrapped text needs."""
        self.update_idletasks()
        for r in self.rows:
            if r["manual"]:
                continue
            need = 1
            for i, (_f, t) in enumerate(r["cells"]):
                # the safe number: counted by this code from the column width (padding and the resize handle are taken off)
                need = max(need, self._sim_lines(t.get("1.0", "end-1c"), self.colw[i] - 20))
                try:                                                     # and what Tk itself counts (never lower it)
                    n = t.count("1.0", "end-1c", "displaylines")
                    n = n[0] if isinstance(n, (tuple, list)) else n
                except Exception:
                    n = 1
                need = max(need, int(n or 1))
            r["h"] = max(self.MIN_H, need * self.ls + 16)
            for f, _t in r["cells"]:
                f.config(height=r["h"])

    # ----- rows
    def clear(self):
        for r in self.rows:
            for f, _t in r["cells"]:
                f.destroy()
        self.rows = []

    def add_row(self, values):
        r = {"cells": [], "h": self.MIN_H, "manual": False}
        gr = len(self.rows) + 1
        for i, v in enumerate(values):
            cell = tk.Frame(self.inner, width=self.colw[i], height=r["h"], bg="white")
            cell.pack_propagate(False)
            cell.grid(row=gr, column=i, padx=1, pady=1)
            t = tk.Text(cell, wrap="word", font=self.font, relief="flat", bd=0, highlightthickness=0,
                        padx=4, pady=4, bg="white", cursor="xterm", takefocus=0)
            t.insert("1.0", str(v))
            t.config(state="disabled")          # read only, but you can still select and copy
            t.pack(fill="both", expand=True)
            t.bind("<Button-1>", lambda e, t=t: t.focus_set(), add="+")      # so Ctrl+C copies the selected text
            self._wheel(t)
            self._col_handle(cell, i)
            self._row_handle(cell, r)
            r["cells"].append((cell, t))
        self.rows.append(r)


# ---------------------------------------------------------------- PON Reboot (restricted window)
PON_REBOOT_DEFAULT_PASS = CONFIG.get("pon_reboot_default_password", "")    # set it in config.json
PON_SCAN_RANGE = range(0, 26)                    # BDCOM / Huawei 'All PON' tries PON 0 to 25 (a PON that does not exist is skipped)
PON_REBOOT_GAP = 1.0                             # seconds to wait between two ONU reboots (you can change it in the window)
PON_FAIL_RE = re.compile(r"(?i)\b(?:fail\w*|error|invalid|unrecogni[sz]ed|unknown command|does not exist|not online|not exist)\b")
_VSOL_ONU_ROW = re.compile(r"^\s*GPON\d+/(\d+):(\d+)\s+(\S+)", re.I)


def _pon_hash(pw, salt_hex):
    return hashlib.pbkdf2_hmac("sha256", str(pw).encode("utf-8"), bytes.fromhex(salt_hex), 150000).hex()


def pon_pw_is_set(settings):
    d = settings.get("pon_reboot_pw")
    return isinstance(d, dict) and bool(d.get("salt")) and bool(d.get("hash"))


def pon_pw_custom_ok(settings, pw):
    if not pon_pw_is_set(settings):
        return False
    d = settings["pon_reboot_pw"]
    try:
        return hmac.compare_digest(_pon_hash(pw, d["salt"]), str(d["hash"]))
    except Exception:
        return False


def pon_pw_default_ok(pw):
    return bool(PON_REBOOT_DEFAULT_PASS) and hmac.compare_digest(str(pw).encode("utf-8"), PON_REBOOT_DEFAULT_PASS.encode("utf-8"))


def pon_pw_ok_for_reboot(settings, pw):
    """Before a reboot: your own password if you set one, otherwise the default password."""
    return pon_pw_custom_ok(settings, pw) if pon_pw_is_set(settings) else pon_pw_default_ok(pw)


def pon_pw_ok_for_reset(settings, pw):
    """Reset Password: the old (current) password, or the default password - the default always works."""
    return pon_pw_custom_ok(settings, pw) or pon_pw_default_ok(pw)


def pon_pw_store(settings, pw):
    """Saves only a salted hash, never the password. An empty password = back to the default password.
    The file is written, read back and checked. Raises RuntimeError (with the file path) if it could not be saved."""
    old = settings.get("pon_reboot_pw")
    if pw:
        salt = os.urandom(16).hex()
        settings["pon_reboot_pw"] = {"salt": salt, "hash": _pon_hash(pw, salt)}
    else:
        settings.pop("pon_reboot_pw", None)
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        SETTINGS_FILE.write_text(json.dumps(settings, indent=2), encoding="utf-8")
        back = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
        if back.get("pon_reboot_pw") != settings.get("pon_reboot_pw"):
            raise OSError("the file was written but the password is not in it when read back")
    except Exception as e:
        if old is None:                      # keep the memory the same as the file
            settings.pop("pon_reboot_pw", None)
        else:
            settings["pon_reboot_pw"] = old
        raise RuntimeError(f"could not save the password in {SETTINGS_FILE}\n({err_text(e)})")


def parse_pon_list(text):
    """'1,3,5-8' -> [1, 3, 5, 6, 7, 8]"""
    out = set()
    for part in re.split(r"[,\s;]+", str(text).strip()):
        if not part:
            continue
        m = re.fullmatch(r"(\d{1,3})(?:\s*-\s*(\d{1,3}))?", part)
        if not m:
            raise ValueError(f"'{part}' is not a PON number. Use numbers like 1,3,5-8")
        a = int(m[1])
        b = int(m[2]) if m[2] else a
        if b < a:
            raise ValueError(f"'{part}': the first number must be smaller")
        out.update(range(a, b + 1))
    return sorted(out)


def pon_onu_list(sh, olt, vendor, pon):
    """All ONUs of one PON -> [(onu id, online True/False)] (read only commands)."""
    if vendor == "bdcom":
        def ids(cmd):
            found = set()
            for ln in run_show(sh, olt, cmd).splitlines():
                m = BDCOM_IF.search(ln)
                if m and int(m.group(2)) == pon:
                    found.add(int(m.group(3)))
            return found
        off = ids(f"show gpon inactive-onu interface gpon 0/{pon}")
        on = ids(f"show gpon onu-optical-transceiver-diagnosis interface gpon 0/{pon}") - off
        return sorted([(i, True) for i in on] + [(i, False) for i in off])
    if vendor == "huawei":
        text = run_show(sh, olt, f"display ont info summary {pon}")
        got = {}
        for e in parse_huawei_summary(text, f"0/1/{pon}"):
            got[int(e["onu"])] = (e["state"] == "online")
        return sorted(got.items())
    text = run_show(sh, olt, f"display vsol pon-count {pon}")      # V.Sol
    got = {}
    for ln in text.splitlines():
        m = _VSOL_ONU_ROW.match(ln)
        if m and int(m.group(1)) == pon:
            got[int(m.group(2))] = (m.group(3).lower() == "online")
    return sorted(got.items())


def pon_reboot_cmd(vendor, pon, onu):
    if vendor == "bdcom":
        return f"gpon reboot onu interface gpon 0/{pon}:{onu}"
    if vendor == "huawei":
        return f"ont reset {pon} {onu}"
    return f"vsol reboot onu {pon} {onu}"


class PonRebootWindow:
    """The restricted 'PON Reboot' window: choose BDCOM / Huawei / V.Sol, choose the areas (OLTs) and the PONs
    (all or selective), type the password, and the ONUs are rebooted one by one."""
    VENDORS = (("bdcom", "BDCOM"), ("huawei", "Huawei"), ("vsol", "V.Sol"))

    def __init__(self, app):
        self.app = app
        self.running = False
        self.stop = threading.Event()
        self.rows = []                       # (olt, tick var, mode var, pon text var, problem text, onu text var)
        self.vendor = tk.StringVar(value="")
        self.only_online = tk.BooleanVar(value=True)
        self.gap_var = tk.StringVar(value=str(PON_REBOOT_GAP))
        win = self.win = tk.Toplevel(app)
        win.title("PON Reboot  (restricted)")
        win.geometry("900x760")
        win.protocol("WM_DELETE_WINDOW", self.close)

        top = tk.LabelFrame(win, text="Password", padx=8, pady=4)
        top.pack(fill="x", padx=10, pady=(10, 4))
        self.pw_lbl = tk.Label(top, text="", anchor="w")
        self.pw_lbl.pack(side="left")
        self.reset_btn = tk.Button(top, text="Reset Password", command=self.reset_password)
        self.reset_btn.pack(side="right", padx=(4, 0))
        self.set_btn = tk.Button(top, text="Set Password", command=self.set_password)
        self.set_btn.pack(side="right", padx=4)
        self.refresh_pw_label()

        vb = tk.LabelFrame(win, text="1. Choose the OLT type", padx=8, pady=4)
        vb.pack(fill="x", padx=10, pady=4)
        for key, label in self.VENDORS:
            tk.Radiobutton(vb, text=label, value=key, variable=self.vendor, indicatoron=0, width=14, pady=4,
                           command=self.show_vendor, selectcolor="#fecaca").pack(side="left", padx=4)

        ab = tk.LabelFrame(win, text="2. Areas (OLTs) and PONs", padx=6, pady=4)
        ab.pack(fill="both", expand=True, padx=10, pady=4)
        tools = tk.Frame(ab)
        tools.pack(fill="x")
        tk.Button(tools, text="Tick all areas", command=lambda: self.tick_all(True)).pack(side="left")
        tk.Button(tools, text="Untick all", command=lambda: self.tick_all(False)).pack(side="left", padx=4)
        self.area_note = tk.Label(tools, text="Pick an OLT type above.", fg="#555")
        self.area_note.pack(side="left", padx=10)
        box = tk.Frame(ab)
        box.pack(fill="both", expand=True, pady=(4, 0))
        self.canvas = tk.Canvas(box, highlightthickness=0, height=200)
        sb = ttk.Scrollbar(box, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)
        self.inner = tk.Frame(self.canvas)
        self.inner_id = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.inner.bind("<Configure>", lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(self.inner_id, width=e.width))
        self.canvas.bind("<MouseWheel>", lambda e: self.canvas.yview_scroll(int(-e.delta / 120), "units"))

        ob = tk.LabelFrame(win, text="3. Start", padx=8, pady=6)
        ob.pack(fill="x", padx=10, pady=4)
        tk.Checkbutton(ob, text="Only online ONUs (an offline ONU cannot get the command)",
                       variable=self.only_online).pack(side="left")
        tk.Label(ob, text="   Wait between ONUs (sec):").pack(side="left")
        tk.Entry(ob, textvariable=self.gap_var, width=5).pack(side="left", padx=4)
        self.stop_btn = tk.Button(ob, text="Stop", width=8, state="disabled", command=self.request_stop)
        self.stop_btn.pack(side="right", padx=(4, 0))
        self.start_btn = tk.Button(ob, text="Start Reboot", width=14, bg="#b91c1c", fg="white", command=self.start)
        self.start_btn.pack(side="right")

        nb = tk.LabelFrame(win, text="Now rebooting", padx=8, pady=6)
        nb.pack(fill="x", padx=10, pady=4)
        self.now_lbl = tk.Label(nb, text="-", anchor="w", font=("Segoe UI", 11, "bold"))
        self.now_lbl.pack(fill="x")
        self.bar = ttk.Progressbar(nb, mode="determinate", maximum=1, value=0)
        self.bar.pack(fill="x", pady=(4, 0))
        self.count_lbl = tk.Label(nb, text="Rebooted: 0     Failed: 0     Skipped (offline): 0", anchor="w", fg="#374151")
        self.count_lbl.pack(fill="x", pady=(4, 0))

        lf = tk.Frame(win)
        lf.pack(fill="both", expand=True, padx=10, pady=(4, 10))
        self.log_box = tk.Text(lf, height=10, wrap="none", font=("Consolas", 9), state="disabled")
        ls = ttk.Scrollbar(lf, orient="vertical", command=self.log_box.yview)
        self.log_box.configure(yscrollcommand=ls.set)
        ls.pack(side="right", fill="y")
        self.log_box.pack(side="left", fill="both", expand=True)
        self.log_box.tag_config("head", font=("Consolas", 9, "bold"), foreground="#1d4ed8")
        self.log_box.tag_config("ok", foreground="#15803d")
        self.log_box.tag_config("err", foreground="#b91c1c")
        self.log_box.tag_config("dim", foreground="#6b7280")
        self.stats = {"ok": 0, "fail": 0, "skip": 0}

    # ----- password
    def refresh_pw_label(self):
        s = self.app.settings
        if pon_pw_is_set(s):
            self.pw_lbl.config(text="Your password is set. Every Start asks for it.",
                               fg="#15803d")
            self.set_btn.config(text="Change Password")
        else:
            self.pw_lbl.config(text="No password set yet. Click Set Password.",
                               fg="#b45309")
            self.set_btn.config(text="Set Password")

    def _form(self, title, note, fields):
        """A small form window. fields = [(key, label)]. -> {key: text} or None (cancel)."""
        top = tk.Toplevel(self.win)
        top.title(title)
        top.transient(self.win)
        top.resizable(False, False)
        tk.Label(top, text=note, justify="left", fg="#374151", wraplength=380, anchor="w").grid(
            row=0, column=0, columnspan=2, sticky="w", padx=12, pady=(12, 6))
        ents = {}
        for i, (key, label) in enumerate(fields, 1):
            tk.Label(top, text=label, anchor="e").grid(row=i, column=0, sticky="e", padx=(12, 6), pady=3)
            e = tk.Entry(top, show="*", width=28)
            e.grid(row=i, column=1, sticky="w", padx=(0, 12), pady=3)
            ents[key] = e
        res = {"v": None}
        show = tk.BooleanVar(value=False)

        def toggle():
            for e in ents.values():
                e.config(show="" if show.get() else "*")
        tk.Checkbutton(top, text="Show password (to check what you type)", variable=show, command=toggle).grid(
            row=len(fields) + 1, column=0, columnspan=2, sticky="w", padx=12)

        def ok(_e=None):
            res["v"] = {k: e.get() for k, e in ents.items()}
            top.destroy()
        bar = tk.Frame(top)
        bar.grid(row=len(fields) + 2, column=0, columnspan=2, pady=12)
        tk.Button(bar, text="OK", width=10, command=ok).pack(side="left", padx=4)
        tk.Button(bar, text="Cancel", width=10, command=top.destroy).pack(side="left", padx=4)
        top.bind("<Return>", ok)
        top.bind("<Escape>", lambda _e: top.destroy())
        first = next(iter(ents.values()))
        top.update_idletasks()
        top.geometry("+%d+%d" % (self.win.winfo_rootx() + 80, self.win.winfo_rooty() + 80))
        top.grab_set()
        first.focus_set()
        self.win.wait_window(top)
        return res["v"]

    def _check_new(self, title, new, again, allow_empty=False):
        """True if the new password is fine."""
        if new == "" and allow_empty:
            return True
        if len(new) < 4:
            messagebox.showwarning(title, "The new password must have at least 4 characters.", parent=self.win)
            return False
        if new != again:
            messagebox.showerror(title, "The two new passwords are not the same. Nothing was changed.", parent=self.win)
            return False
        return True

    def set_password(self):
        """Set a new password in the app.
        First time : Default password + New password + New password again.
        Already set: Default password + Old password (one of the two is enough) + New password + New password again."""
        s = self.app.settings
        has = pon_pw_is_set(s)
        title = "Change Password" if has else "Set Password"
        fields = [("default", "Default password:")] + ([("old", "Old password:")] if has else []) + \
                 [("new", "New password:"), ("again", "New password again:")]
        note = ("Type the default password OR the old password (one of them is enough), then the new password."
                if has else "Type the default password, then the new password.")
        f = self._form(title, note, fields)
        if f is None:
            return
        ok = (f["default"] != "" and pon_pw_default_ok(f["default"])) or \
             (has and f.get("old", "") != "" and pon_pw_custom_ok(s, f["old"]))
        if not ok:
            audit("PON Reboot", "set/change password: wrong default / old password")
            messagebox.showerror(title, "The default password" + (" / old password" if has else "")
                                 + " is wrong. Nothing was changed.\n\nTip: tick 'Show password' to check what you typed.",
                                 parent=self.win)
            return
        if not self._check_new(title, f["new"], f["again"]):
            return
        try:
            pon_pw_store(s, f["new"])
        except RuntimeError as e:
            messagebox.showerror(title, str(e), parent=self.win)
            return
        audit("PON Reboot", "password was changed" if has else "password was set")
        self.refresh_pw_label()
        messagebox.showinfo(title, "The new password is saved.", parent=self.win)

    def reset_password(self):
        """Forgot the password: the DEFAULT password (in the code) or the OLD password is needed, then a new one is set."""
        s, title = self.app.settings, "Reset Password"
        f = self._form(title, "Type the default password OR the old password (one of them is enough), "
                              "then the new password.\nLeave the new password empty to go back to the default password.",
                       [("default", "Default password:"), ("old", "Old password:"),
                        ("new", "New password:"), ("again", "New password again:")])
        if f is None:
            return
        ok = (f["default"] != "" and pon_pw_default_ok(f["default"])) or (f["old"] != "" and pon_pw_custom_ok(s, f["old"]))
        if not ok:
            audit("PON Reboot", "reset password: wrong default / old password")
            messagebox.showerror(title, "The default password / old password is wrong. Nothing was changed.\n\n"
                                        "Tip: tick 'Show password' to check what you typed.", parent=self.win)
            return
        if not self._check_new(title, f["new"], f["again"], allow_empty=True):
            return
        try:
            pon_pw_store(s, f["new"])
        except RuntimeError as e:
            messagebox.showerror(title, str(e), parent=self.win)
            return
        audit("PON Reboot", "password was reset" + (" (back to default)" if not f["new"] else ""))
        self.refresh_pw_label()
        messagebox.showinfo(title, "The new password is saved." if f["new"] else
                            "The password is back to the default password.", parent=self.win)

    # ----- areas
    def tick_all(self, val):
        for _o, ev, _m, _p, problem, _ov in self.rows:
            if not problem:
                ev.set(val)

    def show_vendor(self):
        if self.running:
            return
        v = self.vendor.get()
        for w in self.inner.winfo_children():
            w.destroy()
        self.rows = []
        olts = [o for o in self.app.olts if o.get("vendor", "bdcom") == v]
        olts.sort(key=lambda o: natural_key(o["name"]))
        for o in olts:
            problem = "no IP" if not o.get("host") else (olt_proto_problem(o) or "")
            ev, mv, pv, ov = tk.BooleanVar(value=not problem), tk.StringVar(value="all"), tk.StringVar(), tk.StringVar()
            f = tk.Frame(self.inner)
            f.pack(fill="x", anchor="w", pady=1)
            tk.Checkbutton(f, text=o["name"], variable=ev, width=26, anchor="w",
                           state="disabled" if problem else "normal").pack(side="left")
            if problem:
                tk.Label(f, text=f"(skipped: {problem})", fg="#b91c1c").pack(side="left")
            else:
                tk.Radiobutton(f, text="All PON", variable=mv, value="all").pack(side="left")
                tk.Radiobutton(f, text="Selective PON:", variable=mv, value="sel").pack(side="left")
                ent = tk.Entry(f, textvariable=pv, width=12)
                ent.pack(side="left", padx=4)
                ent.bind("<Key>", lambda _e, m=mv: m.set("sel"))
                tk.Label(f, text="e.g. 1,3,5-8", fg="#6b7280").pack(side="left")
                tk.Label(f, text="  Selective ONU:").pack(side="left")
                oe = tk.Entry(f, textvariable=ov, width=12)
                oe.pack(side="left", padx=4)
                oe.bind("<Key>", lambda _e, m=mv: m.set("sel"))
                tk.Label(f, text="empty = all ONU", fg="#6b7280").pack(side="left")
            self.rows.append((o, ev, mv, pv, problem, ov))
        usable = sum(1 for r in self.rows if not r[4])
        self.area_note.config(text=f"{usable} area(s) can be used" + (f", {len(self.rows) - usable} skipped" if len(self.rows) > usable else "")
                              if self.rows else "No OLT of this type in the app.")

    # ----- start / stop
    def request_stop(self):
        self.stop.set()
        self.stop_btn.config(state="disabled")
        self.log("Stop pressed - it will stop after the ONU that is being rebooted now.", "err")

    def close(self):
        if self.running:
            if not messagebox.askyesno("PON Reboot", "A reboot is running. Stop it and close this window?",
                                       icon="warning", default="no", parent=self.win):
                return
            self.stop.set()
        self.win.destroy()

    def start(self):
        if self.running:
            return
        win, app = self.win, self.app
        v = self.vendor.get()
        if not v:
            messagebox.showinfo("PON Reboot", "First choose the OLT type (BDCOM, Huawei or V.Sol).", parent=win)
            return
        plan = []
        for o, ev, mv, pv, problem, ov in self.rows:
            if problem or not ev.get():
                continue
            if mv.get() == "all":
                plan.append((o, None, None))
                continue
            try:
                pons = parse_pon_list(pv.get())
                onus = parse_pon_list(ov.get()) or None            # empty = all ONUs of the PON(s)
            except ValueError as e:
                messagebox.showwarning("PON Reboot", f"{o['name']}: {e}", parent=win)
                return
            if not pons:
                messagebox.showwarning("PON Reboot", f"{o['name']}: type the PON number(s), for example 1,3,5-8, "
                                                    "or choose 'All PON'. (An ONU number needs its PON number.)", parent=win)
                return
            plan.append((o, pons, onus))
        if not plan:
            messagebox.showinfo("PON Reboot", "Tick at least one area.", parent=win)
            return
        try:
            gap = max(0.0, float(self.gap_var.get().replace(",", ".")))
        except ValueError:
            gap = PON_REBOOT_GAP
        # the password is asked before EVERY reboot run
        pwd = simpledialog.askstring("PON Reboot", "Password:", show="*", parent=win)
        if pwd is None:
            return
        if not pon_pw_ok_for_reboot(app.settings, pwd):
            audit("PON Reboot", "wrong password")
            messagebox.showerror("PON Reboot", "Wrong password. Nothing was rebooted.", parent=win)
            return
        lines = [f"{o['name']}:  " + ("ALL PON" if p is None else "PON " + ",".join(str(x) for x in p))
                 + ("" if u is None else "   ONU " + ",".join(str(x) for x in u[:20]) + ("..." if len(u) > 20 else ""))
                 for o, p, u in plan]
        if not messagebox.askyesno(
                "PON Reboot - confirm",
                f"Reboot the ONUs one by one on {len(plan)} area(s)?\n\n" + "\n".join(lines[:15])
                + (f"\n... and {len(lines) - 15} more" if len(lines) > 15 else "")
                + "\n\nEvery customer on these PONs loses the internet for about 1-2 minutes.",
                icon="warning", default="no", parent=win):
            return
        oltpw = app.get_password()
        if not oltpw:
            return
        user = app.user_var.get().strip() or DEFAULT_USER
        self.running = True
        self.stop.clear()
        self.stats = {"ok": 0, "fail": 0, "skip": 0}
        self.update_counts()
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        for w in self.inner.winfo_children():          # lock the area list while it runs
            for c in w.winfo_children():
                try:
                    c.config(state="disabled")
                except Exception:
                    pass
        audit("PON Reboot", f"started: {v}, {len(plan)} area(s)")
        self.log(f"=== PON Reboot started: {dict(self.VENDORS)[v]}, {len(plan)} area(s) ===", "head")
        threading.Thread(target=self.worker, args=(v, plan, user, oltpw, bool(self.only_online.get()), gap),
                         daemon=True).start()

    # ----- screen updates (always called through app.post, so they run on the screen thread)
    def alive(self):
        try:
            return bool(self.win.winfo_exists())
        except Exception:
            return False

    def log(self, text, tag=None):
        if not self.alive():
            return
        b = self.log_box
        b.config(state="normal")
        b.insert("end", f"{datetime.now():%H:%M:%S}  {text}\n", tag or ())
        b.see("end")
        b.config(state="disabled")

    def now(self, text, done=0, total=0):
        if not self.alive():
            return
        self.now_lbl.config(text=text)
        self.bar.config(maximum=max(total, 1), value=done)

    def update_counts(self):
        if self.alive():
            s = self.stats
            self.count_lbl.config(text=f"Rebooted: {s['ok']}     Failed: {s['fail']}     Skipped (offline): {s['skip']}")

    def finished(self, stopped):
        self.running = False
        s = self.stats
        audit("PON Reboot", f"{'stopped' if stopped else 'finished'}: {s['ok']} rebooted, {s['fail']} failed")
        if not self.alive():
            return
        self.update_counts()
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.now_lbl.config(text="Stopped." if stopped else "Finished.")
        self.log(f"=== {'Stopped' if stopped else 'Finished'}: {s['ok']} rebooted, {s['fail']} failed, "
                 f"{s['skip']} skipped (offline) ===", "head")
        for frame, row in zip(self.inner.winfo_children(), self.rows):      # unlock the area list
            if not row[4]:
                for c in frame.winfo_children():
                    try:
                        c.config(state="normal")
                    except Exception:
                        pass

    # ----- the work (a background thread)
    def worker(self, vendor, plan, user, pw, only_online, gap):
        try:
            for i, (olt, pons, onus) in enumerate(plan, 1):
                if self.stop.is_set():
                    break
                self.run_olt(vendor, olt, pons, onus, user, pw, only_online, gap, i, len(plan))
        except Exception as e:
            self.app.post(self.log, f"Unexpected error: {err_text(e)}", "err")
        finally:
            self.app.post(self.finished, self.stop.is_set())

    def run_olt(self, vendor, olt, pons, wanted, user, pw, only_online, gap, idx, total):
        post, name, st = self.app.post, olt["name"], self.stats
        post(self.log, f"--- Area {idx}/{total}: {name} - connecting ...", "head")
        post(self.now, f"Area: {name}   -   connecting ...", 0, 1)
        sh, entered = None, False
        try:
            sh, _prof = open_session(olt, user, pw)
            if vendor == "huawei":
                run_ctl(sh, olt, "interface gpon 0/1")
                entered = True
            if pons is None:
                pons = list(getattr(sh, "pons", []) or []) if vendor == "vsol" else list(PON_SCAN_RANGE)
            bad_reads = 0
            for pon in pons:
                if self.stop.is_set():
                    break
                post(self.now, f"Area: {name}   PON: {pon}   -   reading the ONU list ...", 0, 1)
                try:
                    onus = pon_onu_list(sh, olt, vendor, pon)
                    bad_reads = 0
                except Exception as e:
                    bad_reads += 1
                    post(self.log, f"{name} | PON {pon}: could not read the ONU list ({err_text(e)})", "err")
                    if bad_reads >= 3:
                        post(self.log, f"{name}: 3 reads failed in a row - this area was stopped.", "err")
                        break
                    continue
                if not onus:
                    post(self.log, f"{name} | PON {pon}: no ONU (or the PON does not exist) - skipped", "dim")
                    continue
                chosen = [(o, on) for o, on in onus if wanted is None or o in wanted]      # Selective ONU
                if wanted is not None:
                    have = {o for o, _on in onus}
                    miss = [x for x in wanted if x not in have]
                    if miss:
                        post(self.log, f"{name} | PON {pon}: ONU {', '.join(str(x) for x in miss[:30])} not found on this PON", "err")
                    if not chosen:
                        continue
                todo = [o for o, on in chosen if on or not only_online]
                off = len(chosen) - len(todo)
                st["skip"] += off
                post(self.update_counts)
                post(self.log, f"{name} | PON {pon}: {len(onus)} ONU on the PON, rebooting {len(todo)}"
                               + (" (selected ONU only)" if wanted is not None else "")
                               + (f", skipping {off} offline" if off else ""), "head")
                fails_in_row = conn_fails = 0
                for k, onu in enumerate(todo, 1):
                    if self.stop.is_set():
                        break
                    post(self.now, f"Area: {name}     PON: {pon}     ONU: {onu}     ({k} of {len(todo)})", k - 1, len(todo))
                    try:
                        out = run_show(sh, olt, pon_reboot_cmd(vendor, pon, onu), allow_danger=True)
                        failed = bool(PON_FAIL_RE.search(out or ""))
                        why = (out or "").strip().splitlines()[0][:120] if failed else ""
                        conn_fails = 0
                    except Exception as e:
                        failed, why = True, err_text(e)
                        conn_fails += 1
                    if failed:
                        st["fail"] += 1
                        fails_in_row += 1
                        post(self.log, f"{name} | PON {pon} | ONU {onu}: FAILED - {why}", "err")
                    else:
                        st["ok"] += 1
                        fails_in_row = 0
                        post(self.log, f"{name} | PON {pon} | ONU {onu}: reboot sent", "ok")
                    post(self.update_counts)
                    post(self.now, f"Area: {name}     PON: {pon}     ONU: {onu}     ({k} of {len(todo)})", k, len(todo))
                    if conn_fails >= 3:
                        post(self.log, f"{name}: 3 commands failed in a row (connection?) - this area was stopped.", "err")
                        raise RuntimeError("connection lost")
                    if fails_in_row >= 5:
                        post(self.log, f"{name} | PON {pon}: 5 failures in a row - the rest of this PON was skipped.", "err")
                        break
                    if k < len(todo):
                        self.stop.wait(gap)
            if entered:
                try:
                    run_ctl(sh, olt, "quit")
                except Exception:
                    pass
        except Exception as e:
            if str(e) != "connection lost":
                post(self.log, f"{name}: {err_text(e)}", "err")
        finally:
            if sh:
                try:
                    sh.close()
                except Exception:
                    pass


# ---------------------------------------------------------------- Huawei ONU VLAN (PDF 'Huawei Onu VLAN')
HW_VLAN_FRAME, HW_VLAN_SLOT = "0", "1"          # every command of the PDF uses  gpon 0/1/<PON>
HW_VLAN_BASE = 1000                              # default VLAN base: VLAN = base + PON   (PON 0..15)
# VLAN base of each area (OLT): VLAN = base + PON.  The OLT name is matched by these words (case does not matter).
HW_VLAN_AREA_BASE = tuple(tuple(x) for x in CONFIG.get("vlan_area_base", []))
HW_VLAN_MAX_PON = 15
HW_SESSION_IDLE = 120                            # seconds a finished step keeps its SSH session for the next step
HW_ONU_MIN, HW_ONU_MAX = 1, 128                  # ONU ID 1..128
HW_SP_EXTRA = 2000                               # service-port of ONU 1..100 = PON*100+ONU (max 1600); of ONU 101..128 = 2000+PON*100+(ONU-100)


def hw_service_port(pon, onu):
    """Service-port number = PON and ONU written together, no space. ONU 1-9 gets a leading 0:
    PON 2 ONU 63 -> 263,  PON 2 ONU 5 -> 205,  PON 12 ONU 5 -> 1205.  (PON 0 ONU 5 -> 5)"""
    return int(f"{int(pon)}{int(onu):02d}")


HW_LINEPROFILE = HW_SRVPROFILE = 100
HW_PROV_CMDS = (                                 # the ONLY configuration commands this window may send (full match). service-port: first WITH the index (PON+ONU); if that number is already used, the same command WITHOUT the index (the OLT picks a free number)
    re.compile(r"ont add \d{1,2} \d{1,3} sn-auth [0-9A-F]{16} omci ont-lineprofile-id \d{1,4} "
               r"ont-srvprofile-id \d{1,4} desc [A-Za-z0-9_.\-]{1,32}"),
    re.compile(r"ont port native-vlan \d{1,2} \d{1,3} eth \d vlan \d{3,4} priority 0"),
    re.compile(r"service-port (?:\d{1,5} )?vlan \d{3,4} gpon \d{1,2}/\d{1,2}/\d{1,2} ont \d{1,3} gemport \d "
               r"multi-service user-vlan \d{3,4} tag-transform translate"),
)
HW_DEL_CMDS = (                                  # the delete workflow (full match)
    re.compile(r"undo service-port port \d{1,2}/\d{1,2}/\d{1,2} ont \d{1,3}"),
    re.compile(r"ont delete \d{1,2} \d{1,3}"),
)
HW_SP_EXISTS = re.compile(r"(?i)existed already|already exist|has existed")   # the OLT says the service-port number is used
HW_CFG_FAIL = re.compile(r"(?im)failure|\bfailed:\s*[1-9]|\berror\b|invalid|unknown command|unrecogni[sz]ed|"
                         r"already exist|conflict|^\s*%|incomplete|ambiguous")


def hw_vlan_base(olt_name):
    """VLAN base of the area of this OLT (set in config.json). Other OLT: HW_VLAN_BASE."""
    n = str(olt_name or "").lower()
    for word, base in HW_VLAN_AREA_BASE:
        if word in n:
            return base
    return HW_VLAN_BASE


def hw_vlan_plan(pon, onu, eth=None, olt_name=None):
    """-> dict(vlan, sp, gem, eth) from the PDF table. Raises ValueError for a number outside the table.
    VLAN = area base + PON (the area comes from olt_name)."""
    pon, onu = int(pon), int(onu)
    if not 0 <= pon <= HW_VLAN_MAX_PON:
        raise ValueError(f"PON {pon} is not in the VLAN table (PON 0 to {HW_VLAN_MAX_PON}).")
    if not HW_ONU_MIN <= onu <= HW_ONU_MAX:
        raise ValueError(f"ONU ID {onu} must be {HW_ONU_MIN} to {HW_ONU_MAX}.")
    gem = 1 if pon <= 7 else 2
    if eth not in (None, "") and not (str(eth).isdigit() and 1 <= int(eth) <= 8):
        raise ValueError(f"ONU eth port must be a number from 1 to 8 (you typed: {eth}).")
    return {"pon": pon, "onu": onu, "vlan": hw_vlan_base(olt_name) + pon, "sp": hw_service_port(pon, onu), "gem": gem,
            "eth": 1 if eth in (None, "") else int(eth)}   # eth is always 1 (it is NOT the gemport)


def hw_sn_key(text):
    """'4857544300000003' / 'HWTC-4FD1267A' / '4FD1267A' -> 16 hex digits (upper). '' if it is not an SN."""
    t = re.sub(r"[\s:\-]", "", str(text or "")).upper()
    if re.fullmatch(r"[0-9A-F]{16}", t):
        return t
    m = re.fullmatch(r"([A-Z]{4})([0-9A-F]{8})", t)
    if m:
        return m.group(1).encode().hex().upper() + m.group(2)
    if re.fullmatch(r"[0-9A-F]{8}", t):
        return b"HWTC".hex().upper() + t
    return ""


def parse_autofind(out):
    """'display ont autofind all' -> [{'fsp': '0/1/5', 'sn': '4857544300000003', 'time': '...'}]"""
    res, cur = [], None
    for line in str(out or "").splitlines():
        m = re.match(r"\s*F/S/P\s*:\s*(\d+/\d+/\d+)", line)
        if m:
            cur = {"fsp": m.group(1), "sn": "", "time": ""}
            res.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r"\s*Ont SN\s*:\s*([0-9A-Fa-f]{16})", line)
        if m:
            cur["sn"] = m.group(1).upper()
        m = re.match(r"\s*Ont autofind time\s*:\s*(.+)", line, re.I)
        if m:
            cur["time"] = m.group(1).strip()
    return [r for r in res if r["sn"]]


def parse_summary_ids(out):
    """'display ont info summary <PON>' -> (set of used ONU IDs, total or None, online or None)"""
    ids = {int(m.group(1)) for m in re.finditer(r"(?m)^\s*(\d{1,3})\s+(?:online|offline)\b", str(out or ""), re.I)}
    m = re.search(r"total of ONTs are:\s*(\d+),\s*online:\s*(\d+)", str(out or ""), re.I)
    return ids, (int(m.group(1)) if m else None), (int(m.group(2)) if m else None)


def hw_sp_free(out):
    """'display service-port <idx>' output -> True if that index is not used."""
    return bool(re.search(r"(?i)does not exist|not exist|no service virtual port|failure", str(out or "")))


def hw_vlan_commands(pl, sn, user_id):
    """The 3 stages of the PDF: (1) in 'interface gpon 0/1', (2) the service-port in config mode."""
    f, s = HW_VLAN_FRAME, HW_VLAN_SLOT
    inner = [f"ont add {pl['pon']} {pl['onu']} sn-auth {sn} omci ont-lineprofile-id {HW_LINEPROFILE} "
             f"ont-srvprofile-id {HW_SRVPROFILE} desc {user_id}",
             f"ont port native-vlan {pl['pon']} {pl['onu']} eth {pl['eth']} vlan {pl['vlan']} priority 0"]
    tail = (f"vlan {pl['vlan']} gpon {f}/{s}/{pl['pon']} ont {pl['onu']} "
            f"gemport {pl['gem']} multi-service user-vlan {pl['vlan']} tag-transform translate")
    outer = [f"service-port {pl['sp']} {tail}",      # 1st try: with the index (PON+ONU)
             f"service-port {tail}"]                 # 2nd try (only if the index is already used): no index
    return inner, outer


def run_prov(sh, olt, cmd, confirm=False, timeout=40):
    """Send ONE configuration command of the Huawei VLAN workflow (only the exact shapes in HW_PROV_CMDS / HW_DEL_CMDS).
    confirm=True: when the OLT asks '(y/n)[n]:' the app answers y (only used after your confirm box)."""
    if not any(r.fullmatch(cmd) for r in HW_PROV_CMDS + HW_DEL_CMDS):
        raise ValueError(f"Blocked command: {cmd!r}")
    audit(olt["name"], cmd)
    return sh.run(cmd, timeout=timeout, confirm_yes=confirm)


def hw_find_free_ids(sh, olt, pon):
    """Read only: 'display ont info summary <PON>' (inside 'interface gpon 0/1').
    -> dict(used, free, total, online, warn). Free IDs are 1 to HW_ONU_MAX (128)."""
    run_ctl(sh, olt, f"interface gpon {HW_VLAN_FRAME}/{HW_VLAN_SLOT}")
    try:
        out = run_show(sh, olt, f"display ont info summary {int(pon)}")
    finally:
        run_ctl(sh, olt, "quit")
    used, total, online = parse_summary_ids(out)
    if total is None or (total > 0 and not used):
        raise RuntimeError(f"Could not read the ONU list of PON {pon}. OLT said: {(out or '(nothing)')[:300]}")
    warn = (f"The OLT says {total} ONU but the app read {len(used)} ONU IDs, so the free list may be wrong "
            f"(it is checked again before adding).") if total != len(used) else ""
    free = [i for i in range(HW_ONU_MIN, HW_ONU_MAX + 1) if i not in used]
    return {"used": used, "free": free, "total": total, "online": online, "warn": warn}


def hw_by_sn(sh, olt, sn):
    """Read only: 'display ont info by-sn <SN>'. -> (registered: bool, raw output)"""
    out = run_show(sh, olt, f"display ont info by-sn {sn}") or ""
    if re.search(r"(?i)does not exist", out):
        return False, out
    return (not DEV_ERR_RE.search(out) and bool(re.search(r"(?i)F/S/P|ONT-ID|Run state", out))), out


def hw_parse_regs(out):
    """'display ont info by-sn <SN>' output -> [{fsp, onu, desc, state}], one entry for every 'F/S/P' block."""
    regs = []
    for block in re.split(r"(?im)^(?=\s*F/S/P\s*:)", str(out or "")):
        m = re.search(r"(?im)^\s*F/S/P\s*:\s*(\d+)\s*/\s*(\d+)\s*/\s*(\d+)", block)
        n = re.search(r"(?im)^\s*ONT-ID\s*:\s*(\d+)", block)
        if not (m and n):
            continue

        def fld(name):
            v = re.search(rf"(?im)^[ \t]*{name}[ \t]*:[ \t]*(.*)$", block)
            return v.group(1).strip() if v else ""
        regs.append({"fsp": "/".join(m.groups()), "onu": int(n.group(1)), "desc": fld("Description"),
                     "state": fld("Run state")})
    return regs


def hw_find_regs(sh, olt, sns, step):
    """Read only: where is each of these SNs already added? -> ({sn: [reg, ...]}, {sn: error}, [warnings])
    1) 'display ont info by-sn' for every SN. 2) If any SN is added, 'display ont info summary' of PON 0..15 is read
    too, so that EVERY ONU ID that has the same SN is listed (by-sn may show only one)."""
    regs, errors, warns = {sn: [] for sn in sns}, {}, []
    for k, sn in enumerate(sns, 1):
        step(f"Checking if already added ({k} of {len(sns)}) ...")
        reg, out = hw_by_sn(sh, olt, sn)
        if reg:
            regs[sn] = hw_parse_regs(out)
            if not regs[sn]:
                errors[sn] = "by-sn says it is added, but PON / ONU ID could not be read."
        elif DEV_ERR_RE.search(out) and not re.search(r"(?i)does not exist", out):
            errors[sn] = out.strip()[:200]
    if not any(regs.values()) and not errors:
        return regs, errors, warns
    wanted = {hw_sn_key(sn): sn for sn in sns}
    extra = []
    try:
        run_ctl(sh, olt, f"interface gpon {HW_VLAN_FRAME}/{HW_VLAN_SLOT}")
        try:
            for pon in range(HW_VLAN_MAX_PON + 1):
                step(f"Looking for more ONU IDs with the same SN: PON {pon} of {HW_VLAN_MAX_PON} ...")
                out = run_show(sh, olt, f"display ont info summary {pon}") or ""
                if parse_summary_ids(out)[1] is None and not DEV_ERR_RE.search(out):
                    warns.append(f"PON {pon}: ONU list could not be read, so a second ID there may be missed.")
                for line in out.splitlines():
                    m = HW_SN_ROW.match(line)
                    sn = wanted.get(hw_sn_key(m["sn"])) if m else None
                    fsp, onu = f"{HW_VLAN_FRAME}/{HW_VLAN_SLOT}/{pon}", int(m["id"]) if m else 0
                    if sn and not any(r["fsp"] == fsp and r["onu"] == onu for r in regs[sn]):
                        extra.append((sn, pon, onu))
        finally:
            run_ctl(sh, olt, "quit")
        for sn, pon, onu in extra:                              # User ID and state of the extra IDs
            info = hw_ont_info(sh, olt, pon, onu)
            regs[sn].append({"fsp": f"{HW_VLAN_FRAME}/{HW_VLAN_SLOT}/{pon}", "onu": onu,
                             "desc": info["desc"], "state": info["state"]})
    except Exception as e:
        warns.append(f"Could not check all PONs for a second ID: {err_text(e)}")
    return regs, errors, warns


def hw_vlan_provision(sh, olt, pl, sn, uid, log, step):
    """The whole job in one session: 3 read-only safety checks, the 3 configuration commands (exact PDF commands),
    then a read-only verify. step(text) = status line, log(text, tag) = log window.
    -> (ok, failed_step, detail). Nothing is rolled back automatically."""
    inner, outer = hw_vlan_commands(pl, sn, uid)
    # ---- 1. is this SN still not added?
    step("Step 1/7: checking that the ONU is not added yet ...")
    reg, out = hw_by_sn(sh, olt, sn)
    log("> display ont info by-sn " + sn, "dim")
    if reg:
        return False, "1. by-sn check", "This ONU is ALREADY added on the OLT. Nothing was changed."
    log("OK: not added yet.", "ok")
    # ---- 2. is the chosen ONU ID still free?
    step("Step 2/7: checking that the ONU ID is free ...")
    ids = hw_find_free_ids(sh, olt, pl["pon"])
    log(f"> display ont info summary {pl['pon']}", "dim")
    if pl["onu"] in ids["used"]:
        return False, "2. ONU ID check", f"ONU ID {pl['onu']} is already used on PON {pl['pon']}. Nothing was changed."
    log(f"OK: ONU ID {pl['onu']} is free on PON {pl['pon']}.", "ok")
    # ---- 3. is the service-port number free?
    # service-port has no index now (the OLT gives the number), so we check that this PON / ONU has no service-port yet
    step("Step 3/7: checking that this ONU has no service-port yet ...")
    spq = f"display service-port port {HW_VLAN_FRAME}/{HW_VLAN_SLOT}/{pl['pon']} ont {pl['onu']}"
    out = run_show(sh, olt, spq) or ""
    log("> " + spq, "dim")
    if not hw_sp_free(out):
        return False, "3. service-port check", f"PON {pl['pon']} ONU {pl['onu']} already has a service-port. Nothing was changed.\n\n{out[:300]}"
    log("OK: no service-port on this ONU yet.", "ok")
    # ---- 4 + 5. ont add, native-vlan (inside interface gpon 0/1)
    run_ctl(sh, olt, f"interface gpon {HW_VLAN_FRAME}/{HW_VLAN_SLOT}")
    added = False
    try:
        for i, cmd in enumerate(inner):
            label = ("4. ont add", "5. ont port native-vlan")[i]
            step(f"Step {4 + i}/7: {label} ...")
            out = run_prov(sh, olt, cmd) or ""
            bad = bool(HW_CFG_FAIL.search(out))
            if i == 0:
                bad = bad or not re.search(r"success:\s*[1-9]", out)
            log(f"> {cmd}", "dim")
            log((out.strip() or "(no output)")[:400], "err" if bad else "ok")
            if bad:
                extra = "" if not added else (f"\n\nThe ONU WAS ADDED as ONU ID {pl['onu']} on PON {pl['pon']}, "
                                              f"but the VLAN is not finished.")
                return False, label, f"{cmd}\n\nOLT said: {out.strip()[:400] or '(no output)'}{extra}"
            added = True
    finally:
        run_ctl(sh, olt, "quit")
    # ---- 6. service-port (config mode)
    step("Step 6/7: 6. service-port ...")
    used = outer[0]
    out = run_prov(sh, olt, used) or ""
    log(f"> {used}", "dim")
    if HW_CFG_FAIL.search(out) and HW_SP_EXISTS.search(out):      # the number is used by another ONU: same command, no index
        log((out.strip() or "(no output)")[:300], "err")
        log(f"Service-port number {pl['sp']} is already used. Sending the same command without the number ...", "dim")
        used = outer[1]
        out = run_prov(sh, olt, used) or ""
        log(f"> {used}", "dim")
    if HW_CFG_FAIL.search(out):
        log((out.strip() or "(no output)")[:400], "err")
        return False, "6. service-port", (f"{used}\n\nOLT said: {out.strip()[:400]}\n\nThe ONU WAS ADDED as ONU ID "
                                          f"{pl['onu']} on PON {pl['pon']} and the native VLAN is set, but the "
                                          f"service-port is NOT created.")
    log((out.strip() or "(done)")[:400], "ok")
    # ---- 7. verify
    step("Step 7/7: verifying ...")
    reg, out = hw_by_sn(sh, olt, sn)
    log("> display ont info by-sn " + sn, "dim")
    if not reg:
        return False, "7. verify", "All 3 commands were sent but 'display ont info by-sn' does not show the ONU. Please look at the OLT."
    for key in ("F/S/P", "ONT-ID", "Run state", "Config state", "Description"):
        m = re.search(rf"(?im)^\s*{re.escape(key)}\s*:\s*(.+)$", out)
        if m:
            log(f"   {key}: {m.group(1).strip()}", "ok")
    return True, "", ""


def hw_del_commands(pl):
    """Delete order of the PDF: (1) config mode: undo service-port, (2) 'interface gpon 0/1': ont delete."""
    return ([f"undo service-port port {HW_VLAN_FRAME}/{HW_VLAN_SLOT}/{pl['pon']} ont {pl['onu']}"],
            [f"ont delete {pl['pon']} {pl['onu']}"])


def hw_ont_info(sh, olt, pon, onu):
    """Read only: 'display ont info <PON> <ONU>' inside 'interface gpon 0/1'. -> dict(exists, sn, desc, state, raw)"""
    run_ctl(sh, olt, f"interface gpon {HW_VLAN_FRAME}/{HW_VLAN_SLOT}")
    try:
        out = run_show(sh, olt, f"display ont info {int(pon)} {int(onu)}") or ""
    finally:
        run_ctl(sh, olt, "quit")

    def fld(name):
        m = re.search(rf"(?im)^\s*{name}\s*:\s*(.+)$", out)
        return m.group(1).strip() if m else ""
    exists = (not DEV_ERR_RE.search(out) and not re.search(r"(?i)does not exist|failure", out)
              and bool(re.search(r"(?i)F/S/P|ONT-ID|Run state", out)))
    return {"exists": exists, "sn": fld("SN"), "desc": fld("Description"), "state": fld("Run state"), "raw": out}


def hw_vlan_delete(sh, olt, pl, log, step):
    """Delete one ONU: undo service-port port 0/1/<PON> ont <ONU> (config mode, y/n auto), then ont delete (interface gpon 0/1), then verify.
    -> (ok, failed_step, detail). The service-port is only removed when it really belongs to this PON / ONU."""
    undo, dele = hw_del_commands(pl)
    pon, onu = pl["pon"], pl["onu"]
    port = f"{HW_VLAN_FRAME}/{HW_VLAN_SLOT}/{pon}"
    step("Step 1/4: checking the service-port of this ONU ...")
    out = run_show(sh, olt, f"display service-port port {port} ont {onu}") or ""
    log(f"> display service-port port {port} ont {onu}", "dim")
    has_sp = not hw_sp_free(out)
    log("This ONU has service-port(s)." if has_sp else "This ONU has no service-port: undo is skipped.", "ok")
    if has_sp:
        step("Step 2/4: undo service-port (the OLT asks y/n, the app answers y; it can take a while) ...")
        out = run_prov(sh, olt, undo[0], confirm=True, timeout=180) or ""
        log(f"> {undo[0]}", "dim")
        if HW_CFG_FAIL.search(out):
            log((out.strip() or "(no output)")[-400:], "err")
            return False, "2. undo service-port", f"{undo[0]}\n\nOLT said: {out.strip()[-400:]}\n\nThe ONU was NOT deleted."
        left = run_show(sh, olt, f"display service-port port {port} ont {onu}") or ""
        if not hw_sp_free(left):
            return False, "2. undo service-port", "The OLT still lists a service-port for this ONU after the undo. The ONU was NOT deleted."
        log("service-port(s) removed.", "ok")
    step("Step 3/4: ont delete ...")
    run_ctl(sh, olt, f"interface gpon {HW_VLAN_FRAME}/{HW_VLAN_SLOT}")
    try:
        out = run_prov(sh, olt, dele[0], timeout=60) or ""
    finally:
        run_ctl(sh, olt, "quit")
    log(f"> {dele[0]}", "dim")
    if HW_CFG_FAIL.search(out) or not re.search(r"success:\s*[1-9]", out):
        log((out.strip() or "(no output)")[:400], "err")
        extra = "\n\nThe service-port(s) of this ONU WERE already removed." if has_sp else ""
        return False, "3. ont delete", f"{dele[0]}\n\nOLT said: {out.strip()[:400] or '(no output)'}{extra}"
    log((out.strip() or "(done)")[:400], "ok")
    step("Step 4/4: verifying ...")
    info = hw_ont_info(sh, olt, pon, onu)
    log(f"> display ont info {pon} {onu}", "dim")
    if info["exists"]:
        return False, "4. verify", f"The OLT still shows ONU {onu} on PON {pon}. Please look at the OLT."
    log(f"OK: ONU {onu} is not on PON {pon} any more.", "ok")
    return True, "", ""


class HwVlanWindow:
    """Huawei only, 3 clicks:
       1. Auto Find  -> 'display ont autofind all' (which PON the field team used)
       2. pick the ONU -> 'display ont info summary <PON>' (free ONU IDs); you pick the ONU ID and type the User ID
       3. Add        -> everything else is automatic (checks, ont add, native-vlan, service-port, verify)."""

    def __init__(self, app):
        self.app = app
        self.busy = False
        self._sh, self._sh_key, self._sh_t = None, None, 0.0     # the kept SSH session (see _sess)
        self.found = []                      # autofind rows
        self.items = {}                      # tree row id -> {"af": autofind row, "reg": where it is added / None, "err": ""}
        self.row = None                      # the picked autofind row
        self.free = []
        win = self.win = tk.Toplevel(app)
        win.title("Huawei VLAN  (Huawei OLT only)")
        win.bind("<Destroy>", lambda e: self._drop() if e.widget is win else None)
        win.geometry("980x860")
        self.olts = sorted([o for o in app.olts if o.get("vendor") == "huawei"], key=lambda o: natural_key(o["name"]))
        self.olt_var, self.uid_var, self.onu_var = tk.StringVar(), tk.StringVar(), tk.StringVar()
        self.eth_var = tk.StringVar(value="1")           # ONU Ethernet port for native-vlan: always 1, change only for a 2 / 4 port ONU
        cust = getattr(getattr(app, "erp", None), "cust", None) or {}
        self.uid_var.set(str(cust.get("user_id", "") or "").strip())

        # ---- OLT
        top = tk.Frame(win)
        top.pack(fill="x", padx=10, pady=(10, 4))
        names = [o["name"] for o in self.olts]
        tk.Label(top, text="Huawei OLT:").pack(side="left")
        self.olt_box = ttk.Combobox(top, textvariable=self.olt_var, values=names, state="readonly", width=32)
        self.olt_box.pack(side="left", padx=6)
        sel = [o["name"] for o in app.selected_olts() if o.get("vendor") == "huawei"]
        if sel:
            self.olt_var.set(sel[0])
        elif names:
            self.olt_var.set(names[0])
        self.olt_box.bind("<<ComboboxSelected>>", lambda _e: self.reset_all())

        # ---- step 1
        f1 = tk.LabelFrame(win, text="Step 1 - Auto Find (is the ONU connected?)", padx=8, pady=6)
        f1.pack(fill="x", padx=10, pady=4)
        self.find_btn = tk.Button(f1, text="1. Auto Find", bg="#1d4ed8", fg="white", width=16, command=self.find)
        self.find_btn.pack(side="left")
        tk.Label(f1, text="finds the ONUs and checks if each one is already added. Click a row in the list.",
                 fg="#6b7280").pack(side="left", padx=10)
        tf = tk.Frame(win)
        tf.pack(fill="x", padx=10)
        cols = (("fsp", "Found PON", 75), ("sn", "ONU MAC / SN", 265), ("status", "Status", 95),
                ("apon", "Added PON", 80), ("onu", "ONU ID", 55), ("uid", "User ID (desc)", 120),
                ("state", "State", 60), ("time", "Autofind time", 150))
        self.tree = ttk.Treeview(tf, columns=tuple(c for c, _t, _w in cols), show="headings", height=5,
                                 selectmode="browse")
        for c, t, w in cols:
            self.tree.heading(c, text=t)
            self.tree.column(c, width=w, anchor="w")
        sy = ttk.Scrollbar(tf, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sy.set)
        sy.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="x", expand=True)
        self.tree.tag_configure("added", foreground="#b91c1c")
        self.tree.tag_configure("new", foreground="#15803d")
        self.tree.bind("<<TreeviewSelect>>", lambda _e: self.on_pick())
        rf = tk.Frame(win)
        rf.pack(fill="x", padx=10, pady=(4, 0))
        self.rowdel_btn = tk.Button(rf, text="Delete selected ONU", bg="#b91c1c", fg="white", width=20,
                                    state="disabled", command=self.delete_row_click)
        self.rowdel_btn.pack(side="left")
        tk.Label(rf, text="for a red (already added) row. It asks you to confirm first.",
                 fg="#6b7280").pack(side="left", padx=10)

        # ---- step 2
        f2 = tk.LabelFrame(win, text="Step 2 - choose ONU ID and type User ID", padx=8, pady=6)
        f2.pack(fill="x", padx=10, pady=4)
        tk.Label(f2, text="Free ONU ID:").grid(row=0, column=0, sticky="e")
        self.onu_box = ttk.Combobox(f2, textvariable=self.onu_var, values=[], state="disabled", width=8)
        self.onu_box.grid(row=0, column=1, sticky="w", padx=4, pady=2)
        self.onu_box.bind("<<ComboboxSelected>>", lambda _e: self.refresh_plan())
        self.free_lbl = tk.Label(f2, text="(pick an ONU in the list above)", fg="#6b7280", anchor="w", justify="left",
                                 wraplength=620)
        self.free_lbl.grid(row=0, column=2, sticky="w", padx=8)
        tk.Label(f2, text="User ID (desc):").grid(row=1, column=0, sticky="e")
        tk.Entry(f2, textvariable=self.uid_var, width=24).grid(row=1, column=1, columnspan=2, sticky="w", padx=4, pady=2)
        self.uid_var.trace_add("write", lambda *_a: self.refresh_plan())
        tk.Label(f2, text="ONU eth port:").grid(row=2, column=0, sticky="e")
        self.eth_box = ttk.Combobox(f2, textvariable=self.eth_var, values=[str(i) for i in range(1, 9)], state="normal", width=4)   # you can type or pick
        self.eth_box.grid(row=2, column=1, sticky="w", padx=4, pady=2)
        self.eth_box.bind("<<ComboboxSelected>>", lambda _e: self.refresh_plan())
        self.eth_var.trace_add("write", lambda *_a: self.refresh_plan())      # typing also updates the plan
        tk.Label(f2, text="Always 1. Change it only if the ONU has more ports (2 port ONU: 2, 4 port ONU: 4).",
                 fg="#6b7280", anchor="w").grid(row=2, column=2, sticky="w", padx=8)

        # ---- step 3
        bf = tk.Frame(win)
        bf.pack(fill="x", padx=10, pady=4)
        self.add_btn = tk.Button(bf, text="3. Add ONU + VLAN", bg="#15803d", fg="white", width=20, state="disabled",
                                 command=self.add)
        self.add_btn.pack(side="left")
        self.status = tk.Label(bf, text="Press 1. Auto Find.", fg="#374151", anchor="w")
        self.status.pack(side="left", padx=12)
        self.plan_lbl = tk.Label(win, text="", anchor="w", justify="left", fg="#374151", font=("Consolas", 10))
        self.plan_lbl.pack(fill="x", padx=12, pady=2)

        # ---- PON summary (read only)
        fs = tk.LabelFrame(win, text="PON Summary (display ont info summary)", padx=8, pady=6)
        fs.pack(fill="x", padx=10, pady=4)
        self.spon_var = tk.StringVar()
        tk.Label(fs, text="PON (0-15):").pack(side="left")
        tk.Entry(fs, textvariable=self.spon_var, width=5).pack(side="left", padx=(4, 10))
        self.sum_btn = tk.Button(fs, text="Show Summary", bg="#0f766e", fg="white", width=14, command=self.summary_click)
        self.sum_btn.pack(side="left")
        tk.Label(fs, text="all ONUs of that PON (online / offline) and the free ONU IDs, in a new window",
                 fg="#6b7280").pack(side="left", padx=10)

        # ---- delete
        fd = tk.LabelFrame(win, text="Delete ONU", padx=8, pady=6)
        fd.pack(fill="x", padx=10, pady=4)
        self.dpon_var, self.donu_var = tk.StringVar(), tk.StringVar()
        tk.Label(fd, text="PON (0-15):").pack(side="left")
        tk.Entry(fd, textvariable=self.dpon_var, width=5).pack(side="left", padx=(4, 10))
        tk.Label(fd, text="ONU ID:").pack(side="left")
        tk.Entry(fd, textvariable=self.donu_var, width=5).pack(side="left", padx=(4, 10))
        self.del_btn = tk.Button(fd, text="Delete ONU", bg="#b91c1c", fg="white", width=14, command=self.delete_click)
        self.del_btn.pack(side="left")
        tk.Label(fd, text="undo service-port (config mode), then ont delete (interface gpon 0/1)",
                 fg="#6b7280").pack(side="left", padx=10)

        lf = tk.Frame(win)
        lf.pack(fill="both", expand=True, padx=10, pady=(4, 10))
        self.log_box = tk.Text(lf, wrap="word", font=("Consolas", 9), state="disabled")
        ls = ttk.Scrollbar(lf, orient="vertical", command=self.log_box.yview)
        self.log_box.configure(yscrollcommand=ls.set)
        ls.pack(side="right", fill="y")
        self.log_box.pack(side="left", fill="both", expand=True)
        for t, c in (("head", "#1d4ed8"), ("ok", "#15803d"), ("err", "#b91c1c"), ("dim", "#6b7280")):
            self.log_box.tag_config(t, foreground=c)
        if not self.olts:
            self.log("No Huawei OLT in the app.", "err")
            self.find_btn.config(state="disabled")

    # ---------------------------------------------------------------- helpers
    def alive(self):
        try:
            return bool(self.win.winfo_exists())
        except Exception:
            return False

    # ---- one login for the whole job (Auto Find -> pick ONU -> Add reuse the same SSH session)
    def _sess(self, olt, user, pw):
        """Reuse the session of the last step when it is the same OLT + user, idle < HW_SESSION_IDLE s and it still
        answers an Enter with a prompt. Otherwise log in again. The session is taken out while a job uses it."""
        sh, key = self._sh, self._sh_key
        self._sh = None
        if sh is not None:
            ok = key == (olt["name"], user) and time.time() - self._sh_t < HW_SESSION_IDLE
            if ok:
                try:
                    sh.buf = ""
                    sh.send("")
                    i, _t = sh.read_until([PROMPT], 3)
                    ok = i == 0
                except Exception:
                    ok = False
            if ok:
                return sh
            try:
                sh.close()
            except Exception:
                pass
        sh, _p = open_session(olt, user, pw)
        self._sh_key = (olt["name"], user)
        return sh

    def _release(self, sh, clean):
        """Keep the session for the next step only when the job ended cleanly (prompt / mode is known). Else close it."""
        if sh is None:
            return
        if clean and self.alive():
            self._sh, self._sh_t = sh, time.time()
            return
        try:
            sh.close()
        except Exception:
            pass

    def _drop(self):
        sh, self._sh = self._sh, None
        if sh is not None:
            try:
                sh.close()
            except Exception:
                pass

    def log(self, text, tag=None):
        if not self.alive():
            return
        b = self.log_box
        b.config(state="normal")
        b.insert("end", f"{datetime.now():%H:%M:%S}  {text}\n", tag or ())
        b.see("end")
        b.config(state="disabled")

    def set_status(self, text):
        if self.alive():
            self.status.config(text=text)

    def set_busy(self, b):
        self.busy = b
        self.find_btn.config(state="disabled" if b or not self.olts else "normal")
        self.del_btn.config(state="disabled" if b or not self.olts else "normal")
        self.sum_btn.config(state="disabled" if b or not self.olts else "normal")
        if b:
            self.add_btn.config(state="disabled")
        else:
            self.refresh_plan()
        self.update_rowdel()

    def selected_item(self):
        sel = self.tree.selection()
        return self.items.get(sel[0]) if sel else None

    def update_rowdel(self):
        """The red button under the list works only for an added ONU on gpon 0/1 (the delete commands use 0/1)."""
        it = self.selected_item()
        ok = bool(it and it["reg"] and it["reg"]["fsp"].startswith(f"{HW_VLAN_FRAME}/{HW_VLAN_SLOT}/") and not self.busy)
        self.rowdel_btn.config(state="normal" if ok else "disabled")

    def fill_tree(self):
        """items -> the white list. An ONU with several ONU IDs has one row for each ID."""
        self.tree.delete(*self.tree.get_children())
        for iid, it in self.items.items():
            r, reg = it["af"], it["reg"]
            sn = r["sn"]
            if sn.startswith("48575443"):
                sn += f" (HWTC-{sn[8:]})"
            if reg:
                same = [k for k, o in self.items.items() if o["af"] is r and o["reg"]]
                status = "ADDED" if len(same) == 1 else f"ADDED {same.index(iid) + 1} of {len(same)}"
                vals = (reg["fsp"], reg["onu"], reg["desc"] or "-", reg["state"] or "?")
                tag = "added"
            else:
                status, vals = ("NOT CHECKED" if it["err"] else "NEW"), ("", "", "", "")
                tag = () if it["err"] else "new"
            self.tree.insert("", "end", iid=iid, tags=tag,
                             values=(r["fsp"], sn, status) + vals + (r["time"] or "?",))
        self.update_rowdel()

    def delete_row_click(self):
        it = self.selected_item()
        if self.busy or not it or not it["reg"]:
            return
        self.dpon_var.set(it["reg"]["fsp"].split("/")[2])
        self.donu_var.set(str(it["reg"]["onu"]))
        self.delete_click(expect_sn=it["af"]["sn"])

    def current_olt(self):
        olt = next((o for o in self.olts if o["name"] == self.olt_var.get()), None)
        if not olt:
            raise ValueError("Choose a Huawei OLT.")
        problem = "no IP" if not olt.get("host") else olt_proto_problem(olt)
        if problem:
            raise ValueError(f"{olt['name']}: {problem}")
        return olt

    def creds(self):
        pw = self.app.get_password()
        if not pw:
            return None, None
        return self.app.user_var.get().strip() or DEFAULT_USER, pw

    def reset_all(self):
        if self.busy:
            return
        self.found, self.row, self.free = [], None, []
        self.items = {}
        self.tree.delete(*self.tree.get_children())
        self.rowdel_btn.config(state="disabled")
        self.onu_var.set("")
        self.eth_var.set("1")
        self.onu_box.config(values=[], state="disabled")
        self.free_lbl.config(text="(pick an ONU in the list above)")
        self.plan_lbl.config(text="")
        self.set_status("Press 1. Auto Find.")
        self.add_btn.config(state="disabled")

    def row_pon(self):
        """-> PON number of the picked row, or None when it is not on gpon 0/1."""
        if not self.row:
            return None
        f, s, p = self.row["fsp"].split("/")
        return int(p) if (f, s) == (HW_VLAN_FRAME, HW_VLAN_SLOT) else None

    def plan_now(self):
        """-> (plan dict, uid) when everything needed is filled, else (None, reason)."""
        if not self.row:
            return None, "Pick an ONU in the list."
        pon = self.row_pon()
        if pon is None:
            return None, f"{self.row['fsp']} is not on gpon {HW_VLAN_FRAME}/{HW_VLAN_SLOT}: this tool cannot add it."
        if not self.onu_var.get().strip().isdigit():
            return None, "Choose a free ONU ID."
        uid = self.uid_var.get().strip()
        if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,32}", uid):
            return None, "Type the User ID (1-32 letters / digits / _ . -)."
        try:
            return hw_vlan_plan(pon, int(self.onu_var.get()), eth=self.eth_var.get().strip(), olt_name=self.olt_var.get()), uid
        except ValueError as e:
            return None, str(e)

    def refresh_plan(self):
        if self.busy or not self.alive():
            return
        pl, uid = self.plan_now()
        if pl:
            self.plan_lbl.config(text=f"PON {pl['pon']}  ONU {pl['onu']}  VLAN {pl['vlan']}  "
                                      f"service-port {pl['sp']}  gemport {pl['gem']}  eth {pl['eth']}\nUser ID {uid}   SN {self.row['sn']}")
            self.add_btn.config(state="normal")
            self.set_status("Ready. Press 3. Add ONU + VLAN.")
        else:
            self.plan_lbl.config(text="")
            self.add_btn.config(state="disabled")
            if self.row:
                self.set_status(uid)

    # ---------------------------------------------------------------- step 1: autofind
    def find(self):
        if self.busy:
            return
        try:
            olt = self.current_olt()
        except ValueError as e:
            messagebox.showwarning("Huawei VLAN", str(e), parent=self.win)
            return
        user, pw = self.creds()
        if not pw:
            return
        self.reset_all()
        self.set_busy(True)
        self.set_status("Auto Find ...")
        self.log(f"=== Auto Find: {olt['name']} ===", "head")
        threading.Thread(target=self._find_worker, args=(olt, user, pw), daemon=True).start()

    def _find_worker(self, olt, user, pw):
        post, sh, clean = self.app.post, None, False
        try:
            sh = self._sess(olt, user, pw)
            rows = parse_autofind(run_show(sh, olt, "display ont autofind all"))
            regs, errors, warns = {}, {}, []
            if rows:
                try:
                    sns = list(dict.fromkeys(r["sn"] for r in rows))
                    regs, errors, warns = hw_find_regs(sh, olt, sns, lambda t: post(self.set_status, t))
                    clean = True
                except Exception as e:                          # keep the autofind list, only the check failed
                    errors = {r["sn"]: err_text(e) for r in rows}
            else:
                clean = True
            post(self._find_done, rows, None, regs, errors, warns)
        except Exception as e:
            post(self._find_done, [], err_text(e))
        finally:
            self._release(sh, clean)

    def _find_done(self, rows, err, regs=None, errors=None, warns=()):
        self.set_busy(False)
        if not self.alive():
            return
        if err:
            self.set_status("Auto Find failed.")
            self.log(err, "err")
            messagebox.showerror("Huawei VLAN", f"Auto Find failed:\n\n{err}", parent=self.win)
            return
        if not rows:
            self.set_status("No ONU in autofind.")
            self.log("No ONU found. The field team has not connected it yet, or it is already added. "
                     "Check the fibre / SN and press Auto Find again.", "err")
            return
        self.found = rows
        regs, errors = regs or {}, errors or {}
        self.items = {}
        for r in rows:
            found = regs.get(r["sn"]) or []
            error = "" if found else errors.get(r["sn"], "")
            for reg in found or [None]:
                self.items[str(len(self.items))] = {"af": r, "reg": reg, "err": error}
            self.log(f"Found: PON {r['fsp']}   SN {r['sn']}   since {r['time'] or '?'}", "ok")
            for reg in found:
                self.log(f"   ALREADY ADDED: PON {reg['fsp']}  ONU ID {reg['onu']}  User ID {reg['desc'] or '-'}  "
                         f"state {reg['state'] or '?'}", "err")
            if len(found) > 1:
                self.log(f"   This SN has {len(found)} ONU IDs.", "err")
            if error:
                self.log(f"   Could not check if it is added: {error}", "err")
        for w in warns:
            self.log(w, "err")
        self.fill_tree()
        if len(self.items) == 1:                             # only one row: pick it for the user
            self.tree.selection_set("0")
        else:
            added = sum(1 for it in self.items.values() if it["reg"])
            self.set_status(f"{len(rows)} ONU found, {added} added ID(s). Click a row.")

    # ---------------------------------------------------------------- step 2: free ONU IDs
    def on_pick(self):
        if self.busy:
            return
        it = self.selected_item()
        self.update_rowdel()
        if not it:
            return
        self.free = []
        self.onu_var.set("")
        self.eth_var.set("1")
        self.onu_box.config(values=[], state="disabled")
        reg = it["reg"]
        if reg:                                              # already added: show it, nothing to add
            self.row = None
            pon_no = reg["fsp"].split("/")[2]
            self.spon_var.set(pon_no)
            self.dpon_var.set(pon_no)
            self.donu_var.set(str(reg["onu"]))
            self.plan_lbl.config(text="")
            self.add_btn.config(state="disabled")
            self.free_lbl.config(text=f"ALREADY added: PON {reg['fsp']}, ONU ID {reg['onu']}, User ID {reg['desc'] or '-'}")
            self.set_status("Already added. Use 'Delete selected ONU' to remove it.")
            return
        self.row = it["af"]
        pon = self.row_pon()
        if pon is not None:
            self.spon_var.set(str(pon))
        if pon is None:
            msg = f"{self.row['fsp']} is not on gpon {HW_VLAN_FRAME}/{HW_VLAN_SLOT}: this tool cannot add it."
            self.free_lbl.config(text=msg)
            self.log(msg, "err")
            self.refresh_plan()
            return
        if pon > HW_VLAN_MAX_PON:
            msg = f"PON {pon} is not in the VLAN table (PON 0 to {HW_VLAN_MAX_PON})."
            self.row = None
            self.free_lbl.config(text=msg)
            self.log(msg, "err")
            return
        try:
            olt = self.current_olt()
        except ValueError as e:
            messagebox.showwarning("Huawei VLAN", str(e), parent=self.win)
            return
        user, pw = self.creds()
        if not pw:
            return
        self.set_busy(True)
        self.set_status(f"Reading free ONU IDs of PON {pon} ...")
        self.free_lbl.config(text="reading ...")
        self.log(f"=== Free ONU IDs: PON {pon} ===", "head")
        threading.Thread(target=self._ids_worker, args=(olt, self.row, pon, user, pw), daemon=True).start()

    def _ids_worker(self, olt, row, pon, user, pw):
        post, sh, clean = self.app.post, None, False
        try:
            sh = self._sess(olt, user, pw)
            reg, _o = hw_by_sn(sh, olt, row["sn"])
            info = hw_find_free_ids(sh, olt, pon)
            clean = True
            post(self._ids_done, row, pon, reg, info, None)
        except Exception as e:
            post(self._ids_done, row, pon, False, None, err_text(e))
        finally:
            self._release(sh, clean)

    def _ids_done(self, row, pon, reg, info, err):
        self.set_busy(False)
        if not self.alive() or row is not self.row:
            return
        if err:
            self.free_lbl.config(text="could not read the ONU list")
            self.set_status("Failed to read free ONU IDs.")
            self.log(err, "err")
            messagebox.showerror("Huawei VLAN", f"Could not read free ONU IDs of PON {pon}:\n\n{err}", parent=self.win)
            return
        if reg:
            msg = "This ONU is ALREADY added on the OLT (by-sn found it). Nothing to do."
            self.row = None
            self.free_lbl.config(text=msg)
            self.set_status(msg)
            self.log(msg, "err")
            return
        self.free = info["free"]
        head = (f"PON {pon}: {info['total']} ONU" + (f" ({info['online']} online)" if info["online"] is not None else "")
                + ".  Free IDs: ")
        txt = head + (", ".join(map(str, self.free[:40])) + (" ..." if len(self.free) > 40 else "") if self.free else "none")
        self.free_lbl.config(text=txt)
        self.log(txt, "ok" if self.free else "err")
        if info["warn"]:
            self.log(info["warn"], "err")
        if not self.free:
            self.set_status(f"PON {pon} has no free ONU ID (1-{HW_ONU_MAX}).")
            return
        self.onu_box.config(values=[str(i) for i in self.free], state="readonly")
        self.onu_var.set(str(self.free[0]))                  # the first free ID; you can choose another one
        self.refresh_plan()

    # ---------------------------------------------------------------- step 3: add (all automatic)
    def add(self):
        if self.busy:
            return
        pl, uid = self.plan_now()
        if not pl:
            messagebox.showwarning("Huawei VLAN", str(uid), parent=self.win)
            return
        try:
            olt = self.current_olt()
        except ValueError as e:
            messagebox.showwarning("Huawei VLAN", str(e), parent=self.win)
            return
        sn = self.row["sn"]
        inner, outer = hw_vlan_commands(pl, sn, uid)
        if not messagebox.askyesno(
                "Huawei VLAN - confirm",
                f"Add this ONU on {olt['name']}?\n\nPON {pl['pon']}   ONU ID {pl['onu']}   VLAN {pl['vlan']}\n"
                f"User ID {uid}\nSN {sn}\n\ninterface gpon 0/1\n  " + "\n  ".join(inner)
                + "\n  quit\n" + outer[0]
                + "\n(if that service-port number is already used, the same command is sent again without the number)"
                + "\n\nThis changes the OLT configuration.",
                icon="warning", default="no", parent=self.win):
            return
        user, pw = self.creds()
        if not pw:
            return
        row = self.row
        self.set_busy(True)
        self.log(f"=== Add: {olt['name']}  PON {pl['pon']}  ONU {pl['onu']}  VLAN {pl['vlan']}  user {uid} ===", "head")
        audit(olt["name"], f"Huawei VLAN add started: pon {pl['pon']} onu {pl['onu']} vlan {pl['vlan']}")
        threading.Thread(target=self._add_worker, args=(olt, pl, sn, uid, row, user, pw), daemon=True).start()

    def _add_worker(self, olt, pl, sn, uid, row, user, pw):
        post, sh, clean = self.app.post, None, False
        res = (False, "connection", "")
        try:
            sh = self._sess(olt, user, pw)
            res = hw_vlan_provision(sh, olt, pl, sn, uid, lambda t, tag=None: post(self.log, t, tag),
                                    lambda t: post(self.set_status, t))
            clean = bool(res[0])
        except Exception as e:
            res = (False, "an unexpected error", err_text(e))
        finally:
            self._release(sh, clean)
        post(self._add_done, res, pl, uid, row)

    def _add_done(self, res, pl, uid, row):
        ok, step, detail = res
        self.set_busy(False)
        if not self.alive():
            return
        if ok:
            self.log(f"DONE: user {uid}  ONU {pl['onu']}  PON {pl['pon']}  VLAN {pl['vlan']}.", "ok")
            self.set_status("Done.")
            messagebox.showinfo("Huawei VLAN", f"Done.\n\nUser {uid}\nPON {pl['pon']}  ONU {pl['onu']}\n"
                                               f"VLAN {pl['vlan']}", parent=self.win)
            try:                                              # this ONU is not in autofind any more
                self.items = {k: it for k, it in self.items.items() if it["af"] is not row}
                self.fill_tree()
            except Exception:
                pass
            self.row, self.free = None, []
            self.onu_var.set("")
            self.eth_var.set("1")
            self.onu_box.config(values=[], state="disabled")
            self.free_lbl.config(text="(pick the next ONU, or press 1. Auto Find)")
            self.plan_lbl.config(text="")
            self.add_btn.config(state="disabled")
            return
        self.log(f"STOPPED at step {step}: {detail}", "err")
        self.log("Nothing was rolled back automatically. Look at the OLT before you try again.", "err")
        self.set_status(f"Stopped at {step}.")
        messagebox.showerror("Huawei VLAN - stopped",
                             f"Failed at: {step}\n\n{detail}\n\nNothing was rolled back automatically.", parent=self.win)
        self.add_btn.config(state="disabled")

    # ---------------------------------------------------------------- PON Summary (read only)
    def summary_click(self):
        if self.busy:
            return
        pon = self.spon_var.get().strip()
        if not pon.isdigit() or not 0 <= int(pon) <= HW_VLAN_MAX_PON:
            messagebox.showwarning("Huawei VLAN", f"Type a PON number (0 to {HW_VLAN_MAX_PON}).", parent=self.win)
            return
        try:
            olt = self.current_olt()
        except ValueError as e:
            messagebox.showwarning("Huawei VLAN", str(e), parent=self.win)
            return
        user, pw = self.creds()
        if not pw:
            return
        self.set_busy(True)
        self.set_status(f"Reading the summary of PON {pon} ...")
        self.log(f"=== Summary: {olt['name']}  PON {pon} ===", "head")
        threading.Thread(target=self._sum_worker, args=(olt, int(pon), user, pw), daemon=True).start()

    def _sum_worker(self, olt, pon, user, pw):
        post, sh, clean = self.app.post, None, False
        try:
            sh = self._sess(olt, user, pw)
            run_ctl(sh, olt, f"interface gpon {HW_VLAN_FRAME}/{HW_VLAN_SLOT}")
            try:
                out = run_show(sh, olt, f"display ont info summary {pon}") or ""
            finally:
                run_ctl(sh, olt, "quit")
            clean = True
            post(self._sum_done, olt, pon, out, None)
        except Exception as e:
            post(self._sum_done, olt, pon, "", err_text(e))
        finally:
            self._release(sh, clean)

    def _sum_done(self, olt, pon, out, err):
        self.set_busy(False)
        if not self.alive():
            return
        if err:
            self.set_status("Summary failed.")
            self.log(err, "err")
            messagebox.showerror("Huawei VLAN", f"Summary failed:\n\n{err}", parent=self.win)
            return
        used, total, online = parse_summary_ids(out)
        free = [i for i in range(HW_ONU_MIN, HW_ONU_MAX + 1) if i not in used]
        head = (f"{olt['name']}   PON {pon}   " + (f"{total} ONU" if total is not None else f"{len(used)} ONU")
                + (f" ({online} online)" if online is not None else "")
                + "\nFree ONU IDs (1-%d): %s" % (HW_ONU_MAX, ", ".join(map(str, free)) or "none"))
        self.set_status(f"Summary of PON {pon} is open.")
        self.log(head.replace("\n", "   "), "ok")
        w = getattr(self, "_sum_win", None)
        try:
            alive = w is not None and w.winfo_exists()
        except Exception:
            alive = False
        if not alive:
            w = self._sum_win = tk.Toplevel(self.win)
            w.geometry("900x620")
            self._sum_head = tk.Label(w, anchor="w", justify="left", wraplength=860, font=("Consolas", 10), fg="#1d4ed8")
            self._sum_head.pack(fill="x", padx=10, pady=(8, 2))
            fr = tk.Frame(w)
            fr.pack(fill="both", expand=True, padx=10, pady=(2, 10))
            self._sum_text = tk.Text(fr, wrap="none", font=("Consolas", 9), state="disabled")
            sy = ttk.Scrollbar(fr, orient="vertical", command=self._sum_text.yview)
            sx = ttk.Scrollbar(fr, orient="horizontal", command=self._sum_text.xview)
            self._sum_text.configure(yscrollcommand=sy.set, xscrollcommand=sx.set)
            sy.pack(side="right", fill="y")
            sx.pack(side="bottom", fill="x")
            self._sum_text.pack(side="left", fill="both", expand=True)
            self._sum_text.tag_config("off", foreground="#b91c1c")
            self._sum_text.tag_config("on", foreground="#15803d")
        w.title(f"PON {pon} summary - {olt['name']}")
        w.lift()
        self._sum_head.config(text=head)
        t = self._sum_text
        t.config(state="normal")
        t.delete("1.0", "end")
        for line in (out or "(no output)").splitlines():
            tag = "off" if re.search(r"\boffline\b", line, re.I) else ("on" if re.search(r"\bonline\b", line, re.I) else ())
            t.insert("end", line + "\n", tag)
        t.config(state="disabled")

    # ---------------------------------------------------------------- Delete ONU
    def delete_click(self, expect_sn=None):
        if self.busy:
            return
        pon, onu = self.dpon_var.get().strip(), self.donu_var.get().strip()
        if not (pon.isdigit() and onu.isdigit()):
            messagebox.showwarning("Huawei VLAN", "Type the PON number and the ONU ID (numbers).", parent=self.win)
            return
        try:
            olt = self.current_olt()
            pl = hw_vlan_plan(int(pon), int(onu), olt_name=self.olt_var.get())
        except ValueError as e:
            messagebox.showwarning("Huawei VLAN", str(e), parent=self.win)
            return
        user, pw = self.creds()
        if not pw:
            return
        pl["expect_sn"] = expect_sn                          # set when the delete comes from a row of the list
        self.set_busy(True)
        self.set_status("Reading the ONU before delete ...")
        self.log(f"=== Delete: {olt['name']}  PON {pl['pon']}  ONU {pl['onu']} ===", "head")
        threading.Thread(target=self._del_info_worker, args=(olt, pl, user, pw), daemon=True).start()

    def _del_info_worker(self, olt, pl, user, pw):
        post, sh, clean = self.app.post, None, False
        try:
            sh = self._sess(olt, user, pw)
            info = hw_ont_info(sh, olt, pl["pon"], pl["onu"])
            clean = True
            post(self._del_info_done, olt, pl, info, None, user, pw)
        except Exception as e:
            post(self._del_info_done, olt, pl, None, err_text(e), user, pw)
        finally:
            self._release(sh, clean)

    def _del_info_done(self, olt, pl, info, err, user, pw):
        self.set_busy(False)
        if not self.alive():
            return
        if err:
            self.set_status("Could not read the ONU.")
            self.log(err, "err")
            messagebox.showerror("Huawei VLAN", f"Could not read the ONU:\n\n{err}", parent=self.win)
            return
        if not info["exists"]:
            msg = f"ONU {pl['onu']} does not exist on PON {pl['pon']}. Nothing to delete."
            self.set_status(msg)
            self.log(msg, "err")
            return
        if pl.get("expect_sn") and hw_sn_key((info["sn"].split() or [""])[0]) != hw_sn_key(pl["expect_sn"]):
            msg = (f"PON {pl['pon']} ONU {pl['onu']} now has SN {info['sn'] or '?'}, not {pl['expect_sn']}. "
                   "Nothing was deleted. Press 1. Auto Find again.")
            self.set_status("SN does not match. Not deleted.")
            self.log(msg, "err")
            messagebox.showwarning("Huawei VLAN", msg, parent=self.win)
            return
        self.log(f"Found: SN {info['sn'] or '?'}   User ID (desc) {info['desc'] or '?'}   state {info['state'] or '?'}", "ok")
        undo, dele = hw_del_commands(pl)
        if not messagebox.askyesno(
                "Huawei VLAN - DELETE ONU",
                f"DELETE this ONU from {olt['name']}?\n\nPON {pl['pon']}   ONU ID {pl['onu']}\n"
                f"SN {info['sn'] or '?'}\nUser ID {info['desc'] or '?'}   state {info['state'] or '?'}\n\n"
                + "\n".join(undo) + f"\ninterface gpon 0/1\n  " + "\n  ".join(dele) + "\n  quit\n\n"
                "The OLT will ask y/n for the undo; the app answers y after this confirm.\nThe customer's internet stops. This cannot be undone.",
                icon="warning", default="no", parent=self.win):
            self.set_status("Delete cancelled.")
            return
        self.set_busy(True)
        audit(olt["name"], f"Huawei VLAN delete started: pon {pl['pon']} onu {pl['onu']}")
        threading.Thread(target=self._del_worker, args=(olt, pl, user, pw), daemon=True).start()

    def _del_worker(self, olt, pl, user, pw):
        post, sh, clean = self.app.post, None, False
        res = (False, "connection", "")
        try:
            sh = self._sess(olt, user, pw)
            res = hw_vlan_delete(sh, olt, pl, lambda t, tag=None: post(self.log, t, tag),
                                 lambda t: post(self.set_status, t))
            clean = bool(res[0])
        except Exception as e:
            res = (False, "an unexpected error", err_text(e))
        finally:
            self._release(sh, clean)
        post(self._del_done, res, pl)

    def drop_reg(self, pon, onu):
        """A deleted ONU ID leaves the list. When the SN has no ID left, its row becomes NEW (it can be added)."""
        fsp = f"{HW_VLAN_FRAME}/{HW_VLAN_SLOT}/{pon}"
        gone = [k for k, it in self.items.items() if it["reg"] and (it["reg"]["fsp"], it["reg"]["onu"]) == (fsp, onu)]
        if not gone:
            return
        for k in gone:
            it = self.items[k]
            if any(o["af"] is it["af"] and o is not it for o in self.items.values()):
                del self.items[k]
            else:
                it["reg"] = None
        self.fill_tree()
        self.free_lbl.config(text="(pick a row in the list above)")

    def _del_done(self, res, pl):
        ok, step, detail = res
        self.set_busy(False)
        if not self.alive():
            return
        if ok:
            self.log(f"DONE: ONU {pl['onu']} deleted from PON {pl['pon']} (its service-port removed).", "ok")
            self.set_status("Deleted.")
            self.drop_reg(pl["pon"], pl["onu"])
            messagebox.showinfo("Huawei VLAN", f"Deleted.\n\nPON {pl['pon']}  ONU {pl['onu']}", parent=self.win)
            return
        self.log(f"STOPPED at step {step}: {detail}", "err")
        self.set_status(f"Delete stopped at {step}.")
        messagebox.showerror("Huawei VLAN - stopped", f"Failed at: {step}\n\n{detail}", parent=self.win)


# ======================================================================================
# Mikrotik (RouterOS over SSH), READ ONLY: PPPoE online/offline, bandwidth, ping of one customer
# ======================================================================================
MT_KEYRING = "olt_finder_mikrotik"
# name, IP, SSH port  (only ROUTER-1 for now; add the others here when their SSH is ready)
MT_ROUTERS = [tuple(x) for x in CONFIG.get("mikrotik_routers", [])]


def mt_router(name, ip, port):
    """Checks one router row. -> (name, ip, port) or ValueError with a short message."""
    name, ip, port = str(name).strip(), str(ip).strip(), str(port).strip()
    if not name:
        raise ValueError("Type a name.")
    parts = ip.split(".")
    if len(parts) != 4 or not all(x.isdigit() and int(x) <= 255 for x in parts):
        raise ValueError("The IP address is not valid.")
    if not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError("The SSH port must be a number (1-65535).")
    return name, ip, int(port)


def mt_load_routers(settings):
    """Puts the saved router list (if there is one) into MT_ROUTERS."""
    rows = []
    for r in settings.get("mikrotik_routers") or []:
        try:
            rows.append(mt_router(*r))
        except (ValueError, TypeError):
            pass
    if rows:
        MT_ROUTERS[:] = rows


class MtError(Exception):
    pass


class MtLoginError(MtError):
    pass


class MikrotikSsh:
    """Read only RouterOS commands over SSH (needs paramiko)."""

    def __init__(self, host, port, user, password):
        if paramiko is None:
            raise MtError("SSH needs 'pip install paramiko'")
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        known = DATA_DIR / "mikrotik_known_hosts"
        known.touch(exist_ok=True)
        self.client = paramiko.SSHClient()
        self.client.load_host_keys(str(known))                  # remembers the router key
        self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            self.client.connect(host, port=port, username=user + "+cte",   # +cte = plain output
                                password=password, timeout=8, look_for_keys=False, allow_agent=False)
        except paramiko.AuthenticationException:
            self.close()
            raise MtLoginError("wrong password, or this user has no 'ssh' permission")
        except Exception:
            self.close()
            raise

    def close(self):
        self.client.close()

    def run(self, command):
        _, out, err = self.client.exec_command(command, timeout=30)
        return (out.read() + err.read()).decode("utf-8", "replace")

    def active(self, username):
        out = self.run(f':foreach i in=[/ppp active find where name="{username}"] do={{'
                       ':put ("FOUND|" . [/ppp active get $i address] . "|" . '
                       '[/ppp active get $i caller-id] . "|" . [/ppp active get $i uptime])}')
        m = re.search(r"FOUND\|(.*?)\|(.*?)\|(\S*)", out)
        if m:
            return {"address": m[1], "caller-id": m[2], "uptime": m[3]}
        if out.strip():
            raise MtError(out.strip())
        return None


def mt_local_ip(host):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((host, 9))                      # sends nothing, only picks the outgoing interface
        return s.getsockname()[0]
    except OSError:
        return "unknown"
    finally:
        s.close()


def mt_report(api, router, a, username):
    lines = [f"{username}:  ONLINE on {router}",
             f"IP          : {a.get('address', '-')}",
             f"Router MAC  : {a.get('caller-id', '-')}",
             f"Uptime      : {a.get('uptime', '-')}"]
    try:
        out = api.run(f'/interface monitor-traffic "<pppoe-{username}>" once')
        down = re.search(r"(?<!fp-)tx-bits-per-second:\s*(\S+)", out)   # router tx = customer download
        up = re.search(r"(?<!fp-)rx-bits-per-second:\s*(\S+)", out)
        if not (down and up):
            raise MtError(out.strip() or "no output")
        lines += [f"Download    : {down[1]}", f"Upload      : {up[1]}"]
    except Exception as e:
        lines.append(f"Bandwidth   : could not read ({e})")
    try:
        out = api.run(f"/ping {a.get('address')} count=20 interval=100ms")
        p = {}
        for key in ("sent", "received", "packet-loss", "avg-rtt"):
            found = re.findall(key + r"=([^\s%]+)", out)
            p[key] = found[-1] if found else "-"
        if p["sent"] == "-":
            raise MtError(out.strip() or "no output")
        lines.append(f"Ping        : sent {p['sent']}, received {p['received']}, "
                     f"loss {p['packet-loss']}%, avg {p['avg-rtt']}")
    except Exception as e:
        lines.append(f"Ping        : could not ping ({e})")
    return "\n".join(lines)


MT_LIVE_LIMIT = 600                  # seconds: a forgotten Live view stops by itself


def mt_bps(text):
    """'3.2Mbps' -> 3200000.0"""
    m = re.match(r"([\d.]+)\s*([kMG]?)bps", text)
    return float(m[1]) * {"": 1, "k": 1e3, "M": 1e6, "G": 1e9}[m[2]] if m else 0.0


def mt_live(username, user, password, stop, emit):
    """Keeps one SSH session and calls emit(text, down_bps, up_bps) again and again until stop is set."""
    if not re.fullmatch(r"[A-Za-z0-9._@-]+", username):
        emit("Invalid username.", None, None)
        return
    problems, api = [], None
    for name, host, port in MT_ROUTERS:
        try:
            api = MikrotikSsh(host, port, user, password)
            if not api.active(username):
                api.close()
                continue
        except MtLoginError:
            raise
        except Exception as e:                       # this router cannot be used, try the next one
            problems.append(f"{name}: {err_text(e)}")
            if api:
                api.close()
                api = None
            continue
        try:
            sent = got = 0
            end = time.monotonic() + MT_LIVE_LIMIT
            while not stop.is_set() and time.monotonic() < end:
                a = api.active(username)
                if not a:
                    emit(f"{username}:  DISCONNECTED (waiting for it to come back)", 0.0, 0.0)
                    stop.wait(2)
                    continue
                out = api.run(f'/interface monitor-traffic "<pppoe-{username}>" once')
                down = re.search(r"(?<!fp-)tx-bits-per-second:\s*(\S+)", out)
                up = re.search(r"(?<!fp-)rx-bits-per-second:\s*(\S+)", out)
                ping = api.run(f"/ping {a['address']} count=5 interval=100ms")
                s_, r_, rtt = (re.findall(k + r"=([^\s%]+)", ping) for k in ("sent", "received", "avg-rtt"))
                if s_ and r_:
                    sent, got = sent + int(s_[-1]), got + int(r_[-1])
                loss = f"{100 * (sent - got) / sent:.1f}%" if sent else "-"
                emit(f"{username}:  ONLINE on {name}   (live {time.strftime('%H:%M:%S')})\n"
                     f"IP          : {a['address']}\n"
                     f"Router MAC  : {a['caller-id']}\n"
                     f"Uptime      : {a['uptime']}\n"
                     f"Download    : {down[1] if down else '-'}\n"
                     f"Upload      : {up[1] if up else '-'}\n"
                     f"Ping        : avg {rtt[-1] if rtt else '-'}, total sent {sent}, lost {sent - got} ({loss})",
                     mt_bps(down[1]) if down else 0.0, mt_bps(up[1]) if up else 0.0)
                stop.wait(1)
            return
        finally:
            api.close()
    emit(f"{username}:  not found on the routers that answered."
         + ("\nNot checked:\n" + "\n".join(problems) if problems else ""), None, None)


def mt_check(username, user, password, area="", pop=""):
    """Looks for the PPPoE user on the routers. -> text for the screen."""
    if not re.fullmatch(r"[A-Za-z0-9._@-]+", username):       # nothing else goes into a router command
        return "Invalid username."
    problems = []
    for name, host, port in MT_ROUTERS:
        api = None
        try:
            api = MikrotikSsh(host, port, user, password)
            a = api.active(username)
            if a:
                return mt_report(api, name, a, username)
        except MtLoginError:
            raise                                  # a wrong password is not tried on other routers
        except Exception as e:
            problems.append(f"{name}: {err_text(e)}   (this PC: {mt_local_ip(host)})")
        finally:
            if api:
                api.close()
    if problems:
        return ("Could not check. Is SSH on, and this PC allowed in IP > Services > ssh > 'Available From'?\n"
                + "\n".join(problems))
    checked = ", ".join(r[0] for r in MT_ROUTERS)
    return f"{username}:  NOT active (offline) on {checked}. Other routers are not checked."


# PON Monitor: live check of every PON, blinking button and alarm sound (read only)
PON_EVERY, PON_OLD_DAYS = 120, 2       # seconds between rounds; inactive longer than this = old, not a fault


def pon_bdcom_ports(text):
    """'show interface brief' -> {pon: (status, name)}. A long name pushes the status to the next line."""
    ports, last = {}, None
    for line in str(text).splitlines():
        m = re.match(r"\s*gpon0/(\d+)(?![\d:])(.*)", line, re.I)
        if m:
            last, rest = m[1], m[2]
        elif last and not re.match(r"\s*\S*\d/\d", line):
            rest = line
        else:
            last = None
            continue
        st = re.search(r"(?:^|\s)(up|down|shutdown)\s*(?:GPON\b.*)?$", rest)
        if st:
            ports[last] = (st[1], rest[:st.start()].strip() or ports.get(last, ("", ""))[1])
            last = None
        elif last:
            ports[last] = ("?", rest.strip())
    return ports


def pon_kind(entries):
    """A dead port: 'empty' (no ONU), 'old' (all gone long ago) or 'down' (a real fault)."""
    if not entries:
        return "empty"
    times = [e.get("down") for e in entries]
    if all(times) and (datetime.now() - max(times)).days >= PON_OLD_DAYS:
        return "old"
    return "down"


def pon_why(entries):
    """The proof shown next to a dead port."""
    if not entries:
        return "ONU list empty or not readable"
    timed = [e for e in entries if e.get("down")]
    if not timed:
        return f"{len(entries)} ONU, no down time found"
    last = max(timed, key=lambda e: e["down"])
    return f"{len(entries)} ONU, last down {last['down']:%d-%m-%Y %H:%M} {last.get('cause') or ''}".rstrip()


def pon_onus(entries):
    """One line per ONU of a dead port, the latest one first."""
    out = ""
    for e in sorted(entries, key=lambda e: e.get("down") or datetime.min, reverse=True):
        if not (e.get("onu") or e.get("down")):
            continue
        when = f"{e['down']:%d-%m-%Y %H:%M:%S}" if e.get("down") else "time not found"
        out += f"\n        ONU {str(e.get('onu') or '?'):<5}{when:<22}{e.get('cause') or ''}".rstrip()
    return out


def pon_check_olt(olt, user, pw):
    """-> [(pon label, 'up' / 'down' / 'old' / 'empty', note)] ; raises if the OLT cannot be read."""
    vendor = olt.get("vendor", "bdcom")
    sh, _prof = open_session(olt, user, pw)
    out = []
    try:
        if vendor == "vsol":                       # down = it has ONUs and none of them is online
            for p in sh.pons:
                rows = sh.auth(p)
                if any(r["status"].lower() == "online" for r in rows):
                    out.append((f"PON{p}", "up", ""))
                    continue
                kind = "empty"
                if rows:
                    seen = [{"onu": r["onu"], "down": parse_dt(vsol_dt(r.get("dereg", ""))),
                             "cause": vsol_reason(r.get("reason", ""))} for r in sh.status(p)] or [{}]
                    kind = pon_kind(seen)
                out.append((f"PON{p}", kind, f"none online, {pon_why(seen)}{pon_onus(seen)}" if rows else "no ONU"))
        elif vendor == "bdcom":
            ports = pon_bdcom_ports(run_show(sh, olt, "show interface brief"))
            if not ports:
                raise RuntimeError("no PON found in 'show interface brief'")
            for p, (st, name) in ports.items():
                kind, note = "up", name
                if st == "shutdown":
                    kind = "empty"
                elif st != "up":
                    text = run_show(sh, olt, f"show gpon inactive-onu interface gpon 0/{p}")
                    entries = parse_bdcom_inactive(text)
                    kind = pon_kind(entries) if entries or "inactive onu" in text.lower() else "down"
                    note = f"{name}  |  {pon_why(entries)}{pon_onus(entries)}"
                out.append((f"gpon0/{p}", kind, note))
        else:                                      # Huawei, frame 0 slot 1
            run_ctl(sh, olt, "interface gpon 0/1")
            text = run_show(sh, olt, "display port state all")
            found = re.findall(r"F/S/P\s+0/1/(\d+).*?Port state\s+(\w+)", text, re.S)
            if not found:
                raise RuntimeError("no port found in 'display port state all'")
            for p, st in found:
                kind, note = "up", ""
                if st.lower() != "online":
                    info = run_show(sh, olt, f"display ont info summary {p}")
                    entries = parse_huawei_summary(info, f"0/1/{p}")
                    kind = pon_kind(entries) if entries else "empty" if "do not exist" in info.lower() else "down"
                    note = pon_why(entries) + pon_onus(entries)
                out.append((f"0/1/{p}", kind, note))
    finally:
        sh.close()
    return out


def pon_summary(found, day):
    """Top table: per dead PON, when Dying Gasp started and when most ONUs went LOS."""
    rows = []
    for olt, (label, _kind, note) in found:
        onus = re.findall(r"ONU \S+\s+(\d\d-\d\d-\d{4}) (\d\d:\d\d:\d\d)\s*(.*)", note)
        use = day
        if not use and onus:                      # all dates: the day this PON last lost an ONU
            use = max((d for d, _t, _c in onus), key=lambda d: datetime.strptime(d, "%d-%m-%Y"))
        dg = sorted(t for d, t, c in onus if d == use and "dying" in c.lower())
        los = [t for d, t, c in onus if d == use and re.search(r"\blos", c, re.I)]
        first = f"{dg[0][:5]} ({len(dg)} ONU)" if dg else "-"
        if los:
            top = max(sorted(set(los)), key=los.count)      # the biggest group at one moment
            second = f"{top}  {los.count(top)} ONU" + (f" (total {len(los)})" if len(los) > los.count(top) else "")
        else:
            second = "-"
        name = f"{olt}  {label}" + (f"  {note.split('  |  ')[0]}" if "  |  " in note.split("\n")[0] else "")
        rows.append((name, "" if day else (use or ""), first, second))
    if not rows:
        return []
    w = max(len(r[0]) for r in rows) + 2
    d = 0 if day else 12
    out = [f"{'PON':<{w}}{'Date' if d else '':<{d}}{'Dying Gasp (first)':<22}LOS (most at once)",
           "-" * (w + d + 46)]
    out += [f"{n:<{w}}{u:<{d}}{a:<22}{b}" for n, u, a, b in rows]
    return out + [""]


class PonMonitor:
    """One monitor for the whole app. It keeps running when its window is closed."""

    def __init__(self):
        self.buttons, self.win, self.text, self.app = [], None, None, None
        self.stop, self.wake = None, threading.Event()
        self.day = "today"              # "today", "" (all dates) or "dd-mm-yyyy"
        self.sound, self.blink_on, self.beeping = True, False, False
        self.rows, self.errors, self.seen_up, self.last = {}, {}, set(), "not checked yet"

    def selected(self):
        """The ticked OLTs (all of them until a selection is saved), each IP once."""
        olts = eligible_olts(self.app.olts)
        cur = self.app.settings.get("pon_watch")
        if cur is not None:
            hosts = {olt_host_key(o) for o in olts if olt_key(o) in cur}
            olts = [o for o in olts if olt_host_key(o) in hosts]
        return uniq_by_host(olts)

    def shown(self):
        names = {o["name"] for o in self.selected()} if self.app else set()
        return {o: rows for o, rows in list(self.rows.items()) if o in names}

    def date(self):
        return time.strftime("%d-%m-%Y") if self.day == "today" else self.day

    def downs(self):
        """With a date: the dead PONs whose last ONU went down that day. A PON that died
        while the monitor was watching is always listed."""
        day = self.date()
        return [(o, r) for o, rows in self.shown().items() for r in rows
                if (r[1] == "down" and (not day or "while watching" in r[2]))
                or (day and r[1] in ("down", "old") and (f"last down {day}" in r[2]
                    or (r[1] == "down" and "while watching" in r[2])))]

    def areas(self):
        def done():
            self.last = "checking the selected areas..."
            self.wake.set()
            self.show()
        TodayBox.choose_olts(self, "pon_watch", done)

    def halt(self):
        if self.stop:
            self.stop.set()
            self.wake.set()

    def start(self, app, user, pw):
        self.app, self.stop = app, threading.Event()
        self.last = "first check is running..."
        threading.Thread(target=self.loop, args=(self.stop, user, pw), daemon=True).start()
        self.tick()

    def loop(self, stop, user, pw):
        def one(olt):
            if stop.is_set():
                return
            name = olt["name"]
            try:
                rows = pon_check_olt(olt, user, pw)
            except LoginError as e:
                self.errors[name] = f"login failed: {e}"
                stop.set()                          # do not repeat a wrong password on every OLT
                return
            except Exception as e:
                self.errors[name] = err_text(e)     # keeps the last known state of this OLT
                return
            fixed = []
            for label, kind, note in rows:
                if kind == "up":
                    self.seen_up.add((name, label))
                elif (name, label) in self.seen_up:  # it was working while we watched: a real fault
                    kind = "down"
                    note += "  |  went down while watching"
                fixed.append((label, kind, note))
            self.errors.pop(name, None)
            self.rows[name] = fixed
            self.app.post(self.show)

        while not stop.is_set():
            with ThreadPoolExecutor(max_workers=4) as ex:
                self.wake.clear()
                list(ex.map(one, self.selected()))
            self.last = "last check " + time.strftime("%H:%M:%S")
            self.app.post(self.show)
            self.wake.wait(PON_EVERY)

    def tick(self):
        n = len(self.downs())
        self.blink_on = bool(n) and not self.blink_on
        for b in [b for b in self.buttons if b.winfo_exists()]:
            b.config(text=f"PON ({n} down)" if n else "PON",
                     bg="#dc2626" if self.blink_on else "#facc15" if n else "#166534",
                     fg="black" if n and not self.blink_on else "white")
        if n and self.sound and not self.beeping:
            self.beeping = True
            threading.Thread(target=self.beep, daemon=True).start()
        if self.stop and not self.stop.is_set():
            self.app.after(600, self.tick)
        else:
            self.show()

    def beep(self):
        try:
            import winsound
            for _ in range(3):
                winsound.Beep(1500, 250)
                winsound.Beep(900, 250)
            time.sleep(1.5)
        except ImportError:
            print("\a", end="", flush=True)
            time.sleep(3)
        finally:
            self.beeping = False

    def show(self):
        if not (self.win and self.win.winfo_exists()):
            return
        state = self.last if self.stop and not self.stop.is_set() else "STOPPED"
        lines = [f"Status: {state}", ""]
        day = self.date()
        groups = [(f"DOWN on {day}" if day else "DOWN", self.downs())]
        if not day:
            groups.append(("Old / unused (no alarm)",
                           [(o, r) for o, rows in self.shown().items() for r in rows if r[1] == "old"]))
        else:                               # not hidden silently: say how many have no date
            n = sum(1 for rows in self.shown().values() for r in rows
                    if r[1] == "down" and "last down " not in r[2] and "while watching" not in r[2])
            if n:
                lines += [f"{n} dead PON(s) have no readable date: press 'All dates' to see them.", ""]
        table = pon_summary(sorted(groups[0][1]), day)
        if table:
            lines += table + ["DETAILS", ""]
        for title, found in groups:
            lines.append(f"{title}: {len(found)}")
            lines += [f"   {o}   {r[0]}   {r[2]}" for o, r in sorted(found)]
            lines.append("")
        if self.errors:
            names = {o["name"] for o in self.selected()}
            lines.append("Could not check:")
            lines += [f"   {o}: {e}" for o, e in sorted(self.errors.items()) if o in names]
        lines.append(f"\nOLTs checked: {len(self.shown())} of {len(self.selected())} selected")
        self.text.config(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("end", "\n".join(lines))
        self.text.config(state="disabled")

    def open(self, app, creds):
        if not (self.stop and not self.stop.is_set()):
            user, pw = creds()
            if user and pw:
                self.start(app, user, pw)
                audit("PON Monitor", "started")
        if self.win and self.win.winfo_exists():
            self.win.lift()
        else:
            self.win = tk.Toplevel(app)
            self.win.title("PON Monitor  (read only)")
            self.win.geometry("900x520")
            bar = tk.Frame(self.win, padx=8, pady=6)
            bar.pack(fill="x")

            def toggle():
                self.sound = not self.sound
                snd.config(text=f"Sound: {'ON' if self.sound else 'OFF'}")

            snd = tk.Button(bar, text=f"Sound: {'ON' if self.sound else 'OFF'}", width=12, command=toggle)
            snd.pack(side="left")
            tk.Button(bar, text="Stop monitor", command=self.halt).pack(side="left", padx=6)
            tk.Button(bar, text="Select areas", command=self.areas).pack(side="left")
            tk.Label(bar, text="Date:").pack(side="left", padx=(12, 2))
            day_var = tk.StringVar(value=self.date())
            ent = tk.Entry(bar, textvariable=day_var, width=11)
            ent.pack(side="left")

            def set_day(value=None):
                if value is None:                      # typed by hand
                    try:
                        value = datetime.strptime(day_var.get().strip(), "%d-%m-%Y").strftime("%d-%m-%Y")
                    except ValueError:
                        messagebox.showinfo("PON Monitor", "Type the date as dd-mm-yyyy", parent=self.win)
                        return
                self.day = value
                day_var.set(self.date())
                self.show()

            ent.bind("<Return>", lambda _e: set_day())
            for label, value in (("Show", None), ("Today", "today"), ("All dates", "")):
                tk.Button(bar, text=label, command=lambda v=value: set_day(v)).pack(side="left", padx=2)
            self.text = tk.Text(self.win, font=("Consolas", 10), wrap="none")
            self.text.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.show()


PON_MONITOR = PonMonitor()


class ErpPanel:
    """The 'Customer (ERP)' box above the search input: type a customer ID, press Enter / Fetch.
    The ONU MAC is put into the search box (mode 'ONU MAC / SN'). The OLT(s) you tick are not touched."""

    def __init__(self, app):
        self.app = app
        self.busy = False
        self.client = None
        self.client_key = None
        self.pw = None                      # the ERP password of this run (memory only)
        self.cust = None
        self.cust_time = 0.0                # when the customer was fetched (time.time())
        s = app.settings
        self.prov_var = tk.StringVar(value=s.get("erp_provider") if s.get("erp_provider") in ERP_PROVIDERS
                                     else next(iter(ERP_PROVIDERS)))
        self.id_var = tk.StringVar()

        fr = tk.LabelFrame(app.upper, text="Customer (ERP)", padx=6, pady=3)
        fr.pack(fill="x", pady=(2, 4), before=app.input_lbl)
        row = tk.Frame(fr)
        row.pack(fill="x")
        tk.Label(row, text="Customer ID / Mobile:").pack(side="left")
        self.entry = tk.Entry(row, textvariable=self.id_var, width=16)
        self.entry.pack(side="left", padx=4)
        self.entry.bind("<Return>", self.fetch)
        self.fetch_btn = tk.Button(row, text="Fetch", width=8, command=self.fetch, bg="#0f766e", fg="white")
        self.fetch_btn.pack(side="left")
        tk.Button(row, text="ERP login", command=self.ask_login).pack(side="left", padx=6)
        tk.Button(row, text="Token", command=self.open_tokens).pack(side="left")
        tk.Button(row, text="PON Reboot", command=self.open_pon_reboot, bg="#b91c1c", fg="white").pack(side="left", padx=(6, 0))
        tk.Button(row, text="Huawei VLAN", command=self.open_hw_vlan, bg="#1d4ed8", fg="white").pack(side="left", padx=(6, 0))
        tk.Button(row, text="Mikrotik", command=self.open_mikrotik, bg="#7c2d12", fg="white").pack(side="left", padx=(6, 0))
        pon_btn = tk.Button(row, text="PON", bg="#166534", fg="white",
                            command=lambda: PON_MONITOR.open(self.app, self.pon_creds))
        pon_btn.pack(side="left", padx=(6, 0))
        PON_MONITOR.buttons.append(pon_btn)
        if len(ERP_PROVIDERS) > 1:
            ttk.Combobox(row, textvariable=self.prov_var, values=list(ERP_PROVIDERS), state="readonly",
                         width=8).pack(side="left")
        # the customer details: a read-only Text box (not a Label) so the mouse cursor becomes the writing
        # cursor and you can select and copy any part of the text
        self.res = tk.Text(fr, height=1, width=10, wrap="word", font=("Consolas", 10), fg="#111827",
                           bg=fr.cget("bg"), relief="flat", bd=0, highlightthickness=0, padx=0, pady=0,
                           cursor="xterm", state="disabled", takefocus=0, inactiveselectbackground="#bfdbfe")
        self.res.pack(fill="x")
        self._fitting = False
        self.res.bind("<Button-1>", lambda e: self.res.focus_set(), add="+")     # so Ctrl+C reaches this box
        self.res.bind("<Control-c>", lambda e: self.copy_sel() or "break")
        self.res.bind("<Control-C>", lambda e: self.copy_sel() or "break")
        menu = tk.Menu(self.res, tearoff=0)
        menu.add_command(label="Copy", command=self.copy_sel)
        menu.add_command(label="Copy all", command=lambda: self.copy_sel(all_text=True))
        self.res.bind("<Button-3>", lambda e: (self.res.focus_set(), menu.tk_popup(e.x_root, e.y_root)))
        fr.bind("<Configure>", lambda e: self.fit_height())

    # ----- login data
    def _email_key(self):
        return f"erp_email_{self.prov_var.get()}"

    def ask_login(self):
        """Asks for the ERP email and password. True if both were given."""
        app = self.app
        email = simpledialog.askstring("ERP login", "ERP email / login id:", parent=app,
                                       initialvalue=app.settings.get(self._email_key(), ""))
        email = (email or "").strip()
        if not email:
            return False
        pw = simpledialog.askstring("ERP login", f"ERP password for '{email}':", show="*", parent=app)
        if not pw:
            return False
        app.settings[self._email_key()] = email
        save_settings(app.settings)
        self.pw, self.client = pw, None
        if keyring and messagebox.askyesno("Save?", "Save the ERP password in Windows Credential Manager?\n"
                                                    "(so you do not have to type it next time)", parent=app):
            try:
                keyring.set_password(ERP_KEYRING, f"{self.prov_var.get()}:{email}", pw)
            except Exception:
                pass
        return True

    def creds(self):
        """-> (email, password). Asks only if something is missing."""
        email = self.app.settings.get(self._email_key(), "")
        pw = self.pw
        if not pw:                                        # the password typed in another tab of this run
            prim = getattr(getattr(self.app, "host", None), "primary_page", None)
            if prim is not None and prim is not self.app:
                pw = self.pw = getattr(getattr(prim, "erp", None), "pw", None)
        if email and not pw and keyring:
            try:
                pw = keyring.get_password(ERP_KEYRING, f"{self.prov_var.get()}:{email}")
            except Exception:
                pw = None
            self.pw = pw or None
        if not (email and pw):
            if not self.ask_login():
                return "", ""
            email, pw = self.app.settings.get(self._email_key(), ""), self.pw
        return email, pw

    def bulk_client(self):
        """A NEW ERP client (own session) for lookups of many ONUs, or None if there is no login. Screen thread only."""
        email, pw = self.creds()
        if not (email and pw):
            return None
        prov = self.prov_var.get()
        return ERP_PROVIDERS[prov](email, pw)

    # ----- tokens window: the last 4 tokens of a customer, as a table
    def token_target(self):
        """-> (customer id, username) or None.  The selected result row's ERP customer first, else the Customer ID box."""
        app = self.app
        try:
            sel = app.tree.selection()
            h = app.hit_by_item.get(sel[0]) if sel else None
        except Exception:
            h = None
        e = (h or {}).get("erp") or {}
        if e.get("state") == "ok" and e.get("found"):
            x = e["found"][0]                                   # Enabled customers come first
            return x["id"], x.get("username", "")
        cid = self.id_var.get().strip()
        if re.fullmatch(r"\d{1,10}", cid):
            user = self.cust.get("user_id", "") if self.cust and self.cust.get("id") == cid else ""
            return cid, user
        return None

    def open_tokens(self, cid=None, user=""):
        """The Token window: the last 4 tokens of a customer. It opens with the customer of the selected result row
        (or the Customer ID box); you can type any other Customer ID in the window and press Search.
        cid given (after a Customer ID Fetch): that customer is searched by itself; an open Token window is reused."""
        app = self.app
        if cid:
            old = getattr(self, "_tok_win", None)
            try:
                if old and old["win"].winfo_exists():
                    old["go"](cid, user)
                    old["win"].lift()
                    return
            except Exception:
                pass
            tgt = (cid, user)
        else:
            tgt = self.token_target()
        tgt_ref = [tgt]
        win = tk.Toplevel(app)
        win.title("Token")
        state = {"client": None, "busy": False, "pending": None}
        id_var = tk.StringVar(value=tgt[0] if tgt else "")

        bar = tk.Frame(win)
        bar.pack(fill="x", padx=10, pady=(10, 0))
        tk.Label(bar, text="Customer ID:").pack(side="left")
        ent = tk.Entry(bar, textvariable=id_var, width=14)
        ent.pack(side="left", padx=4)
        btn = tk.Button(bar, text="Search", width=8, bg="#0f766e", fg="white")
        btn.pack(side="left")
        head = tk.Label(win, text="", font=("Segoe UI", 11, "bold"), anchor="w")
        head.pack(fill="x", padx=10, pady=(8, 4))
        note = tk.Label(win, text="", anchor="w", fg="#555")
        note.pack(fill="x", padx=10)
        wrap = tk.Frame(win)
        wrap.pack(fill="both", expand=True, padx=10, pady=8)
        grid = TokenGrid(wrap)
        grid.pack(fill="both", expand=True)
        win.geometry("%dx500" % min(sum(grid.colw) + 70, max(600, win.winfo_screenwidth() - 60)))

        def done(cid, user, rows, err):
            state["busy"] = False
            try:
                if not win.winfo_exists():
                    return
            except Exception:
                return
            btn.config(state="normal")
            if state["pending"]:                           # another Customer ID came while this one was loading
                nxt, state["pending"] = state["pending"], None
                tgt_ref[0] = nxt
                id_var.set(nxt[0])
                head.config(text=f"ID: {nxt[0]}        Username: {nxt[1] or '-'}")
                search()
                return
            if err:
                note.config(text="ERP: " + err, fg="#b91c1c")
                return
            grid.clear()
            head.config(text=f"ID: {cid}        Username: {user or '-'}")
            note.config(text=("Last %d token(s).  Drag a column border or the bottom edge of a row to resize."
                              % len(rows)) if rows else "This customer has no token.", fg="#555")
            for r in rows:
                grid.add_row((r["date"], r["code"], r["desc"], r["status"], r["closed"] or "-", r["closed_by"] or "-",
                              r["created_by"] or "-", r["created_date"] or "-", r["assigned"] or "-", r["address"] or "-", r["remarks"] or "-"))
            grid.fit_rows()
            win.after(250, grid.fit_rows)                  # once more when the window is on the screen

        def search(_e=None):
            if state["busy"]:
                return
            cid = id_var.get().strip()
            if not re.fullmatch(r"\d{1,10}", cid):
                messagebox.showwarning("Customer ID", "Type the customer ID (numbers only), for example 52265.", parent=win)
                return
            if state["client"] is None:
                state["client"] = self.bulk_client()         # own session; asks for the ERP login if it is missing
                if state["client"] is None:
                    return
            client = state["client"]
            state["busy"] = True
            btn.config(state="disabled")
            note.config(text="Reading the tokens from the ERP ...", fg="#555")

            def worker():
                try:
                    audit("ERP", "token lookup of 1 customer")        # only the number
                    rows, err = client.tokens(cid, 4), ""
                except ErpError as e:
                    rows, err = [], str(e)
                except Exception as e:
                    rows, err = [], err_text(e)
                if "login failed" in err:
                    self.pw, self.client, state["client"] = None, None, None
                cur = tgt_ref[0]
                user = cur[1] if (cur and cur[0] == cid and cur[1]) else next((r["username"] for r in rows if r.get("username")), "")
                app.post(done, cid, user, rows, err)
            threading.Thread(target=worker, daemon=True).start()

        def go(c, u=""):
            tgt_ref[0] = (c, u)
            if state["busy"]:
                state["pending"] = (c, u)
                return
            id_var.set(c)
            head.config(text=f"ID: {c}        Username: {u or '-'}")
            search()

        self._tok_win = {"win": win, "go": go}
        win.bind("<Destroy>", lambda e: (setattr(self, "_tok_win", None)
                                         if e.widget is win and (getattr(self, "_tok_win", None) or {}).get("win") is win
                                         else None))
        btn.config(command=search)
        ent.bind("<Return>", search)
        if tgt:
            head.config(text=f"ID: {tgt[0]}        Username: {tgt[1] or '-'}")
            search()
        else:
            head.config(text="No customer yet")
            note.config(text="Type a Customer ID and press Search (or Enter).")
            ent.focus_set()

    def open_losi(self):
        """Same as typing 'losi' in the terminal: asks for a time (30sec, 30min) or a date, then lists the ONUs of the
        ticked OLT(s) that went LOSi / Dying Gasp."""
        a = self.app
        if getattr(a, "live_busy", False):
            return
        try:
            a.out.focus_set()
            a.out.set_input("")                      # a half-typed line must not be taken as part of the question
            a.losi_command("")
        except Exception as e:
            messagebox.showinfo("LOSi / Dying Gasp", f"Could not start it: {e}", parent=a)

    def open_hw_vlan(self):
        """The Huawei VLAN window (one window only)."""
        w = getattr(self.app, "_hwv_win", None)
        try:
            if w is not None and w.win.winfo_exists():
                w.win.lift()
                w.win.focus_force()
                return
        except Exception:
            pass
        self.app._hwv_win = HwVlanWindow(self.app)

    def open_pon_reboot(self):
        """The restricted PON Reboot window (one window only)."""
        w = getattr(self.app, "_pon_win", None)
        try:
            if w is not None and w.win.winfo_exists():
                w.win.lift()
                w.win.focus_force()
                return
        except Exception:
            pass
        self.app._pon_win = PonRebootWindow(self.app)

    # ----- Mikrotik window (read only)
    def mikrotik_login(self):
        """Asks for the Mikrotik login and password. True if both were given."""
        app = self.app
        user = simpledialog.askstring("Mikrotik login", "Mikrotik (SSH) user:", parent=app,
                                      initialvalue=app.settings.get("mikrotik_user", ""))
        user = (user or "").strip()
        if not user:
            return False
        pw = simpledialog.askstring("Mikrotik login", f"Mikrotik password for '{user}':", show="*", parent=app)
        if not pw:
            return False
        app.settings["mikrotik_user"] = user
        save_settings(app.settings)
        self.mt_pw = pw
        if keyring and messagebox.askyesno("Save?", "Save the Mikrotik password in Windows Credential Manager?\n"
                                                    "(so you do not have to type it next time)", parent=app):
            try:
                keyring.set_password(MT_KEYRING, user, pw)
            except Exception:
                pass
        return True

    def mikrotik_creds(self):
        user = self.app.settings.get("mikrotik_user", "")
        pw = getattr(self, "mt_pw", None)
        if user and not pw and keyring:
            try:
                pw = self.mt_pw = keyring.get_password(MT_KEYRING, user)
            except Exception:
                pw = None
        if not (user and pw):
            if not self.mikrotik_login():
                return "", ""
            user, pw = self.app.settings.get("mikrotik_user", ""), self.mt_pw
        return user, pw

    def mikrotik_routers(self, parent):
        """Add, change or remove the Mikrotik routers (access points). Saved in the app settings."""
        app = self.app
        top = tk.Toplevel(parent)
        top.title("Mikrotik routers")
        top.transient(parent)
        lst = tk.Listbox(top, width=52, height=8, font=("Consolas", 10), exportselection=False)
        lst.grid(row=0, column=0, columnspan=2, padx=10, pady=10)
        fields = []
        for i, label in enumerate(("Name", "IP address", "SSH port"), start=1):
            tk.Label(top, text=label).grid(row=i, column=0, sticky="w", padx=10)
            e = tk.Entry(top, width=30)
            e.grid(row=i, column=1, sticky="w", padx=10, pady=2)
            fields.append(e)

        def fill():
            lst.delete(0, "end")
            for name, ip, port in MT_ROUTERS:
                lst.insert("end", f"{name:<14}{ip:<18}{port}")

        def pick(_e=None):
            if lst.curselection():
                for e, v in zip(fields, MT_ROUTERS[lst.curselection()[0]]):
                    e.delete(0, "end")
                    e.insert(0, v)

        def store():
            app.settings["mikrotik_routers"] = [list(r) for r in MT_ROUTERS]
            save_settings(app.settings)
            fill()

        def save():                                   # same name = change it, new name = add it
            try:
                row = mt_router(*(e.get() for e in fields))
            except ValueError as err:
                messagebox.showerror("Routers", str(err), parent=top)
                return
            names = [r[0].lower() for r in MT_ROUTERS]
            if row[0].lower() in names:
                MT_ROUTERS[names.index(row[0].lower())] = row
            else:
                MT_ROUTERS.append(row)
            store()

        def remove():
            if not lst.curselection():
                return
            if len(MT_ROUTERS) == 1:
                messagebox.showinfo("Routers", "Keep at least one router.", parent=top)
                return
            i = lst.curselection()[0]
            if messagebox.askyesno("Routers", f"Remove {MT_ROUTERS[i][0]}?", parent=top):
                del MT_ROUTERS[i]
                store()

        buttons = tk.Frame(top)
        buttons.grid(row=4, column=0, columnspan=2, pady=10)
        for text, cmd in (("Add / Update", save), ("Remove", remove), ("Close", top.destroy)):
            tk.Button(buttons, text=text, width=12, command=cmd).pack(side="left", padx=4)
        lst.bind("<<ListboxSelect>>", pick)
        fill()

    def pon_creds(self):
        """The OLT login of the main window."""
        pw = self.app.get_password()
        return (self.app.user_var.get().strip() or DEFAULT_USER, pw) if pw else (None, None)

    def open_mikrotik(self):
        """One window: type a PPPoE username (filled from the fetched customer) and press Check."""
        app = self.app
        cust = self.cust or {}
        old = getattr(self, "_mt_win", None)
        try:
            if old and old["win"].winfo_exists():
                old["fill"](cust.get("user_id", ""))
                old["win"].lift()
                return
        except Exception:
            pass
        mt_load_routers(app.settings)
        win = tk.Toplevel(app)
        win.title("Mikrotik  (read only)")
        win.geometry("680x500")
        name_var = tk.StringVar()
        bar = tk.Frame(win)
        bar.pack(fill="x", padx=10, pady=(10, 4))
        tk.Label(bar, text="PPPoE username:").pack(side="left")
        ent = tk.Entry(bar, textvariable=name_var, width=24)
        ent.pack(side="left", padx=4)
        btn = tk.Button(bar, text="Check", width=8, bg="#0f766e", fg="white")
        btn.pack(side="left")
        tk.Button(bar, text="Mikrotik login", command=self.mikrotik_login).pack(side="left", padx=6)
        tk.Button(bar, text="Routers", command=lambda: self.mikrotik_routers(win)).pack(side="left")
        graph = tk.Canvas(win, height=150, bg="white", highlightthickness=1, highlightbackground="#d1d5db")
        graph.pack(fill="x", padx=10, pady=4)
        samples = []                                  # (download bps, upload bps), newest last
        out = tk.Text(win, font=("Consolas", 10), wrap="word")
        out.pack(fill="both", expand=True, padx=10, pady=(4, 10))
        state = {"busy": False}

        def show(text):
            out.delete("1.0", "end")
            out.insert("1.0", text)

        def done(text, bad_login):
            state["busy"] = False
            if bad_login:
                self.mt_pw = None                        # ask again next time
                if keyring:                              # a saved wrong password must not be used again
                    try:
                        keyring.delete_password(MT_KEYRING, app.settings.get("mikrotik_user", ""))
                    except Exception:
                        pass
            if not win.winfo_exists():
                return
            btn.config(state="normal")
            show(text)

        def draw():
            graph.delete("all")
            w, h = max(graph.winfo_width(), 100), int(graph["height"])
            top = max([v for pair in samples for v in pair] + [1e5])
            for i, color in ((0, "#2563eb"), (1, "#dc2626")):
                pts = []
                for n, pair in enumerate(samples):
                    pts += [n * w / 59, h - 4 - pair[i] / top * (h - 40)]
                if len(pts) >= 4:
                    graph.create_line(*pts, fill=color, width=2)
            def rate(v):
                return f"{v / 1e6:.2f} Mbps" if v >= 1e6 else f"{v / 1e3:.1f} kbps"

            peak = state.get("peak", (0, 0))          # highest values since Check was pressed
            now = samples[-1] if samples else (0, 0)
            for i, (label, color) in enumerate((("Download", "#2563eb"), ("Upload", "#dc2626"))):
                graph.create_text(6, 4 + 14 * i, anchor="nw", fill=color,
                                  text=f"{label}:  now {rate(now[i])}   max {rate(peak[i])}")
            graph.create_text(w - 6, 4, anchor="ne", fill="#111827", font=("Segoe UI", 11, "bold"),
                              text=f"Total:  {rate(now[0] + now[1])}")

        def live_show(stop, text, down, up):
            if stop.is_set() or not win.winfo_exists():
                return
            show(text)
            if down is not None:
                samples.append((down, up))
                old = state.get("peak", (0, 0))
                state["peak"] = (max(old[0], down), max(old[1], up))
                del samples[:-60]
                draw()

        def live_end(error, bad_login):
            state["busy"], state["stop"] = False, None
            if error:
                done(error, bad_login)
            if win.winfo_exists():
                btn.config(text="Check", state="normal")
                following = state.pop("next", None)    # another customer was asked for meanwhile
                if following and not error:
                    name_var.set(following)
                    live()

        def live():
            if state["busy"]:
                return
            username = name_var.get().strip()
            if not username:
                show("Type the PPPoE username (or Fetch the customer first).")
                return
            user, pw = self.mikrotik_creds()
            if not (user and pw):
                return
            stop = state["stop"] = threading.Event()
            state["busy"], state["user"] = True, username
            samples.clear()
            state["peak"] = (0, 0)
            draw()
            btn.config(text="Stop")
            show("Connecting...")
            audit("Mikrotik", "customer live view")

            def worker():
                error, bad = "", False
                try:
                    mt_live(username, user, pw, stop, lambda *x: app.post(live_show, stop, *x))
                except MtLoginError as e:
                    error, bad = f"Login failed: {e}", True
                except Exception as e:
                    error = "Error: " + err_text(e)
                app.post(live_end, error, bad)
            threading.Thread(target=worker, daemon=True).start()

        def on_close():
            if state.get("stop"):
                state["stop"].set()
            win.destroy()

        def stop_live():
            if state.get("stop"):
                state["stop"].set()
                btn.config(state="disabled")

        def check(_e=None):                            # Enter or a fetched customer: (re)start live
            username = name_var.get().strip()
            if not state["busy"]:
                live()
            elif username and (username != state.get("user") or state["stop"].is_set()):
                state["next"] = username
                stop_live()

        def click():                                   # the button: Check, or Stop while live
            if state["busy"]:
                state.pop("next", None)
                stop_live()
            else:
                live()

        def fill(username):
            if username:
                name_var.set(username)
                check()

        btn.config(command=click)
        win.protocol("WM_DELETE_WINDOW", on_close)
        ent.bind("<Return>", check)
        self._mt_win = {"win": win, "fill": fill}
        ent.focus_set()
        fill(cust.get("user_id", ""))

    # ----- fetch
    def set_text(self, text, color="#111827"):
        r = self.res
        r.config(state="normal", fg=color)
        r.delete("1.0", "end")
        r.insert("1.0", text)
        r.config(state="disabled")
        self.fit_height()

    def fit_height(self):
        """Make the box exactly as tall as its text (1 to 10 lines)."""
        if self._fitting:
            return
        self._fitting = True
        r = self.res
        try:
            r.update_idletasks()
            try:
                n = r.count("1.0", "end-1c", "displaylines")
                n = n[0] if isinstance(n, (tuple, list)) else n
            except Exception:
                n = int(r.index("end-1c").split(".")[0])
            n = max(1, min(int(n or 1), 10))
            if int(r.cget("height")) != n:
                r.config(height=n)
                try:
                    self.app.after_idle(self.app.fit_upper)      # the upper pane must grow / shrink with this box
                except Exception:
                    pass
        except Exception:
            pass
        finally:
            self._fitting = False

    def copy_sel(self, all_text=False):
        """Copy the selected text (or everything) to the clipboard."""
        r = self.res
        try:
            txt = r.get("1.0", "end-1c") if all_text else r.get("sel.first", "sel.last")
        except tk.TclError:                                   # nothing selected
            txt = r.get("1.0", "end-1c")
        if txt:
            self.app.clipboard_clear()
            self.app.clipboard_append(txt)
            self.app.set_status("Copied.")

    # ----- mobile number -> customer (the number is used for the ERP search only, then forgotten)
    def fetch_by_phone(self, phone):
        email, pw = self.creds()
        if not (email and pw):
            return
        prov = self.prov_var.get()
        self.app.settings["erp_provider"] = prov
        key = (prov, email)
        if self.client is None or self.client_key != key:
            self.client, self.client_key = ERP_PROVIDERS[prov](email, pw), key
        client = self.client
        self.busy = True
        self.fetch_btn.config(state="disabled")
        self.set_text("Searching the ERP by mobile number ...", "#555")
        audit("ERP", "customer search by mobile number")          # the number itself is never logged

        def worker():
            try:
                self.app.post(self.phone_done, erp_find_by_phone(client, phone))
            except ErpError as e:
                self.app.post(self.fail, str(e), "login failed" in str(e))
            except Exception as e:
                self.app.post(self.fail, err_text(e), False)

        threading.Thread(target=worker, daemon=True).start()

    def phone_done(self, found):
        self.busy = False
        self.fetch_btn.config(state="normal")
        if not found:
            self.cust = None
            self.set_text("ERP: no customer has this mobile number.", "#b91c1c")
            return
        if len(found) == 1:
            self.pick_customer_id(found[0]["id"])
            return
        self.set_text(f"{len(found)} customers have this mobile number. Choose one in the window.", "#555")
        self.choose_customer(found)

    def pick_customer_id(self, cid):
        """Puts the chosen ID in the box and fetches it, exactly like a typed Customer ID."""
        self.id_var.set(str(cid))
        self.fetch()

    def choose_customer(self, found):
        """A small window: the customers of one mobile number (Enabled first). Double click / Enter / OK = fetch it."""
        app = self.app
        win = tk.Toplevel(app)
        win.title("Choose the customer")
        win.transient(app)
        tk.Label(win, text="More than one customer has this number. Double click the one you want:",
                 anchor="w").pack(fill="x", padx=10, pady=(10, 4))
        cols = ("id", "username", "status", "name", "pop")
        tv = ttk.Treeview(win, columns=cols, show="headings", height=min(max(len(found), 2), 12), selectmode="browse")
        for c, w in (("id", 70), ("username", 150), ("status", 80), ("name", 200), ("pop", 180)):
            tv.heading(c, text=c.upper() if c in ("id", "pop") else c.title())
            tv.column(c, width=w, anchor="w")
        for x in found:
            tv.insert("", "end", values=(x["id"], x["username"], x["status"], x["name"], x["pop"]))
        tv.pack(fill="both", expand=True, padx=10, pady=4)
        kids = tv.get_children()
        if kids:
            tv.selection_set(kids[0])
            tv.focus(kids[0])
        done = {"ok": False}

        def ok(_e=None):
            sel = tv.selection()
            if not sel:
                return
            cid = tv.item(sel[0], "values")[0]
            done["ok"] = True
            win.destroy()
            self.pick_customer_id(cid)

        def closed(e):
            if e.widget is win and not done["ok"]:
                self.set_text("Cancelled. Type a Customer ID or a mobile number and press Fetch.", "#555")

        bar = tk.Frame(win)
        bar.pack(fill="x", padx=10, pady=(0, 10))
        tk.Button(bar, text="OK", width=8, bg="#0f766e", fg="white", command=ok).pack(side="right")
        tk.Button(bar, text="Cancel", width=8, command=win.destroy).pack(side="right", padx=6)
        tv.bind("<Double-1>", ok)
        tv.bind("<Return>", ok)
        win.bind("<Destroy>", closed, add="+")
        win.bind("<Escape>", lambda e: win.destroy())
        tv.focus_set()
        try:
            win.grab_set()
        except Exception:
            pass

    def fetch(self, _e=None):
        if self.busy:
            return
        raw = self.id_var.get().strip()
        phone = erp_phone_norm(raw)
        if phone:                                           # 01XXXXXXXXX / +8801XXXXXXXXX -> find the customer by number
            self.fetch_by_phone(phone)
            return
        cid = raw
        if not re.fullmatch(r"\d{1,10}", cid):
            messagebox.showwarning("Customer ID", "Type the customer ID (numbers only, for example 47500) "
                                                  "or a mobile number (01XXXXXXXXX).",
                                   parent=self.app)
            return
        email, pw = self.creds()
        if not (email and pw):
            return
        prov = self.prov_var.get()
        self.app.settings["erp_provider"] = prov
        key = (prov, email)
        if self.client is None or self.client_key != key:
            self.client, self.client_key = ERP_PROVIDERS[prov](email, pw), key
        client = self.client
        self.busy = True
        self.fetch_btn.config(state="disabled")
        self.set_text("Asking the ERP ...", "#555")
        audit("ERP", f"customer lookup {cid}")          # only the number, never the name

        def worker():
            try:
                self.app.post(self.done, cid, client.lookup(cid))
            except ErpError as e:
                self.app.post(self.fail, str(e), "login failed" in str(e))
            except Exception as e:
                self.app.post(self.fail, err_text(e), False)

        threading.Thread(target=worker, daemon=True).start()

    def fail(self, msg, bad_login):
        self.busy = False
        self.fetch_btn.config(state="normal")
        if bad_login:
            self.pw, self.client = None, None            # the next Fetch asks for the password again
        self.cust = None
        self.set_text("ERP: " + msg, "#b91c1c")

    @staticmethod
    def _norm(text):
        return re.sub(r"[^0-9A-Z]", "", str(text).upper())

    FUZZY_MIN = 0.85                                  # area name must be at least 85% like a word of the OLT name

    @staticmethod
    def _fuzzy_name(key, olt_name):
        """Only used when no OLT name has the area name exactly. True if the area name is at least 85% like
        one word of the OLT name (small spelling mistakes). Upper / lower case does not matter."""
        if len(key) < 5:
            return False
        for w in re.split(r"[^A-Za-z0-9]+", str(olt_name)):
            w = w.upper()
            if len(w) >= 4 and difflib.SequenceMatcher(None, key, w).ratio() >= ErpPanel.FUZZY_MIN:
                return True
        return False

    def pick_olts_for_area(self, d):
        """ONLY after a Customer ID Fetch: ticks the OLTs of the customer's area and unticks all the others.
        'ANTBD-CHANDGAON' -> every OLT whose name has CHANDGAON. If no OLT matches, nothing is changed.
        -> a short note for the screen."""
        app = self.app
        area, pop = str(d.get("area") or ""), str(d.get("pop") or "")
        keys = []
        if area.strip():
            keys.append(self._norm(area.split("-", 1)[-1]))                       # whole area name
            keys += [self._norm(w) for w in re.split(r"[^A-Za-z0-9]+", area.split("-", 1)[-1]) if len(w) >= 4]
        keys += [self._norm(w) for w in re.split(r"[^A-Za-z0-9]+", pop) if len(w) >= 5]   # then the POP words
        keys = [k for i, k in enumerate(keys) if k and k not in keys[:i]]
        hit, used = [], ""
        for k in keys:
            hit = [o for o in app.olts if k in self._norm(o["name"])]
            if hit:
                used = k
                break
        if not hit:                                   # no exact match -> closest spelling (85% or more)
            for k in keys:
                hit = [o for o in app.olts if self._fuzzy_name(k, o["name"])]
                if hit:
                    used = k
                    break
        if not hit:
            return f"no OLT name matches the area '{area or pop or '-'}', the OLT selection was not changed"
        usable = [o for o in hit if o.get("host")]
        if not usable:
            return f"the OLT(s) of the area '{area or pop}' have no IP, the OLT selection was not changed"
        want = {olt_key(o) for o in usable}
        for o in app.olts:
            app.vars[olt_key(o)].set(olt_key(o) in want)
        app.rebuild_list()
        return f"{len(usable)} OLT of the area selected ({used.title()}), the others unticked"

    def done(self, cid, d):
        app = self.app
        self.busy = False
        self.fetch_btn.config(state="normal")
        self.cust = d
        self.cust_time = time.time()
        try:
            app.set_tab_title(d.get("name") or f"ID {d.get('id', '')}")
        except Exception:
            pass
        notes = []
        # 1) the ONU MAC (or, if the ERP has only a router MAC, that) goes into the search box
        if d["onu_mac"]:
            app.mode_var.set("sn")
            app.update_mode()
            fill = d["onu_mac"]
            notes.append("ONU MAC put in the search box")
        elif d["router_mac"]:
            app.mode_var.set("mac")
            app.update_mode()
            fill = d["router_mac"]
            notes.append("the ERP has no ONU MAC, the Router MAC was put in the search box")
        else:
            fill = ""
            notes.append("the ERP has no ONU MAC / Router MAC for this customer")
        if fill:
            app.sn_text.delete("1.0", "end")
            app.sn_text.insert("1.0", fill)
        try:
            notes.append(self.pick_olts_for_area(d))
        except Exception as e:                                     # never break the Fetch because of this
            notes.append("OLT auto select failed: " + err_text(e))
        self.set_text(erp_text(d) + "\n-> " + "; ".join(notes))
        app.set_status(f"ERP: customer {cid} loaded.")


# ======================================================================================
# System-wide hotkeys (Windows): they work in ANY program (Xshell, browser, Notepad ...), not only in this app
# ======================================================================================
class GlobalHotkeys:
    """Ctrl+Alt+<key> types a ready text in whatever window has the cursor. Uses only ctypes (no extra package):
    RegisterHotKey in its own thread + SendInput (Unicode) to type. When this app itself is the active window,
    the app's own hotkey code is used (so the terminal line rules still apply)."""
    MOD_ALT, MOD_CONTROL, MOD_NOREPEAT = 0x0001, 0x0002, 0x4000
    WM_HOTKEY, WM_QUIT = 0x0312, 0x0012

    def __init__(self, mapping, in_app, post, status=lambda s: None):
        self.mapping = dict(mapping)          # {"w": "text", ...}
        self.in_app = in_app                  # in_app(text): types into the widget with the cursor (main thread)
        self.post = post                      # post(fn, *args): run on the main thread
        self.status = status
        self.ids = {}
        self.tid = None
        self.thread = None

    def start(self):
        if os.name != "nt":
            return False
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        return True

    def stop(self):
        try:
            if self.tid:
                import ctypes
                ctypes.windll.user32.PostThreadMessageW(self.tid, self.WM_QUIT, 0, 0)
        except Exception:
            pass

    def _loop(self):
        import ctypes
        from ctypes import wintypes
        user32, kernel32 = ctypes.windll.user32, ctypes.windll.kernel32
        self.tid = kernel32.GetCurrentThreadId()
        failed = []
        for i, key in enumerate(self.mapping, 1):
            ok = user32.RegisterHotKey(None, i, self.MOD_CONTROL | self.MOD_ALT | self.MOD_NOREPEAT,
                                       ord(key.upper()))
            if ok:
                self.ids[i] = key
            else:
                failed.append("Ctrl+Alt+" + key.upper())
        if failed:
            self.post(self.status, "Global hotkey not available (another program uses it): " + ", ".join(failed)
                      + ". It still works inside this app.")
        msg = wintypes.MSG()
        try:
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                if msg.message == self.WM_HOTKEY and msg.wParam in self.ids:
                    try:
                        self._fire(self.mapping[self.ids[msg.wParam]], self.ids[msg.wParam])
                    except Exception:
                        pass
        finally:
            for i in self.ids:
                user32.UnregisterHotKey(None, i)

    def _fire(self, text, key):
        import ctypes
        user32 = ctypes.windll.user32
        # wait until Ctrl, Alt and the letter are physically released, or the target program sees Ctrl+Alt+letters
        end = time.time() + 1.5
        while time.time() < end and any(user32.GetAsyncKeyState(vk) & 0x8000 for vk in (0x11, 0x12, ord(key.upper()))):
            time.sleep(0.02)
        pid = ctypes.c_ulong(0)
        user32.GetWindowThreadProcessId(user32.GetForegroundWindow(), ctypes.byref(pid))
        if pid.value == os.getpid():          # this app is active -> its own rules (terminal prompt line, entries)
            self.post(self.in_app, text)
        else:
            self.send_text(text)

    @staticmethod
    def send_text(text):
        import ctypes
        from ctypes import wintypes
        ULONG_PTR = ctypes.c_size_t

        class KEYBDINPUT(ctypes.Structure):
            _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD), ("dwFlags", wintypes.DWORD),
                        ("time", wintypes.DWORD), ("dwExtraInfo", ULONG_PTR)]

        class MOUSEINPUT(ctypes.Structure):
            _fields_ = [("dx", wintypes.LONG), ("dy", wintypes.LONG), ("mouseData", wintypes.DWORD),
                        ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD), ("dwExtraInfo", ULONG_PTR)]

        class _U(ctypes.Union):
            _fields_ = [("ki", KEYBDINPUT), ("mi", MOUSEINPUT)]

        class INPUT(ctypes.Structure):
            _anonymous_ = ("u",)
            _fields_ = [("type", wintypes.DWORD), ("u", _U)]

        UNICODE, KEYUP = 0x0004, 0x0002
        events = []
        for vk in (0x11, 0x12):               # if Ctrl / Alt are still down (held too long), lift them first
            if ctypes.windll.user32.GetAsyncKeyState(vk) & 0x8000:
                events.append(INPUT(1, _U(ki=KEYBDINPUT(vk, 0, KEYUP, 0, 0))))
        for ch in text:
            code = ord(ch)
            events.append(INPUT(1, _U(ki=KEYBDINPUT(0, code, UNICODE, 0, 0))))
            events.append(INPUT(1, _U(ki=KEYBDINPUT(0, code, UNICODE | KEYUP, 0, 0))))
        arr = (INPUT * len(events))(*events)
        ctypes.windll.user32.SendInput(len(events), arr, ctypes.sizeof(INPUT))


class App2(_Base):
    """One page (= one tab) of the app: your app + the Today Losi box (first tab only) + the AI Analyze button (no function)."""

    def build_ui(self):
        super().build_ui()
        self.box = TodayBox(self) if self.is_primary else None
        self.erp = ErpPanel(self)        # Customer (ERP) box
        self.setup_hotkeys()
        self.live, self.live_busy = None, False
        # the black output box is also the terminal: the prompt is its last line (see TermText)
        out = self.out
        out.prompt_fn, out.on_enter, out.on_tab = self.term_prompt, self.term_enter, self.term_tab
        out.on_updown, out.on_escape, out.on_keyrelease = self.term_updown, self.term_hide, self.term_key
        out.parts_fn = self.term_prompt_parts                # the prompt follows Terminal settings
        out.banner_fn = self.term_banner
        out.pending_banner = True                            # welcome banner above the first prompt
        self.term_items, self.term_hpos, self._term_cycle = [], 0, -1
        self.term_lb = tk.Listbox(self.out_frame, font=self.tfnt, activestyle="none", bg="#111827",
                                  fg="#e5e7eb", selectbackground="#2563eb", exportselection=False,
                                  highlightthickness=1, bd=0)
        self.term_lb.bind("<ButtonRelease-1>", self.term_pick)
        out.show_prompt()
        out.bind("<FocusIn>", lambda e: None if getattr(self, "busy", False) else self.set_status(
            "Terminal: select a result row OR tick ONE OLT on the left, then type a command and press Enter.  Tab = complete, Up/Down = history, y / n = answer, "
            "close = end the session, clear (or cls) = wipe the terminal."))
        self.setup_links()
        self.setup_max_key()
        self.ai_btn = tk.Button(self.act_frame, text="AI Analyze", bg="#7c3aed", fg="white", command=self.open_ai)
        self.ai_btn.pack(side="right", padx=4, pady=2)
        if self.is_primary:
            try:                                          # iHelp call-panel bridge (needs ihelp_bridge.py next to this file)
                import ihelp_bridge
                ihelp_bridge.start(self, sys.modules[__name__])
            except Exception as e:
                self.set_status(f"iHelp bridge not started: {e}")
            self.after(1500, self.box.start)

    # ----- Ctrl+Alt+M = Maximize output, Ctrl+Alt+N = Restore (a plain letter is never taken: you can type m / n)
    def setup_max_key(self):
        for key, want in (("m", True), ("n", False)):
            for k in (key, key.upper()):                       # works with Caps Lock too
                seq = f"<Control-Alt-{k}>"
                cb = lambda e, w=want: self.active_page().set_max(w)
                self.bind_all(seq, cb)
                try:
                    self.out.bind(seq, cb)                     # the terminal box blocks Ctrl keys, so it needs its own binding
                except Exception:
                    pass

    def set_max(self, want):
        if want != self.maxed:
            self.toggle_max()
        return "break"

    # ----- clickable words in the output: ONU SN / MAC, PON / ONU interface, Customer ID
    def setup_links(self):
        out = self.out
        self._lk_press, self._lk_job, self._lk_cursor = None, None, str(out.cget("cursor"))
        out.tag_config("lkhot", underline=True)
        out.bind("<ButtonPress-1>", lambda e: setattr(self, "_lk_press", (e.x, e.y)), add="+")
        out.bind("<Double-Button-1>", self._lk_cancel, add="+")           # double-click = select the word, no menu
        for kind in LINK_KINDS:
            t = "lk_" + kind
            out.tag_bind(t, "<Enter>", lambda e, t=t: self._lk_enter(t))
            out.tag_bind(t, "<Leave>", lambda e: self._lk_leave())
            out.tag_bind(t, "<ButtonRelease-1>", lambda e, t=t: self._lk_up(e, t))

    def _lk_in_row(self, idx):
        """The lines of the result table are for selecting a row, not for the link menu."""
        return any(tg in self.row_tag_item for tg in self.out.tag_names(idx))

    def _lk_range(self, tag, idx):
        try:
            rng = self.out.tag_prevrange(tag, idx + "+1c")
            if rng and self.out.compare(rng[0], "<=", idx) and self.out.compare(idx, "<", rng[1]):
                return rng
        except Exception:
            pass
        return None

    def _lk_enter(self, tag):
        idx = self.out.index("current")
        rng = None if self._lk_in_row(idx) else self._lk_range(tag, idx)
        if rng:
            self.out.tag_add("lkhot", rng[0], rng[1])
            self.out.configure(cursor="hand2")

    def _lk_leave(self):
        self.out.tag_remove("lkhot", "1.0", "end")
        self.out.configure(cursor=self._lk_cursor)

    def _lk_cancel(self, _e=None):
        if self._lk_job:
            self.after_cancel(self._lk_job)
            self._lk_job = None

    def _lk_up(self, e, tag):
        p = self._lk_press
        if not p or abs(e.x - p[0]) > 3 or abs(e.y - p[1]) > 3 or self.out.tag_ranges("sel"):
            return                                                         # it was a drag (selecting text)
        idx = self.out.index(f"@{e.x},{e.y}")
        rng = None if self._lk_in_row(idx) else self._lk_range(tag, idx)
        if not rng:
            return
        text, xr, yr = self.out.get(rng[0], rng[1]).strip(), e.x_root, e.y_root
        self._lk_cancel()
        self._lk_job = self.after(260, lambda: self.lk_menu(tag[3:], text, xr, yr))

    def lk_copy(self, text):
        self.clipboard_clear()
        self.clipboard_append(text)
        self.set_status(f"Copied: {text}")

    def lk_run(self, mode, key):
        if self.busy:
            self.set_status("A search is running. Wait until it is finished.")
            return
        self.mode_var.set(mode)
        self.update_mode()
        self.sn_text.delete("1.0", "end")
        self.sn_text.insert("1.0", key)
        self.start_search()

    def lk_menu(self, kind, text, x, y):
        self._lk_job = None
        m = tk.Menu(self, tearoff=0)
        if kind == "sn":
            m.add_command(label=f"Search {text} on the selected OLTs", command=lambda: self.lk_run("sn", text))
        elif kind == "mac":
            m.add_command(label="Search as ONU MAC / SN", command=lambda: self.lk_run("sn", text))
            m.add_command(label="Search as Router MAC", command=lambda: self.lk_run("mac", text))
        elif kind == "iface":
            g = re.fullmatch(r"(?i)GPON(\d+/\d+)(?::(\d+))?", text)
            pon, onu = (g.group(1), g.group(2)) if g else (text, None)
            m.add_command(label=f"PON status: {pon}", command=lambda: self.lk_run("pon", pon))
            if onu:
                m.add_command(label=f"Check this ONU: {pon}:{onu}", command=lambda: self.lk_run("onu", f"{pon}:{onu}"))
        elif kind == "cid":
            def fetch():
                self.erp.id_var.set(text)
                self.erp.fetch()
            m.add_command(label=f"Fetch customer {text}", command=fetch)
        m.add_command(label="Copy", command=lambda: self.lk_copy(text))
        try:
            m.tk_popup(x, y)
        finally:
            m.grab_release()

    # ----- live terminal (the black output box: type after the prompt, press Enter)
    @staticmethod
    def term_check(text, waiting, vendor):
        """-> (command to send, error text). Like Xshell you can type any command.
        On Huawei, 'reset 9 16' is sent as 'ont reset 9 16'."""
        t = re.sub(r"\s+", " ", str(text).strip())
        low = t.lower()
        if not t:
            return "", "Type a command first."
        if low in ("y", "n", "yes", "no"):
            return low, ""
        m = re.fullmatch(r"reset (\d+) (\d+)", low)
        if m and vendor == "huawei":
            t = f"ont reset {m[1]} {m[2]}"
        return t, ""

    def term_cands(self):
        """All suggestions: your last commands first, then the standard commands of this vendor."""
        h = self.live["hit"] if self.live else self.term_target()[0]
        std = []
        # no ONU selected yet: fill with sample numbers (not bare {pon}/{onu}) so every command is
        # still visible and typeable; you just select the sample number and type the real one over it.
        sample_args = {"frame": "0", "slot": "0", "pon": "9", "onu": "25", "uni": "1"}
        for v in ([h["vendor"]] if h else ["huawei", "bdcom"]):
            for tpl in TERM_COMMANDS.get(v, ()):
                if "{" in tpl:
                    args = F.fmt_args(h) if (h and not h.get("direct")) else sample_args
                    try:
                        tpl = tpl.format(**args)
                    except Exception:
                        pass
                std.append(tpl)
        out, seen = [], set()
        for c in list(reversed(self.settings.get("term_history", []))) + std:
            if c not in seen:
                seen.add(c)
                out.append(c)
        return out

    def term_hist_add(self, cmd):
        hist = [x for x in self.settings.get("term_history", []) if x != cmd] + [cmd]
        self.settings["term_history"] = hist[-150:]
        F.save_settings(self.settings)
        self.term_hpos = len(self.settings["term_history"])

    def term_banner(self):
        """Neofetch-style welcome banner shown when the terminal is empty (start-up, Clear)."""
        import platform
        logo = ["  ___  _      _____ ",
                " / _ \\| |    |_   _|",
                "| | | | |      | |  ",
                "| |_| | |___   | |  ",
                " \\___/|_____|  |_|  ",
                "                    "]
        user = self.user_var.get().strip() or F.DEFAULT_USER
        try:
            host = socket.gethostname()
        except Exception:
            host = "pc"
        try:
            osn = f"{platform.system()} {platform.release()}"
        except Exception:
            osn = "-"
        theme = THEMES.get(self.theme_key, {}).get("name", "Custom")
        title = f"{user}@{host}"
        info = [(title, None), ("-" * len(title), "bn_dim"),
                ("OS      ", osn), ("App     ", "OLT App"),
                ("OLTs    ", f"{len(self.selected_olts())} selected / {len(self.olts)}"),
                ("Date    ", datetime.now().strftime("%Y-%m-%d %H:%M")),
                ("Theme   ", theme)]
        parts = [("\n", None)]
        for i in range(max(len(logo), len(info))):
            parts.append(("  ", None))
            parts.append((logo[i] if i < len(logo) else " " * 20, "bn_logo"))
            parts.append(("   ", None))
            if i < len(info):
                k, v = info[i]
                if v is None:
                    parts.append((k, "bn_key"))
                elif v == "bn_dim":
                    parts.append((k, "bn_dim"))
                else:
                    parts.append((k, "bn_key"))
                    parts.append((v, "bn_theme" if k.strip() == "Theme" else None))
            parts.append(("\n", None))
        parts.append(("\n  " + " " * 23, None))
        for i in range(8):
            parts.append(("\u2588\u2588\u2588", f"bn_c{i}"))
        parts.append(("\n\n  ", None))
        parts.append(("Tip  ", "bn_key"))
        parts.append(("type  losi  = ONUs that went LOSi / Dying Gasp (last 30sec, 30min ... or a date)\n\n", None))
        return parts

    def term_prompt(self):
        """Prompt text: the OLT where the command will run, or (y/n) when the device asked a question."""
        try:
            lv = self.live
            tgt = self.term_target()[0]
            if lv and not lv["wait"] and tgt is not None and self.term_new_session(lv, tgt):
                lv = None                                  # the next command opens a new session on tgt
            if lv and lv.get("prompt"):                    # the device's own last line, like in Xshell
                return lv["prompt"]
            if lv and lv["wait"]:
                return "(y/n)> "
            name = lv["olt"] if lv else (tgt["olt"] if tgt else "")
            return f"{name}> " if name else "OLT> "
        except Exception:
            return "OLT> "

    def term_prompt_parts(self):
        """The prompt for the Terminal settings: [(text, tag), ...]. Same rules as term_prompt(): a y/n question of the
        device is shown as it is; otherwise the Prompt format is used. {device} = the device's own last line
        (OLT(config)#), or 'OLT name>' when no session is open. {path} = the mode in the brackets (config), or ~."""
        try:
            lv = self.live
            tgt = self.term_target()[0]
            if lv and not lv["wait"] and tgt is not None and self.term_new_session(lv, tgt):
                lv = None                                  # the next command opens a new session on tgt
            dev = (lv.get("prompt") or "") if lv else ""
            if lv and lv["wait"]:
                return [(dev if dev else "(y/n)> ", "p_sym")]
            name = (lv["olt"] if lv else (tgt["olt"] if tgt else "")) or "OLT"
            user = self.user_var.get().strip() or F.DEFAULT_USER
            m = re.match(r"^[\w\-.]+\(([^)]*)\)[#>]", dev.strip())
            path = m.group(1) if m else "~"
            device = dev.strip() if dev.strip() else f"{name}>"
            return prompt_parts(self.theme_S["tpl"], user, name, path, device)
        except Exception:
            return [("OLT> ", "p_sym")]

    @staticmethod
    def term_split_prompt(text):
        """The last line of the device output is its prompt (OLT(config)#) or its y/n question. We use that line
        as OUR prompt, so you type right after it, like in Xshell.
        Returns (output without that line, prompt text or None)."""
        lines = str(text).rstrip().split("\n")
        last = lines[-1].rstrip() if lines else ""
        if last and (PROMPT.search("\n" + last) or CONFIRM.search(last)):
            return "\n".join(lines[:-1]).rstrip(), last + " "
        return text, None

    def on_select(self, _):
        self.term_hide()
        super().on_select(_)

    def term_hide(self):
        self.term_lb.place_forget()
        self.term_items, self._term_cycle = [], -1

    def term_key(self, e):
        if e.keysym in ("Return", "Tab", "Up", "Down", "Escape", "Left", "Right", "Home", "End",
                        "Shift_L", "Shift_R", "Control_L", "Control_R", "Alt_L", "Alt_R", "Caps_Lock"):
            return
        self._term_cycle = -1
        txt = self.out.input_text().lstrip()
        if not txt:
            self.term_hide()
            return
        low, cands = txt.lower(), self.term_cands()
        items = [c for c in cands if c.lower().startswith(low) and c.lower() != low]
        if not items:
            items = [c for c in cands if low in c.lower() and c.lower() != low]
        items = items[:15]
        if not items:
            self.term_hide()
            return
        self.term_items = items
        lb = self.term_lb
        lb.delete(0, "end")
        for c in items:
            lb.insert("end", c)
        lb.config(height=len(items))
        bb = self.out.bbox("insert")                       # where the cursor is, inside the black box
        x, y, h = (bb[0], bb[1], bb[3]) if bb else (0, 0, 16)
        width = max(self.out.winfo_width() // 2, 360)
        if y < len(items) * 18 + 8:                        # no room above the line -> show the list below it
            lb.place(in_=self.out, x=x, y=y + h, anchor="nw", width=width)
        else:
            lb.place(in_=self.out, x=x, y=y, anchor="sw", width=width)
        lb.lift()

    def term_fill(self, text):
        self.out.set_input(text)

    def term_tab(self, _e=None):
        """Tab: one suggestion -> fill it. Several -> fill the common start, then cycle through them."""
        items = self.term_items
        if not items:
            return "break"
        cur = self.out.input_text()
        if len(items) == 1:
            self.term_fill(items[0])
            self.term_hide()
            return "break"
        if self._term_cycle < 0:
            common = os.path.commonprefix(items)
            if len(common) > len(cur):
                self.term_fill(common)
                self.term_key(type("E", (), {"keysym": "x"})())      # refresh the list
                return "break"
        self._term_cycle = (self._term_cycle + 1) % len(items)
        self.term_fill(items[self._term_cycle])
        self.term_lb.selection_clear(0, "end")
        self.term_lb.selection_set(self._term_cycle)
        self.term_lb.see(self._term_cycle)
        return "break"

    def term_updown(self, step):
        """With the list open: move through the suggestions. Otherwise: your command history."""
        items = self.term_items
        if items:
            cur = self.term_lb.curselection()
            i = (cur[0] + step) % len(items) if cur else (0 if step > 0 else len(items) - 1)
            self.term_lb.selection_clear(0, "end")
            self.term_lb.selection_set(i)
            self.term_lb.see(i)
            self.term_fill(items[i])
            self._term_cycle = i
            return "break"
        hist = self.settings.get("term_history", [])
        pos = min(max(self.term_hpos + step, 0), len(hist))
        self.term_hpos = pos
        self.term_fill(hist[pos] if pos < len(hist) else "")
        return "break"

    def term_pick(self, e):
        i = self.term_lb.nearest(e.y)
        if 0 <= i < len(self.term_items):
            self.term_fill(self.term_items[i])
        self.term_hide()
        self.out.focus_set()

    def term_close(self):
        lv, self.live = self.live, None
        if lv:
            try:
                lv["sh"].close()
            except Exception:
                pass

    def term_enter(self, text):
        """Enter was pressed in the black box (the terminal)."""
        t = text.strip()
        low = t.lower()
        if not t:
            self.out.newline_prompt()
            return
        if low in ("cls", "clear"):                        # wipe the whole terminal (the only way old output goes away)
            self._losi_ask = None
            self.clear_terminal()
            return
        if getattr(self, "_losi_ask", None) is not None:   # the 'losi' command asked for a time / date: this line is the answer
            self.losi_answer(t)
            return
        lc = parse_losi_cmd(t)
        if lc:                                             # local command: losi 30min / dying gasp 120min / losi 12/11/2026
            self.losi_command(lc[1], lc[0])
            return
        if low == "close":                                 # end the open session
            self.term_hide()
            self._losi_ask = None
            had = self.live is not None
            self.term_close()
            self.out.begin_command()
            self.out.end_command("(session closed)" if had else "(no session is open)", "head")
            return
        self.term_send(t)

    # ----- 'losi' command: which ONUs went LOSi / Dying Gasp in the last 30 sec / 120 sec ... or on a date
    LOSI_ASK = ("Which time or date?   (write it with the command:  losi 30min  /  dying gasp 120min)\n"
                "  time : 30sec, 120sec, 5min, 1hour   (the last ... until now)\n"
                "  date : 12/11/2026  (day/month/year), or: today, yesterday\n"
                "  cancel : stop")

    def losi_targets(self):
        """-> (OLTs that can be checked, {name: why skipped}, text when there is nothing to check).
        The OLTs ticked on the left side; if none is ticked, the OLT of the selected result row."""
        olts = list(self.selected_olts())
        if not olts:
            sel = self.tree.selection()
            h = self.hit_by_item.get(sel[0]) if sel else None
            if h and h.get("olt_cfg"):
                olts = [h["olt_cfg"]]
        if not olts:
            return [], {}, "Tick the OLT (area) on the left side first, then type: losi"
        ok, skipped = [], {}
        for o in uniq_by_host(olts):
            if not o.get("host"):
                skipped[o["name"]] = "no IP"
            elif o.get("vendor") not in ("bdcom", "huawei", "vsol"):
                skipped[o["name"]] = f"the OLT type '{o.get('vendor')}' is not supported for this"
            elif F.olt_proto_problem(o):
                skipped[o["name"]] = F.olt_proto_problem(o)
            else:
                ok.append(o)
        if not ok:
            return [], {}, "No OLT can be checked:\n" + "\n".join(f"{k}: {v}" for k, v in skipped.items())
        return ok, skipped, ""

    def losi_command(self, arg, want="LOSi"):
        """'losi' or 'losi 120sec' or 'losi 12/11/2026' typed in the terminal."""
        if self.live_busy:
            return
        self.term_hide()
        olts, skipped, why = self.losi_targets()
        if not olts:
            messagebox.showinfo("LOSi / Dying Gasp", why)
            return
        self._losi_ask = {"olts": olts, "skipped": skipped, "want": want}
        if arg.strip():
            self.losi_answer(arg.strip())
            return
        names = ", ".join(o["name"] for o in olts)
        self.out.begin_command()
        self.out.end_command(f"OLT: {names}\n{self.LOSI_ASK}", "head")

    def losi_answer(self, text):
        ask = getattr(self, "_losi_ask", None)
        if ask is None or self.live_busy:
            return
        self.term_hide()
        if text.strip().lower() in ("cancel", "c", "q", "quit", "exit", "stop", "close"):
            self._losi_ask = None
            self.out.begin_command()
            self.out.end_command("(cancelled)", "head")
            return
        try:
            when = parse_losi_when(text)
        except ValueError as e:                            # still asking: type the answer again (or cancel)
            self.out.begin_command()
            self.out.end_command(f"{e}\n{self.LOSI_ASK}", "err")
            return
        pw = self.get_password()
        if not pw:
            return
        user = self.user_var.get().strip() or F.DEFAULT_USER
        self._losi_ask = None
        olts, skipped, want = ask["olts"], ask["skipped"], ask.get("want")
        t0 = datetime.now()
        items = []
        self.live_busy = True
        try:
            self._term_focus = self.focus_get() is self.out
        except Exception:
            self._term_focus = False
        self.out.begin_command()
        self.set_status(f"LOSi / Dying Gasp: checking {len(olts)} OLT(s) ...")

        def worker():
            try:
                res, err = run_losi_window(olts, user, pw, when, t0, skipped,
                                           lambda s: self.post(self.set_status, s), want, items), ""
            except Exception as e:
                res, err = "", F.err_text(e)
            self.post(self.losi_done, res, err, items)

        threading.Thread(target=worker, daemon=True).start()

    def losi_done(self, text, err, items=None):
        self.live_busy = False
        self.out.end_command(f"(error: {err})" if err else text, "err" if err else None)
        self.set_status("LOSi / Dying Gasp: error." if err else "LOSi / Dying Gasp: finished.")
        if getattr(self, "_term_focus", False):
            self.out.focus_set()
        if not err and items:
            self.losi_erp(items)                           # the ONU list is shown first, then ID + Username

    def losi_erp(self, items):
        """After the list: ERP ID + Username of every ONU SN in it (read only), written as a new block at the bottom."""
        if getattr(self, "_losi_erp_busy", False):
            return
        sns = list(dict.fromkeys(i["sn"] for i in items if i["sn"]))
        if not sns:
            return
        client = self.erp.bulk_client()                    # asks for the ERP login only when it is missing
        if client is None:
            self.out.append_segments([("ERP: login not given, ID / Username not looked up.\n", ("err",))], scroll="keep")
            return
        self._losi_erp_busy = True
        audit("ERP", f"ONU SN lookup of {len(sns)} ONU (losi command)")
        got, state = {}, {"err": ""}

        def worker():
            for n, sn in enumerate(sns, 1):
                key = _erp_sn_norm(sn)
                cached = TodayBox.erp_cache.get(key)
                if cached:
                    got[sn] = cached
                    continue
                try:
                    found = erp_find_by_onu(client, sn)
                except ErpError as e:
                    state["err"] = str(e)
                    break
                except Exception as e:
                    state["err"] = F.err_text(e)
                    break
                ids = " | ".join(f["id"] for f in found) if found else "not found"
                users = " | ".join(f["username"] for f in found) if found else "-"
                TodayBox.erp_cache[key] = got[sn] = (ids, users)
                self.post(self.set_status, f"ERP: {n} of {len(sns)} ONU done")
                time.sleep(0.15)
            self.post(self.losi_erp_done, items, got, state["err"])

        threading.Thread(target=worker, daemon=True).start()

    def losi_erp_done(self, items, got, err):
        self._losi_erp_busy = False
        if err and "login failed" in err:
            self.erp.pw, self.erp.client = None, None
        lines = ["=== ERP  -  ID / Username ===",
                 f"{'Area (OLT)':<26}{'PON':<9}{'ONU':<5}{'SN':<18}{'ID':<14}Username"]
        for i in items:
            ids, users = got.get(i["sn"], ("-", "-") if not i["sn"] else ("?", "?"))
            lines.append(f"{i['olt'][:25]:<26}{i['pon']:<9}{i['onu']:<5}{(i['sn'] or '-'):<18}{ids:<14}{users}")
        if err:
            lines.append(f"ERP error: {err}  (the rows with ? were not looked up)")
        self.out.append_segments([("\n".join(lines) + "\n", ("err",) if err else ())], scroll="keep")
        self.refresh_find()
        self.set_status("ERP: ID and username lookup finished." if not err else "ERP: " + err)

    def term_target(self):
        """Where the next command runs -> (target, row item, why not).
        1) the OLT of the selected result row (with that ONU's interface),
        2) else the ONE OLT ticked on the left side (a plain session: you type enable / config ... yourself)."""
        sel = self.tree.selection()
        h = self.hit_by_item.get(sel[0]) if sel else None
        if h:
            return h, sel[0], ""
        olts = self.selected_olts()
        if len(olts) == 1:
            o = olts[0]
            return {"olt": o["name"], "vendor": o.get("vendor", "bdcom"), "olt_cfg": o, "details": [],
                    "direct": True}, None, ""
        if not olts:
            return None, None, "Tick an OLT on the left side (or select a result row, an ONU, in the table) first."
        return None, None, (f"{len(olts)} OLTs are ticked. For the terminal tick only ONE OLT on the left side "
                            "(or select a result row in the table).")

    @staticmethod
    def term_new_session(lv, tgt):
        """True if a command for tgt can not use the open session lv."""
        return lv["olt"] != tgt["olt"] or bool(lv["hit"].get("direct") and not tgt.get("direct"))

    @staticmethod
    def term_olt_problem(olt):
        """Why the terminal can not open this OLT ('' = it can)."""
        if olt.get("vendor") == "vsol":
            return (f"{olt['name']}: V.Sol is a web OLT, so the terminal can not be used on it. "
                    "Use the ONU buttons (Power in PON, PON Summary, Reboot ONU ...).")
        if olt.get("vendor", "bdcom") not in F.PROFILES:
            return f"{olt['name']}: the OLT type '{olt.get('vendor')}' is not supported by this app yet."
        if not olt.get("host"):
            return f"{olt['name']} has no IP. Use 'Edit OLT' to add it."
        return ""

    def update_count(self):
        """Called when you tick / untick an OLT. The terminal follows the left side."""
        super().update_count()
        try:
            olts, sel = self.selected_olts(), self.tree.selection()
            if len(olts) == 1 and sel:
                h = self.hit_by_item.get(sel[0])
                if h and h["olt"] != olts[0]["name"]:     # you moved to another OLT: let go of the old ONU row
                    self.tree.selection_remove(*sel)
                    self.refresh_actions(None)
                    self.out.tag_remove("rowcur", "1.0", "end")
            self.out.refresh_prompt()
        except Exception:
            pass
        try:
            self.pon_direct_refresh()
        except Exception:
            pass

    def update_mode(self):
        super().update_mode()
        if getattr(self, "erp", None) is not None:
            try:
                self.pon_direct_refresh()
            except Exception:
                pass

    # ----- PON status mode with exactly ONE OLT ticked: its PON buttons are shown at once (no search needed first)
    def pon_direct_refresh(self):
        """Mode 'PON status' + exactly one OLT ticked + no result row of that OLT selected -> show the PON / OLT level
        buttons (PON Summary, PON LOSi/LOBi ...) of that OLT. Otherwise remove these buttons again."""
        olts = self.selected_olts()
        on = self.mode_var.get() == "pon" and len(olts) == 1
        if on:
            sel = self.tree.selection()
            h = self.hit_by_item.get(sel[0]) if sel else None
            if h and h.get("olt") == olts[0]["name"]:
                return                                   # a result row of this OLT is selected: its own buttons stay
        if not on:
            if getattr(self, "_direct_olt", None):
                self._direct_olt = None
                self.refresh_actions(None)
            return
        olt = olts[0]
        prof = PROFILES.get(olt.get("vendor", "bdcom"))
        if getattr(self, "_direct_olt", None) == olt_key(olt) and self.act_btns:
            return
        self.refresh_actions(None)
        self._direct_olt = olt_key(olt)
        if not prof:
            return
        for c in prof["commands"]:
            if c.get("scope") not in ("pon", "olt"):
                continue
            b = tk.Button(self.act_frame, text=c["title"], state="disabled" if self.busy else "normal",
                          command=lambda c=c: self.pon_direct_run(c))
            b.pack(side="left", padx=2, pady=2)
            self.act_btns.append(b)

    def pon_direct_run(self, c):
        if self.busy:
            return
        olts = self.selected_olts()
        if len(olts) != 1:
            return
        olt, vendor = olts[0], olts[0].get("vendor", "bdcom")
        problem = "no IP" if not olt.get("host") else F.olt_proto_problem(olt)
        if problem:
            messagebox.showinfo(c["title"], f"{olt['name']}: {problem}")
            return
        h = {"olt": olt["name"], "group": olt.get("group", ""), "sn_input": c["title"], "sn_device": c["title"],
             "frame": "", "slot": "0", "pon": "", "onu": "", "model": "", "loid": "", "status": "", "active": "",
             "vendor": vendor, "olt_cfg": olt, "raw": "", "details": [], "pon_only": True}
        line = next((olt_clean(x) for x in self.sn_text.get("1.0", "end").splitlines() if olt_clean(x)), "")
        if "{pon}" in c["cmd"]:                           # only a command that really uses the PON number asks for it
            if not line:
                messagebox.showinfo(c["title"], "Type the PON number in the box above first "
                                    "(BDCOM: 7 or 0/7, Huawei: 0/1/7), then click the button.")
                return
            try:
                h.update(parse_pon(vendor, line))
            except ValueError as e:
                messagebox.showwarning(c["title"], str(e))
                return
        elif c.get("needs_pon") or "{frame}" in c["cmd"] or "{slot}" in c["cmd"]:
            # e.g. Huawei 'display board 0/1': needs frame / slot only. Use the typed PON if there is one, else frame 0 slot 1
            try:
                h.update(parse_pon(vendor, line)) if line else None
            except ValueError:
                pass
            if vendor == "huawei" and not h["frame"]:
                h.update(frame="0", slot="1")
        pw = self.get_password()
        if not pw:
            return
        user = self.user_var.get().strip() or F.DEFAULT_USER
        self.busy = True
        self.set_actions(False)
        self.set_status(f"Running {c['title']} ({olt['name']})...")

        def worker():
            try:
                cmd, out = run_for_hit(h, c, user, pw)
            except Exception as e:
                cmd, out = fill(c, h), f"(error: {err_text(e)})"
            self.post(self.pon_direct_done, h, c, cmd, out)

        threading.Thread(target=worker, daemon=True).start()

    def pon_direct_done(self, h, c, cmd, out):
        self.busy = False
        self.set_actions(True)
        self.set_status(f"{c['title']} finished.")
        self.out.append_segments([(f"--- {c['title']}   ({cmd})   [{h['olt']}   {hit_iface(h)}] ---\n", ("head",)),
                                  ((out or "(no output)").rstrip("\n") + "\n", ())])
        self.refresh_find()

    def term_send(self, text):
        """Runs one command on the OLT of the selected ONU, or on the ONE OLT ticked on the left (the session
        stays open). Returns True if the command was sent. If not, what you typed stays in the box."""
        if self.live_busy:
            return False
        self.term_hide()
        live = self.live
        h, _item, why = self.term_target()
        if live and not live["wait"] and h is not None and self.term_new_session(live, h):
            self.term_close()                        # other OLT, or an ONU row was selected -> a new session
            live = None
        if not live and h is None:
            messagebox.showinfo("Terminal", why)
            return False
        target = live["hit"] if live else h
        if not live:
            problem = self.term_olt_problem(target["olt_cfg"])
            if problem:
                messagebox.showinfo("Terminal", problem)
                return False
        cmd, err = self.term_check(text, bool(live and live["wait"]), target["vendor"])
        if err:
            self.set_status(err)
            return False
        if cmd in ("y", "n", "yes", "no") and not live:
            messagebox.showinfo("Terminal", "No session is open, so there is nothing to answer.\n"
                                "Type the command first (for example: reset 9 16), then answer y.")
            return False
        if TERM_RISKY.match(cmd):
            if not messagebox.askyesno("Terminal", f"Send this command?\n\n{cmd}\n\nOLT: {target['olt']}\n\n"
                                       "It can cut the customer's service or change the OLT.",
                                       icon="warning", default="no"):
                return False
        if cmd not in ("y", "n", "yes", "no"):
            self.term_hist_add(cmd)
        pw = self.get_password()
        if not pw:
            return False
        user = self.user_var.get().strip() or F.DEFAULT_USER
        sel = self.tree.selection()
        item = sel[0] if (sel and not target.get("direct")) else None      # None = a plain session
        self.live_busy = True
        try:
            self._term_focus = self.focus_get() is self.out
        except Exception:
            self._term_focus = False
        self.out.begin_command()                     # the typed line stays on screen, typing is blocked until done
        self.set_status(f"Terminal: {cmd}   ({target['olt']}) ...")

        def worker():
            lv = live
            try:
                if lv is None:
                    olt = target["olt_cfg"]
                    sh, prof = F.open_session(olt, user, pw)
                    try:
                        if prof.get("context") and not target.get("direct"):      # ONU row: go into its interface
                            for cc in F.ctx_cmds(prof, target):
                                F.run_ctl(sh, olt, cc)
                    except Exception:
                        sh.close()
                        raise
                    lv = {"sh": sh, "olt": olt["name"], "olt_cfg": olt, "hit": target, "wait": False}
                out, waiting = live_exchange(lv["sh"], lv["olt_cfg"], cmd, lv["wait"])
                lv["wait"] = waiting
                self.post(self.term_done, lv, item, cmd, out, "")
            except Exception as e:
                self.post(self.term_done, lv, item, cmd, "", F.err_text(e))

        threading.Thread(target=worker, daemon=True).start()
        return True

    def term_done(self, lv, item, cmd, out, err):
        self.live_busy = False
        if err:
            if lv:
                try:
                    lv["sh"].close()
                except Exception:
                    pass
            self.live = None
            out = f"(error: {err})  - the session was closed, the next command opens a new one"
        else:
            self.live = lv
            out, lv["prompt"] = self.term_split_prompt(out)
        h = (lv or {}).get("hit") or (self.hit_by_item.get(item) if item else None)
        if h is not None:
            h["details"].append(("Terminal", cmd, out))
            if item in self.details:
                self.details[item] = F.hit_text(h)
        self.out.end_command(out, "err" if err else None)          # output + a new prompt (old output stays)
        self.refresh_find()
        self.set_status(f"Terminal: {cmd} finished." if not err else "Terminal: error.")
        if not err and getattr(self, "_term_focus", False):
            self.out.focus_set()

    # ----- hotkeys: type a ready text in the box where the cursor is
    HOTKEYS = CONFIG.get("hotkeys", {})      # Ctrl+Alt+<key> types the text (config.json)

    def setup_hotkeys(self):
        if not self.is_primary:                            # these keys are made once (first tab); they type into any box
            for key, text in self.HOTKEYS.items():
                for k in (key, key.upper()):
                    try:
                        self.out.bind(f"<Control-Alt-{k}>", lambda e, t=text: self.hotkey_type(e.widget, t))
                    except Exception:
                        pass
            self.gh = None
            return
        for key, text in self.HOTKEYS.items():
            for k in (key, key.upper()):                   # works with Caps Lock too
                seq = f"<Control-Alt-{k}>"
                cb = lambda e, t=text: self.hotkey_type(e.widget, t)
                self.bind_all(seq, cb)
                try:
                    self.out.bind(seq, cb)                 # the terminal box blocks Ctrl keys, so it needs its own binding
                except Exception:
                    pass
        # the same keys in ANY program (Windows): Xshell, browser, Notepad ... (RegisterHotKey + SendInput)
        try:
            self.gh = GlobalHotkeys(self.HOTKEYS,
                                    lambda t: self.hotkey_type(self.focus_get(), t),
                                    self.post, self.set_status)
            self.gh.start()
        except Exception:
            self.gh = None

    def hotkey_type(self, w, text):
        try:
            if isinstance(w, TermText):
                if w._can_type():                          # only on the prompt line, never in old output
                    if w.compare("insert", "<", "pstart"):
                        w.mark_set("insert", "end-1c")
                    sel = w.tag_ranges("sel")
                    if sel and w.compare(sel[0], ">=", "pstart"):
                        w.delete(sel[0], sel[1])
                    w.insert("insert", text, ("cmd",))
                    w.see("insert")
            elif isinstance(w, (tk.Entry, ttk.Entry, tk.Spinbox, tk.Text)):
                if str(w.cget("state")) == "normal":
                    try:
                        w.delete("sel.first", "sel.last")
                    except tk.TclError:
                        pass
                    w.insert("insert", text)
        except Exception:
            pass
        return "break"

    def open_ai(self):
        """The AI Analyze button is kept, but it has no function now."""
        messagebox.showinfo("AI Analyze", "AI Analyze has no function now.", parent=self)

    def on_close(self):
        try:
            if getattr(self, "gh", None):
                self.gh.stop()
        except Exception:
            pass
        try:
            if self.box is not None:
                self.box.stop()
        except Exception:
            pass
        try:
            self.term_close()
        except Exception:
            pass
        super().on_close()


# ======================================================================================
# Browser-like tabs.  The whole app window (OLT list, Customer box, search, terminal ...) is one PAGE (App2).
# "+" (or Ctrl+T) opens a new tab = one more complete page, so you can work on several customers at the same time.
# The first tab ("OLT App") cannot be closed; every other tab has an "x" (or Ctrl+W, or a middle click on the tab).
# Shared by all tabs: settings, the ERP password of this run.  Only the first tab has: the Today Losi box, the global hotkeys,
# the iHelp bridge.  Each tab has its own: ticked OLTs, search, terminal session, Customer (ERP) box.
# ======================================================================================
class HostTab:
    TITLE_MAX = 20

    def __init__(self, host, primary):
        self.host = host
        self.btn = tk.Frame(host.strip, bd=1, relief="solid", cursor="hand2")
        self.lbl = tk.Label(self.btn, text="OLT App" if primary else "New tab", width=self.TITLE_MAX, anchor="w", padx=6,
                            font=("Segoe UI", 9))
        self.lbl.pack(side="left")
        self.x = None
        if not primary:
            self.x = tk.Label(self.btn, text="\u00d7", padx=6, fg="#6b7280", font=("Segoe UI", 10, "bold"))
            self.x.pack(side="left")
            self.x.bind("<Button-1>", lambda e: host.close_tab(self))
            self.x.bind("<Enter>", lambda e: self.x.config(fg="#dc2626"))
            self.x.bind("<Leave>", lambda e: self.x.config(fg="#6b7280"))
        kw = {"before": host.plus} if host.plus.winfo_manager() == "pack" else {}
        self.btn.pack(side="left", padx=(2, 0), pady=(4, 0), **kw)
        for w in (self.btn, self.lbl):
            w.bind("<Button-1>", lambda e: host.select(self))
            if not primary:
                w.bind("<Button-2>", lambda e: host.close_tab(self))        # a middle click closes the tab (like a browser)
        for w in (self.btn, self.lbl, self.x):
            if w is not None:
                host.bind_wheel(w)                                           # mouse wheel over a tab scrolls the tab strip
        self.page = App2(host, primary)                                      # the whole window of the app, inside this tab

    def set_title(self, text):
        text = str(text or "New tab")
        self.lbl.config(text=text if len(text) <= self.TITLE_MAX else text[:self.TITLE_MAX - 3] + "...")

    def mark(self, active):
        bg = "#ffffff" if active else "#d1d5db"
        for w in (self.btn, self.lbl, self.x):
            if w is not None:
                w.config(bg=bg)


class TabHost(tk.Tk if tk else object):
    def __init__(self):
        super().__init__()
        self.title("OLT App")
        self.geometry("1150x740")
        self.settings = load_settings()                 # ONE settings dict for all tabs (they do not overwrite each other)
        self.primary_page = None
        self.tabs, self.cur = [], None
        self.bar = tk.Frame(self, bg="#e5e7eb")
        self.bar.pack(fill="x")
        # The tab strip scrolls sideways when there are more tabs than the window is wide: < > arrows (shown only then),
        # the mouse wheel over the strip, and the selected tab is always scrolled into view. "+" stays at the right.
        self.bar.grid_columnconfigure(1, weight=1)
        self.arrow_l = tk.Button(self.bar, text="\u25c0", width=2, relief="flat", bg="#e5e7eb", command=lambda: self.scroll_tabs(-5))
        self.arrow_r = tk.Button(self.bar, text="\u25b6", width=2, relief="flat", bg="#e5e7eb", command=lambda: self.scroll_tabs(5))
        self.tcanvas = tk.Canvas(self.bar, height=30, bg="#e5e7eb", highlightthickness=0, bd=0, xscrollincrement=40)
        self.strip = tk.Frame(self.tcanvas, bg="#e5e7eb")
        self.tcanvas.create_window((0, 0), window=self.strip, anchor="nw")
        self.arrow_l.grid(row=0, column=0, sticky="ns", pady=(4, 0))
        self.tcanvas.grid(row=0, column=1, sticky="ew")
        self.arrow_r.grid(row=0, column=2, sticky="ns", pady=(4, 0))
        self.arrow_l.grid_remove()
        self.arrow_r.grid_remove()
        self.strip.bind("<Configure>", self.tabs_layout)
        self.bar.bind("<Configure>", self.tabs_layout)
        for w in (self.bar, self.tcanvas, self.strip):
            self.bind_wheel(w)
        self.body = tk.Frame(self)
        self.body.pack(fill="both", expand=True)
        self.plus = tk.Button(self.strip, text="+", width=3, relief="flat", bg="#e5e7eb", font=("Segoe UI", 11, "bold"),
                              command=self.new_tab)
        self.plus.pack(side="left", padx=4, pady=(4, 0))                  # right after the last tab, like a browser
        self.plus2 = tk.Button(self.bar, text="+", width=3, relief="flat", bg="#e5e7eb", font=("Segoe UI", 11, "bold"),
                               command=self.new_tab)
        self.plus2.grid(row=0, column=3, padx=4, pady=(4, 0))             # fixed at the right edge, only when the tabs overflow
        self.plus2.grid_remove()
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.bind("<Control-t>", lambda e: (self.new_tab(), "break")[1])
        self.bind("<Control-T>", lambda e: (self.new_tab(), "break")[1])
        self.bind("<Control-w>", lambda e: (self.close_tab(self.cur), "break")[1])
        self.bind("<Control-W>", lambda e: (self.close_tab(self.cur), "break")[1])
        self.bind("<Control-f>", self.find_cur)
        self.bind("<Control-F>", self.find_cur)
        self.new_tab()

    # ---------------------------------------------------------------- tab strip scrolling
    def bind_wheel(self, w):
        w.bind("<MouseWheel>", self.on_tab_wheel, add="+")
        w.bind("<Button-4>", lambda e: self.scroll_tabs(-3), add="+")      # Linux wheel
        w.bind("<Button-5>", lambda e: self.scroll_tabs(3), add="+")

    def on_tab_wheel(self, e):
        self.scroll_tabs(-3 if e.delta > 0 else 3)
        return "break"

    def scroll_tabs(self, units):
        if self.arrow_l.winfo_ismapped() or self.arrow_r.winfo_ismapped():
            self.tcanvas.xview_scroll(int(units), "units")

    def tabs_layout(self, _e=None):
        """Scroll region = the width of the tabs. The tabs fit: the '+' sits right after the last tab and the < > arrows are
        hidden. They do not fit: the < > arrows appear and the '+' stays fixed at the right edge (so it is never hidden)."""
        try:
            tabs_w = sum(t.btn.winfo_reqwidth() + 2 for t in self.tabs)
            plus_w = self.plus.winfo_reqwidth() + 8
            over = tabs_w + plus_w > self.bar.winfo_width() - 4
            if over:
                if self.plus.winfo_manager():
                    self.plus.pack_forget()
                if self.plus2.winfo_manager() != "grid":
                    self.plus2.grid()
                if not self.arrow_l.winfo_ismapped():
                    self.arrow_l.grid()
                    self.arrow_r.grid()
            else:
                if self.plus2.winfo_manager() == "grid":
                    self.plus2.grid_remove()
                if self.arrow_l.winfo_ismapped():
                    self.arrow_l.grid_remove()
                    self.arrow_r.grid_remove()
                    self.tcanvas.xview_moveto(0)
                slaves = self.strip.pack_slaves()
                if not slaves or slaves[-1] is not self.plus:
                    self.plus.pack_forget()
                    self.plus.pack(side="left", padx=4, pady=(4, 0))
            need, h = self.strip.winfo_reqwidth(), self.strip.winfo_reqheight()
            self.tcanvas.config(scrollregion=(0, 0, need, h), height=max(h, 30))
        except Exception:
            pass

    def see_tab(self, t):
        """Scroll the tab strip so that tab t is fully visible."""
        try:
            self.update_idletasks()
            need = max(self.strip.winfo_reqwidth(), 1)
            view = self.tcanvas.winfo_width()
            if need <= view:
                self.tcanvas.xview_moveto(0)
                return
            x0 = t.btn.winfo_x()
            x1 = x0 + t.btn.winfo_width() + 4
            left = self.tcanvas.canvasx(0)
            if x0 < left:
                self.tcanvas.xview_moveto(max(x0 - 4, 0) / need)
            elif x1 > left + view:
                self.tcanvas.xview_moveto(min(x1 - view, need) / need)
        except Exception:
            pass

    def find_cur(self, e=None):
        if self.cur is not None:
            return self.cur.page.open_find(e)

    def new_tab(self):
        primary = self.primary_page is None
        t = HostTab(self, primary)
        if primary:
            self.primary_page = t.page
        else:
            try:                                         # the ERP password typed in the first tab is used here too
                t.page.erp.pw = self.primary_page.erp.pw
            except Exception:
                pass
        self.tabs.append(t)
        self.select(t)
        self.after(20, self.tabs_layout)
        return t

    def select(self, t):
        if self.cur is t:
            return
        if self.cur is not None:
            self.cur.page.pack_forget()
            self.cur.mark(False)
        self.cur = t
        t.page.pack(fill="both", expand=True)
        t.mark(True)
        self.after(30, lambda: self.see_tab(t))              # after the new tab button has its size

    def close_tab(self, t):
        if t is None or t not in self.tabs or t.page is self.primary_page:
            return
        pg = t.page
        if getattr(pg, "busy", False) or getattr(pg, "live_busy", False):
            if not messagebox.askyesno("Close tab", "A job is still running in this tab.\nClose the tab anyway?",
                                       icon="warning", default="no", parent=self):
                return
        i = self.tabs.index(t)
        self.tabs.remove(t)
        was = self.cur is t
        if was:
            self.cur = None
        try:
            pg.on_close()                                # closes its terminal session, stops its auto refresh, destroys the page
        except Exception:
            pass
        t.btn.destroy()
        if was:
            self.select(self.tabs[min(i, len(self.tabs) - 1)])

    def on_close(self):
        for t in list(reversed(self.tabs)):              # the other tabs first, the first tab (hotkeys, Today box) last
            try:
                t.page.on_close()
            except Exception:
                pass
        self.destroy()


def main():
    if tk is None:
        print("tkinter was not found.")
        sys.exit(1)
    install_patches()
    TabHost().mainloop()


if __name__ == "__main__":
    main()
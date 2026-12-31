# OLT Finder

A Python desktop tool for ISP support engineers to find and diagnose customer ONUs across multi-vendor OLTs.

## Features
- ONU search by serial number or MAC on BDCOM, Huawei, V-SOL and EPON OLTs (Telnet, SSH, HTTP)
- PON monitoring and a "today's down ONUs" view, refreshed every 15 minutes
- Huawei ONU provisioning (auto-find, ONT add, VLAN, service-port)
- Password-protected PON reboot
- ERP customer lookup, MikroTik checks and WhatsApp outage alerts
- Browser extension that shows ONU information on the call-center screen

## Setup
1. `pip install -r requirements.txt` (Python 3.10+)
2. Copy `config.example.json` to `config.json` and enter your own OLTs
3. `python olt_app_m.py`

For the extension, copy `extension/config.example.js` to `extension/config.js`, set your site in `manifest.json`,
then load the folder as an unpacked extension.

The ERP integration was written for one specific web ERP; adapt it for yours.

## Note
All addresses and device data in this repository are placeholders.

#!/usr/bin/env python3
"""Resumo do estado da placa: python3 tools/status.py IP"""
import base64, json, pathlib, re, ssl, sys, urllib.request
ROOT = pathlib.Path(__file__).resolve().parent.parent
pw = re.search(r'PBX_ADMIN_PASSWORD\s+"([^"]+)"', (ROOT / "secrets.h").read_text()).group(1)
req = urllib.request.Request(f"https://{sys.argv[1]}/api/status",
                             headers={"Authorization": "Basic " + base64.b64encode(f"admin:{pw}".encode()).decode()})
d = json.load(urllib.request.urlopen(req, timeout=8, context=ssl._create_unverified_context()))
print({k: d[k] for k in ("reset", "uptime", "heap", "load", "media", "stackFree", "txErr", "queueDrops")},
      "| chamadas", len(d["calls"]))

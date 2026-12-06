#!/usr/bin/env python3
"""Quanto o tempo real custa de memória: python3 test/mempanel.py IP"""
import base64, json, pathlib, re, select, socket, ssl, sys, time, urllib.request
ROOT = pathlib.Path(__file__).resolve().parent.parent
HOST = sys.argv[1]
AUTH = "Basic " + base64.b64encode(("admin:" + re.search(r'PBX_ADMIN_PASSWORD\s+"([^"]+)"',
                                    (ROOT / "secrets.h").read_text()).group(1)).encode()).decode()


CTX = ssl._create_unverified_context()  # certificado próprio da placa


def status():
    r = urllib.request.Request(f"https://{HOST}/api/status", headers={"Authorization": AUTH})
    return json.load(urllib.request.urlopen(r, timeout=8, context=CTX))


socks = []


def measure(label):
    heaps, loads = [], []
    for _ in range(8):
        end = time.time() + 1.5
        while time.time() < end:
            for s in select.select(socks, [], [], 0.1)[0] if socks else (time.sleep(0.1) or []):
                s.recv(8192)
        d = status()
        heaps.append(d["heap"])
        loads.append(d["load"])
    print(f"{label:28} DRAM livre média {sum(heaps) // 8:6}  mínima {min(heaps):6}  carga {sum(loads) / 8:.1f}%")


measure("sem abas extras")
for n in (1, 2, 3):
    s = CTX.wrap_socket(socket.create_connection((HOST, 443)))
    s.sendall(f"GET /api/events HTTP/1.1\r\nHost: x\r\nAuthorization: {AUTH}\r\n\r\n".encode())
    socks.append(s)
    measure(f"+{n} aba(s) em tempo real")
for s in socks:
    s.close()
socks.clear()
measure("abas fechadas")

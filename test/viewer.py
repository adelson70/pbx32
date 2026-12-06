#!/usr/bin/env python3
"""Imita o painel aberto: mantém o SSE e anota quedas, lacunas e reinícios.
python3 test/viewer.py IP segundos [abas]"""
import base64, json, pathlib, re, socket, ssl, sys, threading, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
HOST, SECS, TABS = sys.argv[1], float(sys.argv[2]), int(sys.argv[3]) if len(sys.argv) > 3 else 1
PW = re.search(r'PBX_ADMIN_PASSWORD\s+"([^"]+)"', (ROOT / "secrets.h").read_text()).group(1)
AUTH = base64.b64encode(f"admin:{PW}".encode()).decode()
START = time.time()
CTX = ssl._create_unverified_context()  # certificado próprio da placa


def log(tab, text):
    print(f"{time.time() - START:7.1f}s aba {tab}: {text}", flush=True)


def watch(tab):
    events, drops, worst, last_up = 0, 0, 0.0, 0
    while time.time() - START < SECS:
        try:
            s = CTX.wrap_socket(socket.create_connection((HOST, 443), timeout=8))
            s.sendall(f"GET /api/events HTTP/1.1\r\nHost: {HOST}\r\nAuthorization: Basic {AUTH}\r\n\r\n".encode())
            f = s.makefile("rb")
            status = f.readline().decode().strip()
            if " 200 " not in status:
                log(tab, f"recusado: {status}")
                time.sleep(2)
                continue
            t = time.time()
            while time.time() - START < SECS:
                line = f.readline()
                if not line:
                    raise ConnectionError("servidor fechou")
                if line.startswith(b"data: "):
                    d = json.loads(line[6:])
                    now = time.time()
                    worst, t = max(worst, now - t), now
                    events += 1
                    if d["uptime"] < last_up:
                        log(tab, f"PLACA REINICIOU (motivo: {d.get('reset')})")
                    last_up = d["uptime"]
            s.close()
        except Exception as e:
            drops += 1
            log(tab, f"caiu: {type(e).__name__} {str(e)[:80]}")
            time.sleep(1)
    log(tab, f"RESUMO eventos={events} quedas={drops} maior intervalo={worst:.1f}s")


threads = [threading.Thread(target=watch, args=(i,)) for i in range(TABS)]
for t in threads:
    t.start()
for t in threads:
    t.join()

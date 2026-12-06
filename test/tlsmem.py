#!/usr/bin/env python3
"""Memória da placa com conexões TLS abertas: python3 test/tlsmem.py IP [conexoes_sip] [abas_https]
Abre N conexões SIP/TLS (porta 5061, cada uma manda um OPTIONS e fica parada, como um telefone registrado)
e M conexões HTTPS ao painel com eventos em tempo real, medindo heap e maior bloco pelo /api/status.
Mede também o tempo do handshake (completo e retomado por ticket)."""
import base64, json, pathlib, re, socket, ssl, sys, time, urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
HOST = sys.argv[1]
N = int(sys.argv[2]) if len(sys.argv) > 2 else 8
M = int(sys.argv[3]) if len(sys.argv) > 3 else 1
PW = re.search(r'PBX_ADMIN_PASSWORD\s+"([^"]+)"', (ROOT / "secrets.h").read_text()).group(1)
AUTH = "Basic " + base64.b64encode(f"admin:{PW}".encode()).decode()
CTX = ssl.create_default_context()
CTX.check_hostname, CTX.verify_mode = False, ssl.CERT_NONE


def status():
    r = urllib.request.Request(f"https://{HOST}/api/status", headers={"Authorization": AUTH})
    return json.load(urllib.request.urlopen(r, context=CTX, timeout=10))


def show(what):
    time.sleep(1.5)
    s = status()
    print(f"{what:38s} heap {s['heap']:6d}  livre p/ chamadas {s['heap'] - 40000:6d}  load {s['load']}%")
    return s


def options(sock):
    cid = f"m{time.time_ns()}"
    sock.sendall((f"OPTIONS sip:{HOST} SIP/2.0\r\nVia: SIP/2.0/TLS 1.2.3.4:5;branch=z9hG4bK{cid}\r\n"
                  f"From: <sip:x@{HOST}>;tag=1\r\nTo: <sip:{HOST}>\r\nCall-ID: {cid}\r\nCSeq: 1 OPTIONS\r\n"
                  "Content-Length: 0\r\n\r\n").encode())
    data = b""
    while b"\r\n\r\n" not in data:
        data += sock.recv(4096)
    assert data.startswith(b"SIP/2.0 200"), data[:40]


show("ocioso")
sip, session = [], None
for i in range(N):
    t = time.time()
    raw = socket.create_connection((HOST, 5061), 10)
    s = CTX.wrap_socket(raw, session=session)
    hs = time.time() - t
    session = session or s.session
    options(s)
    sip.append(s)
    print(f"  SIP/TLS {i + 1}: handshake {hs * 1000:.0f} ms{' (retomado)' if s.session_reused else ''}")
show(f"{N} conexões SIP/TLS paradas")

web = []
for i in range(M):
    raw = socket.create_connection((HOST, 443), 10)
    s = CTX.wrap_socket(raw)
    s.sendall(f"GET /api/events HTTP/1.1\r\nHost: {HOST}\r\nAuthorization: {AUTH}\r\n\r\n".encode())
    s.recv(4096)
    web.append(s)
show(f"+ {M} painel(is) HTTPS com eventos")

for s in sip:
    options(s)
show("depois de tráfego em todas")
for s in sip + web:
    s.close()
show("tudo fechado")

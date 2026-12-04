#!/usr/bin/env python3
"""Carga e robustez contra a placa (ou outro PBX): python3 test/stress.py IP [segundos]"""
import json, os, random, re, socket, struct, sys, time
sys.argv, argv = [sys.argv[0], "--device", sys.argv[1]], sys.argv
import pathlib
ROOT = pathlib.Path(__file__).resolve().parent.parent
# reaproveita o preparo da suíte sem rodar os testes
src = (ROOT / "test/run.py").read_text().split("# ---------- registro")[0]
g = {"__file__": str(ROOT / "test/run.py"), "__name__": "suite"}
exec(compile(src, "run.py", "exec"), g)
from sipua import UA, UAS, pump, run_for, tag_of, rnd
phone, connect, status, HOST, http = g["phone"], g["connect"], g["status"], g["HOST"], g["http"]
SECONDS = int(argv[2]) if len(argv) > 2 else 30

print("heap antes:", status()["heap"])
p = [phone(str(n)) for n in range(100, 106)] 
calls = [connect(p[0], p[1]), connect(p[2], p[3]), connect(p[4], p[5])]
# mais duas pernas numa conferência
extra = [p[0].invite("800"), p[1].invite("800")]
for c in extra:
    c.wait_answer()

legs = [c for pair in calls for c in pair] + extra
for c in legs:
    c.rx.clear()
sent, start = 0, time.time()
worst = 0
while time.time() - start < SECONDS:
    target = start + sent * 0.02
    while time.time() < target:
        pump(max(0, min(0.005, target - time.time())))
    for c in legs:
        c.ts += 160
        c.packet(c.codec, b"\x21" * 160)
    sent += 1
    if sent % 500 == 0:
        t = time.time()
        assert http("/api/status")[0] == 200
        worst = max(worst, time.time() - t)
run_for(0.5)
for i, c in enumerate(legs[:6]):
    got = c.heard(0x21)
    print(f"perna {i}: {got}/{sent} quadros ({100 * (sent - got) / sent:.2f}% de perda)")
for i, c in enumerate(extra):
    print(f"conferência {i}: {len(c.rx)}/{sent} quadros")
s = status()
print("heap com 8 pernas:", s["heap"], "| uptime:", s["uptime"], "| pior /api/status: %.0f ms" % (worst * 1000))
for ca, cb in calls:
    ca.bye(); cb.expect_bye()
for c in extra:
    c.bye()

# rotatividade: abre e fecha chamadas em sequência e confere que a memória volta
base = status()["heap"]
done = 0
for i in range(300):
    ca, cb = connect(p[0], p[1])
    if i % 2:
        ca.bye(); cb.expect_bye()
    else:
        cb.bye(); ca.expect_bye()
    done += 1
    for u in p[:2]:
        for old in u.calls:
            old.rtp.close()
        u.calls.clear(); u.inbox.clear(); u.seen.clear()
run_for(35)
s = status()
print(f"{done} chamadas abertas e fechadas | heap antes {base} depois {s['heap']} | pilha livre {s['stackFree']} | uptime {s['uptime']}")

# INVITE grande (como softphones com muitos codecs)
a = p[0]
c = a.invite("*43"); c.wait_answer(); c.bye()
from sipua import Call
for size in (1300, 2200):
    c = Call(a, 0)
    orig = c.sdp
    c.sdp = lambda d="sendrecv", o=orig, n=size: o(d) + "".join(f"a=x-pad{i}:{'z' * 40}\r\n" for i in range(n // 52))
    c.uri = f"sip:*43@{HOST}"; c.callid = rnd(); c.local = f"<sip:100@{HOST}>;tag={rnd()}"; c.remote = f"<{c.uri}>"
    try:
        c.send_invite(""); c.handle_challenge(); c.wait_answer(5); c.bye()
        print(f"INVITE com SDP de ~{size} bytes: ok")
    except AssertionError as e:
        print(f"INVITE com SDP de ~{size} bytes: FALHOU ({str(e)[:80]})")

# pacotes malformados: o PBX precisa continuar de pé
base = (f"INVITE sip:100@{HOST} SIP/2.0\r\nVia: SIP/2.0/UDP 1.2.3.4;branch=z9hG4bKx;rport\r\nFrom: <sip:100@x>;tag=a\r\n"
        f"To: <sip:100@x>\r\nCall-ID: f\r\nCSeq: 1 INVITE\r\nAuthorization: Digest username=\"100\", nonce=\"\r\n"
        "Content-Length: 99999\r\n\r\nv=0\r\nm=audio x RTP/AVP\r\nc=IN\r\n").encode()
s_ = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
random.seed(1)
for i in range(1500):
    d = bytearray(base)
    for _ in range(random.randint(1, 12)):
        k = random.randrange(len(d))
        op = random.randrange(4)
        if op == 0: d[k] = random.randrange(256)
        elif op == 1: del d[k:k + random.randint(1, 40)]
        elif op == 2: d[k:k] = d[:random.randint(1, 60)]
        else: d[k:k] = random.choice([b"%", b"<", b'"', b";tag=", b"\r\n", b"\r\n\r\n", b"=" * 300])
    s_.sendto(bytes(d[:1400]), (HOST, 5060))
    if i % 10 == 0: time.sleep(0.02)
time.sleep(1)
for u in list(UAS):
    u.inbox.clear()
x = status()
print("após 1500 pacotes malformados: uptime", x["uptime"], "heap", x["heap"], "chamadas", len(x["calls"]))
for u in p:
    u.register(expires=0)
print("heap depois:", status()["heap"])

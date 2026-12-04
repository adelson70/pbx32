#!/usr/bin/env python3
"""Rampa de chamadas simultâneas com áudio real: perda e atraso de ida através do PBX.

python3 test/capacity.py --device IP [--ptime 20] [--steps 1,4,8] [--secs 20] [--direct]
Sem --device usa o build de PC (serve para provar que o gerador não é o gargalo).
Sem --direct o áudio passa pela placa (pior caso); com --direct os telefones falam entre si e a placa só sinaliza.
"""
import argparse, json, os, pathlib, select, struct, sys, time

ap = argparse.ArgumentParser()
ap.add_argument("--device")
ap.add_argument("--ptime", type=int, default=20)
ap.add_argument("--steps", default="2,4,8,12,16,20,24,28,32")
ap.add_argument("--secs", type=float, default=20)
ap.add_argument("--direct", action="store_true")
ap.add_argument("--transcode", action="store_true", help="um lado PCMU e o outro PCMA (a placa converte)")
ap.add_argument("--upload", action="store_true", help="envia 45 s de música (grava na flash) durante cada degrau")
opt = ap.parse_args()
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.argv = [sys.argv[0]] + (["--device", opt.device] if opt.device else [])
g = {"__file__": str(ROOT / "test/run.py"), "__name__": "suite"}
exec(compile((ROOT / "test/run.py").read_text().split("# ---------- registro")[0], "run.py", "exec"), g)
from sipua import UAS, Msg, run_for, wait
phone, status = g["phone"], g["status"]

SIZE = 8 * opt.ptime
INTERVAL = opt.ptime / 1000


def media(legs, secs):
    """Cada perna envia um pacote por intervalo, espalhados no tempo como telefones reais."""
    n = len(legs)
    peers = {c.rtp: i for i, c in enumerate(legs)}
    sig = {u.sock: u for u in UAS}  # re-INVITE e OPTIONS do PBX continuam sendo respondidos
    for c in legs:
        c.rtp.setblocking(False)
    sent, got, lat = [0] * n, [0] * n, []

    def drain(wait):
        ready, _, _ = select.select(list(peers) + list(sig), [], [], wait)
        now = time.perf_counter()
        for s in ready:
            if s in sig:
                d, addr = s.recvfrom(4096)
                if d.strip():
                    sig[s].on_sip(Msg(d, addr))
                continue
            while True:
                try:
                    d = s.recv(2048)
                except BlockingIOError:
                    break
                if len(d) >= 24 and d[12:16] == b"PBXT":
                    got[peers[s]] += 1
                    lat.append(now - struct.unpack_from("!d", d, 16)[0])
                elif opt.transcode and len(d) == 12 + SIZE:  # convertido: a marca some, só conta
                    got[peers[s]] += 1

    slot = INTERVAL / n
    start = time.perf_counter()
    k, total = 0, int(secs / INTERVAL) * n
    while k < total:
        due = start + k * slot
        now = time.perf_counter()
        if now < due:
            drain(due - now)
            continue
        i = k % n
        c = legs[i]
        c.ts += SIZE
        c.packet(c.codec, b"PBXT" + struct.pack("!d", time.perf_counter()) + b"\x21" * (SIZE - 12))
        sent[i] += 1
        k += 1
        if k % 8 == 0:
            drain(0)
    behind = time.perf_counter() - start - secs
    end = time.perf_counter() + 1.0
    while time.perf_counter() < end:
        drain(0.05)
    # o que a perna i envia chega na perna i^1
    loss = [100 * (sent[i] - got[i ^ 1]) / sent[i] for i in range(n)]
    lat.sort()
    q = lambda p: 1000 * lat[min(len(lat) - 1, int(p * len(lat)))] if lat else -1
    return dict(sent=sum(sent), got=sum(got), loss=100 * (1 - sum(got) / sum(sent)), worst=max(loss),
                p50=q(0.5), p99=q(0.99), max=q(1.0), behind=behind)


g["set_config"](extra_lines=([f"ptime={opt.ptime}"] if opt.ptime != 20 else []) + ([] if opt.direct else ["direct_media=0"]))
a, b = phone("100"), phone("101")
calls = []
print(f"ptime {opt.ptime} ms, {opt.secs:.0f} s por degrau, áudio {'direto entre telefones' if opt.direct else 'pela placa'}{' com transcodificação' if opt.transcode else ''}", flush=True)
print("chamadas | pacotes/s na placa | perda % | pior perna % | atraso p50/p99/máx ms | carga % | heap KB", flush=True)
best = 0
try:
    for target in [int(x) for x in opt.steps.split(",")]:
        t0, have = time.time(), len(calls)
        while len(calls) < target:
            ca = a.invite("101")
            cb = b.incoming()
            if opt.transcode:
                cb.codec = 8
            cb.answer()
            ca.wait_answer()
            calls.append((ca, cb))
        setup = (time.time() - t0) / max(1, target - have)
        if opt.direct:
            wait(lambda: all(c.reinvites for pair in calls for c in pair), 30, "mídia direta em todas")
        for u in (a, b):
            u.inbox.clear()
        legs = [c for pair in calls for c in pair]
        if opt.upload:
            import threading, urllib.request, base64
            def up():
                req = urllib.request.Request(f"http://{g['HOST']}:{g['WEB_PORT']}/api/audio?name=" + os.environ.get("UPNAME", "moh"), data=b"\x55" * 360000,
                                             headers={"X-PBX": "1", "Authorization": "Basic " + base64.b64encode(
                                                 f"admin:{g['WEBPASS']}".encode()).decode()})
                t = time.time()
                try:
                    urllib.request.urlopen(req, timeout=60).read()
                except Exception as e:
                    print("           (envio:", e, ")")
                print(f"           (envio de 352 KB levou {time.time() - t:.1f} s)", flush=True)
            threading.Timer(1.0, up).start()
        r = media(legs, opt.secs)
        s = status()
        stats = [c for c in s["calls"] if c["rx"]]
        sent_each = r["sent"] / max(1, len(legs))
        up = 100 * sum(c["lost"] for c in stats) / max(1, sum(c["lost"] + c["rx"] for c in stats))
        print(f"           (perda na chegada à placa, acumulada: {up:.2f}% | erros de envio {s.get('txErr')} | fila cheia {s.get('queueDrops')})")
        pps = 0 if opt.direct else int(2 * len(legs) / INTERVAL)
        print(f"{target:8} | {pps:18} | {r['loss']:7.2f} | {r['worst']:12.2f} | {r['p50']:5.1f} / {r['p99']:6.1f} / {r['max']:6.1f} "
              f"| {s['load']:7} | {s['heap'] // 1024:7}   (montagem {1000 * setup:.0f} ms/chamada, "
              f"gerador atrasou {r['behind']:.2f}s)", flush=True)
        if r["loss"] < 1 and (r["p99"] < 80 or opt.transcode):
            best = target
        if r["loss"] > 8:
            break
except Exception as e:
    print("parou:", e, flush=True)
    try:
        print("estado:", {k: v for k, v in status().items() if k in ("uptime", "heap", "media", "load")})
    except Exception as e2:
        print("sem resposta do PBX:", e2)
finally:
    try:
        for ca, cb in calls:
            ca.bye()
            cb.expect_bye()
        for c in status()["calls"]:
            g["http"](f"/api/hangup?id={c['id']}", "")
        g["http"]("/api/config", g["ORIGINAL"])
        if opt.upload:
            g["http"]("/api/audio/delete?name=moh", "")
        for u in (a, b):
            u.register(expires=0)
    except Exception as e:
        print("limpeza:", e)
    if g["proc"]:
        g["proc"].terminate()
print(f"máximo com perda < 1% e atraso p99 < 80 ms: {best} chamadas")

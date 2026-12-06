#!/usr/bin/env python3
"""Telefones reais: pjsua (PJSIP 2.18, a mesma versão do softphone Echo) contra o PBX.

Cada telefone toca um tom próprio (440, 1000 ou 1700 Hz) e grava o que ouve; o teste confere na
gravação se o tom do outro lado chegou. Sem --device usa o build de PC.
Senhas vão para arquivos de configuração do pjsua num diretório temporário privado.
"""
import atexit
import argparse, base64, json, math, os, pathlib, re, shutil, socket, struct, subprocess, sys, tempfile, threading, time
import ssl, urllib.request, wave

ROOT = pathlib.Path(__file__).resolve().parent.parent
PJSUA = os.environ.get("PJSUA", str(ROOT / "build/pjsua"))  # tools/build_pjsua.sh
ap = argparse.ArgumentParser()
ap.add_argument("--device")
ap.add_argument("-k", help="só cenários cujo nome contém isto")
args = ap.parse_args()

TMP = tempfile.mkdtemp(prefix="pjsua-")
os.chmod(TMP, 0o700)
proc = None
if args.device:
    HOST, SIP, WEB = args.device, 5060, 80
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((HOST, 5060))
    LOCAL = s.getsockname()[0]
    s.close()
    WEBPASS = re.search(r'PBX_ADMIN_PASSWORD\s+"([^"]+)"', (ROOT / "secrets.h").read_text()).group(1)
else:
    HOST, SIP, WEB, LOCAL, WEBPASS = "127.0.0.1", 15072, 18092, "127.0.0.1", "admin-teste"
    data = pathlib.Path(TMP, "data")
    shutil.copytree(ROOT / "data" / "p", data / "p")
    cfg = [f"ext={n}|Ramal {n}|segredo{n}||||0" for n in range(100, 106)]
    cfg += ["queue=300|Suporte|103,104|rr|15|120|", "ivr=600|Principal|1:100,2:300|", "ring_seconds=20"]
    (data / "config.txt").write_text("\n".join(cfg) + "\n")
    proc = subprocess.Popen([str(ROOT / "build/pbx_host"), str(data), LOCAL, str(SIP), str(WEB), WEBPASS],
                            stderr=open(f"{TMP}/pbx.log", "w"))
    time.sleep(0.5)


# painel por HTTPS (a placa redireciona o HTTP); sem TLS no PBX (PBX_NO_TLS=1), HTTP puro
CTX = ssl._create_unverified_context()
try:
    socket.create_connection((HOST, 443 if args.device else WEB + 1), 2).close()
    BASE = f"https://{HOST}:{443 if args.device else WEB + 1}"
except OSError:
    BASE = f"http://{HOST}:{WEB}"


def http(path, data=None):
    req = urllib.request.Request(f"{BASE}{path}", data=data.encode() if data is not None else None)
    req.add_header("Authorization", "Basic " + base64.b64encode(f"admin:{WEBPASS}".encode()).decode())
    req.add_header("X-PBX", "1")
    with urllib.request.urlopen(req, timeout=8, context=CTX) as r:
        return r.read().decode()


def status():
    return json.loads(http("/api/status"))


ORIGINAL = http("/api/config")
if "one_per_device=0" not in ORIGINAL:
    # os telefones de teste saem deste mesmo IP: desliga a regra e devolve no fim
    atexit.register(lambda saved=ORIGINAL: args.device and http("/api/config", saved))
    http("/api/config", ORIGINAL + "one_per_device=0\n")
    ORIGINAL = http("/api/config")
PASS = {m.group(1): m.group(2) for m in re.finditer(r"^ext=(\d+)\|[^|]*\|([^|]*)\|", ORIGINAL, re.M)}


def set_config(extra):
    http("/api/config", ORIGINAL + "".join(l + "\n" for l in extra))


def tone_wav(path, hz, seconds=60):
    with wave.open(path, "wb") as w:
        w.setnchannels(1), w.setsampwidth(2), w.setframerate(8000)
        w.writeframes(b"".join(struct.pack("<h", int(8000 * math.sin(2 * math.pi * hz * i / 8000)))
                               for i in range(8000 * seconds)))


def power(samples, hz):
    """Goertzel normalizado: fração da energia do trecho na frequência hz."""
    k = 2 * math.cos(2 * math.pi * hz / 8000)
    s1 = s2 = 0.0
    for x in samples:
        s1, s2 = x + k * s1 - s2, s1
    p = s1 * s1 + s2 * s2 - k * s1 * s2
    e = sum(x * x for x in samples) or 1
    return p / (e * len(samples) / 2)


def tones(path, start=0.0, end=None):
    """Para cada tom, a fração de janelas de 100 ms em que ele domina."""
    with wave.open(path) as w:
        rate = w.getframerate()
        raw = w.readframes(w.getnframes())
    x = struct.unpack(f"<{len(raw) // 2}h", raw)
    x = x[int(start * rate):int(end * rate) if end else None]
    win = rate // 10
    res = {440: 0, 1000: 0, 1700: 0}
    n = 0
    for i in range(0, len(x) - win, win):
        seg = x[i:i + win]
        if sum(abs(v) for v in seg) / win < 200:
            continue
        n += 1
        for hz in res:
            if power(seg[::rate // 8000] if rate != 8000 else seg, hz) > 0.5:
                res[hz] += 1
    return {hz: round(c / max(n, 1), 2) for hz, c in res.items()} | {"janelas": n}


class Phone:
    PORT = 5070

    def __init__(self, ext, hz, extra=(), tls=False, tcp=False):
        self.ext, self.hz = ext, hz
        # TLS: registro e chamadas pela porta SIP/TLS do PBX (certificado próprio, sem conferir)
        self.dest = f"{HOST}:{SIP + 1 if not args.device else 5061};transport=tls" if tls else f"{HOST}:{SIP}"
        if tls:
            extra = (f"--registrar=sip:{self.dest}", "--use-tls", *extra)
        if tcp:  # SIP por TCP sem cifra; o pjsua só tem este transporte
            self.dest += ";transport=tcp"
            extra = (f"--registrar=sip:{self.dest}", "--no-udp", *extra)
        Phone.PORT += 1
        self.port = Phone.PORT
        self.wav, self.rec = f"{TMP}/tom{hz}.wav", f"{TMP}/rec{ext}_{time.time():.0f}.wav"
        if not os.path.exists(self.wav):
            tone_wav(self.wav, hz)
        conf = f"{TMP}/{ext}.cfg"
        with open(os.open(conf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write("\n".join([
                f"--id=sip:{ext}@{HOST}", f"--registrar=sip:{HOST}:{SIP}", "--realm=*", f"--username={ext}",
                f"--password={PASS[ext]}", f"--local-port={self.port}", f"--rtp-port={4000 + (self.port - 5070) * 100}",
                f"--ip-addr={LOCAL}", "--null-audio", *([] if tcp else ["--no-tcp"]), "--no-vad", f"--play-file={self.wav}",
                f"--rec-file={self.rec}", "--auto-answer=200", "--auto-play", "--auto-rec", "--max-calls=4",
                "--log-level=4", "--app-log-level=4", "--no-tones", "--use-timer=1", "--norefersub", *extra]) + "\n")
        self.p = subprocess.Popen(["stdbuf", "-oL", PJSUA, f"--config-file={conf}"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True, bufsize=1)
        self.out, self.lock = [], threading.Lock()
        threading.Thread(target=self._read, daemon=True).start()
        self.wait(r"registration success|Registration complete|status=200", 10, "registro")

    def _read(self):
        for line in self.p.stdout:
            with self.lock:
                self.out.append(line)

    def text(self):
        with self.lock:
            return "".join(self.out)

    def wait(self, pattern, timeout=10, what=None, since=0):
        end = time.time() + timeout
        while time.time() < end:
            m = re.search(pattern, self.text()[since:], re.I)
            if m:
                return m
            time.sleep(0.05)
        tail = self.text()[-1500:]
        raise AssertionError(f"{self.ext}: esperava {what or pattern}\n--- fim do log ---\n{tail}")

    def mark(self):
        return len(self.text())

    def cmd(self, *lines):
        for l in lines:
            self.p.stdin.write(l + "\n")
            self.p.stdin.flush()
            time.sleep(0.25)

    def call(self, number):
        m = self.mark()
        self.cmd("m", f"sip:{number}@{self.dest}")
        self.wait(r"state changed to CONFIRMED", 15, f"{self.ext} atender {number}", m)
        self.cmd("cl")
        time.sleep(0.3)
        # toca o próprio tom na chamada e grava o que vem dela (pjsua só faz isso sozinho em chamadas recebidas)
        ports = re.findall(r"Port #(\d+)\[[^\]]*\]\s+(\S+)", self.text()[m:])
        call_port = max(int(p) for p, _ in ports)
        self.cmd("cc", "1", str(call_port), "cc", str(call_port), "2")

    def answered(self, timeout=15):
        self.wait(r"state changed to CONFIRMED", timeout, f"{self.ext} atendeu")

    def hangup(self):
        self.cmd("h")

    def close(self):
        try:
            self.cmd("q")
            self.p.wait(5)
        except Exception:
            self.p.kill()


SCEN = []
def scen(f):
    SCEN.append(f)
    return f


def calls():
    return [c for c in status()["calls"]]


def wait_status(pred, timeout=8, what="estado"):
    end = time.time() + timeout
    while time.time() < end:
        c = calls()
        if pred(c):
            return c
        time.sleep(0.3)
    raise AssertionError(f"esperava {what}: {calls()}")


def check(rec, hz, start=1.0, end=None, need=0.5):
    t = tones(rec, start, end)
    assert t[hz] >= need, f"{os.path.basename(rec)} {start}-{end}s: tom {hz} Hz em {t[hz]:.0%} ({t})"
    return t


@scen
def ligacao_direta_espera_e_retomada():
    a, b = Phone("100", 440), Phone("101", 1000)
    try:
        a.call("101")
        b.answered()
        c = wait_status(lambda c: len(c) == 2 and all(x["direct"] for x in c), 8, "mídia direta")
        rx0 = sum(x["rx"] for x in c)
        time.sleep(4)
        rx1 = sum(x["rx"] for x in calls())
        assert rx1 - rx0 < 20, f"RTP ainda passa pela placa: {rx1 - rx0} pacotes em 4 s"
        a.cmd("H")  # espera
        wait_status(lambda c: not any(x["direct"] for x in c), 8, "áudio de volta ao PBX na espera")
        time.sleep(4)
        a.cmd("v")  # retoma
        wait_status(lambda c: len(c) == 2 and all(x["direct"] for x in c), 8, "direta de novo")
        time.sleep(4)
        a.hangup()
        b.wait(r"DISCONNECTED", 8)
        time.sleep(1)
    finally:
        a.close(), b.close()
    ta, tb = check(a.rec, 1000, 1, 5), check(b.rec, 440, 1, 5)
    return f"100 ouviu {ta}, 101 ouviu {tb}"


@scen
def ligacao_pela_placa_sem_midia_direta():
    set_config(["direct_media=0"])
    a, b = Phone("100", 440), Phone("101", 1000)
    try:
        a.call("101")
        b.answered()
        time.sleep(5)
        c = calls()
        assert len(c) == 2 and not any(x["direct"] for x in c) and all(x["rx"] > 100 for x in c), c
        lost = [x["lost"] for x in c]
        a.hangup()
        b.wait(r"DISCONNECTED", 8)
        time.sleep(1)
    finally:
        a.close(), b.close()
        set_config([])
    check(a.rec, 1000, 1, 4), check(b.rec, 440, 1, 4)
    return f"perdas na placa {lost}"


@scen
def codecs_diferentes_transcodifica():
    a = Phone("100", 440, ["--dis-codec=*", "--add-codec=PCMU"])
    b = Phone("101", 1000, ["--dis-codec=*", "--add-codec=PCMA"])
    try:
        a.call("101")
        b.answered()
        time.sleep(5)
        c = calls()
        assert {x["codec"] for x in c} == {"PCMU", "PCMA"} and not any(x["direct"] for x in c), c
        a.hangup()
        b.wait(r"DISCONNECTED", 8)
        time.sleep(1)
    finally:
        a.close(), b.close()
    check(a.rec, 1000, 1, 4), check(b.rec, 440, 1, 4)
    return "PCMU <-> PCMA pela placa"


@scen
def transferencia_cega_pelo_telefone():
    a, b, c = Phone("100", 440), Phone("101", 1000), Phone("102", 1700)
    try:
        a.call("101")
        b.answered()
        time.sleep(2)
        m = b.mark()
        b.cmd("x", f"sip:102@{HOST}:{SIP}")
        c.answered()
        b.wait(r"DISCONNECTED", 10, "101 sai da chamada", m)
        wait_status(lambda s: len(s) == 2 and all(x["direct"] for x in s) and {x["user"] for x in s} == {"100", "102"},
                    10, "100 e 102 diretos")
        time.sleep(4)
        a.hangup()
        c.wait(r"DISCONNECTED", 8)
        time.sleep(1)
    finally:
        a.close(), b.close(), c.close()
    t = tones(a.rec, 3)
    assert t[1700] >= 0.3, f"100 não ouviu o 102 depois da transferência: {t}"
    check(c.rec, 440, 1, 4)
    return f"100 ouviu depois {t}"


@scen
def ura_com_dtmf_e_eco():
    a, c = Phone("100", 440), Phone("102", 1700)
    try:
        c.call("600")
        time.sleep(1.5)
        c.cmd("#", "1")  # RFC 2833 -> opção 1 = ramal 100
        a.answered(10)
        time.sleep(3)
        c.hangup()
        a.wait(r"DISCONNECTED", 8)
        time.sleep(1)
        c.call("*43")
        time.sleep(4)
        c.hangup()
        time.sleep(1)
    finally:
        a.close(), c.close()
    check(a.rec, 1700, 1, 3)
    t = tones(c.rec)  # a gravação do 102 tem as duas chamadas: o 100 (440 Hz) e depois o próprio eco (1700 Hz)
    assert t[440] >= 0.15 and t[1700] >= 0.15, f"102 ouviu {t}"
    return f"URA encaminhou com DTMF; 102 ouviu {t}"


@scen
def ligacao_por_tcp():
    a, b = Phone("100", 440, tcp=True), Phone("101", 1000)
    try:
        a.call("101")
        b.answered()
        wait_status(lambda c: len(c) == 2 and all(x["direct"] for x in c), 8, "mídia direta")
        time.sleep(4)
        a.cmd("H")
        wait_status(lambda c: not any(x["direct"] for x in c), 8, "espera pelo PBX")
        time.sleep(2)
        a.cmd("v")
        wait_status(lambda c: len(c) == 2 and all(x["direct"] for x in c), 8, "direta de novo")
        b.hangup()  # o BYE chega ao 100 pela conexão que ele abriu
        a.wait(r"DISCONNECTED", 8)
        time.sleep(1)
    finally:
        a.close(), b.close()
    ta, tb = check(a.rec, 1000, 1, 5), check(b.rec, 440, 1, 5)
    return f"100 (TCP) ouviu {ta}, 101 (UDP) ouviu {tb}"


@scen
def srtp_em_midia_direta_por_tls():
    # PJSIP com SRTP opcional (como o Echo por TLS): o PBX repassa as chaves e o áudio direto vai cifrado.
    if not BASE.startswith("https"):
        return "sem TLS neste PBX"
    srtp = ("--use-srtp=1", "--srtp-secure=1")
    a, b = Phone("100", 440, srtp, tls=True), Phone("101", 1000, srtp, tls=True)

    def cifrado(p, what):
        m = p.mark()
        p.cmd("dq")
        p.wait(r"SRTP status: Active", 5, f"{p.ext}: SRTP ativo {what}", m)

    try:
        a.call("101")
        b.answered()
        wait_status(lambda c: len(c) == 2 and all(x["direct"] for x in c), 8, "mídia direta")
        time.sleep(3)  # as chaves vão e voltam em até ~3 re-INVITEs por lado
        cifrado(a, "na direta"), cifrado(b, "na direta")
        rx0 = sum(x["rx"] for x in calls())
        time.sleep(3)
        assert sum(x["rx"] for x in calls()) - rx0 < 20, "RTP ainda passa pela placa"
        a.cmd("H")
        wait_status(lambda c: not any(x["direct"] for x in c), 8, "espera pelo PBX")
        time.sleep(3)
        a.cmd("v")
        wait_status(lambda c: len(c) == 2 and all(x["direct"] for x in c), 8, "direta de novo")
        time.sleep(4)
        cifrado(a, "depois da espera"), cifrado(b, "depois da espera")
        a.hangup()
        b.wait(r"DISCONNECTED", 8)
        time.sleep(1)
    finally:
        a.close(), b.close()
    # tom certo antes da espera e no fim: chave errada vira ruído e o tom some
    ta, tb = check(a.rec, 1000, 1, 6), check(b.rec, 440, 1, 6)
    check(a.rec, 1000, -4.5, -1), check(b.rec, 440, -4.5, -1)
    return f"SRTP ativo; 100 ouviu {ta}, 101 ouviu {tb}"


failed = []
try:
    for f in SCEN:
        if args.k and args.k not in f.__name__:
            continue
        t0 = time.time()
        try:
            info = f()
            print(f"ok    {f.__name__} ({time.time() - t0:.0f}s) {info or ''}", flush=True)
        except Exception as e:
            failed.append(f.__name__)
            print(f"FALHA {f.__name__}: {e}", flush=True)
        finally:
            for x in calls():
                http(f"/api/hangup?id={x['id']}", "")
            http("/api/config", ORIGINAL)
            time.sleep(1)
finally:
    if proc:
        proc.terminate()
        proc.wait()
    print("arquivos:", TMP)
n = len([f for f in SCEN if not args.k or args.k in f.__name__])
print(f"\n{n - len(failed)}/{n} cenários com pjsua passaram")
sys.exit(1 if failed else 0)

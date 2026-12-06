#!/usr/bin/env python3
"""Suíte ponta a ponta. Sem argumentos testa o build de PC; com --device IP testa a placa."""
import argparse, atexit, base64, os, pathlib, re, shutil, socket, ssl, subprocess, sys, tempfile, time, traceback, urllib.request, urllib.error

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "test"))
from sipua import UA, UAS, Msg, run_for, wait, two_way, tag_of, uri_of, rnd, md5

ap = argparse.ArgumentParser()
ap.add_argument("--device")
ap.add_argument("-k", help="só testes cujo nome contém isto")
args = ap.parse_args()

EXTS = [str(n) for n in range(100, 106)]
proc = tmp = None
if args.device:
    HOST, SIP_PORT, WEB_PORT, TLS_WEB_PORT = args.device, 5060, 80, 443
    TLS_SIP_PORT = 5061
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.connect((HOST, 5060))
    LOCAL = probe.getsockname()[0]
    probe.close()
    WEBPASS = re.search(r'PBX_ADMIN_PASSWORD\s+"([^"]+)"', (ROOT / "secrets.h").read_text()).group(1)
else:
    HOST, SIP_PORT, WEB_PORT, LOCAL, WEBPASS = "127.0.0.1", 15060, 18080, "127.0.0.1", "admin-teste"
    TLS_WEB_PORT, TLS_SIP_PORT = WEB_PORT + 1, SIP_PORT + 1
    tmp = tempfile.mkdtemp(prefix="pbxtest-")
    shutil.copytree(ROOT / "data" / "p", f"{tmp}/p")
    cfg = [f"ext={n}|Ramal {n}|segredo{n}||||0" for n in EXTS]
    cfg += ["group=200|100,101,102|all|0|Comercial", "queue=300|Suporte|103,104|rr|15|120|103",
            "ivr=600|Principal|1:100,2:300,9:200|", "ring_seconds=20"]
    pathlib.Path(tmp, "config.txt").write_text("\n".join(cfg) + "\n")
    log = open(f"{tmp}/pbx.log", "w")
    proc = subprocess.Popen([str(ROOT / "build/pbx_host"), tmp, LOCAL, str(SIP_PORT), str(WEB_PORT), WEBPASS],
                            stderr=log)
    time.sleep(0.5)

# Painel por HTTPS quando a porta TLS responde (certificado autoassinado do PBX: sem verificação aqui;
# o Echo fixa a impressão digital). Sem TLS (firmware antigo ou PBX_NO_TLS), tudo em HTTP.
CTX = ssl._create_unverified_context()
try:
    socket.create_connection((HOST, TLS_WEB_PORT), 2).close()
    BASE = f"https://{HOST}:{TLS_WEB_PORT}"
except OSError:
    BASE = f"http://{HOST}:{WEB_PORT}"
PLAIN = f"http://{HOST}:{WEB_PORT}"


def http(path, data=None, auth=True, xhdr=True, raw=False):
    req = urllib.request.Request(f"{BASE}{path}", data=data.encode() if data is not None else None)
    if auth:
        req.add_header("Authorization", "Basic " + base64.b64encode(f"admin:{WEBPASS}".encode()).decode())
    if xhdr:
        req.add_header("X-PBX", "1")
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=8) as r:
            body = r.read()
            return r.status, body if raw else body.decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


ORIGINAL = http("/api/config")[1]
if "one_per_device=0" not in ORIGINAL:
    # todos os telefones de teste saem deste mesmo IP: desliga a regra e devolve no fim
    atexit.register(lambda saved=ORIGINAL: args.device and http("/api/config", saved))
    assert http("/api/config", ORIGINAL + "one_per_device=0\n")[0] == 200
    ORIGINAL = http("/api/config")[1]
PASS = {m.group(1): m.group(2) for m in re.finditer(r"^ext=(\d+)\|[^|]*\|([^|]*)\|", ORIGINAL, re.M)}


def status():
    import json
    return json.loads(http("/api/status")[1])


def set_config(extra_lines=(), ext=None, ring=None):
    """Aplica variação sobre a configuração original. ext={num: (fwdA, fwdB, fwdNA, dnd)}"""
    out = []
    for line in ORIGINAL.splitlines():
        m = re.match(r"ext=(\d+)\|([^|]*)\|([^|]*)\|", line)
        if m and ext and m.group(1) in ext:
            line = f"ext={m.group(1)}|{m.group(2)}|{m.group(3)}|" + "|".join(ext[m.group(1)])
        if ring and line.startswith("ring_seconds="):
            line = f"ring_seconds={ring}"
        out.append(line)
    code, text = http("/api/config", "\n".join(out + list(extra_lines)) + "\n")
    assert code == 200, text


def phone(num, register=True, tls=False, tcp=False):
    u = UA(num, PASS[num], (HOST, TLS_SIP_PORT if tls else SIP_PORT), LOCAL, tls=tls, tcp=tcp)
    if register:
        u.register()
    return u


def connect(a, b, number=None, codec_a=0, codec_b=0):
    ca = a.invite(number or b.user, codec_a)
    cb = b.incoming()
    cb.codec = codec_b
    cb.ring()
    cb.answer()
    ca.wait_answer()
    return ca, cb


def idle():
    wait(lambda: not status()["calls"], 8, "PBX sem chamadas: " + str(status()["calls"]))


TESTS = []


def test(f):
    TESTS.append(f)
    return f


# ---------- registro e segurança ----------
@test
def registro_e_senha_errada():
    a = phone("100")
    assert [e for e in status()["extensions"] if e["num"] == "100"][0]["online"]
    bad = UA("101", "senha-errada", (HOST, SIP_PORT), LOCAL)
    bad.register(expect=403)
    a.register(expires=0)
    assert not [e for e in status()["extensions"] if e["num"] == "100"][0]["online"]


@test
def estado_do_ramal_no_painel():
    def st(num):
        e = [e for e in status()["extensions"] if e["num"] == num][0]
        return e["online"], e["call"]
    a, b = phone("100"), phone("101")
    assert st("100") == st("101") == (True, "")
    ca = a.invite("101")
    cb = b.incoming()
    cb.ring()
    run_for(0.2)
    assert (st("100"), st("101")) == ((True, "chamando"), (True, "tocando"))
    assert len({x["pair"] for x in status()["calls"]}) == 1, status()["calls"]
    cb.answer()
    ca.wait_answer()
    assert st("100") == st("101") == (True, "em chamada")
    legs = status()["calls"]  # as duas pernas apontam para a de quem ligou
    assert len(legs) == 2 and {x["pair"] for x in legs} == {x["id"] for x in legs if x["user"] == "100"}, legs
    ca.bye()
    idle()
    a.register(expires=0)
    b.register(expires=0)
    assert st("100") == st("101") == (False, "")


@test
def um_ramal_por_aparelho():
    code, text = http("/api/config", ORIGINAL.replace("one_per_device=0\n", ""))
    assert code == 200, text
    try:
        a = phone("100")
        a.register()  # renovar o próprio ramal pode
        b = phone("101")  # mesmo aparelho: substitui o anterior
        online = {e["num"]: e["online"] for e in status()["extensions"]}
        assert (online["100"], online["101"]) == (False, True), online
        b.register(expires=0)
    finally:
        http("/api/config", ORIGINAL)


@test
def sem_keepalive_aparece_desconectado():
    def online(num):
        return [e for e in status()["extensions"] if e["num"] == num][0]["online"]
    old = phone("101")  # o 101 estava num aparelho com keep-alive e mudou para um sem
    old.send("\r\n\r\n")
    run_for(0.2)
    a, b = phone("100"), phone("101")  # só o 100 manda keep-alive
    a.send("\r\n\r\n")
    run_for(56)
    assert (online("100"), online("101")) == (False, True)
    a.send("\r\n\r\n")
    run_for(0.3)
    assert online("100")  # voltou sem registrar de novo
    a.register(expires=0)
    b.register(expires=0)


def online(num):
    return [e for e in status()["extensions"] if e["num"] == num][0]["online"]


@test
def tls_registro_chamada_e_keepalive():
    if not BASE.startswith("https"):
        return print("  (sem TLS neste PBX)")
    registro_chamada_e_keepalive(tls=True)


@test
def tcp_registro_chamada_e_keepalive():
    registro_chamada_e_keepalive(tcp=True)


def registro_chamada_e_keepalive(**kind):
    a, b = phone("100", **kind), phone("101")
    assert online("100")
    ca, cb = connect(b, a)        # o INVITE chega ao 100 pela conexão que ele abriu
    two_way(ca, cb)
    ca.bye()
    cb.expect_bye()
    idle()
    cc, cd = connect(a, b)        # e sai dele pela mesma conexão
    two_way(cc, cd)
    cd.bye()
    cc.expect_bye()
    idle()
    a.send("\r\n\r\n")          # keep-alive RFC 5626: o PBX responde CRLF
    wait(lambda: a.pongs, 3, "CRLF de volta")
    a.close()                     # conexão caiu: aparece desconectado na hora
    wait(lambda: not online("100"), 3, "100 desconectado")
    b.register(expires=0)


@test
def tls_reconecta_no_meio_da_chamada():
    if BASE.startswith("https"):
        reconecta_no_meio_da_chamada(tls=True)


@test
def tcp_reconecta_no_meio_da_chamada():
    reconecta_no_meio_da_chamada(tcp=True)


def reconecta_no_meio_da_chamada(**kind):
    # O telefone abre outra conexão (outra porta) durante a chamada: BYE e re-INVITE vão pela nova.
    a, b = phone("100", **kind), phone("101")
    ca, cb = connect(b, a)
    a2 = phone("100", **kind)     # registra de novo pela conexão nova; a antiga cai
    a.calls.remove(cb)            # close() fecharia o RTP da chamada
    a.close()
    cb.ua = a2
    a2.calls.append(cb)
    two_way(ca, cb)
    ca.bye()
    cb.expect_bye()               # chega pela conexão nova
    idle()
    cc, cd = connect(b, a2)
    a3 = phone("100", register=False, **kind)  # reconecta e fala antes de registrar
    a2.calls.remove(cd)
    a2.close()
    cd.ua = a3
    a3.calls.append(cd)
    cd.bye()
    cc.expect_bye()
    idle()
    cc, cd = connect(b, a3)       # o PBX continua alcançando o 100 pela conexão que sobrou
    cc.bye()
    cd.expect_bye()
    idle()
    a3.register(expires=0)
    a3.close()
    b.register(expires=0)


@test
def ramal_udp_manda_mensagem_grande_por_tcp():
    # RFC 3261 18.1.1 (PJSIP faz isso acima de 1300 bytes): o INVITE vem por TCP e o resto do diálogo por UDP.
    def to_udp(call):
        call.ua.calls.remove(call)
        call.ua = u
        u.calls.append(call)
    u, b = phone("100"), phone("101")
    t = phone("100", register=False, tcp=True)
    ca, cb = connect(t, b)
    run_for(1)
    to_udp(ca)
    ca.hold()                     # re-INVITE por UDP: a resposta volta por UDP
    ca.hold(False)
    two_way(ca, cb)
    cb.bye()
    ca.expect_bye()
    idle()
    ca, cb = connect(t, b)        # a conexão cai no meio: o PBX volta ao endereço UDP do registro
    run_for(1)
    to_udp(ca)
    t.close()
    run_for(0.3)
    assert online("100")
    cb.bye()
    ca.expect_bye()
    idle()
    # conexão TCP com o mesmo IP:porta do registro UDP é outra origem: cair não derruba o ramal
    s = socket.create_connection((HOST, SIP_PORT), 5, source_address=(LOCAL, u.port))
    run_for(0.3)
    s.close()
    run_for(0.3)
    assert online("100")
    u.register(expires=0)
    b.register(expires=0)


@test
def tcp_conexoes_sem_ramal_e_lixo():
    # Conexões TCP paradas não ocupam as vagas do TLS nem impedem o próximo telefone TCP; o que não é SIP fecha já.
    tls = BASE.startswith("https")
    idle_ = []
    try:
        if tls:
            first = CTX.wrap_socket(socket.create_connection((HOST, TLS_SIP_PORT), 5))
            idle_.append(first)
        for _ in range(12):
            idle_.append(socket.create_connection((HOST, SIP_PORT), 5))
            run_for(0.05)
        t = phone("102", tcp=True)
        assert online("102")
        if tls:
            first.settimeout(0.5)
            try:
                assert first.recv(1), "TCP derrubou uma conexão TLS"
            except TimeoutError:
                pass
            x = phone("103" if "103" in PASS else "101", tls=True)
            x.register(expires=0)
            x.close()
        t.register(expires=0)
        t.close()
        g = socket.create_connection((HOST, SIP_PORT), 5)  # telefone tentando TLS na porta sem cifra
        idle_.append(g)
        t0 = time.time()
        try:
            CTX.wrap_socket(g)
            raise AssertionError("TLS na porta TCP")
        except OSError:
            assert time.time() - t0 < 3, "demorou a fechar"
    finally:
        for s in idle_:
            s.close()


@test
def dialogo_tls_recusa_tcp():
    if not BASE.startswith("https"):
        return
    a, b = phone("100", tls=True), phone("101")
    ca, cb = connect(a, b)
    t = phone("100", register=False, tcp=True)
    a.calls.remove(ca)
    ca.ua = t
    t.calls.append(ca)
    assert ca.in_dialog("BYE").status == 403
    t.calls.remove(ca)
    ca.ua = a
    a.calls.append(ca)
    two_way(ca, cb)
    ca.bye()
    cb.expect_bye()
    idle()
    t.close()


@test
def tls_mensagens_juntas_e_partidas():
    if not BASE.startswith("https"):
        return
    a = phone("102", register=False, tls=True)
    reg, out, send = [], [], a.send
    a.send = lambda text, addr=None: out.append(text)
    for i in range(4):
        cid = rnd()
        reg.append(cid)
        a.request("OPTIONS", f"sip:{HOST}", f"<sip:102@{HOST}>;tag={rnd()}", f"<sip:{HOST}>", cid, 1, body="v=0\r\n")
    a.send = send
    send(out[0] + out[1])         # dois OPTIONS num só envio
    half = len(out[2]) // 2
    send(out[2][:half])           # um terceiro em dois pedaços
    run_for(0.3)
    send(out[2][half:])
    send(out[3].replace("Content-Length:", "Content-Length :"))  # espaço antes do ':' (válido no SIP)
    for cid in reg:
        a.expect(lambda m, cid=cid: m.status and m.h("call-id") == cid, what="resposta do OPTIONS")
    a.close()


@test
def tls_conexoes_sem_ramal_nao_travam():
    # Conexões que negociam e nunca registram ocupam todas as vagas: o telefone ainda entra (sai a mais antiga).
    if not BASE.startswith("https"):
        return
    idle = []
    try:
        for _ in range(10):
            idle.append(CTX.wrap_socket(socket.create_connection((HOST, TLS_SIP_PORT), 5)))
        t = phone("102", tls=True)
        assert online("102")
        t.register(expires=0)
        t.close()
    finally:
        for s in idle:
            s.close()


@test
def so_tls_recusa_udp():
    if not BASE.startswith("https"):
        return
    set_config(["tls_only=1"])
    try:
        UA("100", PASS["100"], (HOST, SIP_PORT), LOCAL, tcp=True).register(expect=403)
        u = UA("100", PASS["100"], (HOST, SIP_PORT), LOCAL)
        u.register(expect=403)
        for method in ("OPTIONS", "MESSAGE"):  # nada de ramal por UDP, nem fora do REGISTER/INVITE
            cid = rnd()
            u.request(method, f"sip:101@{HOST}", f"<sip:100@{HOST}>;tag={rnd()}", f"<sip:101@{HOST}>", cid, 1,
                      body="oi", ctype="text/plain")
            r = u.expect(lambda m, cid=cid: m.status and m.h("call-id") == cid, what=f"resposta do {method}")
            assert r.status == 403, (method, r.status)
        t = phone("101", tls=True)
        assert online("101")
        t.register(expires=0)
    finally:
        assert http("/api/config", ORIGINAL)[0] == 200


@test
def http_leva_ao_https_menos_o_qr():
    if not BASE.startswith("https"):
        return
    from http.client import HTTPConnection
    c = HTTPConnection(HOST, WEB_PORT, timeout=8)
    c.request("GET", "/api/config", headers={"Host": f"{HOST}:{WEB_PORT}",
              "Authorization": "Basic " + base64.b64encode(f"admin:{WEBPASS}".encode()).decode()})
    r = c.getresponse()
    want = f"https://{HOST}" + ("" if TLS_WEB_PORT == 443 else f":{TLS_WEB_PORT}") + "/"
    assert r.status == 302 and r.getheader("Location") == want, (r.status, r.getheader("Location"))
    assert PASS["100"] not in r.read().decode()
    tok = http("/api/prov?ext=100", "")[1].split()[0]
    with urllib.request.urlopen(f"{PLAIN}/prov/{tok}", timeout=8) as r:  # o Echo busca o QR por HTTP
        assert r.status == 200


@test
def invite_sem_credencial_e_recusado():
    a = UA("999", "x", (HOST, SIP_PORT), LOCAL)
    uri, cid = f"sip:100@{HOST}", rnd()
    a.request("INVITE", uri, f"<sip:999@{HOST}>;tag=x", f"<{uri}>", cid, 1)
    r = a.expect(lambda m: m.status and m.status >= 200 and m.h("call-id") == cid)
    assert r.status in (403, 407), r


@test
def web_exige_senha_e_cabecalho():
    assert http("/api/status", auth=False)[0] == 401
    assert http("/api/config", "ext=100|a|123456\n", xhdr=False)[0] == 403
    code, text = http("/api/config", "ext=1|curto|123\n")
    assert code == 400 and "ramal" in text, (code, text)
    assert http("/api/config")[1] == ORIGINAL
    import gzip
    assert b"PBX32" in gzip.decompress(http("/", raw=True)[1])


@test
def eventos_em_tempo_real_e_audio_proprio():
    import json
    req = urllib.request.Request(f"{BASE}/api/events")
    req.add_header("Authorization", "Basic " + base64.b64encode(f"admin:{WEBPASS}".encode()).decode())
    stream = urllib.request.urlopen(req, context=CTX, timeout=8)
    def event():
        line = stream.readline()
        while not line.startswith(b"data: "):
            line = stream.readline()
        return json.loads(line[6:])
    assert "extensions" in event()
    a = phone("100")
    for _ in range(6):
        run_for(0.1)
        if [e for e in event()["extensions"] if e["num"] == "100"][0]["online"]:
            break
    else:
        raise AssertionError("evento não refletiu o registro")
    stream.close()
    music = b"\x31" * 16000
    req = urllib.request.Request(f"{BASE}/api/audio?name=moh", data=music, headers={
        "Authorization": "Basic " + base64.b64encode(f"admin:{WEBPASS}".encode()).decode(), "X-PBX": "1"})
    assert urllib.request.urlopen(req, context=CTX, timeout=15).status == 200
    b = phone("101")
    ca, cb = connect(a, b)
    ca.hold()
    cb.rx.clear()
    run_for(0.6)
    assert cb.heard(0x31) >= 10, "música enviada não tocou"
    ca.hold(False)
    ca.bye(); cb.expect_bye()
    idle()
    assert http("/api/audio/delete?name=moh", "")[0] == 200
    assert http("/api/audio?name=../config", "x")[0] == 400


# ---------- chamadas ----------
@test
def chamada_com_audio_e_dtmf():
    a, b = phone("100"), phone("101")
    ca, cb = connect(a, b)
    two_way(ca, cb)
    cb.rx.clear()
    ca.dtmf("5")
    assert any(pt == 101 and p[0] == 5 for pt, p in cb.rx), "DTMF não chegou"
    ca.bye()
    cb.expect_bye()
    idle()
    last = status()["cdr"][0]
    assert (last["from"], last["to"], last["answered"]) == ("100", "101", True), last


@test
def transcodifica_pcmu_pcma():
    a, b = phone("100"), phone("101")
    ca, cb = connect(a, b, codec_b=8)
    two_way(ca, cb)
    cb.bye()
    ca.expect_bye()
    idle()


@test
def cancelamento_e_ocupado():
    a, b = phone("100"), phone("101")
    set_config(ext={"101": ("", "", "", "0", "0")})
    ca = a.invite("101")
    cb = b.incoming()
    cb.ring()
    ca.wait_status(180)
    ca.cancel()
    cb.expect_cancel()
    ca.wait_status(487)
    ca = a.invite("101")
    b.incoming().reject(486, "Busy Here")
    ca.wait_status(486)
    ca = a.invite("999")
    ca.wait_status(404)
    idle()


@test
def tres_chamadas_simultaneas():
    p = [phone(n) for n in EXTS]
    calls = [connect(p[i], p[i + 1]) for i in (0, 2, 4)]
    for ca, cb in calls:
        two_way(ca, cb)
    for ca, cb in calls:
        ca.bye()
        cb.expect_bye()
    idle()


@test
def espera_toca_musica_e_retoma():
    a, b = phone("100"), phone("101")
    ca, cb = connect(a, b)
    ca.hold()
    assert len(cb.audio(0.6)) >= 15, "sem música de espera"
    ca.hold(False)
    two_way(ca, cb)
    ca.bye()
    cb.expect_bye()
    idle()


# ---------- transferência ----------
def refer(call, target):
    r = call.in_dialog("REFER", extra=f"Refer-To: <{target}>\r\n")
    assert r.status == 202, r
    wait(lambda: any("200 OK" in n.body for n in call.ua.notifies), what="NOTIFY de transferência concluída")


@test
def transferencia_cega():
    a, b, c = phone("100"), phone("101"), phone("102")
    ca, cb = connect(a, b)
    refer(ca, f"sip:102@{HOST}")
    cc = c.incoming()
    ca.bye()
    assert cb.audio(1.4) is not None
    cc.ring()
    cc.answer()
    run_for(0.2)
    two_way(cb, cc)
    cc.bye()
    cb.expect_bye()
    idle()


@test
def transferencia_para_ura_mostra_o_destino():
    a, b = phone("100"), phone("101")
    ca, cb = connect(a, b)
    assert f"<sip:101@{HOST}>" in cb.local, cb.local  # To = ramal@PBX
    refer(ca, f"sip:600@{HOST}")  # quem ligou vai para a URA
    ca.bye()
    run_for(0.5)
    legs = status()["calls"]
    assert [(x["user"], x["peer"], x["app"]) for x in legs] == [("101", "600", "URA")], legs
    cb.bye()
    idle()


@test
def saida_do_aparelho_antigo_nao_derruba_o_novo():
    def online():
        return [e for e in status()["extensions"] if e["num"] == "101"][0]["online"]
    antigo, novo = phone("101"), phone("101")
    antigo.register(expires=0)
    assert online()
    novo.register(expires=0)
    assert not online()


@test
def transferencia_assistida():
    a, b, c = phone("100"), phone("101"), phone("102")
    ca, cb = connect(a, b)
    ca.hold()
    ca2, cc = connect(a, c)
    replaces = f"{ca2.callid}%3Bto-tag%3D{tag_of(ca2.remote)}%3Bfrom-tag%3D{tag_of(ca2.local)}"
    refer(ca, f"sip:102@{HOST}?Replaces={replaces}")
    ca.bye()
    ca2.bye()
    run_for(0.2)
    two_way(cb, cc)
    cb.bye()
    cc.expect_bye()
    idle()


@test
def estacionamento():
    a, b, c = phone("100"), phone("101"), phone("102")
    ca, cb = connect(a, b)
    refer(ca, f"sip:701@{HOST}")
    ca.bye()
    assert len(cb.audio(0.6)) >= 15, "estacionado sem música"
    cc = c.invite("701")
    cc.wait_answer()
    two_way(cc, cb)
    cc.bye()
    cb.expect_bye()
    idle()
    c.invite("702").wait_status(404)


# ---------- grupos, captura, desvios ----------
@test
def grupo_toca_todos():
    a, b, c, d = phone("103"), phone("100"), phone("101"), phone("102")
    ca = a.invite("200")
    cb, cc, cd = b.incoming(), c.incoming(), d.incoming()
    for x in (cb, cc, cd):
        x.ring()
    ca.wait_status(180)
    cc.answer()
    ca.wait_answer()
    cb.expect_cancel()
    cd.expect_cancel()
    two_way(ca, cc)
    ca.bye()
    cc.expect_bye()
    idle()


@test
def captura_de_chamada():
    a, b, c = phone("100"), phone("101"), phone("102")
    ca = a.invite("101")
    cb = b.incoming()
    cb.ring()
    ca.wait_status(180)
    cc = c.invite("*8")
    cc.wait_answer()
    ca.wait_answer()
    cb.expect_cancel()
    two_way(ca, cc)
    ca.bye()
    cc.expect_bye()
    idle()


@test
def desvio_incondicional_por_codigo():
    a, b, c = phone("100"), phone("101"), phone("102")
    cf = b.invite("*72102")
    cf.wait_answer()
    cf.expect_bye(10)
    ca, cc = connect(a, c, number="101")
    ca.bye()
    cc.expect_bye()
    cf = b.invite("*73")
    cf.wait_answer()
    cf.expect_bye(10)
    ca, cb = connect(a, b)
    ca.bye()
    cb.expect_bye()
    idle()


@test
def desvio_ocupado_e_nao_atende():
    a, b, c = phone("100"), phone("101"), phone("102")
    set_config(ext={"101": ("", "102", "102", "0")}, ring=5)
    ca = a.invite("101")
    b.incoming().reject(486, "Busy Here")
    cc = c.incoming()
    cc.answer()
    ca.wait_answer()
    ca.bye()
    cc.expect_bye()
    ca = a.invite("101")
    cb = b.incoming()
    cb.ring()
    cb.expect_cancel(10)
    cc = c.incoming()
    cc.answer()
    ca.wait_answer()
    ca.bye()
    cc.expect_bye()
    idle()


# ---------- recursos de mídia ----------
@test
def eco():
    a = phone("100")
    c = a.invite("*43")
    c.wait_answer()
    c.rx.clear()
    c.talk(0x35)
    run_for(0.2)
    assert c.heard(0x35) >= 10
    c.bye()
    idle()


@test
def conferencia_a_tres():
    p = [phone(n) for n in ("100", "101", "102")]
    calls = [u.invite("800", codec) for u, codec in zip(p, (0, 0, 8))]
    for c in calls:
        c.wait_answer()
    run_for(0.2)
    for c in calls:
        c.rx.clear()
    calls[0].talk(0x20, 25)
    run_for(0.2)
    quiet = {0xFF, 0x7F, 0xD5, 0x55}
    loud = lambda c: sum(1 for pt, pl in c.rx if set(pl) - quiet)
    assert loud(calls[1]) >= 15 and loud(calls[2]) >= 15, (loud(calls[1]), loud(calls[2]))
    assert loud(calls[0]) == 0, "quem fala não deve ouvir a si mesmo"
    for c in calls:
        c.bye()
    idle()


@test
def ura_disca_ramal_e_opcao():
    a, b = phone("103"), phone("101")
    ca = a.invite("600")
    ca.wait_answer()
    assert len(ca.audio(0.8)) >= 15, "URA sem anúncio"
    for d in "101":
        ca.dtmf(d)
    cb = b.incoming()
    cb.answer()
    run_for(0.2)
    two_way(ca, cb)
    ca.bye()
    cb.expect_bye()
    idle()
    c100 = phone("100")
    ca = a.invite("600")
    ca.wait_answer()
    ca.dtmf("1")
    x = c100.incoming(8)
    x.answer()
    run_for(0.2)
    two_way(ca, x)
    ca.bye()
    x.expect_bye()
    idle()


@test
def sem_correio_de_voz_ocupado_e_indisponivel():
    a, b = phone("100"), phone("104")
    set_config(ext={"104": ("", "", "", "1")})  # não perturbe, sem desvio
    a.invite("104").wait_status(486)
    set_config(ext={"104": ("", "", "", "0")}, ring=5)
    ca = a.invite("104")
    cb = b.incoming()
    cb.ring()
    cb.expect_cancel(10)
    ca.wait_status(480)
    idle()
    assert "voicemail" not in status()
    assert http("/api/vm?f=104_01.ul")[0] == 404


@test
def midia_direta_entre_ramais():
    a, b, c = phone("100"), phone("101"), phone("102")
    ca, cb = connect(a, b)
    port = lambda call: call.rtp.getsockname()[1]
    # depois de ~1 s o PBX manda cada telefone falar direto com o outro
    wait(lambda: ca.remote_rtp[1] == port(cb) and cb.remote_rtp[1] == port(ca), 6, "re-INVITE para mídia direta")
    assert all(x["direct"] for x in status()["calls"]), status()["calls"]
    two_way(ca, cb)
    # espera: o áudio volta ao PBX para tocar música para quem ficou
    ca.hold()
    wait(lambda: cb.remote_rtp[1] != port(ca), 6, "volta ao PBX na espera")
    cb.rx.clear()
    run_for(0.6)
    assert cb.audio(0.6), "sem música de espera"
    ca.hold(False)
    wait(lambda: ca.remote_rtp[1] == port(cb) and cb.remote_rtp[1] == port(ca), 6, "volta à mídia direta")
    # transferência cega: o 101 vai para o 102 e os dois acabam diretos
    refer(ca, f"sip:102@{HOST}")
    cc = c.incoming()
    cc.answer()
    ca.expect_bye(8)
    wait(lambda: cb.remote_rtp[1] == port(cc) and cc.remote_rtp[1] == port(cb), 6, "mídia direta depois da transferência")
    two_way(cb, cc)
    cb.bye(); cc.expect_bye()
    idle()
    # desligado na configuração: o áudio fica no PBX
    set_config(extra_lines=["direct_media=0"])
    ca, cb = connect(a, b)
    run_for(1.6)
    assert not ca.reinvites and not cb.reinvites
    two_way(ca, cb)
    ca.bye(); cb.expect_bye()
    idle()


@test
def srtp_em_midia_direta_so_com_tls():
    # O PBX repassa a chave SDES de um telefone ao outro (não cifra nada); só com os dois em TLS.
    if not BASE.startswith("https"):
        return
    port = lambda call: call.rtp.getsockname()[1]
    direct = lambda x, y: x.remote_rtp[1] == port(y) and y.remote_rtp[1] == port(x)
    knows = lambda x, y: x.remote_crypto == f"AES_CM_128_HMAC_SHA1_80 inline:{y.key}"
    a, b, c = phone("100", tls=True), phone("101", tls=True), phone("102")
    for u, k in ((a, "A"), (b, "B"), (c, "C")):
        u.srtp_key = k * 40
    ca, cb = connect(a, b)
    wait(lambda: direct(ca, cb) and knows(ca, cb) and knows(cb, ca), 10, "direta com as chaves trocadas")
    n = len(ca.reinvites) + len(cb.reinvites)
    run_for(2)
    assert len(ca.reinvites) + len(cb.reinvites) == n, "renegociação não parou"
    assert n <= 6, f"{n} re-INVITEs para trocar as chaves"
    ca.hold()                     # volta ao PBX: sem cifra
    wait(lambda: cb.remote_rtp[1] != port(ca) and cb.remote_crypto is None, 6, "volta ao PBX sem chave")
    ca.hold(False)
    wait(lambda: direct(ca, cb) and knows(ca, cb) and knows(cb, ca), 10, "direta e cifrada de novo")
    ca.bye(); cb.expect_bye()
    idle()
    # um lado em UDP ou TCP: a chave iria às claras, então nenhuma oferta leva a=crypto
    t = phone("103" if "103" in PASS else "102", tcp=True)
    t.srtp_key = "D" * 40
    for other in (c, t):
        ca, cc = connect(a, other)
        wait(lambda: direct(ca, cc), 6, f"direta TLS-{other.proto}")
        run_for(1)
        assert not any(ca.offers + cc.offers) and ca.remote_crypto is None and cc.remote_crypto is None
        ca.bye(); cc.expect_bye()
        idle()
    # telefones que trocam a chave a cada resposta (com um só, converge): o PBX desiste da cifra e a
    # chamada segue direta
    a.srtp_rekey = b.srtp_rekey = True
    ca, cb = connect(a, b)
    wait(lambda: direct(ca, cb) and cb.offers and cb.offers[-1] is None and ca.offers and ca.offers[-1] is None,
         15, "direta sem cifra depois do limite")
    n = len(ca.reinvites) + len(cb.reinvites)
    run_for(2)
    assert len(ca.reinvites) + len(cb.reinvites) == n
    two_way(ca, cb)
    ca.bye(); cb.expect_bye()
    idle()


@test
def envio_de_audio_respeita_espaco():
    ivrs = [f"ivr=61{i}|t{i}|1:100|" for i in range(7)]
    set_config(extra_lines=ivrs)
    big = b"\x55" * (8000 * 45)
    codes = []
    try:
        for i in range(7):
            req = urllib.request.Request(f"{BASE}/api/audio?name=ivr_61{i}", data=big, headers={
                "Authorization": "Basic " + base64.b64encode(f"admin:{WEBPASS}".encode()).decode(), "X-PBX": "1"})
            try:
                with urllib.request.urlopen(req, context=CTX, timeout=60) as r:
                    codes.append(r.status)
            except urllib.error.HTTPError as e:
                codes.append(e.code)
                assert "sem espa" in e.read().decode(), "mensagem de falta de espaço"
                break
        assert codes and codes[-1] == 507, codes
        assert http("/api/audio?name=ivr_999", "x")[0] == 400, "áudio de URA inexistente"
        # com áudio passando pela placa (eco) o envio espera: gravar na flash engasga o áudio
        c = phone("100").invite("*43")
        c.wait_answer()
        code, text = http("/api/audio?name=moh", "x" * 8000)
        assert code == 409 and "chamadas" in text, (code, text)
        c.bye()
        idle()
    finally:
        for i in range(7):
            http(f"/api/audio/delete?name=ivr_61{i}", "")


@test
def mensagem_de_texto():
    a, b = phone("100"), phone("101")
    uri, frm = f"sip:101@{HOST}", f"<sip:100@{HOST}>;tag={rnd()}"
    cid = rnd()
    a.request("MESSAGE", uri, frm, f"<{uri}>", cid, 1, body="oi", ctype="text/plain")
    r = a.expect(lambda m: m.status and m.h("call-id") == cid)
    assert r.status == 407
    a.request("MESSAGE", uri, frm, f"<{uri}>", cid, 2, a.auth(r, "MESSAGE", uri), "oi", "text/plain")
    assert a.expect(lambda m: m.status and m.h("call-id") == cid).status == 200
    wait(lambda: any(n.body == "oi" for n in b.notifies), what="MESSAGE entregue")


# ---------- filas e toque sequencial ----------
def queue_info(num="300"):
    return [q for q in status()["queues"] if q["num"] == num][0]


@test
def fila_espera_distribui_em_rodizio():
    a, b, ag1, ag2 = phone("100"), phone("101"), phone("103"), phone("104")
    before = queue_info()["answered"]
    ca = a.invite("300")
    ca.wait_answer()
    assert len(ca.audio(0.4)) >= 10, "fila sem áudio"
    # o rodízio continua de onde parou: o primeiro pode ser qualquer um dos dois
    first = wait(lambda: next((u for u in (ag1, ag2) if any(m.method == "INVITE" for m in u.inbox)), None),
                 what="fila tocar um atendente")
    second = ag2 if first is ag1 else ag1
    x = first.incoming()
    x.answer()
    run_for(0.3)
    two_way(ca, x)
    cb = b.invite("300")
    cb.wait_answer()
    y = second.incoming()
    y.answer()
    run_for(0.3)
    two_way(cb, y)
    assert queue_info()["answered"] == before + 2
    ca.bye(); x.expect_bye(); cb.bye(); y.expect_bye()
    idle()


@test
def fila_cheia_espera_atendente_livre():
    a, b, ag = phone("100"), phone("101"), phone("103")
    ca = a.invite("300")
    ca.wait_answer()
    x = ag.incoming()
    x.answer()
    cb = b.invite("300")
    cb.wait_answer()
    run_for(1.2)
    q = queue_info()
    assert len(q["waiting"]) == 1 and q["waiting"][0]["from"] == "101", q
    ca.bye()
    x.expect_bye()
    y = ag.incoming(8)
    y.answer()
    run_for(0.3)
    two_way(cb, y)
    cb.bye(); y.expect_bye()
    idle()


@test
def fila_estoura_espera_e_transborda():
    a, c = phone("100"), phone("102")
    set_config_queue = [l for l in ORIGINAL.splitlines() if not l.startswith("queue=")]
    set_config_queue.append("queue=300|Suporte|103|rr|5|5|102")
    assert http("/api/config", "\n".join(set_config_queue) + "\n")[0] == 200
    ca = a.invite("300")
    ca.wait_answer()
    cc = c.incoming(10)
    cc.answer()
    run_for(0.3)
    two_way(ca, cc)
    ca.bye(); cc.expect_bye()
    idle()


@test
def grupo_sequencial():
    a, b, c = phone("103"), phone("100"), phone("101")
    lines = [l for l in ORIGINAL.splitlines() if not l.startswith("group=")]
    lines.append("group=200|100,101|seq|5|Vendas")
    assert http("/api/config", "\n".join(lines) + "\n")[0] == 200
    ca = a.invite("200")
    cb = b.incoming()
    cb.ring()
    assert not [m for m in c.inbox if m.method == "INVITE"], "deveria tocar um por vez"
    cb.expect_cancel(10)
    cc = c.incoming()
    cc.answer()
    ca.wait_answer()
    ca.bye(); cc.expect_bye()
    idle()


@test
def login_do_echo_por_qr():
    import json
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    assert http("/api/prov?ext=999", "")[0] == 404
    code, body = http("/api/prov?ext=100", "")
    assert code == 200 and re.fullmatch(r"[0-9a-f]{32} [0-9a-f]{32}", body), (code, body)
    tok, key = body.split()
    code, enc = http(f"/prov/{tok}", auth=False)
    assert code == 200, code
    assert PASS["100"] not in enc                                  # a senha não passa em claro
    raw = bytes.fromhex(enc)
    conta = json.loads(AESGCM(bytes.fromhex(key)).decrypt(raw[:12], raw[12:], tok.encode()))
    assert conta["user"] == "100" and conta["pass"] == PASS["100"] and conta["port"] == SIP_PORT, conta
    assert conta["id"], conta
    if BASE.startswith("https"):  # SIP/TLS: porta e certificado que o Echo vai fixar
        import hashlib
        cert = ssl.get_server_certificate((HOST, TLS_SIP_PORT))
        assert conta["tlsPort"] == TLS_SIP_PORT, conta
        assert conta["fp"] == hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest(), conta
    assert http(f"/prov/{tok}", auth=False)[0] == 404              # uma leitura só
    assert http(f"/prov/{'0' * 32}", auth=False)[0] == 404         # token errado
    assert http("/prov/curto", auth=False)[0] == 401               # fora do formato: exige login
    assert http(f"/prov/{tok}.xml", auth=False)[0] == 401          # o link antigo do Linphone acabou
    tok1 = http("/api/prov?ext=100", "")[1].split()[0]
    tok2 = http("/api/prov?ext=100", "")[1].split()[0]             # novo QR do mesmo ramal troca o antigo
    assert http(f"/prov/{tok1}", auth=False)[0] == 404 and http(f"/prov/{tok2}", auth=False)[0] == 200


@test
def configuracao_ida_e_volta():
    assert http("/api/config", ORIGINAL)[0] == 200
    assert http("/api/config")[1] == ORIGINAL
    extra = "".join(f"ext={n}|x|segredo{n}||||0\n" for n in range(150, 159))  # passa de 8 ramais
    for bad in ("queue=100|x|101\n", "ivr=700|x|1:100\n", "ivr=601|x|a:100\n", extra):
        code, text = http("/api/config", ORIGINAL + bad)
        assert code == 400, (bad, code, text)


# ---------- tronco ----------
class Provider(UA):
    """Operadora simulada: exige autenticação no REGISTER e no INVITE de saída."""
    def challenge(self, m, code=401):
        name = "WWW-Authenticate" if code == 401 else "Proxy-Authenticate"
        self.reply(m, code, "Unauthorized", extra=f'{name}: Digest realm="op", nonce="abc123", qop="auth"\r\n')

    def valid(self, m):
        h = m.h("authorization") or m.h("proxy-authorization")
        p = dict((k, v.strip('"')) for k, v in re.findall(r'(\w+)=("[^"]*"|[^,\s]+)', h))
        if not p:
            return False
        ha1 = md5("conta:op:senhatronco")
        return p["response"] == md5(f"{ha1}:abc123:{p['nc']}:{p['cnonce']}:auth:{md5(m.method + ':' + p['uri'])}")


@test
def tronco_saida_e_entrada():
    op = Provider("conta", "senhatronco", (HOST, SIP_PORT), LOCAL)
    set_config(extra_lines=[f"trunk={LOCAL}|{op.port}|conta|senhatronco|0|100"])
    r = op.expect(lambda m: m.method == "REGISTER", 8)
    op.challenge(r)
    r = op.expect(lambda m: m.method == "REGISTER", 8)
    assert op.valid(r), "digest do REGISTER inválido"
    op.reply(r, 200, "OK")
    wait(lambda: status()["trunk"] == "up", what="tronco registrado")
    a = phone("100")
    ca = a.invite("04833334444")
    inv = op.expect(lambda m: m.method == "INVITE")
    assert inv.uri.startswith("sip:4833334444@"), inv.uri
    assert inv.h("to").startswith(f"<sip:4833334444@{LOCAL}:{op.port}>"), inv.h("to")  # no tronco o To é o da operadora
    op.reply(inv, 407, "Proxy Authentication Required",
             extra='Proxy-Authenticate: Digest realm="op", nonce="abc123", qop="auth"\r\n')
    op.expect(lambda m: m.method == "ACK")
    co = op.incoming()
    assert op.valid(co.invite_msg), "digest do INVITE inválido"
    co.answer()
    ca.wait_answer()
    two_way(ca, co)
    ca.bye()
    co.expect_bye()
    idle()
    # entrada: sem senha, mas só a partir do endereço da operadora; vai para o 100
    host = HOST
    ci = op.invite("conta")
    x = a.incoming()
    x.answer()
    ci.wait_answer()
    two_way(ci, x)
    ci.bye()
    x.expect_bye()
    idle()


@test
def regras_de_saida_e_entrada():
    for bad in ("out=x|0Y.|1||\n", "out=x|0.|1|9a|\n", "in=x||||08:00-18|100\n", "in=x|||8||100\n", "in=x|||||\n"):
        code, text = http("/api/config", ORIGINAL + bad)
        assert code == 400, (bad, code, text)
    op = Provider("conta", "senhatronco", (HOST, SIP_PORT), LOCAL)
    set_config(extra_lines=[f"trunk={LOCAL}|{op.port}|conta|senhatronco",
                            "out=Local|0NXXXXXXX|1||", "out=DDD|0XXNXXXXXXX|1|015|100",
                            "in=Nunca|||1234567|00:00-00:00|101", "in=Vendas|48300011[0-9]X||||102",
                            "in=Geral|||||100"])
    assert "out=DDD|0XXNXXXXXXX|1|015|100" in http("/api/config")[1]
    r = op.expect(lambda m: m.method == "REGISTER", 8)
    op.challenge(r)
    op.reply(op.expect(lambda m: m.method == "REGISTER", 8), 200, "OK")
    wait(lambda: status()["trunk"] == "up", what="tronco registrado")
    a, b, c = phone("100"), phone("101"), phone("102")

    def sai(ua, num, expected):
        call = ua.invite(num)
        inv = op.expect(lambda m: m.method == "INVITE")
        assert inv.uri.startswith(f"sip:{expected}@"), inv.uri
        op.reply(inv, 486, "Busy Here")
        call.wait_status(486)
        idle()
    sai(b, "033334444", "33334444")            # local: tira o 0
    sai(a, "04833334444", "0154833334444")     # DDD: tira o 0 e põe 015
    b.invite("04833334444").wait_status(404)   # 101 não pode usar DDD
    idle()

    def entra(did, ua):
        ci = op.invite(did)
        x = ua.incoming()
        x.answer()
        ci.wait_answer()
        ci.bye()
        x.expect_bye()
        idle()
    entra("4830001123", c)  # número discado com padrão -> 102
    entra("conta", a)       # resto -> 100 (a regra "Nunca" não vale em horário nenhum)


# ---------- execução ----------
failed = []
try:
    for t in TESTS:
        if args.k and args.k not in t.__name__:
            continue
        start = time.time()
        try:
            t()
            print(f"ok    {t.__name__} ({time.time() - start:.1f}s)", flush=True)
        except Exception as e:
            failed.append(t.__name__)
            print(f"FALHA {t.__name__}: {e}", flush=True)
            if True:
                traceback.print_exc()
        finally:
            for u in list(UAS):
                try:
                    u.inbox.clear()
                    u.register(expires=0) if not isinstance(u, Provider) and u.user in PASS and PASS[u.user] == u.password else None
                except Exception:
                    pass
                u.close()
            try:
                for c in status()["calls"]:
                    http(f"/api/hangup?id={c['id']}", "")
                http("/api/config", ORIGINAL)
                time.sleep(0.3)
            except Exception as e:
                print("   (limpeza falhou:", e, ")")
finally:
    if proc:
        alive = proc.poll() is None
        proc.terminate()
        proc.wait()
        if not alive:
            failed.append("processo do PBX morreu")
            print("PBX MORREU, código", proc.returncode)
        print("log:", f"{tmp}/pbx.log")

total = len([t for t in TESTS if not args.k or args.k in t.__name__])
print(f"\n{total - len(failed)}/{total} testes passaram")
sys.exit(1 if failed else 0)

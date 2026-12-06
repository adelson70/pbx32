"""Telefones SIP/RTP simulados (somente biblioteca padrão), em uma única thread."""
import hashlib, random, re, select, socket, ssl, struct, time

UAS = []


def md5(s):
    return hashlib.md5(s.encode()).hexdigest()


def rnd():
    return "%016x" % random.getrandbits(64)


class Msg:
    def __init__(self, data, addr):
        head, _, self.body = data.decode(errors="replace").partition("\r\n\r\n")
        lines = head.split("\r\n")
        self.first, self.addr, self.raw = lines[0], addr, data
        self.headers = [(k.strip().lower(), v.strip()) for k, _, v in (l.partition(":") for l in lines[1:])]
        if self.first.startswith("SIP/2.0"):
            self.status, self.method = int(self.first.split()[1]), None
        else:
            self.status, self.method, self.uri = None, self.first.split()[0], self.first.split()[1]

    def h(self, name):
        return next((v for k, v in self.headers if k == name), "")

    def all(self, name):
        return [v for k, v in self.headers if k == name]

    def __repr__(self):
        return f"<{self.first}>"


def tag_of(v):
    m = re.search(r";tag=([^;>\s]+)", v.split(">")[-1])
    return m.group(1) if m else ""


def uri_of(v):
    m = re.search(r"<([^>]+)>", v)
    return m.group(1) if m else v.split(";")[0]


def pump(timeout=0.02):
    socks = {}
    for ua in UAS:
        socks[ua.sock] = (ua, None)
        for c in ua.calls:
            if c.rtp.fileno() >= 0:
                socks[c.rtp] = (ua, c)
    ready, _, _ = select.select(list(socks), [], [], timeout)
    for s in ready:
        ua, call = socks[s]
        if ua.stream and not call:
            ua.read_stream()
            continue
        data, addr = s.recvfrom(4096)
        if call:
            if len(data) >= 12:
                call.rx.append((data[1] & 0x7F, data[12:]))
        elif data.strip():
            ua.on_sip(Msg(data, addr))


def run_for(seconds):
    end = time.time() + seconds
    while time.time() < end:
        pump(0.01)


def wait(pred, timeout=5, what="evento"):
    end = time.time() + timeout
    while time.time() < end:
        r = pred()
        if r:
            return r
        pump(0.01)
    raise AssertionError(f"tempo esgotado esperando {what}")


class UA:
    """tls=True: SIP/TLS por uma conexão TCP com o servidor (server = porta TLS), como um telefone de verdade:
    tudo o que o PBX manda a este ramal chega pela mesma conexão. tcp=True: o mesmo, sem cifra."""
    def __init__(self, user, password, server, local_ip, realm_user=None, tls=False, tcp=False):
        self.user, self.password, self.server, self.ip, self.tls = user, password, server, local_ip, tls
        self.stream, self.proto = tls or tcp, "TLS" if tls else "TCP" if tcp else "UDP"
        if tcp:
            self.sock = socket.create_connection(server, 5, source_address=(local_ip, 0))
            self.sock.setblocking(False)
            self.buf, self.pongs, self.closed = b"", 0, False
        elif tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # certificado autoassinado do PBX
            raw = socket.create_connection(server, 5, source_address=(local_ip, 0))
            self.sock = ctx.wrap_socket(raw)
            self.cert = self.sock.getpeercert(binary_form=True)
            self.sock.setblocking(False)
            self.buf, self.pongs, self.closed = b"", 0, False
        else:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.bind((local_ip, 0))
        self.port = self.sock.getsockname()[1]
        self.inbox, self.calls, self.notifies, self.seen = [], [], [], {}
        # SRTP (SDES) como o PJSIP opcional: oferece a chave sempre; responde com ela só a oferta que trouxe uma.
        # srtp_rekey: chave nova a cada resposta (não converge)
        self.srtp_key, self.srtp_rekey = None, False
        UAS.append(self)

    def read_stream(self):
        while True:
            try:
                data = self.sock.recv(65536)
            except (ssl.SSLWantReadError, BlockingIOError):
                break
            except (ssl.SSLError, OSError):
                data = b""
            if not data:
                self.closed = True
                UAS.remove(self)
                return
            self.buf += data
            if not (self.tls and self.sock.pending()):
                break
        while True:
            lead = len(self.buf) - len(self.buf.lstrip(b"\r\n"))
            if lead:
                self.pongs += self.buf[:lead].count(b"\r\n") if lead < 4 else 0
                self.buf = self.buf[lead:]
            he = self.buf.find(b"\r\n\r\n")
            if he < 0:
                return
            m = re.search(rb"\r\n(?:content-length|l)\s*:\s*(\d+)", self.buf[:he + 2], re.I)
            end = he + 4 + (int(m.group(1)) if m else 0)
            if len(self.buf) < end:
                return
            msg, self.buf = self.buf[:end], self.buf[end:]
            self.on_sip(Msg(msg, self.server))

    def close(self):
        for c in self.calls:
            c.rtp.close()
        self.sock.close()
        if self in UAS:
            UAS.remove(self)

    @property
    def contact(self):
        return f"<sip:{self.user}@{self.ip}:{self.port}" + (f";transport={self.proto.lower()}>" if self.stream else ">")

    def send(self, text, addr=None):
        if not self.stream:
            return self.sock.sendto(text.encode(), addr or self.server)
        data = text.encode()
        while data:
            try:
                data = data[self.sock.send(data):]
            except (ssl.SSLWantWriteError, ssl.SSLWantReadError, BlockingIOError):
                select.select([], [self.sock], [], 1)

    def on_sip(self, m):
        if m.method:
            key = (m.method, m.h("call-id"), m.h("cseq"), m.h("via"))
            if key in self.seen:  # retransmissão
                if self.seen[key]:
                    self.send(self.seen[key], m.addr)
                return
            self.seen[key] = None
            if m.method in ("NOTIFY", "MESSAGE"):
                self.notifies.append(m)
                self.reply(m, 200, "OK")
                return
            call = next((c for c in self.calls if c.callid == m.h("call-id")), None)
            if call and tag_of(m.h("to")) and m.method in ("INVITE", "OPTIONS"):
                # re-INVITE do PBX (mídia direta ou volta ao PBX): aceita e passa a mandar para o novo endereço
                if m.method == "INVITE":
                    call.read_sdp(m.body)
                    call.reinvites.append(call.remote_rtp)
                    call.offers.append(call.remote_crypto)
                    if call.key and call.remote_crypto and self.srtp_rekey:
                        call.key = rnd() + rnd()
                    call.acks_to_skip.add(m.h("cseq").split()[0])
                    self.reply(m, 200, "OK", body=call.sdp(), extra=f"Contact: {self.contact}\r\n")
                else:
                    self.reply(m, 200, "OK")
                return
            if call and m.method == "ACK" and m.h("cseq").split()[0] in call.acks_to_skip:
                return
        self.inbox.append(m)

    def expect(self, pred, timeout=5, what="mensagem"):
        def find():
            for i, m in enumerate(self.inbox):
                if pred(m):
                    return self.inbox.pop(i)
        return wait(find, timeout, f"{what} no ramal {self.user}; fila={self.inbox}")

    def reply(self, req, code, reason, to_tag=None, body="", extra=""):
        to = req.h("to")
        if code > 100 and not tag_of(to):
            to += ";tag=" + (to_tag or rnd())
        text = f"SIP/2.0 {code} {reason}\r\n" + "".join(f"Via: {v}\r\n" for v in req.all("via"))
        text += f"From: {req.h('from')}\r\nTo: {to}\r\nCall-ID: {req.h('call-id')}\r\nCSeq: {req.h('cseq')}\r\n{extra}"
        if body:
            text += "Content-Type: application/sdp\r\n"
        text += f"Content-Length: {len(body)}\r\n\r\n{body}"
        self.seen[(req.method, req.h("call-id"), req.h("cseq"), req.h("via"))] = text
        self.send(text, req.addr)

    def auth(self, resp, method, uri):
        proxy = resp.status == 407
        ch = resp.h("proxy-authenticate" if proxy else "www-authenticate")
        p = dict((k, v.strip('"')) for k, v in re.findall(r'(\w+)=("[^"]*"|[^,\s]+)', ch))
        cn, nc = rnd(), "00000001"
        ha1 = md5(f"{self.user}:{p['realm']}:{self.password}")
        r = md5(f"{ha1}:{p['nonce']}:{nc}:{cn}:auth:{md5(f'{method}:{uri}')}")
        name = "Proxy-Authorization" if proxy else "Authorization"
        return (f'{name}: Digest username="{self.user}", realm="{p["realm"]}", nonce="{p["nonce"]}", uri="{uri}", '
                f'response="{r}", qop=auth, nc={nc}, cnonce="{cn}"\r\n')

    def request(self, method, uri, frm, to, callid, cseq, extra="", body="", ctype="application/sdp", branch=None):
        branch = branch or "z9hG4bK" + rnd()
        text = (f"{method} {uri} SIP/2.0\r\nVia: SIP/2.0/{self.proto} {self.ip}:{self.port};branch={branch};rport\r\n"
                f"Max-Forwards: 70\r\nFrom: {frm}\r\nTo: {to}\r\nCall-ID: {callid}\r\nCSeq: {cseq} {method}\r\n{extra}")
        if body:
            text += f"Content-Type: {ctype}\r\n"
        text += f"Content-Length: {len(body)}\r\n\r\n{body}"
        self.send(text)
        return branch

    def register(self, expires=600, expect=200):
        host = self.server[0]
        uri, aor = f"sip:{host}", f"<sip:{self.user}@{host}>"
        cid, frm = rnd(), f"{aor};tag={rnd()}"
        extra = f"Contact: {self.contact}\r\nExpires: {expires}\r\n"
        self.request("REGISTER", uri, frm, aor, cid, 1, extra)
        r = self.expect(lambda m: m.status and m.h("call-id") == cid, what="resposta do REGISTER")
        if r.status == 401:
            self.request("REGISTER", uri, frm, aor, cid, 2, extra + self.auth(r, "REGISTER", uri))
            r = self.expect(lambda m: m.status and m.h("call-id") == cid, what="resposta autenticada")
        assert r.status == expect, f"REGISTER {self.user}: {r.status}, esperado {expect}"
        return r

    def invite(self, number, codec=0):
        c = Call(self, codec)
        host = self.server[0]
        c.uri = f"sip:{number}@{host}"
        c.callid = rnd()
        c.local = f"<sip:{self.user}@{host}>;tag={rnd()}"
        c.remote = f"<{c.uri}>"
        c.send_invite("")
        c.handle_challenge()
        return c

    def incoming(self, timeout=5):
        m = self.expect(lambda m: m.method == "INVITE" and not tag_of(m.h("to")), timeout, "INVITE")
        c = Call(self, 0)
        c.invite_msg = m
        c.callid = m.h("call-id")
        c.local = m.h("to") + ";tag=" + rnd()
        c.remote = m.h("from")
        c.uri = uri_of(m.h("contact"))
        c.read_sdp(m.body)
        return c


class Call:
    def __init__(self, ua, codec):
        self.ua, self.codec, self.cseq, self.rx = ua, codec, 1, []
        self.rtp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.rtp.bind((ua.ip, 0))
        self.seq, self.ts, self.ssrc = random.randrange(60000), random.randrange(1 << 30), random.getrandbits(32)
        self.remote_rtp = None
        self.reinvites, self.acks_to_skip = [], set()
        self.key, self.remote_crypto, self.remote_tag, self.offers = ua.srtp_key, None, None, []
        ua.calls.append(self)

    def sdp(self, direction="sendrecv", offer=False):
        names = {0: "PCMU", 8: "PCMA"}
        port = self.rtp.getsockname()[1]
        return (f"v=0\r\no=t 1 1 IN IP4 {self.ua.ip}\r\ns=t\r\nc=IN IP4 {self.ua.ip}\r\nt=0 0\r\n"
                f"m=audio {port} RTP/AVP {self.codec} 101\r\na=rtpmap:{self.codec} {names[self.codec]}/8000\r\n"
                f"a=rtpmap:101 telephone-event/8000\r\na={direction}\r\n" + self.crypto_line(offer))

    def crypto_line(self, offer):
        if not self.key or (not offer and not self.remote_crypto):
            return ""
        return f"a=crypto:{1 if offer else self.remote_tag} AES_CM_128_HMAC_SHA1_80 inline:{self.key}\r\n"

    def read_sdp(self, body):
        ip = re.search(r"c=IN IP4 (\S+)", body).group(1)
        m = re.search(r"m=audio (\d+) RTP/AVP ([\d ]+)", body)
        self.remote_rtp = (ip, int(m.group(1)))
        c = re.search(r"a=crypto:(\d+) (\S+ \S+)", body)
        self.remote_crypto, self.remote_tag = (c.group(2), c.group(1)) if c else (None, None)
        offered = [int(x) for x in m.group(2).split()]
        if self.codec not in offered:
            self.codec = offered[0]

    def mine(self, m):
        return m.h("call-id") == self.callid

    def send_invite(self, auth, direction="sendrecv"):
        self.direction = direction
        extra = f"Contact: {self.ua.contact}\r\n{auth}"
        self.branch = self.ua.request("INVITE", self.uri, self.local, self.remote, self.callid, self.cseq, extra,
                                      self.sdp(direction, offer=True))

    def handle_challenge(self):
        """Responde ao 407 já na discagem; o resto fica na fila."""
        r = self.ua.expect(lambda m: m.status and self.mine(m) and m.h("cseq") == f"{self.cseq} INVITE", 5,
                           "primeira resposta do INVITE")
        if r.status in (401, 407):
            self.ua.request("ACK", self.uri, self.local, r.h("to"), self.callid, self.cseq, branch=self.branch)
            self.cseq += 1
            self.send_invite(self.ua.auth(r, "INVITE", self.uri), self.direction)
        else:
            self.ua.inbox.insert(0, r)

    def response(self, timeout=8):
        """Próxima resposta ao INVITE, já resolvendo o desafio 407."""
        while True:
            r = self.ua.expect(lambda m: m.status and self.mine(m) and m.h("cseq").endswith("INVITE"), timeout,
                               "resposta do INVITE")
            if r.status == 100 or int(r.h("cseq").split()[0]) != self.cseq:
                continue
            if r.status in (401, 407):
                self.ua.request("ACK", self.uri, self.local, r.h("to"), self.callid, self.cseq, branch=self.branch)
                self.cseq += 1
                self.send_invite(self.ua.auth(r, "INVITE", self.uri), self.direction)
                continue
            return r

    def wait_answer(self, timeout=8):
        while True:
            r = self.response(timeout)
            if r.status >= 200:
                break
        assert r.status == 200, f"{self.ua.user}: esperava 200, veio {r.status}"
        self.remote = r.h("to")
        if r.h("contact"):
            self.target = uri_of(r.h("contact"))
        self.read_sdp(r.body)
        self.ua.request("ACK", self.target, self.local, self.remote, self.callid, self.cseq)
        return r

    def wait_status(self, code, timeout=8):
        while True:
            r = self.response(timeout)
            if r.status >= 200 or r.status == code:
                break
        assert r.status == code, f"{self.ua.user}: esperava {code}, veio {r.status}"
        if code >= 300:
            self.ua.request("ACK", self.uri, self.local, r.h("to"), self.callid, self.cseq, branch=self.branch)
        return r

    def ring(self):
        self.ua.reply(self.invite_msg, 180, "Ringing", tag_of(self.local))

    def answer(self):
        self.target = self.uri
        self.ua.reply(self.invite_msg, 200, "OK", tag_of(self.local), self.sdp(), f"Contact: {self.ua.contact}\r\n")
        self.ua.expect(lambda m: m.method == "ACK" and self.mine(m), what="ACK")

    def reject(self, code, reason):
        self.ua.reply(self.invite_msg, code, reason, tag_of(self.local))
        self.ua.expect(lambda m: m.method == "ACK" and self.mine(m), what="ACK")

    def expect_cancel(self, timeout=8):
        m = self.ua.expect(lambda m: m.method == "CANCEL" and self.mine(m), timeout, "CANCEL")
        self.ua.reply(m, 200, "OK", tag_of(self.local))
        self.reject(487, "Request Terminated")

    def cancel(self):
        self.ua.request("CANCEL", self.uri, self.local, self.remote, self.callid, self.cseq, branch=self.branch)

    def in_dialog(self, method, extra="", body="", ctype="application/sdp"):
        self.cseq += 1
        self.ua.request(method, self.target, self.local, self.remote, self.callid, self.cseq,
                        f"Contact: {self.ua.contact}\r\n{extra}", body, ctype)
        return self.ua.expect(lambda m: m.status and m.status >= 200 and self.mine(m) and
                              m.h("cseq") == f"{self.cseq} {method}", what=f"resposta de {method}")

    def hold(self, on=True):
        r = self.in_dialog("INVITE", body=self.sdp("sendonly" if on else "sendrecv", offer=True))
        assert r.status == 200, r
        self.read_sdp(r.body)
        self.ua.request("ACK", self.target, self.local, self.remote, self.callid, self.cseq)
        return r

    def bye(self):
        r = self.in_dialog("BYE")
        assert r.status == 200, r

    def expect_bye(self, timeout=8):
        m = self.ua.expect(lambda m: m.method == "BYE" and self.mine(m), timeout, "BYE")
        self.ua.reply(m, 200, "OK")

    def packet(self, pt, payload, marker=False, ts=None):
        self.seq = (self.seq + 1) & 0xFFFF
        hdr = struct.pack("!BBHII", 0x80, pt | (0x80 if marker else 0), self.seq,
                          (self.ts if ts is None else ts) & 0xFFFFFFFF, self.ssrc)
        self.rtp.sendto(hdr + payload, self.remote_rtp)

    def talk(self, byte, frames=15):
        for _ in range(frames):
            self.ts += 160
            self.packet(self.codec, bytes([byte]) * 160)
            run_for(0.02)

    def dtmf(self, digit):
        ev = "0123456789*#".index(digit)
        self.ts += 1600
        for i, end in ((1, 0), (2, 0), (3, 0x80), (3, 0x80)):
            self.packet(101, struct.pack("!BBH", ev, end | 10, 160 * i), i == 1, self.ts)
            run_for(0.02)
        run_for(0.15)

    def heard(self, byte):
        return sum(1 for pt, p in self.rx if pt == self.codec and p == bytes([byte]) * 160)

    def audio(self, seconds=0.5):
        """Pacotes de áudio (não DTMF) recebidos numa janela, contando só os não silenciosos."""
        self.rx.clear()
        run_for(seconds)
        quiet = {0xFF, 0x7F, 0xD5, 0x55}
        return [p for pt, p in self.rx if pt == self.codec and len(set(p) - quiet) > 3]


def two_way(a, b):
    """Confere áudio nos dois sentidos através do PBX."""
    for src, dst, byte in ((a, b, 0x21), (b, a, 0x43)):
        dst.rx.clear()
        want = byte
        if src.codec != dst.codec:
            want = None
        src.talk(byte)
        run_for(0.15)
        if want is None:
            got = [p for pt, p in dst.rx if pt == dst.codec and len(set(p)) == 1]
            assert len(got) >= 10, f"áudio transcodificado {src.ua.user}->{dst.ua.user}: {len(got)}"
        else:
            assert dst.heard(want) >= 10, f"áudio {src.ua.user}->{dst.ua.user}: só {dst.heard(want)} quadros"

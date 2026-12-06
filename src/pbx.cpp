// Sinalização SIP: registro, autenticação, transações e diálogos.
#include <stdlib.h>
#include <algorithm>
#include <dirent.h>
#include <sys/stat.h>
#include "pbx.h"
#include "tls.h"
#ifdef ARDUINO
#include <esp_attr.h>
#else
#define RTC_NOINIT_ATTR
#endif

static uint64_t cacheKey(const SipMsg &m) {  // FNV-1a
  uint64_t h = 1469598103934665603ull;
  for (const string &part : {m.branch(), m.isRequest ? m.method : string(), m.h("call-id"), m.h("cseq")})
    for (char c : part + "|") h = (h ^ (uint8_t)c) * 1099511628211ull;
  return h;
}

const char *reasonText(int code) {
  switch (code) {
    case 404: return "Not Found";
    case 408: return "Request Timeout";
    case 480: return "Temporarily Unavailable";
    case 486: return "Busy Here";
    case 487: return "Request Terminated";
    case 488: return "Not Acceptable Here";
    case 503: return "Service Unavailable";
    case 603: return "Decline";
  }
  return "Error";
}

bool lowMemory() {
  uint32_t h = plat_free_heap();
  return h && h < MIN_HEAP;  // 0: plataforma sem limite (PC)
}

static int tcpListen(uint16_t port);

bool Pbx::begin(const string &root, const string &ip, uint16_t sipPort) {
  root_ = root;
  ip_ = ip;
  sipPort_ = sipPort;
  secret_ = randhex(32);
  // restos do correio de voz (removido): libera a flash de placas já gravadas
  for (const char *n : {"vmend", "vmfull", "vmleave", "vmmenu", "vmmsg", "vmnone"}) remove((root_ + "/p/" + n + ".ul").c_str());
  if (DIR *d = opendir((root_ + "/vm").c_str())) {
    while (dirent *e = readdir(d))
      if (e->d_name[0] != '.') remove((root_ + "/vm/" + e->d_name).c_str());
    closedir(d);
    rmdir((root_ + "/vm").c_str());
  }
  reloadAudio();
  FILE *f = fopen((root_ + "/config.txt").c_str(), "r");
  if (!f) {
    logf("config.txt não encontrado em %s", root_.c_str());
    return false;
  }
  string text;
  char buf[256];
  size_t n;
  while ((n = fread(buf, 1, sizeof buf, f)) > 0) text.append(buf, n);
  fclose(f);
  string err = cfg.parse(text);
  if (!err.empty()) {
    logf("config.txt inválido: %s", err.c_str());
    return false;
  }
  sipFd_ = udpOpen(sipPort_);
  if (sipFd_ < 0) {
    logf("não abriu UDP %u", sipPort_);
    return false;
  }
  tcpFd_ = tcpListen(sipPort_);
  if (tcpFd_ < 0) logf("SIP por TCP indisponível na porta %u", sipPort_);
  nextFrame_ = plat_ms();
  trunkCallId_ = randhex(24);
  trunkTag_ = randhex(8);
  trunkNext_ = plat_ms() + 1000;
  logf("PBX em %s:%u, %u ramais", ip_.c_str(), sipPort_, (unsigned)cfg.exts.size());
  return true;
}

string Pbx::applyConfig(const string &text) {
  Config c;
  string err = c.parse(text);
  if (!err.empty()) return err;
  string out = c.serialize();
  if (out == cfg.serialize()) return "";  // nada mudou: não grava (gravar na flash engasga o áudio ~150 ms)
  string tmp = root_ + "/config.tmp", dst = root_ + "/config.txt";
  FILE *f = fopen(tmp.c_str(), "w");
  if (!f) return "falha ao gravar";
  bool ok = fwrite(out.data(), 1, out.size(), f) == out.size();
  ok = fclose(f) == 0 && ok;
  if (!ok || rename(tmp.c_str(), dst.c_str())) return "falha ao gravar";
  cfg = c;
  // anúncio de URA apagada não fica ocupando a flash
  if (DIR *d = opendir((root_ + "/p").c_str())) {
    std::vector<string> gone;
    while (dirent *e = readdir(d)) {
      string f = e->d_name;
      if (f.size() > 7 && f.compare(0, 4, "ivr_") == 0 && f.compare(f.size() - 3, 3, ".ul") == 0 &&
          !cfg.ivr(f.substr(4, f.size() - 7)))
        gone.push_back(root_ + "/p/" + f);
    }
    closedir(d);
    for (auto &f : gone) remove(f.c_str());
  }
  refreshFs();
  for (auto it = regs_.begin(); it != regs_.end();) {
    bool drop = !cfg.ext(it->first);
    // regra recém-ligada: fica só o primeiro ramal de cada aparelho
    for (auto o = regs_.begin(); cfg.onePerDevice && o != it; ++o) drop |= o->second.addr.ip == it->second.addr.ip;
    if (drop) it = regs_.erase(it);
    else ++it;
  }
  trunkUp_ = false;
  trunkAddr_ = Addr();
  trunkNext_ = plat_ms() + 100;
  return "";
}

// ---------- montagem de mensagens ----------
string Pbx::contact(Transport tp) const {
  static const char *param[] = {"", ";transport=tcp", ";transport=tls"};
  return fmt("<sip:pbx@%s:%u%s>", ip_.c_str(), tp == TP_TLS ? tlsPort_ : sipPort_, param[tp]);
}
string Pbx::via(const string &branch, Transport tp) const {
  static const char *name[] = {"UDP", "TCP", "TLS"};
  return fmt("SIP/2.0/%s %s:%u;branch=%s;rport", name[tp], ip_.c_str(), tp == TP_TLS ? tlsPort_ : sipPort_, branch.c_str());
}

void Pbx::respond(const SipMsg &req, const Addr &to, int code, const char *reason, const string &toTag,
                  const string &extra, const string &body, const char *ctype) {
  string s = fmt("SIP/2.0 %d %s\r\n", code, reason);
  bool first = true;
  for (auto &v : req.all("via")) {
    string x = v;
    if (first) {
      size_t p = x.find(";rport");
      if (p != string::npos && (p + 6 >= x.size() || x[p + 6] == ';' || x[p + 6] == ','))
        x.insert(p + 6, fmt("=%u;received=%s", to.port, to.ipStr().c_str()));
      first = false;
    }
    s += "Via: " + x + "\r\n";
  }
  string toH = req.h("to");
  if (code > 100 && headerParam(toH, "tag").empty()) toH += ";tag=" + (toTag.empty() ? randhex(10) : toTag);
  s += "From: " + req.h("from") + "\r\nTo: " + toH + "\r\nCall-ID: " + req.h("call-id") + "\r\nCSeq: " + req.h("cseq") + "\r\n";
  s += "Server: esp32-pbx\r\n" + extra;
  if (!body.empty()) s += string("Content-Type: ") + ctype + "\r\n";
  s += fmt("Content-Length: %u\r\n\r\n", (unsigned)body.size()) + body;
  sipSend(s, to);
  uint64_t key = cacheKey(req);
  for (auto &c : cache_)
    if (c.key == key) {
      c.data.set(s);
      return;
    }
  cache_.push_back({key, Blob(s), plat_ms()});
  if (cache_.size() > 24) cache_.pop_front();
}

string Pbx::buildRequest(const string &method, const string &uri, const string &branch, const string &from,
                         const string &to, const string &callId, int cseq, const string &extra, const string &body,
                         const char *ctype, Transport tp) {
  string s = method + " " + uri + " SIP/2.0\r\nVia: " + via(branch, tp) + "\r\nMax-Forwards: 70\r\nFrom: " + from +
             "\r\nTo: " + to + "\r\nCall-ID: " + callId + fmt("\r\nCSeq: %d ", cseq) + method + "\r\n";
  s += "User-Agent: esp32-pbx\r\n" + extra;
  if (!body.empty()) s += string("Content-Type: ") + ctype + "\r\n";
  s += fmt("Content-Length: %u\r\n\r\n", (unsigned)body.size()) + body;
  return s;
}

void Pbx::sendTx(const string &data, const Addr &to, const string &branch, const string &method, int legId) {
  sipSend(data, to);
  uint32_t now = plat_ms();
  tx_.push_back({branch + "|" + method, Blob(data), to, now + 500, 500, now + 32000, legId, method == "INVITE", false,
                 method == "REGISTER"});
}

bool Pbx::hasTx(const string &key) const {
  for (auto &t : tx_)
    if (t.key == key) return true;
  return false;
}

void Pbx::stopTx(const string &key) {
  for (size_t i = 0; i < tx_.size(); i++)
    if (tx_[i].key == key) {
      tx_.erase(tx_.begin() + i);
      return;
    }
}

string Pbx::inDialog(Leg &l, const string &method, const string &extra, const string &body, const char *ctype) {
  string br = newBranch();
  string req = buildRequest(method, l.remoteTarget, br, l.localHdr, l.remoteHdr, l.callId, ++l.cseq,
                            "Contact: " + contact(l.addr.tp) + "\r\n" + extra, body, ctype, l.addr.tp);
  sendTx(req, l.addr, br, method, l.id);
  return br;
}

// 200 OK de INVITE/UPDATE, retransmitido até o ACK.
void Pbx::sendOk(Leg &l, const SipMsg &req, const string &direction) {
  bool d = l.told.valid();
  // em mídia direta a resposta repete a chave do outro telefone, com a etiqueta da oferta deste; oferta sem
  // a suíte: sem cifra (o directTick volta a oferecer ou desfaz a cifra do outro lado)
  if (!d || !l.offerTag) l.toldCrypto.clear();
  string crypto = d && !l.toldCrypto.empty() ? fmt("%d ", l.offerTag) + l.toldCrypto : "";
  string sdp = buildSdp(ip_, d ? l.told.port : l.port, l.codec, d ? l.toldDtmf : l.dtmfPt, direction.c_str(), l.ssrc,
                        l.sdpVer++, cfg.ptime, d ? l.told.ipStr() : "", crypto);
  respond(req, l.addr, 200, "OK", l.localTag,
          "Contact: " + contact(l.addr.tp) + "\r\nAllow: INVITE, ACK, CANCEL, BYE, REFER, OPTIONS, INFO, UPDATE, MESSAGE\r\n", sdp);
  if (req.method != "INVITE") return;
  uint32_t now = plat_ms();
  string key = fmt("ok|%d", l.id);
  stopTx(key);
  uint64_t ck = cacheKey(req);
  for (auto &c : cache_)
    if (c.key == ck) {
      tx_.push_back({key, c.data, l.addr, now + 500, 500, now + 32000, l.id, false, true, false});
      break;
    }
}

void Pbx::txTick(uint32_t now) {
  for (size_t i = 0; i < tx_.size();) {
    Tx &t = tx_[i];
    if ((int32_t)(now - t.expire) >= 0) {
      Tx dead = std::move(t);
      tx_.erase(tx_.begin() + i);
      if (dead.reg) trunkUp_ = false, trunkAuthTried_ = false, trunkAuth_ = "";
      Leg *l = leg(dead.leg);
      if (!l) continue;
      if (dead.ok2xx) {
        logf("sem ACK de %s, encerrando", l->user.c_str());
        hangup(*l);
      } else if (dead.invite && (l->st == L_OUTGOING || l->st == L_CANCELLING)) {
        Leg *o = leg(l->owner);
        destroy(*l);
        if (o) dialFailed(*o, 408);
      } else if (l->st == L_UP && (dead.invite || dead.key.compare(dead.key.size() - 8, 8, "|OPTIONS") == 0)) {
        logf("%s não responde, encerrando", l->user.c_str());
        Leg *p = leg(l->peer);
        destroy(*l);
        if (p) hangup(*p);
      }
      continue;
    }
    if ((int32_t)(now - t.next) >= 0) {
      string d = t.data.str();
      if (!t.to.stream()) sipSend(d, t.to);  // transporte confiável: sem retransmissão, só o tempo limite
      t.interval *= 2;
      if (!t.invite && t.interval > 4000) t.interval = 4000;
      t.next = now + t.interval;
    }
    i++;
  }
}

// ---------- autenticação digest ----------
string Pbx::nonceFor(uint32_t window) {
  return fmt("%08x", (unsigned)window) + md5hex(secret_ + fmt(":%u", (unsigned)window)).substr(0, 24);
}

void Pbx::challenge(const SipMsg &req, const Addr &from, bool proxy, bool stale) {
  string h = string(proxy ? "Proxy-Authenticate" : "WWW-Authenticate") + ": Digest realm=\"" PBX_REALM "\", nonce=\"" +
             nonceFor(plat_ms() / 60000) + "\", algorithm=MD5, qop=\"auth\"" + (stale ? ", stale=true" : "") + "\r\n";
  respond(req, from, proxy ? 407 : 401, proxy ? "Proxy Authentication Required" : "Unauthorized", "", h);
}

bool Pbx::authenticate(const SipMsg &req, const Addr &from, const string &user, bool proxy) {
  uint32_t now = plat_ms();
  Fail &f = fails_[from.ip];
  if (now - f.since > 60000) f.count = 0, f.since = now;
  if (f.count >= 12) return false; // silêncio contra força bruta
  string hv = req.h(proxy ? "proxy-authorization" : "authorization");
  if (hv.empty()) {
    challenge(req, from, proxy);
    return false;
  }
  auto a = authParams(hv);
  Extension *e = cfg.ext(user);
  uint32_t win = strtoul(a["nonce"].substr(0, 8).c_str(), nullptr, 16), cur = now / 60000;
  bool fresh = win <= cur && cur - win <= 5 && a["nonce"] == nonceFor(win);
  if (e && a["username"] == user && a["realm"] == PBX_REALM) {
    string good = digestResponse(user, PBX_REALM, e->pass, req.method, a["uri"], a["nonce"], a["qop"], a["nc"], a["cnonce"]);
    if (good == a["response"]) {
      if (fresh) {
        f.count = 0;
        return true;
      }
      challenge(req, from, proxy, true);
      return false;
    }
  }
  f.count++;
  logf("autenticação recusada: %s de %s", user.c_str(), from.ipStr().c_str());
  respond(req, from, 403, "Forbidden");
  return false;
}

// ---------- entrada ----------
void Pbx::onPacket(const char *data, size_t len, const Addr &from) {
  SipMsg m;
  bool sip = m.parse(data, len);
  bool crlf = !sip && len && len <= 4 && data[0] == '\r';  // keep-alive (RFC 5626)
  if (!sip && !crlf) return;
  for (auto &r : regs_)
    if (r.second.addr == from) {
      r.second.seenAt = plat_ms();
      r.second.lost = false;
      // No TCP/TLS a perda aparece quando a conexão cai; o intervalo do keep-alive no TCP é longo (PJSIP: 90 s).
      r.second.keepAlive |= crlf && !from.stream();
    }
  if (!sip) return;
  if (m.isRequest) onRequest(m, from);
  else onResponse(m, from);
}

void Pbx::onRequest(SipMsg &m, const Addr &from) {
  // Só TLS: nada de ramal por UDP ou TCP (nem MESSAGE com digest, nem BYE/REFER no diálogo); o tronco segue em UDP.
  if (cfg.tlsOnly && !from.tls() && !(cfg.trunk.enabled() && trunkAddr_.valid() && from == trunkAddr_)) {
    if (m.method != "ACK") respond(m, from, 403, "Use TLS");
    return;
  }
  string callId = m.h("call-id");
  if (m.method != "ACK") {
    uint64_t key = cacheKey(m);
    for (auto &c : cache_)
      if (c.key == key) {
        string d = c.data.str();
        sipSend(d, from);
        return;
      }
  }
  string toTag = headerParam(m.h("to"), "tag"), fromTag = headerParam(m.h("from"), "tag");
  Leg *l = nullptr;
  for (Leg *x : legs_)
    if (!x->dead && x->callId == callId && x->remoteTag == fromTag && (toTag.empty() || toTag == x->localTag)) l = x;
  // diálogo aberto por TLS só aceita TLS (UDP com o mesmo IP é forjável na LAN), e vice-versa
  if (l && (l->addr.ip != from.ip || l->addr.tls() != from.tls())) {
    if (m.method != "ACK") respond(m, from, 403, "Forbidden");
    return;
  }
  if (l && l->addr.tp != from.tp)
    l->addr = from;  // UDP <-> TCP: mensagem grande vai por TCP (RFC 3261 18.1.1), as outras seguem por UDP
  else if (l && from.stream() && !(l->addr == from))
    moveConn(l->addr, from);  // reconectou e já fala pela nova

  if (m.method == "REGISTER") return onRegister(m, from);
  if (m.method == "OPTIONS") {
    respond(m, from, 200, "OK", "", "Allow: INVITE, ACK, CANCEL, BYE, REFER, OPTIONS, INFO, UPDATE, MESSAGE\r\n");
    return;
  }
  if (m.method == "ACK") {
    if (!l) return;
    stopTx(fmt("ok|%d", l->id));
    // re-INVITE sem oferta: a resposta SDP chega no ACK
    Sdp s = parseSdp(m.body);
    if (s.ok) {
      l->rtp.ip = resolveHost(s.ip), l->rtp.port = s.port, l->codec = s.codec, l->held = s.hold;
      learnCrypto(*l, s, false);
    }
    return;
  }
  if (m.method == "CANCEL") {
    if (!l || l->st != L_INCOMING) {
      respond(m, from, 481, "Call Does Not Exist");
      return;
    }
    respond(m, from, 200, "OK", l->localTag);
    hangup(*l, 487);
    return;
  }
  if (m.method == "INVITE") {
    if (toTag.empty()) {
      if (!l) onInvite(m, from);
      return;
    }
    if (!l || l->st != L_UP) respond(m, from, 481, "Call Does Not Exist");
    else onReInvite(*l, m);
    return;
  }
  if (m.method == "MESSAGE") {
    string u = userOf(uriOf(m.h("from")));
    if (!authenticate(m, from, u, true)) return;
    auto it = regs_.find(userOf(m.uri));
    if (it == regs_.end()) {
      respond(m, from, 480, "Temporarily Unavailable");
      return;
    }
    string br = newBranch();
    string ct = m.h("content-type").empty() ? "text/plain" : m.h("content-type");
    string req = buildRequest("MESSAGE", it->second.contact, br, "<sip:" + u + "@" + ip_ + ">;tag=" + randhex(8),
                              "<sip:" + it->first + "@" + ip_ + ">", randhex(24), 1, "", m.body, ct.c_str(), it->second.addr.tp);
    sendTx(req, it->second.addr, br, "MESSAGE", 0);
    respond(m, from, 200, "OK");
    return;
  }
  if (m.method == "NOTIFY") {
    respond(m, from, 200, "OK");
    return;
  }
  if (m.method == "SUBSCRIBE" || m.method == "PUBLISH") {
    respond(m, from, 489, "Bad Event");
    return;
  }
  if (!l) {
    respond(m, from, 481, "Call Does Not Exist");
    return;
  }
  if (m.method == "BYE") {
    respond(m, from, 200, "OK", l->localTag);
    Leg *p = leg(l->peer);
    unbridge(*l);
    if (l->st == L_INCOMING) respond(l->invite, l->addr, 487, "Request Terminated", l->localTag);
    destroy(*l);
    if (p) hangup(*p);
  } else if (m.method == "INFO") {
    respond(m, from, 200, "OK", l->localTag);
    size_t p = m.body.find("Signal=");
    if (p != string::npos) {
      string v = trim(m.body.substr(p + 7, m.body.find('\n', p) - p - 7));
      if (v.size() == 1) {
        onDigit(*l, v[0]);
        Leg *peer = leg(l->peer);
        if (peer && peer->st == L_UP)
          inDialog(*peer, "INFO", "", "Signal=" + v + "\r\nDuration=160\r\n", "application/dtmf-relay");
      }
    }
  } else if (m.method == "UPDATE") {
    onReInvite(*l, m);
  } else if (m.method == "REFER") {
    onRefer(*l, m);
  } else
    respond(m, from, 501, "Not Implemented", l->localTag);
}

void Pbx::onRegister(SipMsg &m, const Addr &from) {
  if (cfg.tlsOnly && !from.tls()) return respond(m, from, 403, "Use TLS");
  string user = userOf(uriOf(m.h("to")));
  if (!authenticate(m, from, user, false)) return;
  string c = m.h("contact"), exp = m.h("expires");
  string cexp = headerParam(c, "expires");
  if (!cexp.empty()) exp = cexp;
  long secs = exp.empty() ? 3600 : atol(exp.c_str());
  string extra;
  if (!c.empty()) {
    if (secs <= 0) {
      // o ramal pode já estar em outro aparelho: a saída do antigo não derruba o novo
      auto it = regs_.find(user);
      if (it != regs_.end() && (c == "*" || it->second.addr == from || it->second.contact == uriOf(c))) {
        regs_.erase(it);
        logf("ramal %s saiu", user.c_str());
      }
    } else if (c != "*") {
      secs = secs < 60 ? 60 : secs > 3600 ? 3600 : secs;
      // um ramal por aparelho: o último registro deste IP vale e derruba o anterior
      for (auto o = regs_.begin(); cfg.onePerDevice && o != regs_.end();) {
        if (o->first != user && o->second.addr.ip == from.ip) {
          logf("ramal %s substituído pelo %s em %s", o->first.c_str(), user.c_str(), from.ipStr().c_str());
          o = regs_.erase(o);
        } else
          ++o;
      }
      bool isNew = !regs_.count(user) || !(regs_[user].addr == from);
      Registration &r = regs_[user];
      if (!(r.addr == from)) r.keepAlive = false;  // outro aparelho: pode não mandar
      if (from.stream() && r.addr.tp == from.tp && r.addr.ip == from.ip && !(r.addr == from)) moveConn(r.addr, from, r.contact, uriOf(c));
      r.addr = from;
      r.contact = uriOf(c);
      r.expiresAt = plat_ms() + secs * 1000;
      r.seenAt = plat_ms();
      r.lost = false;
      extra = "Contact: <" + r.contact + fmt(">;expires=%ld\r\n", secs) + fmt("Expires: %ld\r\n", secs);
      if (isNew) logf("ramal %s registrado em %s:%u%s", user.c_str(), from.ipStr().c_str(), from.port, from.tls() ? " (TLS)" : from.stream() ? " (TCP)" : "");
      respond(m, from, 200, "OK", "", extra);
      return;
    }
  } else if (regs_.count(user)) {
    extra = "Contact: <" + regs_[user].contact + ">\r\n";
  }
  respond(m, from, 200, "OK", "", extra);
}

void Pbx::onInvite(SipMsg &m, const Addr &from) {
  bool fromTrunk = cfg.trunk.enabled() && trunkAddr_.valid() && from == trunkAddr_;
  string user = userOf(uriOf(m.h("from")));
  if (!fromTrunk && cfg.tlsOnly && !from.tls()) return respond(m, from, 403, "Use TLS");
  if (!fromTrunk && !authenticate(m, from, user, true)) return;
  Sdp s = parseSdp(m.body);
  if (!s.ok) {
    respond(m, from, 488, "Not Acceptable Here");
    return;
  }
  Leg *l = newLeg();
  l->addr = from;
  l->callId = m.h("call-id");
  l->remoteTag = headerParam(m.h("from"), "tag");
  l->localTag = randhex(10);
  l->localHdr = m.h("to") + ";tag=" + l->localTag;
  l->remoteHdr = m.h("from");
  l->remoteTarget = m.h("contact").empty() ? uriOf(m.h("from")) : uriOf(m.h("contact"));
  l->invite = m;
  l->user = user.empty() ? "anonimo" : user;
  l->trunk = fromTrunk;
  l->rtp.ip = resolveHost(s.ip);
  l->rtp.port = s.port;
  l->codec = s.codec;
  l->dtmfPt = s.dtmfPt;
  l->held = s.hold;
  learnCrypto(*l, s, true);
  l->cdr = true;
  l->cdrStart = time(nullptr);
  string num = userOf(m.uri);
  if (fromTrunk) {
    const InRoute *r = cfg.inRoute({userOf(uriOf(m.h("to"))), num}, user, time(nullptr));
    num = r ? r->dest : "";
  }
  l->cdrTo = num;
  if (lowMemory() || !openMedia(*l)) {
    respond(m, from, 503, "Service Unavailable", l->localTag);
    destroy(*l);
    return;
  }
  respond(m, from, 100, "Trying");
  logf("chamada %s -> %s", l->user.c_str(), num.c_str());
  route(*l, num);
}

void Pbx::onReInvite(Leg &l, SipMsg &m) {
  if (l.rePending) {  // os dois lados pediram ao mesmo tempo (RFC 3261 14.1)
    respond(m, l.addr, 491, "Request Pending", l.localTag);
    return;
  }
  string dir = "sendrecv";
  Sdp s = parseSdp(m.body);
  if (!m.body.empty()) {
    if (!s.ok) {
      respond(m, l.addr, 488, "Not Acceptable Here", l.localTag);
      return;
    }
    l.rtp.ip = resolveHost(s.ip);
    l.rtp.port = s.port;
    l.codec = s.codec;
    l.dtmfPt = s.dtmfPt;
    l.held = s.hold;
    learnCrypto(l, s, true);
    if (s.hold) dir = m.body.find("a=inactive") != string::npos ? "inactive" : "recvonly";
  }
  l.lastRtp = plat_ms();
  if (!m.h("contact").empty()) l.remoteTarget = uriOf(m.h("contact"));
  // em mídia direta continua direto, salvo espera ou troca de codec: aí o áudio volta para o PBX
  Leg *p = leg(l.peer);
  if (l.told.valid() && (l.held || !p || p->codec != l.codec)) l.told = Addr(), l.toldCrypto.clear();
  if (m.method == "UPDATE" && m.body.empty()) respond(m, l.addr, 200, "OK", l.localTag, "Contact: " + contact(l.addr.tp) + "\r\n");
  else sendOk(l, m, dir);
}

void Pbx::notifyRefer(Leg &l, const char *status, bool final) {
  inDialog(l, "NOTIFY",
           string("Event: refer\r\nSubscription-State: ") + (final ? "terminated;reason=noresource" : "active;expires=60") + "\r\n",
           string("SIP/2.0 ") + status + "\r\n", "message/sipfrag;version=2.0");
}

// Transferência cega (Refer-To simples) e assistida (Refer-To com Replaces).
void Pbx::onRefer(Leg &l, SipMsg &m) {
  string rt = uriOf(m.h("refer-to"));
  if (l.st != L_UP || l.trunk || rt.empty()) {
    respond(m, l.addr, 403, "Forbidden", l.localTag);
    return;
  }
  Leg *b = leg(l.peer);
  size_t rp = rt.find("Replaces=");
  Leg *consult = nullptr;
  if (rp != string::npos) {
    string v = rt.substr(rp + 9);
    v = v.substr(0, v.find('&'));
    string dec;
    for (size_t i = 0; i < v.size(); i++) {
      if (v[i] == '%' && i + 2 < v.size()) dec += (char)strtol(v.substr(i + 1, 2).c_str(), nullptr, 16), i += 2;
      else dec += v[i];
    }
    string cid = dec.substr(0, dec.find(';'));
    for (Leg *x : legs_)
      // as duas pernas precisam ser do mesmo ramal que pede a transferência
      if (!x->dead && x != &l && x->callId == cid && x->user == l.user) consult = x;
  }
  string target = userOf(rt);
  if (!b || (rp != string::npos && !consult) || (rp == string::npos && !routable(*b, target))) {
    respond(m, l.addr, 603, "Decline", l.localTag);
    return;
  }
  respond(m, l.addr, 202, "Accepted", l.localTag);
  notifyRefer(l, "100 Trying", false);
  int lid = l.id, bid = b->id;
  unbridge(l);

  if (consult) {
    Leg *c = leg(consult->peer);
    if (c) {
      unbridge(*consult);
      bridge(*b, *c);
    } else if (consult->dialing) {
      // transferência antes de o terceiro atender
      for (Leg *x : legs_)
        if (!x->dead && x->owner == consult->id) x->owner = bid;
      b->dialing = true;
      b->target = consult->target;
      b->ringDeadline = consult->ringDeadline;
      b->mode = M_RINGBACK;
      b->app = APP_NONE;
      consult->dialing = false;
    } else
      route(*b, consult->cdrTo);
    consult->reapAt = plat_ms() + 3000;
    consult->mode = M_NONE;
    consult->app = APP_NONE;
  } else {
    b->depth = 0;
    route(*b, target);
  }
  Leg *a = leg(lid);
  if (a) {
    notifyRefer(*a, "200 OK", true);
    a->reapAt = plat_ms() + 5000; // se o telefone não mandar BYE
  }
  logf("transferência feita pelo ramal %s", l.user.c_str());
}

// ---------- respostas ----------
string Pbx::authHeader(const SipMsg &resp, const string &method, const string &uri) {
  bool proxy = resp.status == 407;
  auto a = authParams(resp.h(proxy ? "proxy-authenticate" : "www-authenticate"));
  if (a["nonce"].empty()) return "";
  string qop = a["qop"].find("auth") != string::npos ? "auth" : "", cn = randhex(16), nc = "00000001";
  string r = digestResponse(cfg.trunk.user, a["realm"], cfg.trunk.pass, method, uri, a["nonce"], qop, nc, cn);
  string h = string(proxy ? "Proxy-Authorization" : "Authorization") + ": Digest username=\"" + cfg.trunk.user +
             "\", realm=\"" + a["realm"] + "\", nonce=\"" + a["nonce"] + "\", uri=\"" + uri + "\", response=\"" + r +
             "\", algorithm=MD5";
  if (!qop.empty()) h += ", qop=auth, nc=" + nc + ", cnonce=\"" + cn + "\"";
  if (!a["opaque"].empty()) h += ", opaque=\"" + a["opaque"] + "\"";
  return h + "\r\n";
}

void Pbx::trunkRegister() {
  trunkNext_ = plat_ms() + 30000;
  if (!cfg.trunk.enabled() || cfg.trunk.user.empty()) return;
  if (!trunkAddr_.valid()) {
    trunkAddr_.ip = resolveHost(cfg.trunk.host);
    trunkAddr_.port = cfg.trunk.port;
    if (!trunkAddr_.ip) return;
  }
  string br = newBranch(), uri = "sip:" + cfg.trunk.host + fmt(":%d", cfg.trunk.port);
  string aor = "<sip:" + cfg.trunk.user + "@" + cfg.trunk.host + ">";
  string req = buildRequest("REGISTER", uri, br, aor + ";tag=" + trunkTag_, aor, trunkCallId_, ++trunkCseq_,
                            "Contact: <sip:" + cfg.trunk.user + fmt("@%s:%u>\r\nExpires: 300\r\n", ip_.c_str(), sipPort_) +
                                trunkAuth_,
                            "", "", TP_UDP);
  sendTx(req, trunkAddr_, br, "REGISTER", 0);
}

void Pbx::onTrunkResponse(SipMsg &m) {
  if (m.status < 200) return;
  if (m.status < 300) {
    if (!trunkUp_) logf("tronco registrado");
    trunkUp_ = true;
    trunkAuthTried_ = false;
    trunkAuth_ = "";
    trunkNext_ = plat_ms() + 150000;
  } else if ((m.status == 401 || m.status == 407) && !trunkAuthTried_) {
    trunkAuthTried_ = true;
    trunkAuth_ = authHeader(m, "REGISTER", "sip:" + cfg.trunk.host + fmt(":%d", cfg.trunk.port));
    trunkRegister();
  } else {
    logf("registro do tronco falhou: %d", m.status);
    trunkUp_ = false;
    trunkAuthTried_ = false;
    trunkAuth_ = "";
  }
}

void Pbx::sendAck(Leg &l, const SipMsg &resp, bool success) {
  string br = success ? newBranch() : l.branch;
  string req = buildRequest("ACK", success ? l.remoteTarget : l.inviteUri, br, l.localHdr, resp.h("to"), l.callId, resp.cseq(),
                            "", "", "", l.addr.tp);
  sipSend(req, l.addr);
}

void Pbx::onResponse(SipMsg &m, const Addr &from) {
  string method = m.cseqMethod(), key = m.branch() + "|" + method;
  bool mine = false;
  for (auto &t : tx_)
    if (t.key == key && t.to.ip == from.ip) mine = true;
  if (method == "REGISTER") {
    if (!mine) return;
    if (m.status >= 200) stopTx(key);
    onTrunkResponse(m);
    return;
  }
  if (method != "INVITE") {
    if (mine && m.status >= 200) stopTx(key);
    if (mine && method == "OPTIONS" && m.status == 481)  // o telefone já não conhece a chamada
      for (Leg *x : legs_)
        if (!x->dead && x->callId == m.h("call-id") && x->localTag == headerParam(m.h("from"), "tag")) {
          Leg *p = leg(x->peer);
          destroy(*x);
          if (p) hangup(*p);
        }
    return;
  }
  if (mine) stopTx(key);
  Leg *l = nullptr;
  for (Leg *x : legs_)
    if (!x->dead && x->callId == m.h("call-id") && x->localTag == headerParam(m.h("from"), "tag")) l = x;
  if (!l || l->addr.ip != from.ip) return;
  if (!l->reBranch.empty() && m.branch() == l->reBranch) return onReinviteResponse(*l, m);
  if (m.branch() != l->branch) return;

  if (m.status < 200) {
    l->gotProvisional = true;
    if (l->st == L_CANCELLING) {
      string req = buildRequest("CANCEL", l->inviteUri, l->branch, l->localHdr, l->remoteHdr, l->callId, l->cseq, "", "", "",
                                l->addr.tp);
      sendTx(req, l->addr, l->branch, "CANCEL", l->id);
      return;
    }
    Leg *o = leg(l->owner);
    if (o && m.status >= 180 && o->st == L_INCOMING && !o->sentRinging) {
      o->sentRinging = true;
      respond(o->invite, o->addr, 180, "Ringing", o->localTag, "Contact: " + contact(o->addr.tp) + "\r\n");
    }
    return;
  }
  if (m.status < 300) {
    if (l->st == L_UP) { // 200 retransmitido
      sendAck(*l, m, true);
      return;
    }
    childAnswered(*l, m);
    return;
  }
  // falha
  if (l->st == L_UP) return;
  sendAck(*l, m, false);
  if (l->st == L_OUTGOING && l->trunk && (m.status == 401 || m.status == 407) && !l->authTried) {
    l->authTried = true;
    string h = authHeader(m, "INVITE", l->inviteUri);
    if (!h.empty()) {
      l->cseq++;
      sendInvite(*l, h);
      return;
    }
  }
  bool cancelled = l->st == L_CANCELLING;
  Leg *o = leg(l->owner);
  destroy(*l);
  if (o && !cancelled) dialFailed(*o, m.status);
}

// ---------- mídia direta ----------
// Com os dois telefones na rede local e o mesmo codec, cada um recebe por re-INVITE o endereço
// de áudio do outro: o rádio da placa deixa de carregar o RTP. Qualquer recurso que precise do
// áudio (espera com música, transferência, estacionamento, conferência) faz o áudio voltar ao PBX.
void Pbx::directTick(uint32_t now) {
  // no máximo 2 re-INVITEs por volta (8/s): a fila UDP do lwIP guarda só 6 pacotes e uma rajada
  // de respostas derrubaria outras mensagens SIP
  int budget = 2;
  for (size_t i = 0; i < legs_.size() && budget > 0; i++) {
    Leg &l = *legs_[i];
    if (l.dead || l.st != L_UP || l.trunk) continue;
    if (l.rePending) {
      if ((int32_t)(now - l.reAt) > 35000) {  // sem resposta final
        logf("%s não respondeu ao re-INVITE, encerrando", l.user.c_str());
        Leg *p = leg(l.peer);
        hangup(l);
        if (p) hangup(*p);
      }
      continue;
    }
    if ((int32_t)(now - l.reRetry) < 0 || hasTx(fmt("ok|%d", l.id))) continue;
    Leg *p = leg(l.peer);
    Addr want;
    int dtmf = l.dtmfPt;
    if (cfg.directMedia && p && p->peer == l.id && p->st == L_UP && !p->trunk && !l.noDirect && !p->noDirect && !l.held &&
        !p->held && p->codec == l.codec && p->rtp.valid() && now - l.bridgedAt > 1000 && !hasTx(fmt("ok|%d", p->id)))
      // Mesmo payload de DTMF nas duas ofertas: cada telefone responde com o número que recebeu e passa a
      // enviar e receber nele. Números diferentes (ex.: 101 e 121) faziam os eventos RFC 2833 serem descartados.
      want = p->rtp, dtmf = (l.dtmfPt < 0 || p->dtmfPt < 0) ? -1 : (l.dtmfPt < p->dtmfPt ? l.dtmfPt : p->dtmfPt);
    // SRTP só com os dois em TLS: por UDP ou TCP a chave iria às claras
    string crypto = want.valid() && p && l.addr.tls() && p->addr.tls() && !l.noSrtp && !p->noSrtp ? p->crypto : "";
    if (!crypto.empty() && want == l.told && dtmf == l.toldDtmf && crypto != l.toldCrypto && ++l.cryptoRounds > 4) {
      // cada resposta traz chave nova: não converge; os dois seguem diretos, sem cifra
      logf("SRTP entre %s e %s não converge; segue sem cifra", l.user.c_str(), p ? p->user.c_str() : "?");
      l.noSrtp = true;
      if (p) p->noSrtp = true;
      crypto.clear();
    }
    if (want == l.told && (!want.valid() || (dtmf == l.toldDtmf && crypto == l.toldCrypto))) {
      // direto: prova de vida a cada 60 s (não chega RTP para medir)
      if (l.told.valid() && now - l.lastRtp > 60000) {
        l.lastRtp = now;
        inDialog(l, "OPTIONS");
        budget--;
      }
      continue;
    }
    sendReinvite(l, want, dtmf, crypto);
    budget--;
  }
}

void Pbx::sendReinvite(Leg &l, const Addr &to, int dtmfPt, const string &crypto) {
  bool d = to.valid();
  string sdp = buildSdp(ip_, d ? to.port : l.port, l.codec, dtmfPt, "sendrecv", l.ssrc, l.sdpVer++, cfg.ptime,
                        d ? to.ipStr() : "", crypto.empty() ? "" : "1 " + crypto);
  l.reTarget = to;
  l.reCrypto = crypto;
  l.toldDtmf = dtmfPt;
  l.rePending = true;
  l.reAt = plat_ms();
  // Quem está do outro lado agora: depois de uma transferência o telefone atualiza o nome na tela.
  Leg *p = leg(l.peer);
  string pai = p && !p->dead ? "P-Asserted-Identity: " + identity(p->user) + "\r\n" : "";
  l.reBranch = inDialog(l, "INVITE", pai, sdp);
}

// Guarda a chave que o telefone anunciou (oferta ou resposta). Sem a suíte, mantém a anterior: o PJSIP
// reusa a mesma chave, e uma resposta sem cifra à nossa oferta sem cifra não diz nada sobre ela.
void Pbx::learnCrypto(Leg &l, const Sdp &s, bool offer) {
  if (offer) l.offerTag = s.crypto.empty() ? 0 : s.cryptoTag;
  if (s.crypto.empty() || s.crypto == l.crypto) return;
  l.crypto = s.crypto;
}

string Pbx::identity(const string &user) {
  string name, safe, num;
  if (Extension *e = cfg.ext(user)) name = e->name;
  for (char ch : name)
    if (ch != '"' && ch != '\\' && (unsigned char)ch >= 32) safe += ch;
  for (char ch : user)
    if (isalnum((unsigned char)ch) || ch == '+') num += ch;
  return (safe.empty() ? "" : "\"" + safe + "\" ") + "<sip:" + num + "@" + ip_ + ">";
}

void Pbx::onReinviteResponse(Leg &l, SipMsg &m) {
  if (m.status < 200) return;
  uint32_t now = plat_ms();
  if (m.status < 300) {
    sendAck(l, m, true);
    if (!l.rePending) return;  // 200 repetido
    l.rePending = false;
    l.reFails = 0;
    l.told = l.reTarget;
    l.lastRtp = now;
    if (!m.h("contact").empty()) l.remoteTarget = uriOf(m.h("contact"));
    Sdp s = parseSdp(m.body);
    if (s.ok) l.rtp.ip = resolveHost(s.ip), l.rtp.port = s.port;
    // aceitou a chave do outro só se respondeu com a sua (senão ficou sem cifra: o outro também precisa saber)
    l.toldCrypto = s.ok && !s.crypto.empty() ? l.reCrypto : "";
    if (s.ok) learnCrypto(l, s, false);
    if (!l.reCrypto.empty() && l.toldCrypto.empty()) l.noSrtp = true;
    return;
  }
  string ack = buildRequest("ACK", l.remoteTarget, l.reBranch, l.localHdr, m.h("to"), l.callId, m.cseq(), "", "", "",
                            l.addr.tp);
  sipSend(ack, l.addr);
  if (!l.rePending) return;
  l.rePending = false;
  if (m.status == 491) {
    l.reRetry = now + 1000 + plat_random() % 2000;
  } else if (m.status == 481 || m.status == 408) {
    Leg *p = leg(l.peer);
    destroy(l);
    if (p) hangup(*p);
  } else if (l.reTarget.valid()) {
    l.noDirect = true;  // o telefone não aceita: segue pelo PBX
    logf("ramal %s recusou mídia direta (%d)", l.user.c_str(), m.status);
  } else if (++l.reFails >= 3) {
    Leg *p = leg(l.peer);
    hangup(l);
    if (p) hangup(*p);
  } else {
    l.reRetry = now + 2000;
  }
}

void Pbx::sendInvite(Leg &l, const string &auth) {
  l.branch = newBranch();
  string sdp = buildSdp(ip_, l.port, -1, 101, "sendrecv", l.ssrc, l.sdpVer++, cfg.ptime);
  string req = buildRequest("INVITE", l.inviteUri, l.branch, l.localHdr, l.remoteHdr, l.callId, l.cseq,
                            "Contact: " + contact(l.addr.tp) + "\r\nAllow: INVITE, ACK, CANCEL, BYE, REFER, OPTIONS, INFO\r\n" + auth, sdp,
                            "application/sdp", l.addr.tp);
  sendTx(req, l.addr, l.branch, "INVITE", l.id);
}

// ---------- SIP por TCP e TLS ----------
static const size_t CONN_MAX_IN = 8192, CONN_MAX_OUT = 16384;
static const uint32_t CONN_HANDSHAKE_MS = 4000, CONN_UNBOUND_MS = 20000;
static const int CONN_MAX_SHAKING = 2;
static const int CONN_MAX_PLAIN = 4;  // TCP sem ramal: abrir não custa nada a quem abusa

static int tcpListen(uint16_t port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  sockaddr_in s;
  memset(&s, 0, sizeof s);
  s.sin_family = AF_INET;
  s.sin_port = htons(port);
  if (bind(fd, (sockaddr *)&s, sizeof s) || listen(fd, 4)) {
    close(fd);
    return -1;
  }
  setNonBlock(fd);
  return fd;
}

bool Pbx::beginTls(uint16_t port, const string &fingerprint) {
  tlsFd_ = tcpListen(port);
  if (tlsFd_ < 0) return false;
  tlsPort_ = port;
  fingerprint_ = fingerprint;
  logf("SIP/TLS na porta %u", port);
  return true;
}

void Pbx::sipSend(const string &data, const Addr &to) {
  if (!to.stream()) return udpSend(sipFd_, data.data(), data.size(), to);
  for (Conn &c : conns_)
    if (c.fd >= 0 && c.ready && c.peer == to) {
      if (c.out.size() + data.size() > CONN_MAX_OUT) return connClose(c);  // o telefone parou de ler
      c.out += data;
      return connFlush(c);
    }
  // conexão já caiu: o telefone reconecta e se registra de novo; a transação vence pelo tempo
}

// O telefone (mesmo IP) abriu outra conexão: sem isso BYE, re-INVITE e respostas iam para a antiga e
// se perdiam, e a chamada caía pelo tempo. O que estava pendente vai de novo pela nova conexão.
void Pbx::moveConn(Addr old, Addr now, const string &oldContact, const string &newContact) {
  for (Leg *l : legs_)
    if (!l->dead && l->addr == old) {
      l->addr = now;
      if (!oldContact.empty() && !newContact.empty() && l->remoteTarget == oldContact) l->remoteTarget = newContact;
    }
  for (Tx &t : tx_)
    if (t.to == old) {
      t.to = now;
      sipSend(t.data.str(), now);
    }
  for (auto &r : regs_)
    if (r.second.addr == old) r.second.addr = now, r.second.lost = false;
  logf("%s reconectou pela porta %u", now.ipStr().c_str(), now.port);
}

void Pbx::connClose(Conn &c) {
  if (c.fd < 0) return;
  if (c.tls) plat_tls_free(c.tls);
  close(c.fd);
  Addr peer = c.peer;
  c = Conn();
  for (auto &r : regs_)
    if (r.second.addr == peer) r.second.lost = true;  // até registrar por outra conexão
  if (peer.tls()) return;
  // ramal registrado por UDP que só mandou uma mensagem grande por TCP: a chamada volta ao UDP dele
  for (Leg *l : legs_) {
    if (l->dead || !(l->addr == peer)) continue;
    auto r = regs_.find(l->user);
    if (r != regs_.end() && !r->second.addr.stream() && r->second.addr.ip == peer.ip) return moveConn(peer, r->second.addr);
  }
}

void Pbx::connFlush(Conn &c) {
  while (c.fd >= 0 && c.ready && !c.out.empty()) {
    // O mbedTLS exige repetir a escrita interrompida com o mesmo tamanho; c.out pode ter crescido no meio.
    size_t len = c.wlen ? c.wlen : c.out.size();
    int n;
    if (c.tls) {
      n = plat_tls_write(c.tls, c.out.data(), len);
    } else {
      n = send(c.fd, c.out.data(), len, MSG_NOSIGNAL);
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) n = 0;
    }
    if (n < 0) return connClose(c);
    if (n == 0) {  // esperando o socket: o select avisa
      c.wlen = len;
      return;
    }
    c.wlen = 0;
    c.out.erase(0, n);
  }
  if (c.out.empty() && c.out.capacity() > 512) c.out.shrink_to_fit();
}

// Content-Length (ou "l") do cabeçalho que termina em he; aceita espaço antes do ':' como o SipMsg.
// Valor ausente = 0; inválido ou enorme = SIZE_MAX (a conexão fecha).
static size_t contentLength(const string &in, size_t he) {
  size_t pos = in.find('\n');
  while (pos != string::npos && pos < he) {
    size_t eol = in.find('\n', pos + 1), colon = in.find(':', pos + 1);
    if (eol == string::npos || eol > he + 2) eol = he + 2;
    if (colon != string::npos && colon < eol) {
      string name = lower(trim(in.substr(pos + 1, colon - pos - 1)));
      if (name == "content-length" || name == "l") {
        size_t i = colon + 1, v = 0;
        while (i < eol && (in[i] == ' ' || in[i] == '\t')) i++;
        if (i >= eol || !isdigit((unsigned char)in[i])) return SIZE_MAX;
        for (; i < eol && isdigit((unsigned char)in[i]); i++) {
          v = v * 10 + (in[i] - '0');
          if (v > CONN_MAX_IN) return SIZE_MAX;
        }
        return v;
      }
    }
    pos = eol < he ? eol : string::npos;
  }
  return 0;
}

// Mensagens SIP num fluxo: separa pelo Content-Length (RFC 3261 18.3); CRLF CRLF é keep-alive e
// recebe CRLF de volta (RFC 5626).
void Pbx::connRead(Conn &c) {
  if (!c.ready) {
    int h = plat_tls_handshake(c.tls);
    if (h < 0) return connClose(c);
    if (h == 0) return;
    c.ready = true;
    c.seen = plat_ms();
  }
  char buf[1024];
  do {
    int n;
    if (c.tls) {
      n = plat_tls_read(c.tls, buf, sizeof buf);
    } else {
      n = recv(c.fd, buf, sizeof buf, 0);
      if (n == 0) n = -1;  // o telefone fechou
      else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) n = 0;
    }
    if (n < 0) return connClose(c);
    if (n == 0) break;
    c.in.append(buf, n);
    c.seen = plat_ms();
  } while (c.tls && plat_tls_pending(c.tls));
  while (c.fd >= 0) {
    size_t lead = 0;
    while (lead + 1 < c.in.size() && c.in[lead] == '\r' && c.in[lead + 1] == '\n') lead += 2;
    if (lead) {
      if (lead >= 4) {
        onPacket("\r\n\r\n", 4, c.peer);
        c.out += "\r\n";
        connFlush(c);
        if (c.fd < 0) return;
      }
      c.in.erase(0, lead);
    }
    // não é SIP (ex.: telefone tentando TLS na porta sem cifra): fecha já, para ele tentar outro transporte
    if (!c.in.empty() && c.in[0] != '\r' && !isprint((unsigned char)c.in[0])) return connClose(c);
    size_t he = c.in.find("\r\n\r\n");
    if (he == string::npos) {
      if (c.in.size() > CONN_MAX_IN) connClose(c);
      break;
    }
    size_t cl = contentLength(c.in, he);
    if (cl > CONN_MAX_IN || he + 4 + cl > CONN_MAX_IN) return connClose(c);
    if (c.in.size() < he + 4 + cl) break;
    string msg = c.in.substr(0, he + 4 + cl);
    c.in.erase(0, he + 4 + cl);
    Addr from = c.peer;
    onPacket(msg.data(), msg.size(), from);
    syncRtp();
  }
  if (c.fd >= 0 && c.in.empty() && c.in.capacity() > 512) c.in.shrink_to_fit();
}

bool Pbx::connUsed(const Conn &c) const {
  for (auto &r : regs_)
    if (r.second.addr == c.peer) return true;
  for (Leg *l : legs_)  // chamada aberta por TCP por um ramal registrado em UDP
    if (!l->dead && l->addr == c.peer) return true;
  return false;
}

void Pbx::connTick(uint32_t now) {
  bool low = lowMemory();
  for (Conn &c : conns_) {
    if (c.fd < 0) continue;
    // Handshake parado; conexão que não registrou ramal num prazo fixo desde a abertura (manter a conexão
    // viva com CRLF não basta); sem memória, quem não é ramal sai primeiro.
    bool used = connUsed(c);
    if ((!c.ready && now - c.since > CONN_HANDSHAKE_MS) || (!used && (low || now - c.since > CONN_UNBOUND_MS))) connClose(c);
  }
}

// Vaga para uma conexão nova: livre ou, sem nenhuma livre, a mais antiga que não registrou ramal.
// TCP sem cifra tem cota própria e nunca tira uma conexão TLS.
Pbx::Conn *Pbx::connSlot(bool evict, bool tls) {
  Conn *free = nullptr, *old = nullptr;
  int plain = 0;
  for (Conn &c : conns_) {
    if (c.fd < 0) {
      if (!free) free = &c;
      continue;
    }
    if ((!tls && c.tls) || connUsed(c)) continue;
    plain += !c.tls;
    if (!old || plat_ms() - c.since > plat_ms() - old->since) old = &c;
  }
  if (free && (tls || plain < CONN_MAX_PLAIN)) return free;
  if (old && evict) connClose(*old);
  return old;
}

void Pbx::connAccept(int lfd, bool tls) {
  sockaddr_in sa;
  socklen_t sl = sizeof sa;
  int fd = accept(lfd, (sockaddr *)&sa, &sl);
  if (fd < 0) return;
  if (lowMemory()) return (void)close(fd);
  for (Conn &o : conns_)
    if (tls && o.fd >= 0 && !o.ready && o.peer.ip == sa.sin_addr.s_addr) return (void)close(fd);
  Conn *slot = connSlot(true, tls);
  if (!slot) return (void)close(fd);
  Conn &c = *slot;
  setNonBlock(fd);
  int one = 1;
  setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  if (tls && !(c.tls = plat_tls_new(fd))) return (void)close(fd);
  c.fd = fd;
  c.ready = !tls;
  c.peer.ip = sa.sin_addr.s_addr;
  c.peer.port = ntohs(sa.sin_port);
  c.peer.tp = tls ? TP_TLS : TP_TCP;
  c.since = c.seen = plat_ms();
  connRead(c);  // o ClientHello ou o REGISTER pode já ter chegado
}

// ---------- laço ----------
void Pbx::addFds(fd_set &rd, fd_set &wr, int &maxfd) {
  FD_SET(sipFd_, &rd);
  if (sipFd_ > maxfd) maxfd = sipFd_;
  // Poucos handshakes por vez (as contas de chave pública seguram o laço por centenas de ms na placa)
  // e cada IP com um só em andamento: quem abre conexões sem negociar não trava os telefones.
  int shaking = 0;
  for (Conn &c : conns_) {
    if (c.fd < 0) continue;
    shaking += !c.ready;
    FD_SET(c.fd, &rd);
    if (!c.out.empty()) FD_SET(c.fd, &wr);
    if (c.fd > maxfd) maxfd = c.fd;
  }
  if (tlsFd_ >= 0 && shaking < CONN_MAX_SHAKING && connSlot(false, true)) {
    FD_SET(tlsFd_, &rd);
    if (tlsFd_ > maxfd) maxfd = tlsFd_;
  }
  if (tcpFd_ >= 0 && connSlot(false, false)) {
    FD_SET(tcpFd_, &rd);
    if (tcpFd_ > maxfd) maxfd = tcpFd_;
  }
}

void Pbx::handleFds(const fd_set &rd, const fd_set &wr) {
  if (FD_ISSET(sipFd_, &rd)) {
    static RTC_NOINIT_ATTR char buf[4600];
    Addr from;
    for (int k = 0; k < 16; k++) {
      int n = udpRecv(sipFd_, buf, sizeof buf, from);
      if (n <= 0) break;
      onPacket(buf, n, from);
      syncRtp();
    }
  }
  for (Conn &c : conns_) {
    if (c.fd < 0) continue;
    if (FD_ISSET(c.fd, &rd)) connRead(c);
    if (c.fd >= 0 && FD_ISSET(c.fd, &wr)) connFlush(c);
  }
  if (tlsFd_ >= 0 && FD_ISSET(tlsFd_, &rd)) connAccept(tlsFd_, true);
  if (tcpFd_ >= 0 && FD_ISSET(tcpFd_, &rd)) connAccept(tcpFd_, false);
}

void Pbx::addLoad(uint32_t busyUs, uint32_t totalUs) {
  busyUs_ += busyUs;
  totalUs_ += totalUs;
  if (totalUs_ >= 1000000) {
    load_ = (uint64_t)busyUs_ * 100 / totalUs_;
    busyUs_ = totalUs_ = 0;
  }
}

void Pbx::closeAudio() {
  if (mohFile_) fclose(mohFile_);
  mohFile_ = nullptr;
}

void Pbx::reloadAudio() {
  closeAudio();
  refreshFs();
  mohFile_ = fopen((root_ + "/p/moh.ul").c_str(), "rb");
  mohLen_ = 0;
  if (mohFile_) {
    fseek(mohFile_, 0, SEEK_END);
    mohLen_ = ftell(mohFile_);
  }
}

uint32_t Pbx::msUntilTick() const {
  int32_t d = (int32_t)(nextFrame_ - plat_ms());
  return d < 0 ? 0 : d > 20 ? 20 : d;
}

void Pbx::tick() {
  uint32_t now = plat_ms();
  int guard = 0;
  while (!cache_.empty() && (int32_t)(now - cache_.front().at) > 32000) cache_.pop_front();
  syncRtp();
  while ((int32_t)(now - nextFrame_) >= 0 && guard++ < 5) {
    mediaTick();
    nextFrame_ += 20;
  }
  if ((int32_t)(now - nextFrame_) > 200) nextFrame_ = now;
  txTick(now);
  if ((int32_t)(now - nextQueue_) >= 0) {
    nextQueue_ = now + 250;
    queueTick(now);
    directTick(now);
  }

  for (size_t i = 0; i < legs_.size(); i++) {
    Leg &l = *legs_[i];
    if (l.dead) continue;
    if (l.st == L_CANCELLING) {
      if ((int32_t)(now - l.ringDeadline) >= 0) destroy(l);
      continue;
    }
    if (l.reapAt && (int32_t)(now - l.reapAt) >= 0) {
      l.reapAt = 0;
      hangup(l);
      continue;
    }
    if (l.dialing && (int32_t)(now - l.ringDeadline) >= 0) {
      cancelChildren(l);
      dialFailed(l, 408);
      continue;
    }
    if (l.appDeadline && (int32_t)(now - l.appDeadline) >= 0) {
      l.appDeadline = 0;
      if (l.app == APP_IVR) {
        string d = l.digits;
        l.digits = "";
        if (Ivr *v = cfg.ivr(l.ivr)) {
          for (auto &o : v->options)
            if (d.size() == 1 && d[0] == o.first) d = o.second;
          if (d.empty() || !routable(l, d)) d = v->timeoutDest;
        }
        l.depth = 0;
        if (!d.empty() && routable(l, d)) route(l, d);
        else hangup(l);
      } else {
        hangup(l); // estacionamento sem retirada
      }
      continue;
    }
    if (l.st == L_UP && !l.held && !l.told.valid() && (int32_t)(now - l.lastRtp) > 120000) {
      logf("sem áudio de %s há 120 s, encerrando", l.user.c_str());
      hangup(l);
    }
  }
  for (size_t i = 0; i < legs_.size();) {
    if (legs_[i]->dead) {
      delete legs_[i];
      legs_.erase(legs_.begin() + i);
    } else
      i++;
  }
  for (auto it = regs_.begin(); it != regs_.end();) {
    Registration &r = it->second;
    // 3 keep-alives de 15 s perdidos
    if (r.keepAlive && (int32_t)(now - r.seenAt) > 50000) r.lost = true;
    if ((int32_t)(now - r.expiresAt) >= 0) it = regs_.erase(it);
    else ++it;
  }
  if (fails_.size() > 32) fails_.clear();
  connTick(now);
  if (cfg.trunk.enabled()) {
    if (!trunkAddr_.valid() && cfg.trunk.user.empty()) {
      trunkAddr_.ip = resolveHost(cfg.trunk.host);
      trunkAddr_.port = cfg.trunk.port;
    }
    if ((int32_t)(now - trunkNext_) >= 0) trunkRegister();
  }
  syncRtp();
}

// ---------- administração ----------
int Pbx::relayedLegs() const {
  int n = 0;
  for (Leg *l : legs_) n += !l->dead && l->slot >= 0 && l->st == L_UP && !l->told.valid();
  return n;
}

bool Pbx::hangupById(int id) {
  Leg *l = leg(id);
  if (!l) return false;
  Leg *p = leg(l->peer);
  unbridge(*l);
  hangup(*l);
  if (p) hangup(*p);
  return true;
}

void Pbx::statusJson(Chunks &s) {
  uint32_t now = plat_ms();
  int media = 0;
  for (RtpPort &p : rtpPorts) media += p.used;
  s += string("{\"reset\":\"") + plat_reset_reason() + "\",";
  s += fmt("\"txErr\":%u,\"queueDrops\":%u,\"stackFree\":%u,", (unsigned)rtpTxErrors, (unsigned)rtpQueueDrops, (unsigned)plat_stack_free()) +
             fmt("\"uptime\":%u,\"heap\":%u,\"fsFree\":%u,\"load\":%u,\"media\":%d,\"maxMedia\":%d,\"ip\":", (unsigned)(now / 1000),
                 (unsigned)plat_free_heap(), (unsigned)fsFree_, (unsigned)load_, media, MAX_MEDIA) +
             jsonStr(ip_) +
             fmt(",\"now\":%lld,\"tz\":%d", (long long)time(nullptr), cfg.tz) +
             fmt(",\"trunk\":\"%s\",\"extensions\":[", !cfg.trunk.enabled() ? "off" : cfg.trunk.user.empty() ? "ip" : trunkUp_ ? "up" : "down");
  static const char *st[] = {"chamando", "tocando", "ativa", "cancelando"};
  bool first = true;
  for (auto &e : cfg.exts) {
    auto it = regs_.find(e.num);
    // com mais de uma perna, vale a mais urgente: tocando > chamando > em chamada
    int call = 0;
    for (Leg *l : legs_) {
      if (l->dead || l->trunk || l->user != e.num || l->st == L_CANCELLING) continue;
      call = std::max(call, l->st == L_OUTGOING ? 3 : l->st == L_INCOMING || l->dialing ? 2 : 1);
    }
    static const char *callName[] = {"", "em chamada", "chamando", "tocando"};
    s += first ? "" : ",";
    bool online = it != regs_.end() && !it->second.lost;
    s += string("{\"num\":") + jsonStr(e.num) + ",\"name\":" + jsonStr(e.name) +
         ",\"online\":" + (online ? "true" : "false") + ",\"call\":\"" + callName[call] + "\"" +
         ",\"from\":" + jsonStr(online ? it->second.addr.ipStr() : "") + fmt(",\"dnd\":%s", e.dnd ? "true" : "false") +
         ",\"fwd\":" + jsonStr(e.fwdAlways) + "}";
    first = false;
  }
  s += "],\"queues\":[";
  first = true;
  for (auto &q : cfg.queues) {
    QueueStats &qs = qstats_[q.num];
    int free = 0;
    for (auto &m : q.members) free += regs_.count(m) && !extBusy(m);
    s += first ? "" : ",";
    s += string("{\"num\":") + jsonStr(q.num) + ",\"name\":" + jsonStr(q.name) +
         fmt(",\"free\":%d,\"answered\":%u,\"abandoned\":%u,\"overflow\":%u,\"waiting\":[", free, (unsigned)qs.answered,
             (unsigned)qs.abandoned, (unsigned)qs.overflow);
    bool f2 = true;
    for (Leg *l : legs_)
      if (!l->dead && l->queue == q.num) {
        s += f2 ? "" : ",";
        s += string("{\"from\":") + jsonStr(l->user) + fmt(",\"seconds\":%u}", (unsigned)((now - l->queuedAt) / 1000));
        f2 = false;
      }
    s += "]}";
    first = false;
  }
  s += "],\"calls\":[";
  first = true;
  for (Leg *l : legs_) {
    if (l->dead || l->st == L_CANCELLING) continue;
    Leg *p = leg(l->peer);
    uint32_t rx = 0, tx = 0, lost = 0, jit = 0;
    if (l->slot >= 0) {
      RtpPort &r = rtpPorts[l->slot];
      rx = r.rx, tx = r.tx, lost = r.lost, jit = r.jitter16 / 16 / 8;
    }
    const char *app = !l->queue.empty() ? "fila" : l->room ? "conferência" : l->parkSlot ? "estacionada"
                      : l->app == APP_IVR ? "URA" : l->mode == M_ECHO ? "eco" : "";
    // pernas da mesma chamada têm o mesmo "pair": o id de quem a originou
    int pair = l->owner && leg(l->owner) ? l->owner : p && !l->cdr && (p->cdr || p->id < l->id) ? p->id : l->id;
    s += first ? "" : ",";
    s += fmt("{\"id\":%d,\"pair\":%d,\"user\":", l->id, pair) + jsonStr(l->user) + ",\"state\":\"" + st[l->st] +
         "\",\"peer\":" + jsonStr(p ? p->user : !l->target.empty() ? l->target : l->cdr ? l->cdrTo : "") + ",\"app\":\"" + app + "\"" +
         fmt(",\"seconds\":%u,\"hold\":%s,\"direct\":%s,\"codec\":\"%s\",\"rx\":%u,\"tx\":%u,\"lost\":%u,\"jitter\":%u}",
             (unsigned)(l->answeredAt ? (now - l->answeredAt) / 1000 : 0), l->held ? "true" : "false", l->told.valid() ? "true" : "false",
             l->codec == 8 ? "PCMA" : "PCMU", (unsigned)rx, (unsigned)tx, (unsigned)lost, (unsigned)jit);
    first = false;
  }
  s += "],\"cdr\":[";
  first = true;
  for (auto it = cdr_.rbegin(); it != cdr_.rend(); ++it) {
    s += first ? "" : ",";
    s += fmt("{\"start\":%lld,\"from\":", (long long)it->start) + jsonStr(it->from) +
         ",\"to\":" + jsonStr(it->to) + fmt(",\"seconds\":%u,\"answered\":%s}", (unsigned)it->seconds, it->answered ? "true" : "false");
    first = false;
  }
  s += "]}";
}

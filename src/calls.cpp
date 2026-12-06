// Controle de chamadas: plano de discagem, toque, ponte e recursos.
#include <algorithm>
#include "pbx.h"

Leg *Pbx::leg(int id) {
  if (!id) return nullptr;
  for (Leg *l : legs_)
    if (l->id == id && !l->dead) return l;
  return nullptr;
}

Leg *Pbx::newLeg() {
  Leg *l = new Leg();
  l->id = nextLeg_++;
  l->ssrc = plat_random();
  l->lastRtp = plat_ms();
  legs_.push_back(l);
  return l;
}

void Pbx::bridge(Leg &a, Leg &b) {
  unbridge(a);
  unbridge(b);
  closeMedia(a);
  closeMedia(b);
  a.peer = b.id;
  b.peer = a.id;
  a.lastRtp = b.lastRtp = a.bridgedAt = b.bridgedAt = plat_ms();
  a.noSrtp = b.noSrtp = false;  // outro par: a troca de chaves recomeça
  a.cryptoRounds = b.cryptoRounds = 0;
}

void Pbx::unbridge(Leg &l) {
  Leg *p = leg(l.peer);
  if (p && p->peer == l.id) p->peer = 0;
  l.peer = 0;
}

void Pbx::finishCdr(Leg &l) {
  if (!l.cdr) return;
  l.cdr = false;
  Cdr c{l.cdrStart, l.user, l.cdrTo, l.answeredAt ? (plat_ms() - l.answeredAt) / 1000 : 0, l.answeredAt != 0};
  cdr_.push_back(c);
  if (cdr_.size() > 40) cdr_.pop_front();
}

void Pbx::destroy(Leg &l) {
  if (l.dead) return;
  if (l.dialing) cancelChildren(l);
  unbridge(l);
  if (!l.queue.empty()) qstats_[l.queue].abandoned++, l.queue = "";
  closeMedia(l);
  releaseRtp(l);
  finishCdr(l);
  stopTx(fmt("ok|%d", l.id));
  l.dead = true;
}

// Encerra a perna sinalizando conforme o estado. Não derruba o par.
void Pbx::hangup(Leg &l, int code) {
  if (l.dead || l.st == L_CANCELLING) return;
  if (l.dialing) cancelChildren(l);
  if (l.st == L_UP) {
    inDialog(l, "BYE");
    destroy(l);
  } else if (l.st == L_INCOMING) {
    respond(l.invite, l.addr, code, reasonText(code), l.localTag);
    destroy(l);
  } else {
    // saída ainda tocando: CANCEL e espera a resposta final para o ACK
    // Sem resposta provisória o INVITE continua sendo retransmitido;
    // a primeira provisória dispara o CANCEL.
    l.st = L_CANCELLING;
    l.owner = 0;
    if (l.gotProvisional) {
      string req = buildRequest("CANCEL", l.inviteUri, l.branch, l.localHdr, l.remoteHdr, l.callId, l.cseq, "", "", "",
                                l.addr.tp);
      sendTx(req, l.addr, l.branch, "CANCEL", l.id);
    }
    closeMedia(l);
    releaseRtp(l);
    l.reapAt = 0;
    l.ringDeadline = plat_ms() + 32000;
  }
}

void Pbx::answer(Leg &l) {
  if (l.st != L_INCOMING) return;
  l.st = L_UP;
  l.answeredAt = plat_ms() | 1;
  l.lastRtp = plat_ms();
  sendOk(l, l.invite, l.held ? "recvonly" : "sendrecv");
  l.invite = SipMsg();  // ~2 KB por chamada que não precisam ficar
}

void Pbx::cancelChildren(Leg &a, int except) {
  a.dialing = false;
  for (size_t i = 0; i < legs_.size(); i++) {
    Leg &c = *legs_[i];
    if (!c.dead && c.owner == a.id && c.id != except) {
      c.owner = 0;
      hangup(c);
    }
  }
}

void Pbx::fail(Leg &a, int code) {
  a.dialing = false;
  a.seqList.clear();
  if (a.st == L_INCOMING) {
    hangup(a, code);
  } else {
    // já atendida (transferência, URA): avisa por tom e desliga
    startPrompt(a, {"beep", "beep", "beep"}, APP_BYE);
  }
}

bool Pbx::routable(const Leg &a, const string &n) {
  if (cfg.taken(n) || n == "800" || n == "801") return true;
  if (n.size() == 3 && n.compare(0, 2, "70") == 0 && n[2] >= '1' && n[2] <= '4') return true;
  if (a.trunk) return false; // quem vem de fora não usa códigos nem sai pelo tronco
  if (!n.empty() && n[0] == '*') return true;
  return cfg.trunk.enabled() && cfg.outRoute(a.user, n, nullptr);
}

void Pbx::route(Leg &a, string num) {
  a.dialing = false;
  a.app = APP_NONE;
  a.mode = M_NONE;
  a.appDeadline = 0;
  a.room = 0;
  a.parkSlot = 0;
  a.digits = "";
  a.target = num;
  a.queue = "";
  a.ivr = "";
  a.seqList.clear();
  if (++a.depth > 6 || !routable(a, num)) return fail(a, 404);
  if (num[0] == '*') return feature(a, num);
  if (cfg.ivr(num)) {
    answer(a);
    a.ivr = num;
    FILE *f = fopen((root_ + "/p/ivr_" + num + ".ul").c_str(), "rb");
    if (f) fclose(f);
    startPrompt(a, {f ? "ivr_" + num : string("ivr")}, APP_IVR);
    return;
  }
  if (Queue *q = cfg.queue(num)) return enterQueue(a, *q);
  if (num == "800" || num == "801") {
    answer(a);
    a.room = num == "800" ? 1 : 2;
    a.mode = M_CONF;
    return;
  }
  if (num.size() == 3 && num.compare(0, 2, "70") == 0) {
    int slot = num[2] - '0';
    for (size_t i = 0; i < legs_.size(); i++) {
      Leg &p = *legs_[i];
      if (!p.dead && &p != &a && p.parkSlot == slot) { // retira do estacionamento
        p.parkSlot = 0;
        p.app = APP_NONE;
        p.mode = M_NONE;
        p.appDeadline = 0;
        answer(a);
        bridge(a, p);
        return;
      }
    }
    if (a.st != L_UP) return fail(a, 404); // vaga vazia
    a.parkSlot = slot;
    a.mode = M_MOH;
    a.app = APP_PARK;
    a.appDeadline = (plat_ms() + 180000) | 1;
    return;
  }
  if (Extension *e = cfg.ext(num)) return callExtension(a, *e);
  if (Group *g = cfg.group(num)) {
    std::vector<string> m;
    for (auto &x : g->members) {
      Extension *e = cfg.ext(x);
      if (x != a.user && e && !e->dnd && regs_.count(x)) m.push_back(x);
    }
    if (m.empty()) return fail(a, 480);
    if (g->sequential) {
      a.target = num;
      a.seqList.assign(m.begin(), m.end());
      a.seqSeconds = g->seconds ? g->seconds : cfg.ringSeconds;
      return ringNext(a);
    }
    int secs = g->seconds;
    ringTargets(a, num, m, "");
    if (secs && a.dialing) a.ringDeadline = plat_ms() + secs * 1000;
    return;
  }
  string dialed;
  cfg.outRoute(a.user, num, &dialed);
  ringTargets(a, num, {}, dialed);
}

void Pbx::callExtension(Leg &a, Extension &e) {
  if (!e.fwdAlways.empty()) return route(a, e.fwdAlways);
  if (e.dnd || !regs_.count(e.num)) {
    a.target = e.num;
    return dialFailed(a, e.dnd ? 486 : 480);
  }
  ringTargets(a, e.num, {e.num}, "");
}

void Pbx::ringTargets(Leg &a, const string &num, const std::vector<string> &exts, const string &external) {
  a.target = num;
  a.dialing = true;
  a.lastFail = 0;
  a.ringDeadline = plat_ms() + cfg.ringSeconds * 1000;
  int ok = 0;
  for (auto &x : exts) ok += ringOne(a, x, false);
  if (!external.empty()) ok += ringOne(a, external, true);
  if (!ok) {
    a.dialing = false;
    return fail(a, 503);
  }
  if (a.st == L_UP) a.mode = M_RINGBACK;
}

// Próximo ramal de um grupo sequencial.
void Pbx::ringNext(Leg &a) {
  while (!a.seqList.empty()) {
    string x = a.seqList.front();
    a.seqList.erase(a.seqList.begin());
    if (!regs_.count(x)) continue;
    a.dialing = true;
    a.lastFail = 0;
    a.ringDeadline = plat_ms() + a.seqSeconds * 1000;
    if (ringOne(a, x, false)) {
      if (a.st == L_UP) a.mode = M_RINGBACK;
      return;
    }
  }
  fail(a, 480);
}

bool Pbx::ringOne(Leg &a, const string &user, bool trunk) {
  Leg *c = newLeg();
  c->st = L_OUTGOING;
  c->owner = a.id;
  c->user = user;
  c->trunk = trunk;
  c->callId = randhex(24);
  c->localTag = randhex(10);
  string callerNum;
  for (char ch : a.user)
    if (isalnum((unsigned char)ch) || ch == '+') callerNum += ch;
  if (trunk) {
    if (!trunkAddr_.valid()) {
      trunkAddr_.ip = resolveHost(cfg.trunk.host);
      trunkAddr_.port = cfg.trunk.port;
    }
    string host = cfg.trunk.host;
    c->addr = trunkAddr_;
    c->inviteUri = "sip:" + user + "@" + host + fmt(":%d", cfg.trunk.port);
    c->localHdr = "<sip:" + (cfg.trunk.user.empty() ? callerNum : cfg.trunk.user) + "@" +
                  (cfg.trunk.user.empty() ? ip_ : host) + ">;tag=" + c->localTag;
  } else {
    Registration &r = regs_[user];
    c->addr = r.addr;
    c->inviteUri = r.contact;
    c->localHdr = identity(a.user) + ";tag=" + c->localTag;
  }
  // no To vai ramal@PBX: o telefone com várias contas reconhece a certa
  c->remoteHdr = "<" + (c->trunk ? c->inviteUri : "sip:" + user + "@" + ip_) + ">";
  c->remoteTarget = c->inviteUri;
  if (!c->addr.valid() || lowMemory() || !openMedia(*c)) {
    destroy(*c);
    return false;
  }
  sendInvite(*c, "");
  return true;
}

void Pbx::childAnswered(Leg &c, SipMsg &m) {
  c.remoteHdr = m.h("to");
  c.remoteTag = headerParam(c.remoteHdr, "tag");
  if (!m.h("contact").empty()) c.remoteTarget = uriOf(m.h("contact"));
  bool cancelled = c.st == L_CANCELLING;
  c.st = L_UP;
  c.answeredAt = plat_ms() | 1;
  sendAck(c, m, true);
  Leg *a = leg(c.owner);
  c.owner = 0;
  Sdp s = parseSdp(m.body);
  if (cancelled || !a || !a->dialing || !s.ok) {
    hangup(c);
    if (a && a->dialing && !s.ok) {
      cancelChildren(*a);
      fail(*a, 488);
    }
    return;
  }
  c.rtp.ip = resolveHost(s.ip);
  c.rtp.port = s.port;
  c.codec = s.codec;
  c.dtmfPt = s.dtmfPt;
  c.held = s.hold;
  learnCrypto(c, s, false);
  c.lastRtp = plat_ms();
  string().swap(c.inviteUri);  // só servia para CANCEL e ACK de falha
  cancelChildren(*a, c.id);
  if (!a->queue.empty()) qstats_[a->queue].answered++, a->queue = "";
  a->seqList.clear();
  a->mode = M_NONE;
  a->app = APP_NONE;
  a->depth = 0;
  answer(*a);
  bridge(*a, c);
}

void Pbx::dialFailed(Leg &a, int code) {
  if (code == 486 || code == 600) a.lastFail = 486;
  else if (!a.lastFail) a.lastFail = code;
  for (Leg *c : legs_)
    if (!c->dead && c->owner == a.id) return; // ainda há quem toque
  a.dialing = false;
  if (!a.queue.empty()) { // continua esperando; tenta outro atendente já já
    a.retryAt = plat_ms() + 1500;
    return;
  }
  if (!a.seqList.empty()) return ringNext(a);
  a.mode = M_NONE;
  code = a.lastFail;
  a.lastFail = 0;
  Extension *e = cfg.ext(a.target);
  if (!e) return fail(a, code == 408 ? 480 : code);
  bool busy = code == 486;
  if (busy && !e->fwdBusy.empty()) return route(a, e->fwdBusy);
  if (!busy && !e->fwdNoAnswer.empty()) return route(a, e->fwdNoAnswer);
  fail(a, code == 408 ? 480 : code);
}

// Códigos de serviço: *8 captura, *43 eco, *72/*73 desvio, *78/*79 não perturbe.
void Pbx::feature(Leg &a, const string &num) {
  if (num == "*43") {
    answer(a);
    a.mode = M_ECHO;
    return;
  }
  if (num == "*8") {
    for (size_t i = 0; i < legs_.size(); i++) {
      Leg &w = *legs_[i];
      if (w.dead || &w == &a || !w.dialing) continue;
      cancelChildren(w);
      w.mode = M_NONE;
      answer(w);
      answer(a);
      bridge(a, w);
      return;
    }
    return fail(a, 404);
  }
  Extension *me = cfg.ext(a.user);
  if (!me) return fail(a, 404);
  Config c = cfg;
  Extension *e = c.ext(a.user);
  if (num == "*78") e->dnd = true;
  else if (num == "*79") e->dnd = false;
  else if (num == "*73") e->fwdAlways = "";
  else if (num.compare(0, 3, "*72") == 0 && isDigits(num.substr(3)) && num.substr(3) != a.user) e->fwdAlways = num.substr(3);
  else return fail(a, 404);
  bool ok = applyConfig(c.serialize()).empty();
  answer(a);
  startPrompt(a, {ok ? "ok" : "beep"}, APP_BYE);
}

// ---------- filas ----------
bool Pbx::extBusy(const string &num) {
  for (Leg *l : legs_)
    if (!l->dead && l->user == num && l->st != L_CANCELLING) return true;
  return false;
}

void Pbx::enterQueue(Leg &a, Queue &q) {
  answer(a);
  a.queue = q.num;
  a.queuedAt = plat_ms();
  a.retryAt = a.queuedAt + 500;
  a.announceAt = a.queuedAt + 30000;
  startPrompt(a, {"qwait"}, APP_QUEUE);
}

void Pbx::queueTick(uint32_t now) {
  for (Queue &q : cfg.queues) {
    // quem espera há mais tempo é atendido primeiro
    std::vector<Leg *> waiting;
    for (Leg *l : legs_)
      if (!l->dead && l->queue == q.num) waiting.push_back(l);
    for (size_t w = 0; w < waiting.size(); w++) {
      Leg &a = *waiting[w];
      if (now - a.queuedAt >= (uint32_t)q.maxWait * 1000) {
        cancelChildren(a);
        qstats_[q.num].overflow++;
        a.queue = "";
        a.depth = 0;
        if (!q.overflow.empty()) route(a, q.overflow);
        else fail(a, 480);
        continue;
      }
      if (!a.dialing && a.mode == M_MOH && (int32_t)(now - a.announceAt) >= 0) {
        a.announceAt = now + 30000;
        startPrompt(a, {"qwait"}, APP_QUEUE);
      }
    }
    for (Leg *ap : waiting) {
      Leg &a = *ap;
      if (a.dead || a.queue != q.num || a.dialing || (int32_t)(now - a.retryAt) < 0) continue;
      std::vector<string> idle;
      QueueStats &st = qstats_[q.num];
      for (size_t i = 0; i < q.members.size(); i++) {
        const string &m = q.members[(st.next + i) % q.members.size()];
        Extension *e = cfg.ext(m);
        if (e && !e->dnd && regs_.count(m) && !extBusy(m)) idle.push_back(m);
      }
      if (idle.empty()) break; // ninguém livre: os de trás também esperam
      a.dialing = true;
      a.lastFail = 0;
      a.target = q.num;
      a.ringDeadline = now + q.ringSeconds * 1000;
      int ok = 0;
      for (auto &m : idle) {
        ok += ringOne(a, m, false);
        if (q.roundRobin && ok) {
          for (size_t i = 0; i < q.members.size(); i++)
            if (q.members[i] == m) st.next = i + 1;
          break;
        }
      }
      if (!ok) a.dialing = false, a.retryAt = now + 2000;
    }
  }
}

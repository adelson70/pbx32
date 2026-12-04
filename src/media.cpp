// RTP: retransmissão, transcodificação A-law/u-law, tons, anúncios e conferência.
#include <algorithm>
#include <stdlib.h>
#include "pbx.h"
#include "g711.h"

bool Pbx::openMedia(Leg &l) {
  for (int i = 0; i < MAX_MEDIA; i++) {
    int slot = (nextSlot_ + i) % MAX_MEDIA;
    if (rtpPorts[slot].used) continue;
    if (!plat_rtp_open(slot)) continue;
    nextSlot_ = slot + 1;
    RtpLock lock;
    RtpPort &p = rtpPorts[slot];
    p = RtpPort();
    p.used = true;
    p.ssrc = l.ssrc;
    p.seq = plat_random();
    p.outTs = plat_random();
    l.slot = slot;
    l.port = RTP_BASE + slot * 2;
    l.rtpApplied = Addr();
    return true;
  }
  return false;
}

void Pbx::releaseRtp(Leg &l) {
  if (l.slot < 0) return;
  {
    RtpLock lock;
    rtpPorts[l.slot].used = false;
    for (RtpPort &p : rtpPorts)
      if (p.fwd == l.slot) p.fwd = -1;
  }
  plat_rtp_close(l.slot);
  l.slot = -1;
}

// Copia o estado das pernas para a tabela usada pelo caminho rápido.
void Pbx::syncRtp() {
  RtpLock lock;
  for (Leg *l : legs_) {
    if (l->dead || l->slot < 0) continue;
    RtpPort &p = rtpPorts[l->slot];
    p.codec = l->codec;
    p.dtmfPt = l->dtmfPt;
    p.held = l->held;
    p.sigIp = l->addr.ip;
    if (!(l->rtpApplied == l->rtp)) {
      p.remote = l->rtpApplied = l->rtp;
      p.sdpIp = l->rtp.ip;
    }
    Leg *peer = leg(l->peer);
    // nada vai para um telefone em mídia direta: ele aprende o endereço de quem manda áudio
    // (latching) e voltaria a falar com a placa
    bool peerDirect = peer && (peer->told.valid() || (peer->rePending && peer->reTarget.valid()));
    p.fwd = peer && !peer->held && !l->held && !peerDirect ? peer->slot : -1;
    p.wantAudio = !peer && (l->mode == M_ECHO || l->mode == M_CONF);
    if (p.rx && (int32_t)(p.lastRx - l->lastRtp) > 0) l->lastRtp = p.lastRx;
  }
}

// Para anúncios da perna (o socket fica aberto).
void Pbx::closeMedia(Leg &l) {
  if (l.play) fclose(l.play), l.play = nullptr;
  l.playlist.clear();
  l.confQ.clear();
  l.mode = M_NONE;
  l.app = APP_NONE;
  l.appDeadline = 0;
  l.room = 0;
  l.parkSlot = 0;
  l.toneLeft = 0;
  l.queue = "";
  l.seqList.clear();
}

// Áudio gerado pelo próprio PBX.
void Pbx::sendAudio(Leg &l, const uint8_t *frame) {
  if (l.slot < 0) return;
  RtpLock lock;
  RtpPort &p = rtpPorts[l.slot];
  p.outTs += FRAME;
  bool marker = p.inSsrc != 0;
  p.inSsrc = 0;
  rtpSend(l.slot, p.codec, frame, FRAME, p.outTs, marker);
}

void Pbx::rtpInput(int slot, const uint8_t *pkt, int n) {
  Leg *lp = nullptr;
  for (Leg *x : legs_)
    if (!x->dead && x->slot == slot) lp = x;
  RtpIn r;
  if (!lp || !rtpParse(pkt, n, r)) return;
  Leg &l = *lp;
  l.lastRtp = plat_ms();
  if (l.dtmfPt >= 0 && r.pt == l.dtmfPt) {
    if (r.len >= 4 && r.ts != l.lastDtmfTs) {
      l.lastDtmfTs = r.ts;
      static const char keys[] = "0123456789*#ABCD";
      if (r.payload[0] < 16) onDigit(l, keys[r.payload[0]]);
    }
    return;
  }
  if (leg(l.peer)) return;
  if (l.mode == M_ECHO) {
    uint8_t out[480];
    rtpTranscode(r.payload, out, r.len, r.pt, l.codec);
    RtpLock lock;
    RtpPort &p = rtpPorts[slot];
    p.outTs += r.len;
    rtpSend(slot, p.codec, out, r.len, p.outTs, false);
  } else if (l.mode == M_CONF) {
    uint8_t u[480];
    rtpTranscode(r.payload, u, r.len, r.pt, 0);
    for (int i = 0; i + FRAME <= r.len; i += FRAME) l.confQ.push_back(string((char *)u + i, FRAME));
    while (l.confQ.size() > 6) l.confQ.erase(l.confQ.begin());
  }
}

// Onda quadrada suavizada (triangular): leve para o ESP32 e agradável o bastante.
static int tri(uint32_t t, int hz, int amp) {
  uint32_t pos = (uint32_t)((uint64_t)t * hz % 8000); // 0..7999 dentro do ciclo
  int v = pos < 4000 ? (int)pos - 2000 : 6000 - (int)pos;
  return v * amp / 2000;
}

void Pbx::startPrompt(Leg &l, std::vector<string> list, App app) {
  if (l.play) fclose(l.play), l.play = nullptr;
  l.playlist = list;
  l.toneLeft = 0;
  l.mode = M_PROMPT;
  l.app = app;
  l.appDeadline = 0;
}

// Próximo quadro u-law da lista de anúncios; false quando acabou.
bool Pbx::promptFrame(Leg &l, uint8_t *out) {
  for (;;) {
    if (l.toneLeft) { // bipe: 200 ms de tom + 100 ms de silêncio
      bool silent = l.toneLeft <= 800;
      for (int i = 0; i < FRAME; i++) out[i] = lin2ulaw(silent ? 0 : tri(l.tone++, 800, 6000));
      l.toneLeft -= std::min<uint32_t>(l.toneLeft, FRAME);
      return true;
    }
    if (l.play) {
      size_t n = fread(out, 1, FRAME, l.play);
      if (n > 0) {
        memset(out + n, 0xFF, FRAME - n);
        return true;
      }
      fclose(l.play);
      l.play = nullptr;
    }
    if (l.playlist.empty()) return false;
    string item = l.playlist.front();
    l.playlist.erase(l.playlist.begin());
    if (item == "beep") {
      l.toneLeft = 2400;
      continue;
    }
    string path = item[0] == '/' ? item : root_ + "/p/" + item + ".ul";
    l.play = fopen(path.c_str(), "rb");
    if (!l.play) l.toneLeft = 2400; // anúncio ausente: pelo menos um bipe
  }
}

void Pbx::promptDone(Leg &l) {
  l.mode = M_NONE;
  switch (l.app) {
    case APP_BYE: {
      Leg *p = leg(l.peer);
      hangup(l);
      if (p) hangup(*p);
      break;
    }
    case APP_IVR:
      if (!l.appDeadline) l.appDeadline = (plat_ms() + 7000) | 1;
      break;
    case APP_QUEUE:
      l.mode = M_MOH;
      break;
    default:
      break;
  }
}

void Pbx::onDigit(Leg &l, char d) {
  if (l.app == APP_IVR) {
    if (l.play) fclose(l.play), l.play = nullptr;
    l.playlist.clear();
    l.toneLeft = 0;
    l.mode = M_NONE;
    if (d == '#' || d == '*') {
      l.appDeadline = plat_ms() | 1;
      return;
    }
    l.digits += d;
    // número completo e sem ambiguidade: disca na hora
    bool longer = false;
    for (auto &e : cfg.exts)
      if (e.num.size() > l.digits.size() && e.num.compare(0, l.digits.size(), l.digits) == 0) longer = true;
    if (!longer && cfg.taken(l.digits)) l.appDeadline = plat_ms() | 1;
    else l.appDeadline = (plat_ms() + 2500) | 1;
    if (l.digits.size() > 6) l.appDeadline = plat_ms() | 1;
  }
}

void Pbx::mixRoom(int room) {
  Leg *m[MAX_CONF];
  int n = 0;
  for (Leg *l : legs_)
    if (!l->dead && l->room == room && l->st == L_UP && n < MAX_CONF) m[n++] = l;
  if (!n) return;
  // quadro de cada participante (u-law); decodificado de novo na hora de subtrair
  string in[MAX_CONF];
  int32_t sum[FRAME] = {0};
  for (int i = 0; i < n; i++) {
    if (m[i]->confQ.empty() || m[i]->held) continue;
    in[i] = std::move(m[i]->confQ.front());
    m[i]->confQ.erase(m[i]->confQ.begin());
    for (int s = 0; s < FRAME; s++) sum[s] += ulaw2lin((uint8_t)in[i][s]);
  }
  for (int i = 0; i < n; i++) {
    uint8_t out[FRAME];
    for (int s = 0; s < FRAME; s++) {
      int v = sum[s] - (in[i].empty() ? 0 : ulaw2lin((uint8_t)in[i][s]));
      v = v > 32767 ? 32767 : v < -32768 ? -32768 : v;
      out[s] = m[i]->codec == 8 ? lin2alaw(v) : lin2ulaw(v);
    }
    sendAudio(*m[i], out);
  }
}

void Pbx::mediaTick() {
  static uint32_t clock = 0;  // amostras, para os tons contínuos
  clock += FRAME;
  // música e toque são iguais para todos: calculados no máximo uma vez por tick
  uint8_t moh[2][FRAME], ring[2][FRAME];
  bool haveMoh = false, haveRing = false;
  for (size_t i = 0; i < legs_.size(); i++) {
    Leg &l = *legs_[i];
    if (l.dead || l.st != L_UP || l.slot < 0) continue;
    Leg *p = leg(l.peer);
    MediaMode mode = p ? (p->held ? M_MOH : M_NONE) : l.mode;
    int alaw = l.codec == 8;
    if (mode == M_MOH) {
      if (!haveMoh) {
        long len = mohFile_ ? mohLen_ - mohLen_ % FRAME : 0;
        bool read = false;
        if (len) {  // música enviada pelo painel (p/moh.ul), em laço
          fseek(mohFile_, (long)((uint64_t)clock % len), SEEK_SET);
          read = fread(moh[0], 1, FRAME, mohFile_) == FRAME;
        }
        if (!read) {  // melodia embutida: arpejo, uma nota a cada 400 ms
          static const int notes[] = {262, 330, 392, 523, 392, 330, 294, 349, 440, 587, 440, 349};
          for (int s = 0; s < FRAME; s++) {
            uint32_t t = clock + s, pos = t % 3200;
            int env = pos < 200 ? pos * 10 : pos > 2000 ? (3200 - pos) * 2000 / 1200 : 2000;
            moh[0][s] = lin2ulaw(tri(t, notes[(t / 3200) % 12], env * 2));
          }
        }
        rtpTranscode(moh[0], moh[1], FRAME, 0, 8);
        haveMoh = true;
      }
      sendAudio(l, moh[alaw]);
    } else if (mode == M_RINGBACK) {
      if (!haveRing) {  // padrão brasileiro: 425 Hz, 1 s ligado, 4 s desligado
        for (int s = 0; s < FRAME; s++) ring[0][s] = lin2ulaw((clock + s) % 40000 < 8000 ? tri(clock + s, 425, 5000) : 0);
        rtpTranscode(ring[0], ring[1], FRAME, 0, 8);
        haveRing = true;
      }
      sendAudio(l, ring[alaw]);
    } else if (mode == M_PROMPT) {
      uint8_t u[FRAME], out[FRAME];
      if (!promptFrame(l, u)) {
        promptDone(l);
      } else {
        rtpTranscode(u, out, FRAME, 0, l.codec);
        sendAudio(l, out);
      }
    }
  }
  mixRoom(1);
  mixRoom(2);
}

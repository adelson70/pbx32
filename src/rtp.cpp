#include "rtp.h"
#include "g711.h"
#ifdef ARDUINO
#include <esp_attr.h>
#else
#define IRAM_ATTR
#endif

RtpPort rtpPorts[MAX_MEDIA];
volatile uint32_t rtpTxErrors, rtpQueueDrops;

bool IRAM_ATTR rtpParse(const uint8_t *pkt, int n, RtpIn &r) {
  if (n < 13 || (pkt[0] & 0xC0) != 0x80) return false;
  int off = 12 + 4 * (pkt[0] & 15);
  if (pkt[0] & 0x10) {
    if (off + 4 > n) return false;
    off += 4 + 4 * ((pkt[off + 2] << 8) | pkt[off + 3]);
  }
  int len = n - off;
  if (pkt[0] & 0x20) len -= pkt[n - 1];
  if (len <= 0 || len > 480) return false;
  r.pt = pkt[1] & 0x7F;
  r.marker = pkt[1] & 0x80;
  r.ts = (uint32_t)pkt[4] << 24 | pkt[5] << 16 | pkt[6] << 8 | pkt[7];
  r.ssrc = (uint32_t)pkt[8] << 24 | pkt[9] << 16 | pkt[10] << 8 | pkt[11];
  if (!r.ssrc) r.ssrc = 1;
  r.payload = pkt + off;
  r.len = len;
  return true;
}

void IRAM_ATTR rtpSend(int slot, int pt, const uint8_t *payload, size_t n, uint32_t ts, bool marker) {
  RtpPort &p = rtpPorts[slot];
  if (!p.used || p.held || !p.remote.valid() || n > 480) return;
  uint8_t pkt[12 + 480];
  p.seq++;
  p.tx++;
  pkt[0] = 0x80;
  pkt[1] = (marker ? 0x80 : 0) | pt;
  pkt[2] = p.seq >> 8, pkt[3] = p.seq;
  pkt[4] = ts >> 24, pkt[5] = ts >> 16, pkt[6] = ts >> 8, pkt[7] = ts;
  pkt[8] = p.ssrc >> 24, pkt[9] = p.ssrc >> 16, pkt[10] = p.ssrc >> 8, pkt[11] = p.ssrc;
  memcpy(pkt + 12, payload, n);
  plat_rtp_send(slot, pkt, 12 + n, p.remote);
}

// Tabelas A-law <-> u-law preenchidas antes do main (em RAM).
struct Xlat {
  uint8_t u2a[256], a2u[256];
  Xlat() {
    for (int i = 0; i < 256; i++) u2a[i] = lin2alaw(ulaw2lin(i)), a2u[i] = lin2ulaw(alaw2lin(i));
  }
};
static Xlat xlat;

void IRAM_ATTR rtpTranscode(const uint8_t *in, uint8_t *out, size_t n, int from, int to) {
  if (from == to) {
    memcpy(out, in, n);
    return;
  }
  const uint8_t *t = from == 0 ? xlat.u2a : xlat.a2u;
  for (size_t i = 0; i < n; i++) out[i] = t[in[i]];
}

bool IRAM_ATTR rtpFast(int slot, const uint8_t *pkt, int n, const Addr &from, uint32_t now) {
  RtpPort &s = rtpPorts[slot];
  RtpIn r;
  if (!s.used || !rtpParse(pkt, n, r)) return true;
  // só aceita áudio do endereço anunciado ou do mesmo host da sinalização
  if (!(from == s.remote)) {
    if (from.ip != s.sigIp && from.ip != s.sdpIp) return true;
    s.remote = from;
  }
  bool dtmf = s.dtmfPt >= 0 && r.pt == s.dtmfPt;
  if (!dtmf && r.pt != 0 && r.pt != 8) return true;

  uint16_t seq = (pkt[2] << 8) | pkt[3];
  if (s.rx) {
    uint16_t gap = seq - s.lastSeq;
    if (gap > 1 && gap < 100) s.lost += gap - 1;
    // jitter (RFC 3550) em amostras, x16
    int32_t d = (int32_t)((now - s.lastRx) * 8) - (int32_t)(r.ts - s.lastTs);
    if (d < 0) d = -d;
    if (!dtmf && !r.marker && d < 8000) s.jitter16 += d - ((s.jitter16 + 8) >> 4);
  }
  s.rx++;
  s.lastSeq = seq;
  s.lastTs = r.ts;
  s.lastRx = now;

  if (s.held) return true;
  if (s.fwd < 0) return !dtmf && !s.wantAudio;  // música, fila, toque: o áudio recebido é lixo
  RtpPort &d = rtpPorts[s.fwd];
  if (!d.used || d.held) return true;
  bool marker = r.marker;
  if (d.inSsrc != r.ssrc) {  // fonte mudou: mantém o relógio da saída contínuo
    d.tsOff = d.outTs + FRAME - r.ts;
    d.inSsrc = r.ssrc;
    marker = true;
  }
  uint32_t ts = r.ts + d.tsOff;
  if ((int32_t)(ts - d.outTs) > 0) d.outTs = ts;
  if (dtmf) {
    if (d.dtmfPt >= 0) rtpSend(s.fwd, d.dtmfPt, r.payload, r.len, ts, marker);
  } else if (r.pt == d.codec) {
    rtpSend(s.fwd, d.codec, r.payload, r.len, ts, marker);
  } else {
    uint8_t out[480];
    rtpTranscode(r.payload, out, r.len, r.pt, d.codec);
    rtpSend(s.fwd, d.codec, out, r.len, ts, marker);
  }
  return true;
}

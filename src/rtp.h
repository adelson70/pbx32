#pragma once
// Plano de mídia: tabela de portas RTP e caminho rápido de retransmissão.
// No ESP32 o caminho rápido roda direto na thread do lwIP (API raw, sem sockets);
// por isso todo acesso à tabela fora dele é feito com plat_rtp_lock().
#include "net.h"

#ifndef MAX_MEDIA
#define MAX_MEDIA 32  // 10 ramais: ~16 chamadas pela placa, acima do que o Wi-Fi aguenta (~12 a 20 ms)
#endif
static const uint16_t RTP_BASE = 10000;
static const int FRAME = 160;  // 20 ms de G.711

struct RtpPort {
  bool used = false, held = false, wantAudio = false;  // wantAudio: eco, conferência, gravação
  uint8_t codec = 0;
  int16_t dtmfPt = 101, fwd = -1;  // fwd: porta em ponte (-1 = tratar no PBX)
  Addr remote;                     // para onde enviar (pode ser reaprendido: NAT)
  uint32_t sigIp = 0, sdpIp = 0;   // origens aceitas
  uint16_t seq = 0, lastSeq = 0;
  uint32_t outTs = 0, ssrc = 0, inSsrc = 0, tsOff = 0;
  uint32_t lastRx = 0, rx = 0, tx = 0, lost = 0, jitter16 = 0, lastTs = 0;
};

struct RtpIn {
  int pt;
  bool marker;
  uint32_t ts, ssrc;
  const uint8_t *payload;
  int len;
};

extern RtpPort rtpPorts[MAX_MEDIA];
extern volatile uint32_t rtpTxErrors, rtpQueueDrops;

// Implementados pela plataforma.
bool plat_rtp_open(int slot);  // porta local RTP_BASE + 2*slot
void plat_rtp_close(int slot);
void plat_rtp_send(int slot, const uint8_t *d, size_t n, const Addr &to);  // com a trava
void plat_rtp_lock();
void plat_rtp_unlock();

struct RtpLock {
  RtpLock() { plat_rtp_lock(); }
  ~RtpLock() { plat_rtp_unlock(); }
};

bool rtpParse(const uint8_t *pkt, int n, RtpIn &r);
void rtpSend(int slot, int pt, const uint8_t *payload, size_t n, uint32_t ts, bool marker);  // com a trava
void rtpTranscode(const uint8_t *in, uint8_t *out, size_t n, int from, int to);
// Chamado pela plataforma para cada pacote, com a trava. true = já tratado ou descartado.
bool rtpFast(int slot, const uint8_t *pkt, int n, const Addr &from, uint32_t now);

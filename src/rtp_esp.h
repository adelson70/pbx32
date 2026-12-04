#pragma once
#include "rtp.h"
// Entrega ao PBX os pacotes que o caminho rápido não resolveu (eco, conferência, DTMF, gravação).
void rtpEspBegin();
void rtpEspPoll(void (*deliver)(int slot, const uint8_t *pkt, int n));

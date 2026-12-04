#ifdef ARDUINO
#include <Arduino.h>
#include <lwip/udp.h>
#include <lwip/tcpip.h>
#include "rtp_esp.h"

// Classe de serviço (DSCP) dos pacotes de áudio; define a fila WMM do Wi-Fi.
#ifndef PBX_TOS
#define PBX_TOS 0xB8  // EF: fila de voz do WMM
#endif

struct Item {
  struct pbuf *p;
  int16_t slot;
};
static struct udp_pcb *pcbs[MAX_MEDIA];
static QueueHandle_t queue;

// Thread do lwIP, já com a trava do núcleo.
static void IRAM_ATTR onUdp(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *addr, u16_t port) {
  int slot = (intptr_t)arg;
  Addr from;
  from.ip = ip4_addr_get_u32(ip_2_ip4(addr));
  from.port = port;
  uint8_t tmp[512];
  const uint8_t *data = (const uint8_t *)p->payload;
  int n = p->tot_len;
  if (n > (int)sizeof tmp) {
    pbuf_free(p);
    return;
  }
  if (p->len != p->tot_len) {
    pbuf_copy_partial(p, tmp, n, 0);
    data = tmp;
  }
  if (rtpFast(slot, data, n, from, millis())) {
    pbuf_free(p);
    return;
  }
  Item it{p, (int16_t)slot};
  if (xQueueSend(queue, &it, 0) != pdTRUE) {
    rtpQueueDrops = rtpQueueDrops + 1;
    pbuf_free(p);
  }
}

void rtpEspBegin() { queue = xQueueCreate(96, sizeof(Item)); }

void rtpEspPoll(void (*deliver)(int, const uint8_t *, int)) {
  Item it;
  uint8_t buf[512];
  for (int i = 0; i < 64 && xQueueReceive(queue, &it, 0) == pdTRUE; i++) {
    int n = pbuf_copy_partial(it.p, buf, sizeof buf, 0);
    LOCK_TCPIP_CORE();
    pbuf_free(it.p);
    UNLOCK_TCPIP_CORE();
    deliver(it.slot, buf, n);
  }
}

void plat_rtp_lock() { LOCK_TCPIP_CORE(); }
void plat_rtp_unlock() { UNLOCK_TCPIP_CORE(); }

bool plat_rtp_open(int slot) {
  RtpLock lock;
  struct udp_pcb *u = udp_new();
  if (!u) return false;
  if (udp_bind(u, IP_ADDR_ANY, RTP_BASE + 2 * slot) != ERR_OK) {
    udp_remove(u);
    return false;
  }
  u->tos = PBX_TOS;
  udp_recv(u, onUdp, (void *)(intptr_t)slot);
  pcbs[slot] = u;
  return true;
}
void plat_rtp_close(int slot) {
  RtpLock lock;
  if (pcbs[slot]) udp_remove(pcbs[slot]);
  pcbs[slot] = nullptr;
}
void IRAM_ATTR plat_rtp_send(int slot, const uint8_t *d, size_t n, const Addr &to) {
  if (!pcbs[slot]) return;
  struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, n, PBUF_RAM);
  if (!p) {
    rtpTxErrors = rtpTxErrors + 1;
    return;
  }
  memcpy(p->payload, d, n);
  ip_addr_t a;
  ip_addr_set_ip4_u32(&a, to.ip);
  if (udp_sendto(pcbs[slot], p, &a, to.port) != ERR_OK) rtpTxErrors = rtpTxErrors + 1;
  pbuf_free(p);
}
#endif

#ifdef ARDUINO
#include <Arduino.h>
#include <lwip/netif.h>
#include <lwip/pbuf.h>
#include "ipreasm.h"

#define MAX_DATAGRAM 4104  // cabeçalho UDP + 4 KB de SIP
#define SLOTS 2
#define ETH 14
#define IPH 20

struct Slot {
  uint8_t *buf;            // ethernet + IP + dados
  uint8_t key[10];         // origem, destino, id
  uint8_t map[MAX_DATAGRAM / 64 + 1]; // um bit por bloco de 8 bytes recebido
  uint16_t total;          // tamanho dos dados, conhecido pelo último fragmento
  uint32_t since;
};
static Slot slots[SLOTS];
static netif_input_fn realInput = nullptr;

static void release(Slot &s) {
  free(s.buf);
  s.buf = nullptr;
}

// Roda na tarefa de recepção do Wi-Fi (uma só), antes da pilha IP.
static err_t input(struct pbuf *p, struct netif *n) {
  uint8_t h[ETH + IPH];
  if (p->tot_len < sizeof h || pbuf_copy_partial(p, h, sizeof h, 0) != sizeof h) return realInput(p, n);
  const uint8_t *ip = h + ETH;
  uint16_t frag = (ip[6] << 8) | ip[7];
  // só IPv4/UDP sem opções que esteja fragmentado
  if (h[12] != 0x08 || h[13] != 0x00 || ip[0] != 0x45 || ip[9] != 17 || !(frag & 0x3FFF)) return realInput(p, n);
  uint16_t off = (frag & 0x1FFF) * 8;
  uint16_t len = ((ip[2] << 8) | ip[3]);
  bool more = frag & 0x2000;
  if (len <= IPH || len - IPH + ETH + IPH > p->tot_len || off + len - IPH > MAX_DATAGRAM || (more && (len - IPH) % 8)) {
    pbuf_free(p);
    return ERR_OK;
  }
  len -= IPH;

  uint8_t key[10];
  memcpy(key, ip + 12, 8);
  memcpy(key + 8, ip + 4, 2);
  uint32_t now = millis();
  Slot *s = nullptr, *spare = nullptr;
  for (Slot &x : slots) {
    if (x.buf && now - x.since > 1000) release(x);
    if (x.buf && !memcmp(x.key, key, sizeof key)) s = &x;
    else if (!x.buf) spare = &x;
  }
  if (!s) {
    s = spare;
    if (s) s->buf = (uint8_t *)malloc(ETH + IPH + MAX_DATAGRAM);
    if (!s || !s->buf) {
      pbuf_free(p);
      return ERR_OK;
    }
    memcpy(s->key, key, sizeof key);
    memset(s->map, 0, sizeof s->map);
    s->total = 0;
    s->since = now;
  }
  pbuf_copy_partial(p, s->buf + ETH + IPH + off, len, ETH + IPH);
  if (off == 0) memcpy(s->buf, h, sizeof h);
  for (uint16_t b = off / 8; b < (off + len + 7) / 8; b++) s->map[b / 8] |= 1 << (b % 8);
  if (!more) s->total = off + len;
  pbuf_free(p);

  if (!s->total) return ERR_OK;
  for (uint16_t b = 0; b < (s->total + 7) / 8; b++)
    if (!(s->map[b / 8] & (1 << (b % 8)))) return ERR_OK;

  // completo: ajusta o cabeçalho IP e entrega como um datagrama único
  uint8_t *w = s->buf + ETH;
  uint16_t tot = IPH + s->total;
  w[2] = tot >> 8, w[3] = tot;
  w[6] = w[7] = 0;
  w[10] = w[11] = 0;
  uint32_t sum = 0;
  for (int i = 0; i < IPH; i += 2) sum += (w[i] << 8) | w[i + 1];
  while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
  w[10] = (~sum) >> 8, w[11] = ~sum;
  struct pbuf *q = pbuf_alloc(PBUF_RAW, ETH + tot, PBUF_RAM);
  if (q) pbuf_take(q, s->buf, ETH + tot);
  release(*s);
  if (!q) return ERR_OK;
  err_t e = realInput(q, n);
  if (e != ERR_OK) pbuf_free(q);
  return ERR_OK;
}

void ipReasmInstall() {
  struct netif *n = netif_default;
  if (!n || n->input == input) return;
  realInput = n->input;
  n->input = input;
}
#endif

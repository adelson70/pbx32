// PBX SIP single-tenant para ESP32. O núcleo (src/) é o mesmo testado no PC.
#include <WiFi.h>
#include <ESPmDNS.h>
#include <LittleFS.h>
#include <time.h>
#include <mbedtls/gcm.h>
#include "secrets.h"
#include "src/pbx.h"
#include "src/tls.h"
#include "src/web.h"
#include "src/ipreasm.h"
#include "src/rtp_esp.h"

#ifndef PBX_STATIC_BUFFERS
#define PBX_STATIC_BUFFERS 0
#endif

SET_LOOP_TASK_STACK_SIZE(10 * 1024);  // pico medido: ~4,5 KB

static Pbx pbx;
static Web web;
static bool running = false;
static void deliverRtp(int slot, const uint8_t *pkt, int n) { pbx.rtpInput(slot, pkt, n); }

uint32_t plat_ms() { return millis(); }
uint32_t plat_random() { return esp_random(); }
bool plat_aes128_gcm(const uint8_t *key, const uint8_t *iv12, const string &aad, const string &pt, string &ct,
                     uint8_t *tag) {
  mbedtls_gcm_context g;
  mbedtls_gcm_init(&g);
  ct.assign(pt.size(), '\0');
  bool ok = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 128) == 0 &&
            mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, pt.size(), iv12, 12, (const uint8_t *)aad.data(),
                                      aad.size(), (const uint8_t *)pt.data(), (uint8_t *)&ct[0], 16, tag) == 0;
  mbedtls_gcm_free(&g);
  return ok;
}
uint32_t plat_stack_free() { return uxTaskGetStackHighWaterMark(nullptr); }
const char *plat_device_id() {
  static char id[17];
  if (!id[0]) snprintf(id, sizeof id, "%012llx", (unsigned long long)ESP.getEfuseMac());
  return id;
}
const char *plat_reset_reason() {
  switch (esp_reset_reason()) {
    case ESP_RST_POWERON: return "energia";
    case ESP_RST_SW: return "software";
    case ESP_RST_PANIC: return "panic";
    case ESP_RST_INT_WDT:
    case ESP_RST_TASK_WDT:
    case ESP_RST_WDT: return "watchdog";
    case ESP_RST_BROWNOUT: return "brownout";
    default: return "outro";
  }
}
void plat_log(const char *line) { Serial.println(line); }
// Só a RAM acessível byte a byte conta: ESP.getFreeHeap() inclui IRAM que o malloc não usa.
uint32_t plat_free_heap() { return heap_caps_get_free_size(MALLOC_CAP_8BIT); }
uint32_t plat_largest_block() { return heap_caps_get_largest_free_block(MALLOC_CAP_8BIT); }
size_t plat_fs_free() { return LittleFS.totalBytes() - LittleFS.usedBytes(); }
uint32_t *plat_alloc32(size_t words) {
  void *p = heap_caps_malloc(words * 4, MALLOC_CAP_32BIT | MALLOC_CAP_EXEC);  // IRAM ociosa
  if (!p) p = heap_caps_malloc(words * 4, MALLOC_CAP_8BIT);
  return (uint32_t *)p;
}

void setup() {
  Serial.begin(115200);
  delay(200);
  Serial.println("\nPBX ESP32 iniciando");
  if (!LittleFS.begin(false, "/littlefs", 12)) {
    Serial.println("LittleFS não montou: grave a imagem de dados (make fs)");
    return;
  }
  WiFi.useStaticBuffers(PBX_STATIC_BUFFERS);
  WiFi.mode(WIFI_STA);
  WiFi.setHostname("pbx");
  WiFi.setSleep(false);  // sem power-save: o áudio não tolera a latência
  WiFi.setAutoReconnect(true);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED) {
    delay(250);
    if (millis() - t0 > 60000) ESP.restart();
  }
  ipReasmInstall();
  configTime(0, 0, "pool.ntp.org", "a.st1.ntp.br");
  MDNS.begin("pbx");
  MDNS.addService("sip", "udp", 5060);
  MDNS.addService("sip", "tcp", 5060);
  MDNS.addService("http", "tcp", 80);
  MDNS.addService("https", "tcp", 443);
  MDNS.addService("sips", "tcp", 5061);
  rtpEspBegin();
  String ip = WiFi.localIP().toString();
  running = pbx.begin("/littlefs", ip.c_str(), 5060);
  // SIP/TLS e painel HTTPS com certificado próprio (gerado na primeira partida, guardado no LittleFS)
  bool tls = false;
  if (running) {
    uint32_t t = millis();
    string fp = tlsSetup("/littlefs");
    tls = !fp.empty() && pbx.beginTls(5061, fp);
    Serial.printf("TLS %s em %u ms, heap %u\n", tls ? "pronto" : "FALHOU", (unsigned)(millis() - t), plat_free_heap());
  }
  if (running && !web.begin(&pbx, PBX_ADMIN_PASSWORD, 80, tls ? 443 : 0)) Serial.println("painel web não abriu");
  Serial.printf("IP %s RSSI %d heap %u pronto=%d\n", ip.c_str(), WiFi.RSSI(), ESP.getFreeHeap(), running);
}

void loop() {
  if (!running) {
    delay(1000);
    return;
  }
  static uint32_t lastCheck = 0, lostSince = 0;
  static String ip = WiFi.localIP().toString();
  if (millis() - lastCheck > 2000) {
    lastCheck = millis();
    ipReasmInstall();
    if (WiFi.status() != WL_CONNECTED) {
      if (!lostSince) lostSince = millis() | 1;
      if (millis() - lostSince > 120000) ESP.restart();
    } else {
      lostSince = 0;
      if (WiFi.localIP().toString() != ip) {
        ip = WiFi.localIP().toString();
        pbx.setIp(ip.c_str());
      }
    }
  }
  uint32_t t0 = micros();
  fd_set rd, wr;
  FD_ZERO(&rd);
  FD_ZERO(&wr);
  int maxfd = 0;
  pbx.addFds(rd, wr, maxfd);
  web.addFds(rd, wr, maxfd);
  // o RTP em ponte não passa por aqui; 4 ms limita o atraso de eco/conferência/DTMF
  uint32_t wait = pbx.msUntilTick();
  timeval tv = {0, (long)(wait > 4 ? 4 : wait ? wait : 1) * 1000};
  uint32_t t1 = micros();
  if (select(maxfd + 1, &rd, &wr, nullptr, &tv) < 0) {
    FD_ZERO(&rd);
    FD_ZERO(&wr);
    delay(5);
  }
  uint32_t t2 = micros();
  rtpEspPoll(deliverRtp);
  pbx.handleFds(rd, wr);
  web.handle(rd, wr);
  pbx.tick();
  uint32_t t3 = micros();
  pbx.addLoad((t1 - t0) + (t3 - t2), t3 - t0);
}

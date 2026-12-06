// Executa o mesmo núcleo do PBX no PC, para testes: pbx_host DIR IP [porta_sip] [porta_web] [senha_web]
// SIP/TLS na porta_sip+1 e HTTPS na porta_web+1 (certificado em DIR/tls.*); PBX_NO_TLS=1 desliga os dois.
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <dirent.h>
#include <sys/random.h>
#include <openssl/evp.h>
#include <sys/stat.h>
#include "../src/pbx.h"
#include "../src/tls.h"
#include "../src/web.h"

uint32_t plat_ms() {
  timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1000u + t.tv_nsec / 1000000;
}
uint32_t plat_random() {
  uint32_t v = 0;
  if (getrandom(&v, sizeof v, 0) != sizeof v) abort();
  return v;
}
bool plat_aes128_gcm(const uint8_t *key, const uint8_t *iv12, const string &aad, const string &pt, string &ct,
                     uint8_t *tag) {
  EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
  int n = 0, fin = 0;
  ct.assign(pt.size(), '\0');
  bool ok = x && EVP_EncryptInit_ex(x, EVP_aes_128_gcm(), nullptr, key, iv12) == 1 &&
            EVP_EncryptUpdate(x, nullptr, &n, (const uint8_t *)aad.data(), aad.size()) == 1 &&
            EVP_EncryptUpdate(x, (uint8_t *)&ct[0], &n, (const uint8_t *)pt.data(), pt.size()) == 1 &&
            EVP_EncryptFinal_ex(x, (uint8_t *)&ct[0] + n, &fin) == 1 &&
            EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
  EVP_CIPHER_CTX_free(x);
  return ok;
}
void plat_log(const char *l) { fprintf(stderr, "%s\n", l); }
uint32_t plat_free_heap() { return 0; }
uint32_t plat_stack_free() { return 0; }
const char *plat_reset_reason() { return "pc"; }
const char *plat_device_id() { return "pc"; }
uint32_t plat_largest_block() { return 0; }
// Imita a partição de dados da placa (1,9 MB) descontando o que já está gravado.
static const char *dataDir = ".";
size_t plat_fs_free() {
  size_t used = 0;
  for (const char *sub : {"", "/p"}) {
    string d = string(dataDir) + sub;
    if (DIR *dir = opendir(d.c_str())) {
      while (dirent *e = readdir(dir)) {
        struct stat st;
        if (!stat((d + "/" + e->d_name).c_str(), &st) && S_ISREG(st.st_mode)) used += st.st_size;
      }
      closedir(dir);
    }
  }
  return used > 1900000 ? 0 : 1900000 - used;
}
uint32_t *plat_alloc32(size_t words) { return (uint32_t *)malloc(words * 4); }

static int rtpFd[MAX_MEDIA];
bool plat_rtp_open(int slot) {
  rtpFd[slot] = udpOpen(RTP_BASE + 2 * slot);
  return rtpFd[slot] >= 0;
}
void plat_rtp_close(int slot) {
  if (rtpFd[slot] >= 0) close(rtpFd[slot]);
  rtpFd[slot] = -1;
}
void plat_rtp_send(int slot, const uint8_t *d, size_t n, const Addr &to) {
  if (rtpFd[slot] >= 0) udpSend(rtpFd[slot], d, n, to);
}
void plat_rtp_lock() {}
void plat_rtp_unlock() {}

int main(int argc, char **argv) {
  if (argc < 3) return fprintf(stderr, "uso: %s DIR IP [sip] [web] [senha]\n", argv[0]), 2;
  signal(SIGPIPE, SIG_IGN);
  static Pbx pbx;
  static Web web;
  for (int &f : rtpFd) f = -1;
  dataDir = argv[1];
  int sipPort = argc > 3 ? atoi(argv[3]) : 5060, webPort = argc > 4 ? atoi(argv[4]) : 8080;
  if (!pbx.begin(argv[1], argv[2], sipPort)) return 1;
  bool tls = !getenv("PBX_NO_TLS");
  if (tls) {
    string fp = tlsSetup(argv[1]);
    tls = !fp.empty() && pbx.beginTls(sipPort + 1, fp);
  }
  web.begin(&pbx, argc > 5 ? argv[5] : "admin-teste", webPort, tls ? webPort + 1 : 0);
  for (;;) {
    fd_set rd, wr;
    FD_ZERO(&rd);
    FD_ZERO(&wr);
    int maxfd = 0;
    pbx.addFds(rd, wr, maxfd);
    web.addFds(rd, wr, maxfd);
    for (int f : rtpFd)
      if (f >= 0) {
        FD_SET(f, &rd);
        if (f > maxfd) maxfd = f;
      }
    timeval tv = {0, (long)pbx.msUntilTick() * 1000};
    if (select(maxfd + 1, &rd, &wr, nullptr, &tv) < 0) {
      FD_ZERO(&rd);
      FD_ZERO(&wr);
    }
    for (int i = 0; i < MAX_MEDIA; i++) {
      if (rtpFd[i] < 0 || !FD_ISSET(rtpFd[i], &rd)) continue;
      uint8_t pkt[600];
      Addr from;
      for (int k = 0; k < 6 && rtpFd[i] >= 0; k++) {
        int n = udpRecv(rtpFd[i], pkt, sizeof pkt, from);
        if (n < 0) break;
        if (!rtpFast(i, pkt, n, from, plat_ms())) pbx.rtpInput(i, pkt, n);
      }
      pbx.syncRtp();
    }
    pbx.handleFds(rd, wr);
    web.handle(rd, wr);
    pbx.tick();
  }
}

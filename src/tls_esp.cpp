// TLS do PBX na placa, com o mbedTLS do ESP-IDF (AES, SHA e MPI em hardware).
// No SDK recompilado (tools/sdk) os buffers são dinâmicos: conexão ociosa não guarda os 16 KB de leitura.
#ifdef ARDUINO
#include <esp_random.h>
#include <lwip/sockets.h>
#include <errno.h>
#include <mbedtls/ecp.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/pk.h>
#include <mbedtls/sha256.h>
#include <mbedtls/ssl.h>
#include <mbedtls/ssl_ticket.h>
#include <mbedtls/x509_crt.h>
#include "tls.h"

struct TlsSession {
  mbedtls_ssl_context ssl;
  int fd;
};

static mbedtls_ssl_config conf;
static mbedtls_x509_crt crt;
static mbedtls_pk_context key;
static mbedtls_ssl_ticket_context ticket;
static bool ready;

// O RNG do ESP32 é verdadeiro com o rádio ligado (Wi-Fi sempre ativo aqui).
static int rng(void *, unsigned char *out, size_t n) {
  esp_fill_random(out, n);
  return 0;
}

static int netSend(void *ctx, const unsigned char *buf, size_t n) {
  int r = send(((TlsSession *)ctx)->fd, buf, n, MSG_NOSIGNAL);
  if (r >= 0) return r;
  return errno == EAGAIN || errno == EWOULDBLOCK ? MBEDTLS_ERR_SSL_WANT_WRITE : MBEDTLS_ERR_NET_SEND_FAILED;
}

static int netRecv(void *ctx, unsigned char *buf, size_t n) {
  int r = recv(((TlsSession *)ctx)->fd, buf, n, 0);
  if (r > 0) return r;
  if (r == 0) return MBEDTLS_ERR_NET_CONN_RESET;
  return errno == EAGAIN || errno == EWOULDBLOCK ? MBEDTLS_ERR_SSL_WANT_READ : MBEDTLS_ERR_NET_RECV_FAILED;
}

// ECDHE-ECDSA com AES-GCM (AES em hardware); P-256 primeiro (MPI em hardware).
static const int SUITES[] = {MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, 0};
static const uint16_t GROUPS[] = {MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1, MBEDTLS_SSL_IANA_TLS_GROUP_X25519,
                                  MBEDTLS_SSL_IANA_TLS_GROUP_NONE};

bool plat_tls_init(const string &certPem, const string &keyPem) {
  if (ready) {
    mbedtls_ssl_config_free(&conf);
    mbedtls_x509_crt_free(&crt);
    mbedtls_pk_free(&key);
    mbedtls_ssl_ticket_free(&ticket);
    ready = false;
  }
  mbedtls_ssl_config_init(&conf);
  mbedtls_x509_crt_init(&crt);
  mbedtls_pk_init(&key);
  mbedtls_ssl_ticket_init(&ticket);
  bool ok = mbedtls_x509_crt_parse(&crt, (const unsigned char *)certPem.c_str(), certPem.size() + 1) == 0 &&
            mbedtls_pk_parse_key(&key, (const unsigned char *)keyPem.c_str(), keyPem.size() + 1, nullptr, 0, rng, nullptr) == 0 &&
            mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0;
  if (ok) {
    mbedtls_ssl_conf_rng(&conf, rng, nullptr);
    mbedtls_ssl_conf_min_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_ciphersuites(&conf, SUITES);
    mbedtls_ssl_conf_groups(&conf, GROUPS);
    ok = mbedtls_ssl_conf_own_cert(&conf, &crt, &key) == 0;
  }
  // Retomada por ticket: o telefone que reconecta não refaz as contas de chave pública.
  if (ok && mbedtls_ssl_ticket_setup(&ticket, rng, nullptr, MBEDTLS_CIPHER_AES_128_GCM, 86400) == 0)
    mbedtls_ssl_conf_session_tickets_cb(&conf, mbedtls_ssl_ticket_write, mbedtls_ssl_ticket_parse, &ticket);
  if (!ok) {
    mbedtls_ssl_config_free(&conf);
    mbedtls_x509_crt_free(&crt);
    mbedtls_pk_free(&key);
    mbedtls_ssl_ticket_free(&ticket);
    return false;
  }
  ready = true;
  return true;
}

bool plat_tls_make_cert(const string &cn, string &certPem, string &keyPem) {
  mbedtls_pk_context k;
  mbedtls_x509write_cert w;
  mbedtls_pk_init(&k);
  mbedtls_x509write_crt_init(&w);
  static unsigned char buf[1600];
  uint8_t serial[8];
  esp_fill_random(serial, sizeof serial);
  serial[0] &= 0x7f;  // positivo
  string subject = "CN=" + cn;
  bool ok = mbedtls_pk_setup(&k, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) == 0 &&
            mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(k), rng, nullptr) == 0;
  if (ok) {
    mbedtls_x509write_crt_set_version(&w, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&w, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&w, &k);
    mbedtls_x509write_crt_set_issuer_key(&w, &k);
    // início bem no passado: o relógio da placa começa em 1970 até o NTP responder
    ok = mbedtls_x509write_crt_set_serial_raw(&w, serial, sizeof serial) == 0 &&
         mbedtls_x509write_crt_set_subject_name(&w, subject.c_str()) == 0 &&
         mbedtls_x509write_crt_set_issuer_name(&w, subject.c_str()) == 0 &&
         mbedtls_x509write_crt_set_validity(&w, "20250101000000", "20491231235959") == 0 &&
         mbedtls_x509write_crt_set_basic_constraints(&w, 0, -1) == 0 &&
         mbedtls_x509write_crt_pem(&w, buf, sizeof buf, rng, nullptr) == 0;
  }
  if (ok) {
    certPem = (const char *)buf;
    ok = mbedtls_pk_write_key_pem(&k, buf, sizeof buf) == 0;
    if (ok) keyPem = (const char *)buf;
  }
  memset(buf, 0, sizeof buf);
  mbedtls_x509write_crt_free(&w);
  mbedtls_pk_free(&k);
  return ok;
}

string plat_tls_fingerprint(const string &certPem) {
  mbedtls_x509_crt c;
  mbedtls_x509_crt_init(&c);
  string out;
  if (mbedtls_x509_crt_parse(&c, (const unsigned char *)certPem.c_str(), certPem.size() + 1) == 0) {
    unsigned char md[32];
    mbedtls_sha256(c.raw.p, c.raw.len, md, 0);
    for (unsigned char b : md) out += fmt("%02x", b);
  }
  mbedtls_x509_crt_free(&c);
  return out;
}

TlsSession *plat_tls_new(int fd) {
  if (!ready) return nullptr;
  TlsSession *s = new (std::nothrow) TlsSession;
  if (!s) return nullptr;
  s->fd = fd;
  mbedtls_ssl_init(&s->ssl);
  if (mbedtls_ssl_setup(&s->ssl, &conf) != 0) {
    mbedtls_ssl_free(&s->ssl);
    delete s;
    return nullptr;
  }
  mbedtls_ssl_set_bio(&s->ssl, s, netSend, netRecv, nullptr);
  return s;
}

void plat_tls_free(TlsSession *s) {
  if (!s) return;
  // close_notify (sem esperar): sem ele o cliente descarta a sessão e a próxima conexão refaz o handshake
  // completo, ~0,5 s de CPU na placa a cada pedido do painel
  if (mbedtls_ssl_is_handshake_over(&s->ssl)) mbedtls_ssl_close_notify(&s->ssl);
  mbedtls_ssl_free(&s->ssl);
  delete s;
}

static int result(int r) {
  if (r > 0) return r;
  if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) return 0;
  return -1;  // 0 (fim), close_notify ou erro
}

int plat_tls_handshake(TlsSession *s) {
  int r = mbedtls_ssl_handshake(&s->ssl);
  return r == 0 ? 1 : result(r);
}
int plat_tls_read(TlsSession *s, void *buf, size_t n) { return result(mbedtls_ssl_read(&s->ssl, (unsigned char *)buf, n)); }
int plat_tls_write(TlsSession *s, const void *buf, size_t n) {
  return result(mbedtls_ssl_write(&s->ssl, (const unsigned char *)buf, n));
}
bool plat_tls_pending(TlsSession *s) { return mbedtls_ssl_get_bytes_avail(&s->ssl) > 0; }
#endif

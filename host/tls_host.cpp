// TLS do PBX no PC (testes), com OpenSSL. Mesma interface de src/tls_esp.cpp.
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include "../src/tls.h"

struct TlsSession {
  SSL *ssl;
};
static SSL_CTX *ctx;

bool plat_tls_init(const string &certPem, const string &keyPem) {
  SSL_CTX *c = SSL_CTX_new(TLS_server_method());
  if (!c) return false;
  SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION);
  SSL_CTX_set_max_proto_version(c, TLS1_2_VERSION);  // como a placa (sem TLS 1.3 no SDK)
  BIO *bc = BIO_new_mem_buf(certPem.data(), certPem.size()), *bk = BIO_new_mem_buf(keyPem.data(), keyPem.size());
  X509 *x = PEM_read_bio_X509(bc, nullptr, nullptr, nullptr);
  EVP_PKEY *k = PEM_read_bio_PrivateKey(bk, nullptr, nullptr, nullptr);
  bool ok = x && k && SSL_CTX_use_certificate(c, x) == 1 && SSL_CTX_use_PrivateKey(c, k) == 1 && SSL_CTX_check_private_key(c) == 1;
  X509_free(x);
  EVP_PKEY_free(k);
  BIO_free(bc);
  BIO_free(bk);
  if (!ok) return SSL_CTX_free(c), false;
  SSL_CTX_set_mode(c, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
  if (ctx) SSL_CTX_free(ctx);
  ctx = c;
  return true;
}

bool plat_tls_make_cert(const string &cn, string &certPem, string &keyPem) {
  EVP_PKEY *k = EVP_EC_gen("P-256");
  X509 *x = X509_new();
  bool ok = k && x;
  if (ok) {
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_getm_notBefore(x), -86400L * 365);  // relógio da placa pode estar atrasado
    X509_gmtime_adj(X509_getm_notAfter(x), 86400L * 365 * 20);
    X509_NAME *n = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_UTF8, (const unsigned char *)cn.c_str(), -1, -1, 0);
    X509_set_issuer_name(x, n);
    X509_set_pubkey(x, k);
    ok = X509_sign(x, k, EVP_sha256()) > 0;
  }
  if (ok) {
    auto pem = [](BIO *b) {
      char *p = nullptr;
      long n = BIO_get_mem_data(b, &p);
      string s(p, n);
      BIO_free(b);
      return s;
    };
    BIO *b = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(b, x);
    certPem = pem(b);
    b = BIO_new(BIO_s_mem());
    PEM_write_bio_PrivateKey(b, k, nullptr, nullptr, 0, nullptr, nullptr);
    keyPem = pem(b);
  }
  X509_free(x);
  EVP_PKEY_free(k);
  return ok;
}

string plat_tls_fingerprint(const string &certPem) {
  BIO *b = BIO_new_mem_buf(certPem.data(), certPem.size());
  X509 *x = PEM_read_bio_X509(b, nullptr, nullptr, nullptr);
  BIO_free(b);
  if (!x) return "";
  unsigned char md[32];
  unsigned n = 0;
  X509_digest(x, EVP_sha256(), md, &n);
  X509_free(x);
  string s;
  for (unsigned i = 0; i < n; i++) s += fmt("%02x", md[i]);
  return s;
}

TlsSession *plat_tls_new(int fd) {
  if (!ctx) return nullptr;
  SSL *s = SSL_new(ctx);
  if (!s) return nullptr;
  SSL_set_fd(s, fd);
  SSL_set_accept_state(s);
  return new TlsSession{s};
}

void plat_tls_free(TlsSession *s) {
  if (!s) return;
  // close_notify: sem ele o cliente descarta a sessão e a próxima conexão refaz o handshake completo
  if (SSL_is_init_finished(s->ssl)) SSL_shutdown(s->ssl);
  SSL_free(s->ssl);
  delete s;
}

static int result(TlsSession *s, int r) {
  if (r > 0) return r;
  int e = SSL_get_error(s->ssl, r);
  ERR_clear_error();
  return e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE ? 0 : -1;
}

int plat_tls_handshake(TlsSession *s) {
  int r = SSL_do_handshake(s->ssl);
  return r == 1 ? 1 : result(s, r);
}
int plat_tls_read(TlsSession *s, void *buf, size_t n) { return result(s, SSL_read(s->ssl, buf, n)); }
int plat_tls_write(TlsSession *s, const void *buf, size_t n) { return result(s, SSL_write(s->ssl, buf, n)); }
bool plat_tls_pending(TlsSession *s) { return SSL_pending(s->ssl) > 0; }

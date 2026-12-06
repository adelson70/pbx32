#include "tls.h"
#include <stdio.h>

static bool readFile(const string &path, string &out) {
  FILE *f = fopen(path.c_str(), "rb");
  if (!f) return false;
  char b[256];
  size_t n;
  out.clear();
  while ((n = fread(b, 1, sizeof b, f)) > 0) out.append(b, n);
  fclose(f);
  return !out.empty();
}

static bool writeFile(const string &path, const string &data) {
  FILE *f = fopen(path.c_str(), "wb");
  if (!f) return false;
  bool ok = fwrite(data.data(), 1, data.size(), f) == data.size();
  return fclose(f) == 0 && ok;
}

string tlsSetup(const string &dir) {
  string crt, key, crtPath = dir + "/tls.crt", keyPath = dir + "/tls.key";
  if (!readFile(crtPath, crt) || !readFile(keyPath, key) || !plat_tls_init(crt, key)) {
    logf("gerando certificado TLS");
    if (!plat_tls_make_cert("pbx32", crt, key) || !writeFile(keyPath, key) || !writeFile(crtPath, crt) ||
        !plat_tls_init(crt, key)) {
      logf("TLS indisponível: certificado não gerado");
      return "";
    }
  }
  for (char &c : key) c = 0;
  return plat_tls_fingerprint(crt);
}

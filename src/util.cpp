#include "util.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static string vfmt(const char *f, va_list ap) {
  va_list c;
  va_copy(c, ap);
  int n = vsnprintf(nullptr, 0, f, c);
  va_end(c);
  string s(n > 0 ? n : 0, 0);
  if (n > 0) vsnprintf(&s[0], n + 1, f, ap);
  return s;
}
string fmt(const char *f, ...) {
  va_list ap;
  va_start(ap, f);
  string s = vfmt(f, ap);
  va_end(ap);
  return s;
}
void logf(const char *f, ...) {
  va_list ap;
  va_start(ap, f);
  string s = vfmt(f, ap);
  va_end(ap);
  plat_log(s.c_str());
}

// MD5 (RFC 1321), usado pelo digest do SIP.
string md5hex(const string &in) {
  static const uint8_t R[64] = {7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
                                4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21};
  static const uint32_t K[64] = {
    0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
    0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
    0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
    0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391};
  uint32_t h[4] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476};
  string m = in;
  m += (char)0x80;
  while (m.size() % 64 != 56) m += (char)0;
  uint64_t bits = (uint64_t)in.size() * 8;
  for (int i = 0; i < 8; i++) m += (char)(bits >> (8 * i));
  for (size_t off = 0; off < m.size(); off += 64) {
    uint32_t w[16];
    for (int i = 0; i < 16; i++) {
      const uint8_t *p = (const uint8_t *)m.data() + off + 4 * i;
      w[i] = p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    for (int i = 0; i < 64; i++) {
      uint32_t f;
      int g;
      if (i < 16) f = (b & c) | (~b & d), g = i;
      else if (i < 32) f = (d & b) | (~d & c), g = (5 * i + 1) % 16;
      else if (i < 48) f = b ^ c ^ d, g = (3 * i + 5) % 16;
      else f = c ^ (b | ~d), g = (7 * i) % 16;
      uint32_t t = d;
      d = c;
      c = b;
      uint32_t x = a + f + K[i] + w[g];
      b += (x << R[i]) | (x >> (32 - R[i]));
      a = t;
    }
    h[0] += a, h[1] += b, h[2] += c, h[3] += d;
  }
  static const char *hx = "0123456789abcdef";
  string out;
  for (int i = 0; i < 16; i++) {
    uint8_t v = h[i / 4] >> (8 * (i % 4));
    out += hx[v >> 4];
    out += hx[v & 15];
  }
  return out;
}

string randhex(int n) {
  string s;
  while ((int)s.size() < n) s += fmt("%08x", (unsigned)plat_random());
  return s.substr(0, n);
}
string trim(const string &s) {
  size_t a = s.find_first_not_of(" \t\r\n");
  if (a == string::npos) return "";
  size_t b = s.find_last_not_of(" \t\r\n");
  return s.substr(a, b - a + 1);
}
string lower(string s) {
  for (auto &c : s)
    if (c >= 'A' && c <= 'Z') c += 32;
  return s;
}
bool ieq(const string &a, const string &b) { return lower(a) == lower(b); }
std::vector<string> split(const string &s, char sep) {
  std::vector<string> v;
  size_t a = 0;
  for (;;) {
    size_t b = s.find(sep, a);
    v.push_back(s.substr(a, b == string::npos ? string::npos : b - a));
    if (b == string::npos) break;
    a = b + 1;
  }
  return v;
}
bool isDigits(const string &s) {
  if (s.empty()) return false;
  for (char c : s)
    if (c < '0' || c > '9') return false;
  return true;
}
string jsonStr(const string &s) {
  string o = "\"";
  for (unsigned char c : s) {
    if (c == '"' || c == '\\') o += '\\', o += c;
    else if (c < 32) o += fmt("\\u%04x", c);
    else o += c;
  }
  return o + "\"";
}
string base64dec(const string &s) {
  string o;
  uint32_t acc = 0;
  int bits = 0;
  for (char c : s) {
    int v;
    if (c >= 'A' && c <= 'Z') v = c - 'A';
    else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
    else if (c >= '0' && c <= '9') v = c - '0' + 52;
    else if (c == '+') v = 62;
    else if (c == '/') v = 63;
    else break;
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      o += (char)(acc >> bits);
    }
  }
  return o;
}

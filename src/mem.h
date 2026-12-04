#pragma once
// RAM "só de 32 bits": no ESP32 sobram ~45 KB de IRAM que o malloc comum não usa porque
// só aceitam leitura/escrita de palavra inteira (l32i/s32i). Guardamos ali o que é grande
// e pouco lido (cópias para retransmissão, JSON do painel), liberando a DRAM para chamadas.
#include <stdlib.h>
#include <string.h>
#include <vector>
#include "util.h"

uint32_t *plat_alloc32(size_t words);  // liberar com free()

// Os ponteiros volatile garantem acessos de 32 bits (o compilador não troca por memcpy).
inline void mem32_write(volatile uint32_t *dst, const char *src, size_t n) {
  for (; n >= 4; n -= 4, src += 4) {
    uint32_t w;
    memcpy(&w, src, 4);
    *dst++ = w;
  }
  if (n) {
    uint32_t w = 0;
    memcpy(&w, src, n);
    *dst = w;
  }
}
// off e n em bytes, sem exigir alinhamento do chamador.
inline void mem32_read(const volatile uint32_t *src, size_t off, char *dst, size_t n) {
  while (n) {
    uint32_t w = src[off / 4];
    size_t skip = off % 4, k = 4 - skip < n ? 4 - skip : n;
    memcpy(dst, (const char *)&w + skip, k);
    dst += k, off += k, n -= k;
  }
}

// Bloco de bytes imutável.
class Blob {
public:
  Blob() {}
  explicit Blob(const string &s) { set(s); }
  Blob(const Blob &o) { *this = o; }
  Blob(Blob &&o) noexcept : p_(o.p_), n_(o.n_) { o.p_ = nullptr, o.n_ = 0; }
  Blob &operator=(const Blob &o) {
    if (this != &o) set(o.str());
    return *this;
  }
  Blob &operator=(Blob &&o) noexcept {
    if (this != &o) {
      free(p_);
      p_ = o.p_, n_ = o.n_;
      o.p_ = nullptr, o.n_ = 0;
    }
    return *this;
  }
  ~Blob() { free(p_); }
  void set(const string &s) {
    free(p_);
    p_ = s.empty() ? nullptr : plat_alloc32((s.size() + 3) / 4);
    n_ = p_ ? s.size() : 0;
    if (p_) mem32_write(p_, s.data(), n_);
  }
  string str() const {
    string s(n_, 0);
    if (n_) mem32_read(p_, 0, &s[0], n_);
    return s;
  }
  size_t size() const { return n_; }

private:
  uint32_t *p_ = nullptr;
  size_t n_ = 0;
};

// Texto grande montado em blocos de 1 KB: nunca pede um pedaço contíguo grande.
class Chunks {
public:
  static const size_t CHUNK = 1024;
  Chunks() {}
  Chunks(const Chunks &) = delete;
  ~Chunks() { clear(); }
  void clear() {
    for (uint32_t *p : v_) free(p);
    std::vector<uint32_t *>().swap(v_);
    n_ = tailLen_ = 0;
    failed_ = false;
  }
  Chunks &operator+=(const string &s) { return add(s.data(), s.size()); }
  Chunks &operator+=(const char *s) { return add(s, strlen(s)); }
  Chunks &add(const char *s, size_t n) {
    while (n && !failed_) {
      size_t k = CHUNK - tailLen_ < n ? CHUNK - tailLen_ : n;
      memcpy((char *)tail_ + tailLen_, s, k);
      tailLen_ += k, n_ += k, s += k, n -= k;
      if (tailLen_ == CHUNK) flush();
    }
    return *this;
  }
  // Chamar ao terminar de escrever, antes de ler.
  void close() {
    if (tailLen_) flush();
  }
  size_t size() const { return n_; }
  bool failed() const { return failed_; }
  size_t read(size_t off, char *dst, size_t n) const {
    if (off >= n_) return 0;
    if (n > n_ - off) n = n_ - off;
    for (size_t done = 0; done < n;) {
      size_t at = off + done, in = at % CHUNK, k = CHUNK - in < n - done ? CHUNK - in : n - done;
      mem32_read(v_[at / CHUNK], in, dst + done, k);
      done += k;
    }
    return n;
  }
  string str() {
    close();
    string s(n_, 0);
    if (n_) read(0, &s[0], n_);
    return s;
  }

private:
  std::vector<uint32_t *> v_;
  uint32_t tail_[CHUNK / 4];
  size_t n_ = 0, tailLen_ = 0;
  bool failed_ = false;
  void flush() {
    uint32_t *p = plat_alloc32(CHUNK / 4);
    if (p) {
      mem32_write(p, (const char *)tail_, tailLen_);
      v_.push_back(p);
    } else
      failed_ = true;
    tailLen_ = 0;
  }
};

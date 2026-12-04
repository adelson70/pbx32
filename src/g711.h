#pragma once
#include <stdint.h>

inline int16_t ulaw2lin(uint8_t u) {
  u = ~u;
  int t = ((u & 0x0F) << 3) + 0x84;
  t <<= (u & 0x70) >> 4;
  return (u & 0x80) ? (0x84 - t) : (t - 0x84);
}
inline uint8_t lin2ulaw(int pcm) {
  int sign = 0;
  if (pcm < 0) pcm = -pcm, sign = 0x80;
  if (pcm > 32635) pcm = 32635;
  pcm += 0x84;
  int exp = 7;
  for (int mask = 0x4000; !(pcm & mask) && exp > 0; mask >>= 1) exp--;
  return ~(sign | (exp << 4) | ((pcm >> (exp + 3)) & 0x0F));
}
inline int16_t alaw2lin(uint8_t a) {
  a ^= 0x55;
  int t = (a & 0x0F) << 4;
  int seg = (a & 0x70) >> 4;
  if (seg == 0) t += 8;
  else t = (t + 0x108) << (seg - 1);
  return (a & 0x80) ? t : -t;
}
inline uint8_t lin2alaw(int pcm) {
  int mask = 0xD5;
  if (pcm < 0) mask = 0x55, pcm = -pcm - 1;
  if (pcm > 32767) pcm = 32767;
  int seg = 0;
  for (int v = pcm >> 8; v; v >>= 1) seg++;
  int a = (seg << 4) | ((pcm >> (seg ? seg + 3 : 4)) & 0x0F);
  return a ^ mask;
}

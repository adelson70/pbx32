#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string>
#include <vector>

using std::string;

// Implementados pela plataforma (pbx32.ino no ESP32, host/main.cpp no PC).
uint32_t plat_ms();
uint32_t plat_random();
// AES-128-GCM (ESP32: mbedTLS; PC: OpenSSL). ct sai do tamanho de pt; tag de 16 bytes.
bool plat_aes128_gcm(const uint8_t *key, const uint8_t *iv12, const string &aad, const string &pt, string &ct,
                     uint8_t *tag);
void plat_log(const char *line);
uint32_t plat_free_heap();
uint32_t plat_stack_free();
const char *plat_device_id();  // fixo por placa: o Echo reconhece o PBX depois de trocar de IP
const char *plat_reset_reason();  // menor sobra de pilha do laço já vista
uint32_t plat_largest_block();  // 0 = sem limite
size_t plat_fs_free();          // bytes livres na área de dados

void logf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
string fmt(const char *f, ...) __attribute__((format(printf, 1, 2)));
string md5hex(const string &in);
string randhex(int n);
string trim(const string &s);
string lower(string s);
bool ieq(const string &a, const string &b);
std::vector<string> split(const string &s, char sep);
bool isDigits(const string &s);
string jsonStr(const string &s);
string base64dec(const string &s);

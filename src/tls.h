#pragma once
// TLS de servidor sobre sockets TCP não bloqueantes: mbedTLS na placa (src/tls_esp.cpp), OpenSSL no PC
// (host/tls_host.cpp). Um só certificado, autoassinado e gerado na primeira partida (ECDSA P-256).
#include "util.h"

struct TlsSession;

// Contexto de servidor com o certificado e a chave (PEM). Chamar uma vez antes de aceitar conexões.
bool plat_tls_init(const string &certPem, const string &keyPem);
// Gera par de chaves e certificado autoassinado (CN = nome, validade longa, início no passado).
bool plat_tls_make_cert(const string &cn, string &certPem, string &keyPem);
// SHA-256 do certificado (DER), em hex minúsculo sem separadores.
string plat_tls_fingerprint(const string &certPem);

TlsSession *plat_tls_new(int fd);       // não assume o socket: fechar o fd continua com quem chamou
void plat_tls_free(TlsSession *s);
int plat_tls_handshake(TlsSession *s);  // 1 pronto, 0 esperando a rede, -1 falhou
int plat_tls_read(TlsSession *s, void *buf, size_t n);         // >0 bytes, 0 esperando, -1 fechado ou erro
int plat_tls_write(TlsSession *s, const void *buf, size_t n);  // >0 bytes, 0 esperando, -1 erro
bool plat_tls_pending(TlsSession *s);   // há dados já decifrados (o select não os vê)

// Certificado do PBX: lê de DIR/tls.crt e DIR/tls.key ou gera e grava. Devolve a impressão digital ("" = falhou).
string tlsSetup(const string &dir);

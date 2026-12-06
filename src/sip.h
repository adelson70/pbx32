#pragma once
#include "util.h"
#include <map>

struct SipMsg {
  bool isRequest = false;
  string method, uri;       // requisição
  int status = 0;           // resposta
  string reason;
  std::vector<std::pair<string, string>> headers; // nomes em minúsculas
  string body;

  bool parse(const char *data, size_t len);
  string h(const char *name) const;
  std::vector<string> all(const char *name) const;
  int cseq() const;
  string cseqMethod() const;
  string branch() const;
};

string headerParam(const string &hv, const char *name); // ;tag=xxx depois do >
string uriOf(const string &nameAddr);                    // conteúdo de <...>
string userOf(const string &uri);                        // sip:USER@host
string hostOf(const string &uri);
std::map<string, string> authParams(const string &v);    // Digest k="v", ...
string digestResponse(const string &user, const string &realm, const string &pass, const string &method,
                      const string &uri, const string &nonce, const string &qop, const string &nc,
                      const string &cnonce);

struct Sdp {
  bool ok = false;
  string ip;
  int port = 0;
  int codec = -1;   // 0 = PCMU, 8 = PCMA (primeiro suportado)
  int dtmfPt = -1;  // telephone-event/8000
  bool hold = false; // o lado remoto não quer receber áudio
  // SRTP (SDES): a linha a=crypto da suíte AES_CM_128_HMAC_SHA1_80, sem a etiqueta ("SUITE inline:CHAVE...").
  // É a chave com que este telefone cifra o que envia. Vazio = não ofereceu.
  string crypto;
  int cryptoTag = 0;
};
Sdp parseSdp(const string &body);
string buildSdp(const string &ip, int port, int codec, int dtmfPt, const char *direction, uint32_t sessId, uint32_t ver,
                int ptime = 20, const string &connIp = "",  // connIp: mídia em outro endereço
                const string &crypto = "");  // crypto: "ETIQUETA SUITE inline:..." (SRTP em mídia direta)

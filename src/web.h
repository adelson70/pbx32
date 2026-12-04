#pragma once
#include <stdio.h>
#include "pbx.h"

// Servidor HTTP mínimo e não bloqueante, com eventos em tempo real (SSE).
class Web {
public:
  bool begin(Pbx *pbx, const string &password, uint16_t port);
  void addFds(fd_set &rd, fd_set &wr, int &maxfd);
  void handle(const fd_set &rd, const fd_set &wr);

private:
  static const int CLIENTS = 6;
  struct Client {
    int fd = -1;
    string in, out;
    Chunks *body = nullptr;  // resposta grande, em blocos
    size_t bodyAt = 0;
    size_t sent = 0;
    FILE *up = nullptr;    // envio de áudio em andamento
    size_t upLeft = 0;
    size_t drain = 0;      // corpo recusado que ainda chega: ler e descartar antes de fechar
    string upName;
    bool sse = false;
    uint32_t nextEvent = 0;
    uint32_t since = 0;
  };
  Pbx *pbx_ = nullptr;
  string pass_;
  int lfd_ = -1;
  Client c_[CLIENTS];
  // Login do app Echo por QR (tela Ramais): token de 128 bits para buscar, chave AES de 128 bits que só vai no QR,
  // uma leitura só e 5 minutos.
  struct Prov { string ext, tok, key; uint32_t until = 0; };
  Prov prov_[4];
  bool provision(Client &c, const string &tok);

  void closeClient(Client &c);
  void onData(Client &c);
  void process(Client &c);
  void uploadData(Client &c, const char *d, size_t n);
  void flush(Client &c);
  void reply(Client &c, int code, const string &type, const string &body, const string &extra = "");
};

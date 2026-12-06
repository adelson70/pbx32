#pragma once
#include "util.h"

// Projeto dimensionado para um escritório pequeno: até 8 telefones.
static const size_t MAX_EXTS = 8;

struct Extension {
  string num, name, pass;
  string fwdAlways, fwdBusy, fwdNoAnswer;
  bool dnd = false;
};
struct Group {
  string num, name;
  std::vector<string> members;
  bool sequential = false;  // false: toca todos juntos
  int seconds = 0;          // 0: usa ring_seconds (no sequencial, por ramal)
};
struct Queue {
  string num, name;
  std::vector<string> members;
  bool roundRobin = true;  // false: toca todos os atendentes livres
  int ringSeconds = 15, maxWait = 120;
  string overflow;  // destino quando estoura a espera
};
struct Ivr {
  string num, name;
  std::vector<std::pair<char, string>> options;  // dígito -> destino
  string timeoutDest;
};
struct Trunk {
  string host, user, pass;
  int port = 5060;
  bool enabled() const { return !host.empty(); }
};
// Plano de discagem. A primeira regra que bater vence (como no FreePBX/Yeastar).
// Padrões: X 0-9, Z 1-9, N 2-9, [1-5] faixa, '.' um ou mais quaisquer, '!' zero ou mais; vírgula separa padrões.
struct OutRoute {
  string name, pattern, prepend;
  int strip = 0;                 // dígitos tirados do início antes de incluir o prepend
  std::vector<string> exts;      // ramais que podem usar; vazio = todos
};
struct InRoute {
  string name, did, cid;         // número discado na operadora e bina de quem liga (padrões; vazio = qualquer)
  string days, hours;            // "12345" (1=seg..7=dom), "08:00-18:00"; vazio = sempre
  string dest;
};
bool matchPattern(const string &patterns, const string &num);
struct Config {
  std::vector<Extension> exts;
  std::vector<Group> groups;
  std::vector<Queue> queues;
  std::vector<Ivr> ivrs;
  Trunk trunk;
  std::vector<OutRoute> outs;
  std::vector<InRoute> ins;
  int tz = -3;  // fuso em horas (o relógio da placa vem do NTP em UTC)
  int ringSeconds = 20;
  int ptime = 20;
  bool onePerDevice = true;  // um IP só registra um ramal por vez
  bool tlsOnly = false;      // ramais só por SIP/TLS (o tronco continua UDP)
  bool directMedia = true;  // áudio de ramal para ramal sem passar pela placa  // 40 ms = metade dos pacotes no ar (o telefone precisa aceitar)

  Extension *ext(const string &num);
  Group *group(const string &num);
  Queue *queue(const string &num);
  Ivr *ivr(const string &num);
  bool taken(const string &num);
  // Saída: regra que o ramal pode usar para discar num; *dialed recebe o número enviado à operadora.
  const OutRoute *outRoute(const string &caller, const string &num, string *dialed) const;
  // Entrada: regra para a chamada da operadora (dids: números do pedido), now em UTC.
  const InRoute *inRoute(const std::vector<string> &dids, const string &cid, long long now) const;
  // Devolve "" se válido; senão a mensagem de erro (e não altera nada).
  string parse(const string &text);
  string serialize() const;
};

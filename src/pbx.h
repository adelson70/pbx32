#pragma once
#include <stdio.h>
#include <time.h>
#include <deque>
#include <map>
#include "config.h"
#include "mem.h"
#include "net.h"
#include "rtp.h"
#include "sip.h"

#define PBX_REALM "esp32-pbx"
static const int MAX_CONF = 16;  // participantes por sala
static const uint32_t MIN_HEAP = 40000;  // abaixo disso não entra chamada nova
bool lowMemory();

enum LegState { L_INCOMING, L_OUTGOING, L_UP, L_CANCELLING };
enum MediaMode { M_NONE, M_RINGBACK, M_MOH, M_PROMPT, M_ECHO, M_CONF };
enum App { APP_NONE, APP_IVR, APP_BYE, APP_PARK, APP_QUEUE };

struct Leg {
  int id = 0;
  LegState st = L_INCOMING;
  bool dead = false;
  // diálogo SIP
  string callId, localTag, remoteTag, localHdr, remoteHdr, remoteTarget, branch, inviteUri;
  int cseq = 1;
  Addr addr;              // de onde vem / para onde vai a sinalização
  SipMsg invite;          // INVITE ainda sem resposta final (lado UAS)
  string user;            // ramal ou número externo desta perna
  bool trunk = false, authTried = false, gotProvisional = false, sentRinging = false;
  // mídia
  int slot = -1;          // posição em rtpPorts
  uint16_t port = 0;
  Addr rtp, rtpApplied;
  int codec = 0, dtmfPt = 101;
  bool held = false;
  uint32_t ssrc = 0, lastDtmfTs = 0, lastRtp = 0, sdpVer = 1;
  int peer = 0;           // perna em ponte
  uint32_t bridgedAt = 0;
  // mídia direta: o telefone manda o áudio direto ao outro e o PBX só sinaliza
  Addr told;              // endereço de mídia anunciado ao telefone; inválido = o próprio PBX
  int toldDtmf = 101;
  Addr reTarget;          // o que o nosso re-INVITE em andamento anuncia
  string reBranch;        // nosso último re-INVITE (também para o ACK de 200 repetido)
  bool rePending = false, noDirect = false;
  uint32_t reAt = 0, reRetry = 0;
  int reFails = 0;
  // SRTP em mídia direta (SDES): o PBX só repassa a chave de um telefone ao outro, e só se os dois estão em TLS
  string crypto;          // última chave deste telefone ("SUITE inline:..."), mantida se ele parar de mandar
  string toldCrypto;      // chave do outro anunciada a este telefone ("" = áudio sem cifra)
  string reCrypto;        // o que o nosso re-INVITE em andamento anuncia
  int offerTag = 0;       // etiqueta da suíte na última oferta deste telefone (a resposta repete)
  int cryptoRounds = 0;   // re-INVITEs só por chave nova; passou do limite, segue sem cifra
  bool noSrtp = false;
  MediaMode mode = M_NONE;
  App app = APP_NONE;
  std::vector<string> playlist;
  FILE *play = nullptr;
  uint32_t tone = 0, toneLeft = 0;
  string digits;
  std::vector<string> confQ;
  int room = 0, parkSlot = 0;
  uint32_t appDeadline = 0, reapAt = 0;
  // discagem em andamento (perna que espera o destino)
  bool dialing = false;
  string target;
  int owner = 0;          // perna que está chamando esta
  int lastFail = 0, depth = 0;
  uint32_t ringDeadline = 0;
  // filas, URA e toque sequencial
  string queue, ivr;
  uint32_t queuedAt = 0, retryAt = 0, announceAt = 0;
  std::vector<string> seqList;
  int seqSeconds = 0;
  // CDR (só na perna que originou)
  bool cdr = false;
  string cdrTo;
  time_t cdrStart = 0;
  uint32_t answeredAt = 0;
};

struct Registration {
  Addr addr;
  string contact;
  uint32_t expiresAt = 0;
  uint32_t seenAt = 0;
  bool keepAlive = false;  // o telefone já mandou keep-alive CRLF
  bool lost = false;       // parou de mandar: o painel mostra desconectado (o registro continua)
};

struct Cdr {
  time_t start;
  string from, to;
  uint32_t seconds;
  bool answered;
};

const char *reasonText(int code);

class Pbx {
public:
  Config cfg;

  // root: diretório de dados ("/littlefs" no ESP32).
  bool begin(const string &root, const string &ip, uint16_t sipPort);
  // SIP/TLS (depois de plat_tls_init). fingerprint: SHA-256 do certificado, levado ao Echo pelo QR.
  bool beginTls(uint16_t port, const string &fingerprint);
  void addFds(fd_set &rd, fd_set &wr, int &maxfd);
  void handleFds(const fd_set &rd, const fd_set &wr);
  void tick();                       // chamar a cada volta do laço
  uint32_t msUntilTick() const;
  void rtpInput(int slot, const uint8_t *pkt, int n);  // o que o caminho rápido não resolveu
  void syncRtp();
  void addLoad(uint32_t busyUs, uint32_t totalUs);
  void setIp(const string &ip) { ip_ = ip; }

  // administração
  string applyConfig(const string &text);
  void statusJson(Chunks &out);
  bool hangupById(int id);
  int relayedLegs() const;  // pernas cujo áudio passa pela placa (gravar na flash as engasga)
  const string &root() const { return root_; }
  const string &ip() const { return ip_; }
  uint16_t sipPort() const { return sipPort_; }
  uint16_t tlsPort() const { return tlsPort_; }
  const string &fingerprint() const { return fingerprint_; }
  void closeAudio();
  void reloadAudio();  // reabre p/moh.ul depois de um envio; recalcula o espaço livre
  void refreshFs() { fsFree_ = plat_fs_free(); }  // medir a flash custa leituras: só depois de gravar

private:
  struct Tx {
    string key;
    Blob data;
    Addr to;
    uint32_t next, interval, expire;
    int leg;
    bool invite, ok2xx, reg;
  };
  struct Cached {
    uint64_t key;
    Blob data;
    uint32_t at;
  };
  struct Fail {
    int count = 0;
    uint32_t since = 0;
  };

  string root_, ip_, secret_;
  uint16_t sipPort_ = 5060;
  int sipFd_ = -1;
  // SIP por TCP e TLS: o telefone abre a conexão e o PBX a reusa para tudo que manda a ele (nunca liga de volta).
  struct Conn {
    int fd = -1;
    struct TlsSession *tls = nullptr;  // nulo = TCP sem cifra
    bool ready = false;      // handshake concluído (TCP: sempre)
    Addr peer;
    string in, out;
    uint32_t since = 0, seen = 0;
    size_t wlen = 0;         // escrita TLS interrompida: repetir com este tamanho
  };
  static const int MAX_CONNS = MAX_EXTS + 2;  // folga para o aparelho que reconecta antes de a antiga cair
  Conn conns_[MAX_CONNS];
  int tlsFd_ = -1, tcpFd_ = -1;
  uint16_t tlsPort_ = 0;
  string fingerprint_;
  void sipSend(const string &data, const Addr &to);
  void connRead(Conn &c);
  bool connUsed(const Conn &c) const;
  Conn *connSlot(bool evict, bool tls);
  void connAccept(int lfd, bool tls);
  void connFlush(Conn &c);
  void connClose(Conn &c);
  void connTick(uint32_t now);
  // o aparelho reconectou por outra conexão (TCP ou TLS): diálogos e transações pendentes passam para a nova
  // (por valor: quem chama passa campos que o próprio laço altera)
  void moveConn(Addr old, Addr now, const string &oldContact = "", const string &newContact = "");
  std::vector<Leg *> legs_;
  int nextLeg_ = 1;
  std::map<string, Registration> regs_;
  std::vector<Tx> tx_;
  std::deque<Cached> cache_;
  std::map<uint32_t, Fail> fails_;
  std::deque<Cdr> cdr_;
  uint32_t nextFrame_ = 0, nextQueue_ = 0;
  FILE *mohFile_ = nullptr;
  size_t fsFree_ = 0;
  long mohLen_ = 0;
  int nextSlot_ = 0;
  uint32_t busyUs_ = 0, totalUs_ = 0, load_ = 0;
  struct QueueStats {
    uint32_t answered = 0, abandoned = 0, overflow = 0;
    size_t next = 0;  // rodízio
  };
  std::map<string, QueueStats> qstats_;
  // tronco
  Addr trunkAddr_;
  string trunkCallId_, trunkTag_, trunkAuth_;
  int trunkCseq_ = 0;
  uint32_t trunkNext_ = 0;
  bool trunkUp_ = false, trunkAuthTried_ = false;

  // SIP
  void onPacket(const char *data, size_t len, const Addr &from);
  void onRequest(SipMsg &m, const Addr &from);
  void onResponse(SipMsg &m, const Addr &from);
  void onRegister(SipMsg &m, const Addr &from);
  void onInvite(SipMsg &m, const Addr &from);
  void onReInvite(Leg &l, SipMsg &m);
  void onRefer(Leg &l, SipMsg &m);
  void onTrunkResponse(SipMsg &m);
  void respond(const SipMsg &req, const Addr &to, int code, const char *reason, const string &toTag = "",
               const string &extra = "", const string &body = "", const char *ctype = "application/sdp");
  void challenge(const SipMsg &req, const Addr &from, bool proxy, bool stale = false);
  bool authenticate(const SipMsg &req, const Addr &from, const string &user, bool proxy);
  string nonceFor(uint32_t window);
  string contact(Transport tp) const;
  string via(const string &branch, Transport tp) const;
  string newBranch() const { return "z9hG4bK" + randhex(16); }
  string buildRequest(const string &method, const string &uri, const string &branch, const string &from,
                      const string &to, const string &callId, int cseq, const string &extra, const string &body,
                      const char *ctype, Transport tp);
  void sendTx(const string &data, const Addr &to, const string &branch, const string &method, int leg);
  string inDialog(Leg &l, const string &method, const string &extra = "", const string &body = "",
                const char *ctype = "application/sdp");
  void sendOk(Leg &l, const SipMsg &req, const string &direction);
  void stopTx(const string &key);
  void txTick(uint32_t now);
  void sendAck(Leg &l, const SipMsg &resp, bool success);
  void sendInvite(Leg &l, const string &auth);
  void directTick(uint32_t now);
  void sendReinvite(Leg &l, const Addr &to, int dtmfPt, const string &crypto);
  void learnCrypto(Leg &l, const Sdp &s, bool offer);
  string identity(const string &user);  // "Nome" <sip:num@ip>, sem aspas nem controles no nome
  void onReinviteResponse(Leg &l, SipMsg &m);
  bool hasTx(const string &key) const;
  string authHeader(const SipMsg &resp, const string &method, const string &uri);
  void trunkRegister();

  // chamadas
  Leg *leg(int id);
  Leg *newLeg();
  bool openMedia(Leg &l);
  void closeMedia(Leg &l);
  void releaseRtp(Leg &l);
  void destroy(Leg &l);              // libera a perna sem sinalizar
  void hangup(Leg &l, int code = 480);
  void answer(Leg &l);
  void bridge(Leg &a, Leg &b);
  void unbridge(Leg &l);
  bool routable(const Leg &a, const string &num);
  void route(Leg &a, string num);
  void feature(Leg &a, const string &num);
  void callExtension(Leg &a, Extension &e);
  void ringTargets(Leg &a, const string &num, const std::vector<string> &exts, const string &external);
  bool ringOne(Leg &a, const string &user, bool trunk);
  void cancelChildren(Leg &a, int except = 0);
  void dialFailed(Leg &a, int code);
  void fail(Leg &a, int code);
  void childAnswered(Leg &child, SipMsg &m);
  void notifyRefer(Leg &l, const char *status, bool final);
  void finishCdr(Leg &l);

  // filas
  void enterQueue(Leg &a, Queue &q);
  void queueTick(uint32_t now);
  bool extBusy(const string &num);
  void ringNext(Leg &a);
  // mídia
  void sendAudio(Leg &l, const uint8_t *frame); // frame no codec da perna
  void mediaTick();
  void mixRoom(int room);
  void onDigit(Leg &l, char d);
  void startPrompt(Leg &l, std::vector<string> list, App app);
  bool promptFrame(Leg &l, uint8_t *out);
  void promptDone(Leg &l);
};

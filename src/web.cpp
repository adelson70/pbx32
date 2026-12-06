#include "web.h"
#include <algorithm>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include "tls.h"
#include "web_page.h"

static const size_t MAX_BODY = 12000;
static const size_t MAX_AUDIO = 8000 * 45;  // 45 s
static const size_t FS_SPARE = 64 * 1024;    // folga mínima que fica livre na flash

int Web::listenOn(uint16_t port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  sockaddr_in s;
  memset(&s, 0, sizeof s);
  s.sin_family = AF_INET;
  s.sin_port = htons(port);
  if (bind(fd, (sockaddr *)&s, sizeof s) || listen(fd, 4)) {
    close(fd);
    return -1;
  }
  setNonBlock(fd);
  return fd;
}

bool Web::begin(Pbx *pbx, const string &password, uint16_t port, uint16_t tlsPort) {
  pbx_ = pbx;
  pass_ = password;
  lfd_ = listenOn(port);
  if (tlsPort) {
    sfd_ = listenOn(tlsPort);
    if (sfd_ >= 0) tlsPort_ = tlsPort;
  }
  return lfd_ >= 0 && (!tlsPort || sfd_ >= 0);
}

void Web::closeClient(Client &c) {
  plat_tls_free(c.tls);
  if (c.fd >= 0) close(c.fd);
  delete c.body;
  if (c.up) { // envio interrompido: não deixa arquivo pela metade
    fclose(c.up);
    remove((pbx_->root() + "/p/" + c.upName + ".ul").c_str());
    pbx_->reloadAudio();
  }
  c = Client();
}

void Web::addFds(fd_set &rd, fd_set &wr, int &maxfd) {
  if (lfd_ < 0) return;
  bool room = false, shaking = false;
  for (Client &c : c_) {
    if (c.fd < 0) {
      room = true;
      continue;
    }
    shaking |= !c.ready;
    if (!c.out.empty()) FD_SET(c.fd, &wr);
    FD_SET(c.fd, &rd);
    if (c.fd > maxfd) maxfd = c.fd;
  }
  if (!room) return;
  FD_SET(lfd_, &rd);
  if (lfd_ > maxfd) maxfd = lfd_;
  // um handshake por vez (contas de chave pública seguram o laço na placa)
  if (sfd_ >= 0 && !shaking) {
    FD_SET(sfd_, &rd);
    if (sfd_ > maxfd) maxfd = sfd_;
  }
}

void Web::accept1(int lfd, bool tls, uint32_t now) {
  // TLS pede mais memória de uma vez (handshake): só aceita com folga
  uint32_t need = tls ? 20000 : 12000;
  bool tight = plat_largest_block() && plat_largest_block() < need;
  for (Client &c : c_) {
    if (c.fd >= 0) continue;
    int fd = accept(lfd, nullptr, nullptr);
    if (fd < 0) return;
    if (tight || (tls && lowMemory())) return (void)close(fd);
    setNonBlock(fd);
    if (tls && !(c.tls = plat_tls_new(fd))) return (void)close(fd);
    c.fd = fd;
    c.ready = !tls;
    c.since = now;
    if (tls) onData(c);  // o ClientHello pode já ter chegado
    return;
  }
}

int Web::readSome(Client &c, char *b, size_t n) {
  if (!c.tls) {
    int r = recv(c.fd, b, n, 0);
    if (r > 0) return r;
    return r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK) ? -1 : 0;
  }
  if (!c.ready) {
    int h = plat_tls_handshake(c.tls);
    if (h <= 0) return h;
    c.ready = true;
    c.since = plat_ms();
  }
  return plat_tls_read(c.tls, b, n);
}

void Web::handle(const fd_set &rd, const fd_set &wr) {
  if (lfd_ < 0) return;
  uint32_t now = plat_ms();
  bool anySse = false;
  for (Client &c : c_) {
    if (c.fd < 0) continue;
    if (now - c.since > (c.sse ? 10000u : 6000u)) {
      closeClient(c);
      continue;
    }
    anySse |= c.sse;
    if (FD_ISSET(c.fd, &rd)) onData(c);
    if (c.fd >= 0 && !c.out.empty() && FD_ISSET(c.fd, &wr)) flush(c);
  }
  if (FD_ISSET(lfd_, &rd)) accept1(lfd_, false, now);
  if (sfd_ >= 0 && FD_ISSET(sfd_, &rd)) accept1(sfd_, true, now);
  // Tempo real adaptativo: 0,5 s com o PBX ocioso, até 3 s em carga, para o áudio ter prioridade.
  if (!anySse) return;
  uint32_t media = 0;
  for (RtpPort &p : rtpPorts) media += p.used;
  uint32_t interval = media < 8 ? 500 : media > 60 ? 3000 : media * 50;
  for (Client &c : c_)
    if (c.fd >= 0 && c.sse && c.out.empty() && !c.body && (int32_t)(now - c.nextEvent) >= 0) {
      c.nextEvent = now + interval;
      c.body = new Chunks();
      c.bodyAt = 0;
      c.out = "data: ";
      pbx_->statusJson(*c.body);
      *c.body += "\n\n";
      c.body->close();
      break;  // um por volta: não montar vários JSON ao mesmo tempo
    }
}

void Web::flush(Client &c) {
  int n;
  if (c.tls) {
    // mbedTLS: depois de "esperar", repetir com os mesmos bytes (c.out/c.sent não mudam)
    n = plat_tls_write(c.tls, c.out.data() + c.sent, std::min<size_t>(c.out.size() - c.sent, 4096));
    if (n <= 0) {
      if (n < 0) closeClient(c);
      return;
    }
  } else {
    n = send(c.fd, c.out.data() + c.sent, std::min<size_t>(c.out.size() - c.sent, 1436), MSG_NOSIGNAL);
    if (n < 0) {
      if (errno != EAGAIN && errno != EWOULDBLOCK) closeClient(c);
      return;
    }
  }
  c.sent += n;
  c.since = plat_ms();
  if (c.sent < c.out.size()) return;
  c.sent = 0;
  c.out.clear();
  if (c.body) {
    char b[1024];
    size_t r = c.body->read(c.bodyAt, b, sizeof b);
    if (r) {
      c.bodyAt += r;
      c.out.assign(b, r);
      return;
    }
    delete c.body;
    c.body = nullptr;
  }
  if (c.sse) c.out.shrink_to_fit();
  else if (!c.drain) closeClient(c);
}

void Web::onData(Client &c) {
  // No TLS o registro decifrado pode sobrar no mbedTLS/OpenSSL, onde o select não enxerga: lê até esvaziar.
  do {
    char b[1024];
    int n = readSome(c, b, sizeof b);
    if (n < 0) return closeClient(c);
    if (n == 0) return;
    if (c.drain) {  // fechar com dados por ler faz o TCP mandar RST e o navegador não vê a resposta
      c.drain -= std::min<size_t>(c.drain, n);
      c.since = plat_ms();
      if (!c.drain && c.out.empty()) return closeClient(c);
      continue;
    }
    if (c.sse || !c.out.empty()) return;
    c.since = plat_ms();
    if (c.up) {
      uploadData(c, b, n);
      continue;
    }
    c.in.append(b, n);
    if (c.in.size() > MAX_BODY + 2048) return closeClient(c);
    process(c);
  } while (c.fd >= 0 && c.tls && plat_tls_pending(c.tls));
}

void Web::uploadData(Client &c, const char *d, size_t n) {
  n = std::min(n, c.upLeft);
  bool ok = fwrite(d, 1, n, c.up) == n;
  c.upLeft -= n;
  if (ok && c.upLeft) return;
  ok = fclose(c.up) == 0 && ok;
  c.up = nullptr;
  if (!ok) remove((pbx_->root() + "/p/" + c.upName + ".ul").c_str());
  pbx_->reloadAudio();
  reply(c, ok ? 200 : 507, "text/plain; charset=utf-8", ok ? "áudio salvo" : "sem espaço na placa");
}

void Web::reply(Client &c, int code, const string &type, const string &body, const string &extra) {
  c.out = fmt("HTTP/1.1 %d X\r\nContent-Type: %s\r\nContent-Length: %u\r\n", code, type.c_str(), (unsigned)body.size()) +
          "Connection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n" + extra + "\r\n" + body;
  c.in.clear();
  c.in.shrink_to_fit();
}

// nomes de áudio que o painel pode trocar (anúncio de URA só de URA que existe)
static bool audioName(Pbx &pbx, const string &n) {
  if (n == "moh" || n == "ivr" || n == "qwait") return true;
  return n.size() > 4 && n.size() <= 10 && n.compare(0, 4, "ivr_") == 0 && isDigits(n.substr(4)) && pbx.cfg.ivr(n.substr(4));
}

static bool isHex32(const string &s) {
  if (s.size() != 32) return false;
  for (char ch : s)
    if (!isxdigit((unsigned char)ch) || isupper((unsigned char)ch)) return false;
  return true;
}
static string hexOf(const uint8_t *d, size_t n) {
  string o;
  for (size_t i = 0; i < n; i++) o += fmt("%02x", d[i]);
  return o;
}
static bool sameSecret(const string &a, const string &b) {  // tempo constante
  if (a.size() != b.size()) return false;
  uint8_t d = 0;
  for (size_t i = 0; i < a.size(); i++) d |= a[i] ^ b[i];
  return d == 0;
}

// GET /prov/TOKEN sem senha do painel (login do app Echo pelo QR). O token vale uma leitura e 5 minutos;
// a conta vai cifrada (AES-128-GCM) com a chave que só está no QR, então ouvir a rede não revela a senha.
// Resposta: hex(iv 12 bytes | JSON cifrado | tag 16 bytes); o token é o dado associado.
bool Web::provision(Client &c, const string &tok) {
  for (Prov &p : prov_) {
    if (p.tok.empty() || !sameSecret(p.tok, tok)) continue;
    Prov use = p;
    p = Prov();  // uma leitura só, mesmo vencido ou com o ramal apagado
    Extension *e = pbx_->cfg.ext(use.ext);
    if ((int32_t)(plat_ms() - use.until) >= 0 || !e) return false;
    string js = "{\"user\":" + jsonStr(e->num) + ",\"pass\":" + jsonStr(e->pass) + ",\"name\":" + jsonStr(e->name) +
                ",\"server\":" + jsonStr(pbx_->ip()) + fmt(",\"port\":%u", (unsigned)pbx_->sipPort()) + ",\"id\":" + jsonStr(plat_device_id());
    // SIP/TLS: porta e SHA-256 do certificado (o Echo fixa este certificado; vem cifrado com a chave do QR)
    if (pbx_->tlsPort()) js += fmt(",\"tlsPort\":%u", (unsigned)pbx_->tlsPort()) + ",\"fp\":" + jsonStr(pbx_->fingerprint());
    js += "}";
    uint8_t key[16], iv[12], tag[16];
    for (int i = 0; i < 16; i++) key[i] = (uint8_t)strtoul(use.key.substr(i * 2, 2).c_str(), nullptr, 16);
    for (int i = 0; i < 12; i++) iv[i] = (uint8_t)plat_random();
    string ct;
    bool ok = plat_aes128_gcm(key, iv, tok, js, ct, tag);
    for (char &ch : js) ch = 0;  // a senha em claro não fica na RAM
    memset(key, 0, sizeof key);
    if (!ok) return false;
    reply(c, 200, "text/plain", hexOf(iv, 12) + hexOf((const uint8_t *)ct.data(), ct.size()) + hexOf(tag, 16),
          "Cache-Control: no-store\r\n");
    logf("ramal %s entrou pelo QR", use.ext.c_str());
    return true;
  }
  return false;
}

void Web::process(Client &c) {
  size_t he = c.in.find("\r\n\r\n");
  if (he == string::npos) return;
  string head = c.in.substr(0, he), low = lower(head);
  size_t cl = 0, p = low.find("content-length:");
  if (p != string::npos) cl = strtoul(low.c_str() + p + 15, nullptr, 10);
  auto first = split(head.substr(0, head.find("\r\n")), ' ');
  if (first.size() < 3) return closeClient(c);
  string method = first[0], path = first[1], query;
  size_t q = path.find('?');
  if (q != string::npos) query = path.substr(q + 1), path.resize(q);
  string arg = query.substr(query.find('=') + 1);

  if (method == "GET" && path.compare(0, 6, "/prov/") == 0 && isHex32(path.substr(6))) {
    if (!provision(c, path.substr(6))) reply(c, 404, "text/plain", "QR vencido ou ja usado");
    return;
  }
  // Com HTTPS ligado, o HTTP só leva para lá: a senha do painel e as dos ramais não andam em claro.
  if (sfd_ >= 0 && !c.tls) {
    string host;
    p = low.find("\nhost:");
    if (p != string::npos) host = trim(head.substr(p + 6, head.find("\r", p + 1) - p - 6));
    // só caracteres de nome/IP (inclusive IPv6 entre colchetes): nada de quebra de linha no Location
    if (host.empty() || host.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:[]") != string::npos)
      host = pbx_->ip();
    host = host[0] == '[' ? host.substr(0, host.find(']') + 1) : host.substr(0, host.find(':'));
    string to = "https://" + host + (tlsPort_ == 443 ? "" : fmt(":%u", tlsPort_)) + "/";
    // 302, não 301: o navegador não guarda para sempre (se o TLS um dia não subir, o HTTP volta a servir)
    return reply(c, 302, "text/plain", "use " + to, "Location: " + to + "\r\n");
  }
  bool authed = false;
  p = low.find("authorization: basic ");
  if (p != string::npos) {
    size_t e = head.find("\r\n", p);
    string v = head.substr(p + 21, e == string::npos ? string::npos : e - p - 21);
    authed = base64dec(trim(v)) == "admin:" + pass_;
  }
  if (!authed) return reply(c, 401, "text/plain", "login necessario", "WWW-Authenticate: Basic realm=\"PBX\"\r\n");
  // exige cabeçalho próprio em alterações: bloqueia formulários de outros sites
  if (method == "POST" && low.find("x-pbx:") == string::npos) return reply(c, 403, "text/plain", "falta X-PBX");

  if (method == "POST" && path == "/api/audio") {
    size_t got = c.in.size() - he - 4;
    if (cl <= MAX_AUDIO && got < cl) c.drain = cl - got;  // vale para as recusas abaixo
    if (!audioName(*pbx_, arg) || !cl || cl > MAX_AUDIO) return reply(c, 400, "text/plain; charset=utf-8", "áudio inválido ou longo demais");
    for (Client &o : c_)
      if (o.up) return reply(c, 409, "text/plain", "outro envio em andamento");
    // medido: gravar 350 KB na flash leva ~8 s e derruba 12-15% do áudio que passa pela placa
    if (pbx_->relayedLegs())
      return reply(c, 409, "text/plain; charset=utf-8", "há chamadas com áudio passando pela placa; envie quando terminarem");
    // o arquivo antigo é substituído: o espaço dele conta como livre
    struct stat st;
    string dest = pbx_->root() + "/p/" + arg + ".ul";
    size_t old = stat(dest.c_str(), &st) ? 0 : st.st_size;
    if (cl + FS_SPARE > plat_fs_free() + old)
      return reply(c, 507, "text/plain; charset=utf-8", fmt("sem espaço: livre %u KB", (unsigned)(plat_fs_free() / 1024)));
    c.drain = 0;
    pbx_->closeAudio();
    c.up = fopen(dest.c_str(), "wb");
    if (!c.up) {
      pbx_->reloadAudio();
      return reply(c, 507, "text/plain", "sem espaco");
    }
    c.upLeft = cl;
    c.upName = arg;
    string rest = c.in.substr(he + 4);
    c.in.clear();
    c.in.shrink_to_fit();
    if (!rest.empty()) uploadData(c, rest.data(), rest.size());
    return;
  }

  if (cl > MAX_BODY) return reply(c, 413, "text/plain", "grande demais");
  if (c.in.size() < he + 4 + cl) return;
  string body = c.in.substr(he + 4, cl);

  if (method == "GET" && path == "/") {
    c.out = fmt("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Encoding: gzip\r\nContent-Length: %u\r\n"
                "Connection: close\r\nCache-Control: no-store\r\n\r\n",
                (unsigned)sizeof WEB_PAGE_GZ);
    c.out.append((const char *)WEB_PAGE_GZ, sizeof WEB_PAGE_GZ);
    return;
  }
  if (method == "GET" && path == "/api/status") {
    c.body = new Chunks();
    c.bodyAt = 0;
    pbx_->statusJson(*c.body);
    c.body->close();
    if (c.body->failed()) {
      delete c.body;
      c.body = nullptr;
      return reply(c, 503, "text/plain", "sem memoria");
    }
    c.out = fmt("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %u\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
                (unsigned)c.body->size());
    c.in.clear();
    return;
  }
  if (method == "GET" && path == "/api/events") {
    int n = 0;
    for (Client &o : c_) n += o.sse;
    if (n >= CLIENTS - 2) return reply(c, 503, "text/plain", "muitos paineis abertos");
    c.sse = true;
    c.nextEvent = plat_ms();
    c.in.clear();
    c.out = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\n\r\n";
    return;
  }
  if (method == "GET" && path == "/api/config") return reply(c, 200, "text/plain; charset=utf-8", pbx_->cfg.serialize());
  if (method == "POST" && path == "/api/config") {
    string err = pbx_->applyConfig(body);
    return reply(c, err.empty() ? 200 : 400, "text/plain; charset=utf-8", err.empty() ? "salvo" : err);
  }
  if (method == "POST" && path == "/api/prov") {  // cria o QR de login de um ramal (troca o anterior dele)
    if (!pbx_->cfg.ext(arg)) return reply(c, 404, "text/plain", "ramal inexistente");
    Prov *slot = &prov_[0];
    for (Prov &p : prov_) {
      if (p.ext == arg) { slot = &p; break; }
      if ((int32_t)(p.until - slot->until) < 0) slot = &p;
    }
    *slot = {arg, randhex(32), randhex(32), plat_ms() + 300000};
    return reply(c, 200, "text/plain", slot->tok + " " + slot->key, "Cache-Control: no-store\r\n");
  }
  if (method == "POST" && path == "/api/hangup")
    return reply(c, pbx_->hangupById(atoi(arg.c_str())) ? 200 : 404, "text/plain", "ok");
  if (method == "POST" && path == "/api/audio/delete") {
    // só músicas e cardápios próprios: os anúncios de fábrica ficam
    pbx_->closeAudio();  // o LittleFS não apaga arquivo aberto
    bool ok = (arg == "moh" || (arg.size() > 4 && arg.compare(0, 4, "ivr_") == 0 && isDigits(arg.substr(4)))) &&
              remove((pbx_->root() + "/p/" + arg + ".ul").c_str()) == 0;
    pbx_->reloadAudio();
    return reply(c, ok ? 200 : 404, "text/plain", ok ? "removido" : "nao existe");
  }
  reply(c, 404, "text/plain", "nao encontrado");
}

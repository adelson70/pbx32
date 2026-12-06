#pragma once
// Sockets BSD: iguais no lwIP (ESP32) e no Linux.
#ifdef ARDUINO
#include <lwip/sockets.h>
#include <lwip/netdb.h>
#include <fcntl.h>
#include <errno.h>
#else
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#endif
#include <string.h>
#include "util.h"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

// Transporte SIP. TCP e TLS respondem pela conexão que o telefone abriu.
enum Transport : uint8_t { TP_UDP, TP_TCP, TP_TLS };

struct Addr {
  uint32_t ip = 0;   // ordem de rede
  uint16_t port = 0; // ordem do host
  Transport tp = TP_UDP;
  bool tls() const { return tp == TP_TLS; }     // cifrado: só ele leva chave SRTP e passa no tls_only
  bool stream() const { return tp != TP_UDP; }  // conexão (TCP ou TLS)
  bool valid() const { return ip && port; }
  // o transporte conta: um UDP forjado com o IP:porta de uma conexão não é a mesma origem
  bool operator==(const Addr &o) const { return ip == o.ip && port == o.port && tp == o.tp; }
  sockaddr_in sa() const {
    sockaddr_in s;
    memset(&s, 0, sizeof s);
    s.sin_family = AF_INET;
    s.sin_addr.s_addr = ip;
    s.sin_port = htons(port);
    return s;
  }
  string ipStr() const {
    const uint8_t *p = (const uint8_t *)&ip;
    return fmt("%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
  }
};

inline uint32_t resolveHost(const string &h) {
  in_addr a;
  if (inet_aton(h.c_str(), &a)) return a.s_addr;
  addrinfo hint, *res = nullptr;
  memset(&hint, 0, sizeof hint);
  hint.ai_family = AF_INET;
  if (getaddrinfo(h.c_str(), nullptr, &hint, &res) || !res) return 0;
  uint32_t ip = ((sockaddr_in *)res->ai_addr)->sin_addr.s_addr;
  freeaddrinfo(res);
  return ip;
}

inline void setNonBlock(int fd) { fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK); }

inline int udpOpen(uint16_t port) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return -1;
  sockaddr_in s;
  memset(&s, 0, sizeof s);
  s.sin_family = AF_INET;
  s.sin_addr.s_addr = htonl(INADDR_ANY);
  s.sin_port = htons(port);
  if (bind(fd, (sockaddr *)&s, sizeof s) < 0) {
    close(fd);
    return -1;
  }
  setNonBlock(fd);
  return fd;
}
inline void udpSend(int fd, const void *d, size_t n, const Addr &to) {
  sockaddr_in s = to.sa();
  sendto(fd, d, n, 0, (sockaddr *)&s, sizeof s);
}
inline int udpRecv(int fd, void *d, size_t n, Addr &from) {
  sockaddr_in s;
  socklen_t sl = sizeof s;
  int r = recvfrom(fd, d, n, 0, (sockaddr *)&s, &sl);
  if (r >= 0) {
    from.ip = s.sin_addr.s_addr;
    from.port = ntohs(s.sin_port);
  }
  return r;
}

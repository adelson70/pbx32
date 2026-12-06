#include "sip.h"
#include <stdlib.h>
#include <string.h>

static string longName(const string &n) {
  if (n.size() != 1) return n;
  switch (n[0]) {
    case 'i': return "call-id";
    case 'm': return "contact";
    case 'f': return "from";
    case 't': return "to";
    case 'v': return "via";
    case 'c': return "content-type";
    case 'l': return "content-length";
    case 'r': return "refer-to";
    case 'k': return "supported";
    case 'o': return "event";
  }
  return n;
}

bool SipMsg::parse(const char *data, size_t len) {
  string s(data, len);
  size_t he = s.find("\r\n\r\n");
  if (he == string::npos) return false;
  body = s.substr(he + 4);
  size_t p = s.find("\r\n");
  string first = s.substr(0, p);
  if (first.compare(0, 8, "SIP/2.0 ") == 0) {
    status = atoi(first.c_str() + 8);
    if (first.size() > 12) reason = first.substr(12);
    if (status < 100 || status > 699) return false;
  } else {
    size_t a = first.find(' '), b = first.rfind(' ');
    if (a == string::npos || a == b || first.compare(b + 1, string::npos, "SIP/2.0")) return false;
    isRequest = true;
    method = first.substr(0, a);
    uri = first.substr(a + 1, b - a - 1);
  }
  size_t pos = p + 2;
  while (pos < he + 2) {
    size_t e = s.find("\r\n", pos);
    string line = s.substr(pos, e - pos);
    pos = e + 2;
    if (line.empty()) break;
    if ((line[0] == ' ' || line[0] == '\t') && !headers.empty()) {
      headers.back().second += " " + trim(line);
      continue;
    }
    size_t c = line.find(':');
    if (c == string::npos) continue;
    headers.push_back({longName(lower(trim(line.substr(0, c)))), trim(line.substr(c + 1))});
    if (headers.size() > 64) return false;
  }
  string cl = h("content-length");
  if (!cl.empty()) {
    size_t n = strtoul(cl.c_str(), nullptr, 10);
    if (n < body.size()) body.resize(n);
  }
  return !h("call-id").empty() && !h("cseq").empty() && !h("from").empty() && !h("to").empty() && !h("via").empty();
}
string SipMsg::h(const char *name) const {
  for (auto &kv : headers)
    if (kv.first == name) return kv.second;
  return "";
}
std::vector<string> SipMsg::all(const char *name) const {
  std::vector<string> v;
  for (auto &kv : headers)
    if (kv.first == name) v.push_back(kv.second);
  return v;
}
int SipMsg::cseq() const { return atoi(h("cseq").c_str()); }
string SipMsg::cseqMethod() const {
  string c = h("cseq");
  size_t p = c.find(' ');
  return p == string::npos ? "" : trim(c.substr(p));
}
string SipMsg::branch() const {
  string v = h("via");
  size_t comma = v.find(',');
  if (comma != string::npos) v.resize(comma);
  size_t p = v.find("branch=");
  if (p == string::npos) return "";
  p += 7;
  size_t e = v.find_first_of("; ", p);
  return v.substr(p, e == string::npos ? string::npos : e - p);
}

string headerParam(const string &hv, const char *name) {
  size_t gt = hv.rfind('>');
  size_t from = gt == string::npos ? 0 : gt + 1;
  for (auto &part : split(hv.substr(from), ';')) {
    size_t eq = part.find('=');
    if (ieq(trim(part.substr(0, eq)), name)) return eq == string::npos ? "" : trim(part.substr(eq + 1));
  }
  return "";
}
string uriOf(const string &v) {
  size_t a = v.find('<');
  if (a != string::npos) {
    size_t b = v.find('>', a);
    if (b != string::npos) return v.substr(a + 1, b - a - 1);
  }
  size_t sc = v.find(';');
  return trim(v.substr(0, sc));
}
string userOf(const string &uri) {
  size_t a = uri.find(':');
  if (a == string::npos) return "";
  size_t at = uri.find('@', a);
  if (at == string::npos) return "";
  string u = uri.substr(a + 1, at - a - 1), o;
  for (size_t i = 0; i < u.size(); i++) {
    if (u[i] == '%' && i + 2 < u.size()) {
      o += (char)strtol(u.substr(i + 1, 2).c_str(), nullptr, 16);
      i += 2;
    } else o += u[i];
  }
  size_t c = o.find_first_of(":;");
  return c == string::npos ? o : o.substr(0, c);
}
string hostOf(const string &uri) {
  size_t a = uri.find('@');
  if (a == string::npos) a = uri.find(':');
  if (a == string::npos) return "";
  size_t e = uri.find_first_of(":;?>", a + 1);
  return uri.substr(a + 1, e == string::npos ? string::npos : e - a - 1);
}
std::map<string, string> authParams(const string &v) {
  std::map<string, string> m;
  size_t p = v.find(' ');
  if (p == string::npos) return m;
  while (p < v.size()) {
    while (p < v.size() && (v[p] == ' ' || v[p] == ',')) p++;
    size_t eq = v.find('=', p);
    if (eq == string::npos) break;
    string k = lower(trim(v.substr(p, eq - p))), val;
    p = eq + 1;
    if (p < v.size() && v[p] == '"') {
      size_t e = v.find('"', p + 1);
      if (e == string::npos) break;
      val = v.substr(p + 1, e - p - 1);
      p = e + 1;
    } else {
      size_t e = v.find(',', p);
      val = trim(v.substr(p, e == string::npos ? string::npos : e - p));
      p = e == string::npos ? v.size() : e;
    }
    m[k] = val;
  }
  return m;
}
string digestResponse(const string &user, const string &realm, const string &pass, const string &method,
                      const string &uri, const string &nonce, const string &qop, const string &nc,
                      const string &cnonce) {
  string ha1 = md5hex(user + ":" + realm + ":" + pass);
  string ha2 = md5hex(method + ":" + uri);
  if (qop.empty()) return md5hex(ha1 + ":" + nonce + ":" + ha2);
  return md5hex(ha1 + ":" + nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2);
}

Sdp parseSdp(const string &body) {
  Sdp s;
  bool inAudio = false, seenMedia = false;
  string sessIp, mediaIp;
  std::vector<int> pts;
  int pcmu = 0, pcma = 8;
  for (auto &raw : split(body, '\n')) {
    string l = trim(raw);
    if (l.size() < 2 || l[1] != '=') continue;
    string v = l.substr(2);
    if (l[0] == 'm') {
      inAudio = false;
      if (!seenMedia && v.compare(0, 6, "audio ") == 0) {
        inAudio = seenMedia = true;
        auto f = split(v, ' ');
        if (f.size() >= 4) {
          s.port = atoi(f[1].c_str());
          for (size_t i = 3; i < f.size(); i++) pts.push_back(atoi(f[i].c_str()));
        }
      }
    } else if (l[0] == 'c') {
      auto f = split(v, ' ');
      if (f.size() >= 3) {
        if (inAudio) mediaIp = f[2];
        else if (!seenMedia) sessIp = f[2];
      }
    } else if (l[0] == 'a') {
      if (!seenMedia || inAudio) {
        if (v == "sendonly" || v == "inactive") s.hold = true;
        if (v == "sendrecv" || v == "recvonly") s.hold = false;
      }
      if (inAudio && v.compare(0, 7, "rtpmap:") == 0 && lower(v).find("telephone-event/8000") != string::npos)
        s.dtmfPt = atoi(v.c_str() + 7);
      // a=crypto:TAG SUITE inline:... (RFC 4568): só a suíte obrigatória; a linha vai para o outro telefone,
      // então só caracteres visíveis e tamanho limitado
      if (inAudio && s.crypto.empty() && v.compare(0, 7, "crypto:") == 0) {
        size_t sp = v.find(' ');
        string rest = sp == string::npos ? "" : trim(v.substr(sp + 1));
        bool clean = rest.size() < 160;
        for (char ch : rest)
          if (ch < ' ' || ch > '~') clean = false;
        if (clean && rest.compare(0, 24, "AES_CM_128_HMAC_SHA1_80 ") == 0 && rest.find("inline:") != string::npos) {
          s.crypto = rest;
          s.cryptoTag = atoi(v.c_str() + 7);
        }
      }
    }
  }
  for (int pt : pts)
    if (pt == pcmu || pt == pcma) {
      s.codec = pt;
      break;
    }
  s.ip = mediaIp.empty() ? sessIp : mediaIp;
  if (s.ip == "0.0.0.0") s.hold = true;
  s.ok = seenMedia && s.port > 0 && !s.ip.empty() && s.codec >= 0;
  return s;
}

// codec < 0: oferta com os dois codecs G.711.
string buildSdp(const string &ip, int port, int codec, int dtmfPt, const char *direction, uint32_t sessId, uint32_t ver,
                int ptime, const string &connIp, const string &crypto) {
  string s = fmt("v=0\r\no=pbx %u %u IN IP4 %s\r\ns=esp32-pbx\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio %d RTP/AVP", (unsigned)sessId,
                 (unsigned)ver, ip.c_str(), (connIp.empty() ? ip : connIp).c_str(), port);
  if (codec < 0) s += " 0 8";
  else s += fmt(" %d", codec);
  if (dtmfPt >= 0) s += fmt(" %d", dtmfPt);
  s += "\r\n";
  if (codec < 0 || codec == 0) s += "a=rtpmap:0 PCMU/8000\r\n";
  if (codec < 0 || codec == 8) s += "a=rtpmap:8 PCMA/8000\r\n";
  if (dtmfPt >= 0) s += fmt("a=rtpmap:%d telephone-event/8000\r\na=fmtp:%d 0-16\r\n", dtmfPt, dtmfPt);
  s += fmt("a=ptime:%d\r\na=%s\r\n", ptime, direction);
  if (!crypto.empty()) s += "a=crypto:" + crypto + "\r\n";
  return s;
}

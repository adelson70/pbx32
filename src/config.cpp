#include "config.h"
#include <stdlib.h>
#include <time.h>
#include <algorithm>

Extension *Config::ext(const string &num) {
  for (auto &e : exts)
    if (e.num == num) return &e;
  return nullptr;
}
Group *Config::group(const string &num) {
  for (auto &g : groups)
    if (g.num == num) return &g;
  return nullptr;
}

Queue *Config::queue(const string &num) {
  for (auto &q : queues)
    if (q.num == num) return &q;
  return nullptr;
}
Ivr *Config::ivr(const string &num) {
  for (auto &i : ivrs)
    if (i.num == num) return &i;
  return nullptr;
}
bool Config::taken(const string &num) { return ext(num) || group(num) || queue(num) || ivr(num); }

// Números reservados pelo plano de discagem.
static bool reserved(const string &n) {
  return (n.size() == 3 && n[0] == '7' && n[1] == '0') || n == "800" || n == "801";
}
static bool validNum(const string &n) { return isDigits(n) && n.size() >= 2 && n.size() <= 6 && !reserved(n); }
static std::vector<string> list(const string &s) {
  std::vector<string> v;
  for (auto &m : split(s, ','))
    if (!trim(m).empty()) v.push_back(trim(m));
  return v;
}
static string join(const std::vector<string> &v) {
  string s;
  for (size_t i = 0; i < v.size(); i++) s += (i ? "," : "") + v[i];
  return s;
}
static int clampInt(const string &v, int def, int lo, int hi) {
  if (v.empty()) return def;
  int n = atoi(v.c_str());
  return n < lo ? lo : n > hi ? hi : n;
}

static bool matchOne(const string &p, const string &n) {
  size_t i = p.size() && p[0] == '_', j = 0;
  for (; i < p.size(); i++, j++) {
    char c = p[i];
    if (c == '.') return j < n.size();
    if (c == '!') return true;
    if (j >= n.size()) return false;
    char d = n[j];
    if (c == 'X' || c == 'x') { if (d < '0' || d > '9') return false; }
    else if (c == 'Z' || c == 'z') { if (d < '1' || d > '9') return false; }
    else if (c == 'N' || c == 'n') { if (d < '2' || d > '9') return false; }
    else if (c == '[') {
      size_t e = p.find(']', i);
      if (e == string::npos) return false;
      bool ok = false;
      for (size_t k = i + 1; k < e; k++)
        if (k + 2 < e && p[k + 1] == '-') ok |= d >= p[k] && d <= p[k + 2], k += 2;
        else ok |= d == p[k];
      if (!ok) return false;
      i = e;
    } else if (c != d) return false;
  }
  return j == n.size();
}
bool matchPattern(const string &patterns, const string &num) {
  for (auto &p : split(patterns, ','))
    if (!trim(p).empty() && matchOne(trim(p), num)) return true;
  return false;
}
static bool validPattern(const string &p) { return !p.empty() && p.find_first_not_of("0123456789XZNxzn[]-.!_+*#, ") == string::npos; }
static bool phoneNum(const string &n) { return !n.empty() && isDigits(n[0] == '+' ? n.substr(1) : n) && n != "+"; }
static int hhmm(const string &s) {  // "08:30" -> 510; inválido -> -1
  if (s.size() != 5 || s[2] != ':' || !isDigits(s.substr(0, 2)) || !isDigits(s.substr(3))) return -1;
  int h = atoi(s.c_str()), m = atoi(s.c_str() + 3);
  return h < 24 && m < 60 ? h * 60 + m : h == 24 && m == 0 ? 1440 : -1;
}

const OutRoute *Config::outRoute(const string &caller, const string &num, string *dialed) const {
  for (auto &r : outs) {
    if (!r.exts.empty() && std::find(r.exts.begin(), r.exts.end(), caller) == r.exts.end()) continue;
    if (!matchPattern(r.pattern, num)) continue;
    string d = r.prepend + (size_t(r.strip) < num.size() ? num.substr(r.strip) : "");
    if (!phoneNum(d)) continue;
    if (dialed) *dialed = d;
    return &r;
  }
  return nullptr;
}

const InRoute *Config::inRoute(const std::vector<string> &dids, const string &cid, long long now) const {
  time_t t = (time_t)(now + tz * 3600LL);
  struct tm tm;
  gmtime_r(&t, &tm);
  int day = tm.tm_wday ? tm.tm_wday : 7, min = tm.tm_hour * 60 + tm.tm_min;
  for (auto &r : ins) {
    if (!r.did.empty() && std::none_of(dids.begin(), dids.end(), [&](const string &d) { return matchPattern(r.did, d); }))
      continue;
    if (!r.cid.empty() && !matchPattern(r.cid, cid)) continue;
    if (!r.days.empty() || !r.hours.empty()) {
      if (now < 1000000000) continue;  // relógio ainda não acertado: regras com horário não valem
      if (!r.days.empty() && r.days.find(char('0' + day)) == string::npos) continue;
      if (!r.hours.empty()) {
        int a = hhmm(r.hours.substr(0, 5)), b = hhmm(r.hours.substr(6));
        if (a <= b ? (min < a || min >= b) : (min < a && min >= b)) continue;  // a > b: atravessa a meia-noite
      }
    }
    return &r;
  }
  return nullptr;
}

string Config::parse(const string &text) {
  Config c;
  string legacyPrefix, legacyInbound;  // formato antigo do tronco (prefixo de saída e destino de entrada)
  int line = 0;
  for (auto &raw : split(text, '\n')) {
    line++;
    string l = trim(raw);
    if (l.empty() || l[0] == '#') continue;
    size_t eq = l.find('=');
    if (eq == string::npos) return fmt("linha %d: falta '='", line);
    string k = trim(l.substr(0, eq)), v = trim(l.substr(eq + 1));
    auto f = split(v, '|');
    for (auto &x : f) x = trim(x);
    if (k == "ext") {
      f.resize(7);  // um 8º campo antigo (correio de voz) é ignorado
      Extension e;
      e.num = f[0], e.name = f[1], e.pass = f[2], e.fwdAlways = f[3], e.fwdBusy = f[4], e.fwdNoAnswer = f[5];
      e.dnd = f[6] == "1";
      if (!isDigits(e.num) || e.num.size() < 2 || e.num.size() > 6) return fmt("linha %d: ramal deve ter 2 a 6 dígitos", line);
      if (reserved(e.num)) return fmt("linha %d: número %s é reservado", line, e.num.c_str());
      if (e.pass.size() < 6) return fmt("linha %d: senha com menos de 6 caracteres", line);
      if (c.taken(e.num)) return fmt("linha %d: número repetido", line);
      if (c.exts.size() >= MAX_EXTS) return fmt("máximo de %d ramais", (int)MAX_EXTS);
      c.exts.push_back(e);
    } else if (k == "group") {
      f.resize(5);
      Group g;
      g.num = f[0];
      g.members = list(f[1]);
      g.sequential = f[2] == "seq";
      g.seconds = clampInt(f[3], 0, 0, 120);
      g.name = f[4];
      if (!validNum(g.num) || c.taken(g.num)) return fmt("linha %d: número de grupo inválido ou repetido", line);
      if (g.members.empty() || c.groups.size() >= 16) return fmt("linha %d: grupo vazio ou grupos demais", line);
      c.groups.push_back(g);
    } else if (k == "queue") {
      f.resize(7);
      Queue q;
      q.num = f[0];
      q.name = f[1];
      q.members = list(f[2]);
      q.roundRobin = f[3] != "all";
      q.ringSeconds = clampInt(f[4], 15, 5, 120);
      q.maxWait = clampInt(f[5], 120, 5, 3600);
      q.overflow = f[6];
      if (!validNum(q.num) || c.taken(q.num)) return fmt("linha %d: número de fila inválido ou repetido", line);
      if (q.members.empty() || c.queues.size() >= 8) return fmt("linha %d: fila vazia ou filas demais", line);
      c.queues.push_back(q);
    } else if (k == "ivr") {
      f.resize(4);
      Ivr v;
      v.num = f[0];
      v.name = f[1];
      for (auto &o : list(f[2])) {
        if (o.size() < 3 || !isDigits(o.substr(0, 1)) || o[1] != ':' || !isDigits(o.substr(2)))
          return fmt("linha %d: opção de URA deve ser DIGITO:DESTINO", line);
        v.options.push_back({o[0], o.substr(2)});
      }
      v.timeoutDest = f[3];
      if (!validNum(v.num) || c.taken(v.num)) return fmt("linha %d: número de URA inválido ou repetido", line);
      if (c.ivrs.size() >= 8) return "máximo de 8 URAs";
      c.ivrs.push_back(v);
    } else if (k == "trunk") {
      bool legacy = f.size() > 4;
      f.resize(6);
      c.trunk.host = f[0];
      c.trunk.port = f[1].empty() ? 5060 : atoi(f[1].c_str());
      c.trunk.user = f[2];
      c.trunk.pass = f[3];
      if (legacy) legacyPrefix = f[4].empty() ? "0" : f[4], legacyInbound = f[5];
    } else if (k == "out") {
      f.resize(5);
      OutRoute r;
      r.name = f[0], r.pattern = f[1], r.prepend = f[3];
      r.strip = clampInt(f[2], 0, 0, 20);
      r.exts = list(f[4]);
      if (!validPattern(r.pattern)) return fmt("linha %d: padrão de saída inválido (use dígitos, X, Z, N, [1-5], . e !)", line);
      if (!r.prepend.empty() && !phoneNum(r.prepend)) return fmt("linha %d: o que incluir na frente deve ser só dígitos", line);
      if (c.outs.size() >= 10) return "máximo de 10 regras de saída";
      c.outs.push_back(r);
    } else if (k == "in") {
      f.resize(6);
      InRoute r;
      r.name = f[0], r.did = f[1], r.cid = f[2], r.days = f[3], r.hours = f[4], r.dest = f[5];
      if ((!r.did.empty() && !validPattern(r.did)) || (!r.cid.empty() && !validPattern(r.cid)))
        return fmt("linha %d: número discado ou bina com padrão inválido", line);
      if (r.days.find_first_not_of("1234567") != string::npos) return fmt("linha %d: dias de 1 (seg) a 7 (dom)", line);
      if (!r.hours.empty() && (r.hours.size() != 11 || r.hours[5] != '-' || hhmm(r.hours.substr(0, 5)) < 0 || hhmm(r.hours.substr(6)) < 0))
        return fmt("linha %d: horário no formato 08:00-18:00", line);
      if (r.dest.empty()) return fmt("linha %d: regra de entrada sem destino", line);
      if (c.ins.size() >= 10) return "máximo de 10 regras de entrada";
      c.ins.push_back(r);
    } else if (k == "tz") {
      c.tz = atoi(v.c_str());
      if (v.empty() || c.tz < -12 || c.tz > 14) return "tz: fuso de -12 a 14";
    } else if (k == "ptime") {
      c.ptime = atoi(v.c_str());
      if (c.ptime != 20 && c.ptime != 40 && c.ptime != 60) return "ptime: 20, 40 ou 60";
    } else if (k == "one_per_device") {
      if (v != "0" && v != "1") return "one_per_device: 0 ou 1";
      c.onePerDevice = v == "1";
    } else if (k == "tls_only") {
      if (v != "0" && v != "1") return "tls_only: 0 ou 1";
      c.tlsOnly = v == "1";
    } else if (k == "direct_media") {
      if (v != "0" && v != "1") return "direct_media: 0 ou 1";
      c.directMedia = v == "1";
    } else if (k == "ring_seconds") {
      c.ringSeconds = atoi(v.c_str());
      if (c.ringSeconds < 5 || c.ringSeconds > 120) return "ring_seconds: 5 a 120";
    } else
      return fmt("linha %d: chave desconhecida", line);
  }
  if (c.exts.empty()) return "nenhum ramal configurado";
  // Converte o tronco no formato antigo em regras (só se ainda não houver regras).
  if (!legacyPrefix.empty() && c.outs.empty()) c.outs.push_back({"Saída", legacyPrefix + ".", "", (int)legacyPrefix.size(), {}});
  if (!legacyInbound.empty() && c.ins.empty()) c.ins.push_back({"Entrada", "", "", "", "", legacyInbound});
  *this = c;
  return "";
}

string Config::serialize() const {
  string s = "# ext=numero|nome|senha|desvio_sempre|desvio_ocupado|desvio_nao_atende|nao_perturbe(0/1)\n";
  for (auto &e : exts)
    s += "ext=" + e.num + "|" + e.name + "|" + e.pass + "|" + e.fwdAlways + "|" + e.fwdBusy + "|" + e.fwdNoAnswer + "|" +
         (e.dnd ? "1" : "0") + "\n";
  s += "# group=numero|ramais|all/seq|segundos|nome\n";
  for (auto &g : groups)
    s += "group=" + g.num + "|" + join(g.members) + "|" + (g.sequential ? "seq" : "all") + fmt("|%d|", g.seconds) + g.name + "\n";
  s += "# queue=numero|nome|ramais|rr/all|toque_s|espera_max_s|transbordo\n";
  for (auto &q : queues)
    s += "queue=" + q.num + "|" + q.name + "|" + join(q.members) + "|" + (q.roundRobin ? "rr" : "all") +
         fmt("|%d|%d|", q.ringSeconds, q.maxWait) + q.overflow + "\n";
  s += "# ivr=numero|nome|digito:destino,...|destino_sem_opcao\n";
  for (auto &v : ivrs) {
    s += "ivr=" + v.num + "|" + v.name + "|";
    for (size_t i = 0; i < v.options.size(); i++) s += (i ? "," : "") + string(1, v.options[i].first) + ":" + v.options[i].second;
    s += "|" + v.timeoutDest + "\n";
  }
  s += "# trunk=host|porta|usuario|senha\n";
  if (trunk.enabled()) s += "trunk=" + trunk.host + fmt("|%d|", trunk.port) + trunk.user + "|" + trunk.pass + "\n";
  s += "# out=nome|padrao|tirar_digitos|incluir_na_frente|ramais_permitidos (a primeira que bater vence)\n";
  for (auto &r : outs) s += "out=" + r.name + "|" + r.pattern + fmt("|%d|", r.strip) + r.prepend + "|" + join(r.exts) + "\n";
  s += "# in=nome|numero_discado|bina|dias(1=seg..7=dom)|HH:MM-HH:MM|destino (a primeira que bater vence)\n";
  for (auto &r : ins) s += "in=" + r.name + "|" + r.did + "|" + r.cid + "|" + r.days + "|" + r.hours + "|" + r.dest + "\n";
  if (tz != -3) s += fmt("tz=%d\n", tz);
  s += fmt("ring_seconds=%d\n", ringSeconds);
  if (ptime != 20) s += fmt("ptime=%d\n", ptime);
  if (!directMedia) s += "direct_media=0\n";
  if (!onePerDevice) s += "one_per_device=0\n";
  if (tlsOnly) s += "tls_only=1\n";
  return s;
}

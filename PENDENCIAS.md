# Pendências do PBX32

Registrado em 2026-12-04, a fazer depois. Vem de leitura do código; nada aqui foi capturado na rede.
Estimativas estão marcadas como tal.

## 1. TLS e cifragem (não implementados)

Não há decisão registrada de deixar de fora: o projeto priorizou leveza e uso só na rede local.

### O que está exposto na LAN

- **Painel (o pior ponto):** HTTP Basic manda a senha de admin só em base64, e `/api/config` traz as senhas
  de todos os ramais.
- **SIP (UDP 5060):** a senha do ramal não trafega, só o digest MD5, que permite tentativa offline. Quem captura
  vê quem ligou para quem.
- **Áudio:** RTP sem cifra; quem captura os pacotes ouve a conversa.

O WPA2 protege contra quem está fora do Wi-Fi, não contra quem já está na rede.

### O que já existe

- SDK do ESP32 (arduino-esp32 3.3.12): mbedTLS com servidor TLS e DTLS; AES, SHA e MPI em hardware.
- Echo (`../softphone`): PJSIP compilado com TLS (OpenSSL no Linux, mbedTLS no Android); o shim aceita
  transporte TLS e o motor tem opção de SRTP.

### Obstáculo: RAM

`CONFIG_MBEDTLS_SSL_MAX_CONTENT_LEN=16384` no SDK pré-compilado. **Estimativa não medida:** 35–45 KB por
conexão aberta, ou 350–450 KB para 10 ramais, contra ~160 KB livres (e `MIN_HEAP` de 40 KB). Blocos menores
exigem recompilar o SDK e ainda ficaria apertado.

### Plano

- [ ] **0. Medir na placa** a RAM de 1, 2 e 3 conexões TLS (regrava a placa; PBX fora por alguns minutos).
      Os passos seguintes dependem desse número.
- [ ] **1. HTTPS no painel.** Protege a senha de admin e as dos ramais. Certificado próprio gera aviso no
      navegador. Considerar o SSE aberto (conexão permanente) e `/prov/TOKEN`, que o Echo busca por HTTP.
- [ ] **2. SRTP em mídia direta.** A placa só repassa as chaves entre os ramais (SDP). Chamadas que passam
      pela placa (URA, fila, conferência, música, transcodificação) exigiriam a placa cifrar.
- [ ] **3. SIP sobre TLS.** Sem ele, as chaves SDES do passo 2 vão em claro e o ganho é pequeno. É o passo mais
      pesado; provavelmente não cabe para os 10 ramais sem recompilar o SDK. Também precisa de SIP por TCP,
      que não existe hoje. DTLS-SRTP é a alternativa a avaliar (protege de quem só escuta, sem TLS no SIP).

## 2. Perda de registro demora a aparecer

Se o telefone some sem sair (Wi-Fi caiu, bateria), o painel só mostra `desconectado` quando o registro vence
(Echo: 300 s; teto da placa: 3600 s).

- [ ] Usar a falta do keep-alive CRLF que o Echo já manda a cada 15 s (hoje a placa o ignora em
      `Pbx::onPacket`) para detectar em ~45 s, sem tráfego novo. Só vale para telefones que mandam keep-alive.

## 3. Um ramal por dispositivo (`one_per_device`)

- [ ] Echo mostra a recusa (403) como "Ramal ou senha incorretos"; mostrar o motivo certo.
- [ ] Decidir se o ramal novo deve substituir o antigo em vez de ser recusado. Hoje, se o app fecha sem sair,
      o aparelho só aceita outro ramal quando o registro vencer.
- Limite conhecido: o aparelho é identificado pelo IP, e a regra vale no registro, não no INVITE
  (um aparelho ainda liga usando a senha de outro ramal).

## 4. Não verificado com aparelhos reais

- [ ] Estados `chamando`/`tocando`/`em chamada` e a linha `origem → destino` com celular e PC.
- [ ] Recusa do segundo ramal no mesmo aparelho.
- [ ] Linha única na tela com transferência, fila e grupo.
- [ ] Release do Echo e APK depois da mudança de pasta (só `cargo build` foi feito).

## 5. Outros

- [ ] Trocar as senhas dos ramais 100–105: foram exibidas numa sessão de trabalho anterior.

Instabilidades, medições e pontos de revisão de segurança mais antigos continuam em `DESENVOLVIMENTO.md`.

# Pendências do PBX32

Registrado em 2026-12-04, a fazer depois. Vem de leitura do código; nada aqui foi capturado na rede.
Estimativas estão marcadas como tal.

## 1. TLS e cifragem — SIP/TLS, HTTPS e SRTP em mídia direta feitos em 2026-12-06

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

- [x] **0. Medir na placa** a RAM por conexão TLS. Medido em 2026-12-05 (sketch à parte, mbedTLS servidor, TLS 1.2,
      certificado ECDSA P-256, 2 rodadas): ~36,5 KB por conexão aberta, pico de ~41 KB no handshake (~0,8 s);
      4 conexões couberam e a 5ª caiu. **Conta, não medida com o PBX junto:** ~161 KB livres menos `MIN_HEAP`
      dão ~3 conexões sem chamadas. HTTPS no painel: uma aba, no limite (página, SSE e API abrem conexões em paralelo;
      com 4 o maior bloco livre caiu a 14 KB) e só limitando as conexões TLS simultâneas. SIP/TLS para 10 ramais, não.
- [x] **SDK recompilado** (`tools/sdk`): buffers dinâmicos do mbedTLS, DTLS desligado, 24 sockets.
      Medido na placa em 2026-12-06 com o PBX: 8 conexões SIP/TLS paradas ocupam ~22 KB (~2,8 KB cada) e 2 abas
      HTTPS com eventos ~7 KB; sobram ~77 KB acima de `MIN_HEAP`. Handshake completo ~0,5 s; retomado ~15 ms.
      Capacidade com TLS no ar: 8 chamadas pela placa com 0,04 % de perda, p99 29 ms.
- [x] **1. HTTPS no painel** (porta 443; HTTP redireciona, menos `/prov/`). Certificado próprio gera aviso.
- [x] **2. SRTP em mídia direta** (2026-12-06, decisão do dono: só aí). A placa repassa a chave SDES (`a=crypto`,
      `AES_CM_128_HMAC_SHA1_80`) de um telefone ao outro, só com os dois em TLS; com um em UDP, nada de chave.
      Testado no PC e na placa com pjsua por TLS (SRTP ativo dos dois lados, com espera e retomada) e
      entre pjsua e o Echo no celular (S23 FE): SRTP ativo nos dois ~1,5 s depois de atender, sem perdas.
      Sem cifra: os primeiros segundos, o que passa pela placa (URA, fila, conferência, música, espera,
      transcodificação, tronco) e chamadas com telefone em UDP ou TCP.
- [x] **3. SIP sobre TLS** (porta 5061, 8 ramais; `tls_only=1` recusa ramal por UDP). O Echo entra por TLS pelo QR
      e fixa o certificado (testado no PC: certificado errado não chega a mandar REGISTER).
- [x] Echo no Android com TLS (2026-12-06, S23 FE): login por QR, registro TLS e certificado fixado igual ao da placa.
- [ ] Certificado errado no celular (recusa testada só no PC).
- [ ] Ouvir uma chamada cifrada no celular: foram conferidos a cifra e os pacotes, não o som (a gravação saiu vazia).
- [ ] Chamada entre dois Echos por TLS (os dois preferem PCMA; espera-se direta e cifrada).
- [ ] Recompilar e instalar o Echo no PC com o login automático (no celular está o APK de depuração de 2026-12-06).
- [ ] Codecs diferentes derrubam a cifra: a placa oferece PCMU e PCMA ao chamado sem olhar o codec de quem liga.
      pjsua (PCMU) -> Echo (PCMA): a placa converte, sem mídia direta e sem SRTP. Com os dois em PCMA, cifrou.
      Ideia: oferecer ao chamado só o codec de quem liga (`sendInvite`) e, se ele recusar (488), repetir com os dois.
      Aguarda decisão do dono.
- [x] `tls_only`: decisão do dono (2026-12-06), TLS primeiro e os outros transportes como alternativa. Fica
      desligado. O login do Echo (QR e manual em "Automático") tenta TLS, UDP e TCP, e só troca se
      a conexão falhar; certificado que não é o fixado ou senha recusada não caem. Quem bloquear a porta 5061 força o UDP (custo da alternativa). A conta que
      caiu para UDP fica em UDP até o próximo login. No login manual sem QR anterior o TLS cifra, mas não confere o
      certificado. Testado pela tela real no Chrome com o motor do Echo e o PBX no PC (11 casos).
- [x] SIP por TCP sem TLS na porta 5060 (2026-12-06), testado na placa com telefone simulado e pjsua. O PBX não
      liga de volta: telefone TCP que fecha a conexão fica inalcançável até reconectar.
- [ ] Echo: com a porta TLS recusada na hora, às vezes o núcleo não avisa o erro e a troca leva 15 s em vez de 1 s
      (visto em 3 de ~20 logins pela tela, com o PBX no mesmo PC; 0 de 280 com o `echo_cli` sozinho). Causa não achada.
- [ ] Limite: quem abre muitas conexões TLS na LAN ainda pode atrasar a entrada de telefones (handshake limitado
      a 2 por vez, um por IP; conexão sem ramal sai em 20 s ou quando falta vaga).

## 2. Perda de registro demora a aparecer — feito em 2026-12-05

Telefone que mandava keep-alive CRLF e para aparece `desconectado` em ~50 s (o registro continua até vencer).
Coberto por teste com telefone simulado.

- [x] Motor do Echo (`echo_cli` no PC) contra a placa, 2026-12-05: continua online após 75 s; processo congelado,
      `desconectado` 38–46 s depois, também nos eventos do painel; descongelado, volta em 1 s.
- [x] Celular (Galaxy S23 FE, 2026-12-05): online com a tela apagada por 3,5 min (carregando) e por 2,5 min em
      Doze forçado, e a chamada acordou a tela; app morto à força aparece `desconectado` entre 40 e 50 s.
- [ ] Doze real (fora da tomada, por horas) e queda do Wi-Fi do celular.

## 3. Um ramal por dispositivo (`one_per_device`) — feito em 2026-12-05

Decisão do dono: o último registro vence e o anterior sai (não há mais o 403).

- Limites: um programa com duas contas no mesmo aparelho perde uma delas sem aviso; o aparelho é identificado pelo IP; a regra vale no registro, não no INVITE; o aparelho substituído
  continua achando que está registrado até renovar (e ao renovar, toma o lugar de volta).

## 4. Não verificado com aparelhos reais

- [x] Estados `chamando`/`tocando`/`em chamada` com celular e PC (`/api/status`), nos dois sentidos, espera e grupo 200.
- [ ] Conferir visualmente a linha `origem → destino` no painel.
- [x] Troca de ramal no mesmo aparelho (2026-12-05, `echo_cli` no PC: 101 e depois 103; o 103 ficou e o 101 saiu do
      painel, enquanto o cliente ainda mostrava o 101 como registrado, como descrito no item 3).
- [x] Transferência cega feita no celular (para a URA).
- [ ] Linha única na tela com transferência, fila e grupo (fila 300 só tem o ramal 100).
- [x] Depois da transferência, o destino mostrado acompanha (101 → 600, URA). Corrigido e conferido com o celular.
- [x] Release do Echo depois da mudança de pasta (2026-12-05: AppImage, deb, rpm e APK de debug arm64 compilaram).
- [x] APK instalado e testado no celular.
- [x] QR de login lido com a câmera (dono, 2026-12-05).
- [x] **Echo:** chamada recebida atribuída à conta errada quando há duas do mesmo ramal. O PBX agora manda
      `To: ramal@PBX` e o Echo escolhe a conta do servidor que chamou (conferido no celular).
- [x] Conta antiga `102@192.168.10.147` apagada do celular pelo dono.

## Idempotência (2026-12-05)

- Repetir não duplica nem derruba: REGISTER retransmitido (cache), mesma conta de novo no Echo (substitui),
  `applyConfig` igual (não grava), QR novo do mesmo ramal (troca o anterior). `/prov/TOKEN` vale uma vez, de propósito.
- Sair no aparelho antigo não derruba o ramal que já está em outro (teste).
- O QR leva a identificação da placa; entrar por QR depois de o PBX mudar de IP substitui a conta antiga.
- [ ] Testar isso no celular: ler o QR duas vezes (deve ficar uma conta `.100`). A troca por mudança de IP não foi testada.
- Limites: contas salvas antes disso, ou digitadas à mão, não têm a identificação e não são substituídas.
  Reservar o IP da placa no roteador evita o problema.

## 4b. Echo (2026-12-05)

- [x] Bandeja no desktop: fechar a janela esconde, "Sair" no menu encerra. Só liga se houver bandeja
      (StatusNotifierWatcher); no GNOME sem a extensão AppIndicator, fechar continua encerrando.
- [x] `.so` do Android alinhada a 16 KB.
- [x] Chamada perdida não deixa mais o app sobre a tela bloqueada (conferido no celular, simulando o toque no aviso).
- [ ] O aviso em tela cheia não abriu com a tela apagada (S23 FE). `USE_FULL_SCREEN_INTENT` estava negada
      (app instalado por adb); liberada com `appops`, mesmo assim só veio a notificação. Causa não investigada.

## 5. Outros

- [ ] Trocar as senhas dos ramais 100–105: foram exibidas numa sessão de trabalho anterior (e de novo em 2026-12-05).

## 6. Levantamento de 2026-12-07 (leitura do código, nada executado)

Pendências só do app ficam em `../softphone/PENDENCIAS.md` (repositório do Echo).

### Operação

- [ ] Atualização só por USB: `PartitionScheme=no_ota` (`Makefile`). OTA exige rever as partições (4 MB de flash).
- [ ] Wi-Fi e senha do painel compilados de `secrets.h`: trocar exige regravar o firmware.
- [ ] Sem a rede no boot, a placa reinicia a cada 60 s (`setup()` em `pbx32.ino`), sem modo de recuperação.
- [ ] Histórico só na RAM: 40 chamadas, perdidas ao reiniciar (gravar na flash com áudio pela placa causa engasgo).
- [ ] Backup e restauração pelo painel: não encontrados (`/api/config` lê e grava a configuração, sem os áudios).

### Segurança

- [ ] Tronco aceito só pelo par IP:porta, falsificável na LAN.

### Testes que faltam

- [ ] Telefone IP físico e outro softphone (Zoiper, Linphone).
- [ ] Operadora real e NAT.
- [ ] Dias seguidos ligado, queda e volta do Wi-Fi, troca de IP, falta de energia durante gravação.
- [ ] Queixa "cai com o painel aberto": não reproduzida nem explicada (`DESENVOLVIMENTO.md`, instabilidades).

### Decisão do dono

- [ ] Codec oferecido ao chamado (item 1). Recomendação: só o de quem liga e, com 488, repetir com os dois.

Instabilidades, medições e pontos de revisão de segurança mais antigos continuam em `DESENVOLVIMENTO.md`.

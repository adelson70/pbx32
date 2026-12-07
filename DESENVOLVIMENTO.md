# PBX32 — guia para quem for testar e revisar

PBX SIP single-tenant num ESP32 DevKit (ESP32-D0WD-V3, 4 MB, sem PSRAM). Escrito em 2026-12-03, revisto no mesmo dia.
**Decisão do dono: no máximo 8 ramais** (`MAX_EXTS`; eram 10 até 2026-12-05, reduzido para caber TLS); o painel mostra sempre as 8 vagas. Dimensione tudo por isso.
Um aparelho (IP) só registra um ramal por vez (`one_per_device`, padrão ligado; os testes desligam).
Correio de voz foi removido a pedido do dono (sem `*97`, sem tela Recados).
Placa em `/dev/ttyUSB0`; no último teste, IP `192.168.10.100` / `pbx.local` (2026-12-05; DHCP, pode mudar). Uso e recursos: `README.md`.

**Tarefa pedida pelo dono:** testar de forma independente e apontar o que precisa melhorar.
Não confie nos números abaixo sem repetir. O dono quer o painel **sempre considerado aberto** nos testes,
interface leve (menu lateral; visual caprichado desde 2026-12-03, mas sem bibliotecas nem fontes externas,
página gzip ~16 KB) e o sistema o mais leve e rápido possível, com o máximo de trabalho
nos telefones (por isso a mídia direta).

**Lacunas a fazer depois** (TLS/cifragem e outras): `PENDENCIAS.md`.

## Mapa

| Arquivo | Conteúdo |
|---|---|
| `pbx32.ino` | Wi-Fi, LittleFS, mDNS, NTP, laço principal, funções `plat_*` do ESP32 |
| `src/pbx.cpp` | SIP: registro, digest, transações, diálogos, REFER, tronco, mídia direta (`directTick`), JSON de status |
| `src/calls.cpp` | plano de discagem, toque, ponte, grupos, filas, desvios, códigos `*` |
| `src/media.cpp` | anúncios, tons, música, conferência, sincronização com a tabela RTP |
| `src/rtp.cpp/.h` | tabela de portas e caminho rápido de retransmissão (portável) |
| `src/rtp_esp.cpp` | RTP pela API raw do lwIP (sem sockets), DSCP, fila para a tarefa do PBX |
| `src/ipreasm.cpp` | remontagem de fragmentos UDP (o core Arduino vem com ela desligada) |
| `src/mem.h` | `Blob`/`Chunks`: dados grandes na IRAM ociosa (acesso só de 32 bits) |
| `src/config.cpp`, `src/sip.cpp`, `src/web.cpp` | configuração em texto e plano de discagem (`out=`/`in=`, `matchPattern`), parser SIP/SDP, HTTP + SSE |
| `web/index.html` | painel (vira `src/web_page.h` por `tools/web_page.py`); o teste de rotas repete em JS a lógica de `src/config.cpp`: mudar os dois juntos |
| `host/main.cpp` | o mesmo núcleo rodando no PC |
| `test/`, `tools/` | suíte, carga, robustez, monitores do painel, gravação |

Grafo do código: `graphify-out/` (`graphify explain "Pbx"`; atualizar com `graphify update .`).

## Comandos

```sh
make test                    # build de PC + 48 testes (portas 15060/18080 e TLS +1; PBX_NO_TLS=1 sem TLS)
python3 test/pjsua_test.py [--device IP]   # 7 cenários com pjsua real (PJSIP 2.18; antes: tools/build_pjsua.sh)
make flash                   # grava firmware (a serial falha às vezes: repetir)
make fs                      # regrava dados: APAGA configuração e áudios enviados da placa
make monitor                 # serial 115200
python3 test/run.py --device IP            # suíte na placa (usa config atual e secrets.h)
python3 test/capacity.py --device IP --ptime 20|40|60 --steps 8,12,14 --secs 15 [--direct] [--transcode] [--upload]
python3 test/stress.py IP 15               # carga leve, 300 chamadas em série, fragmentos, fuzz
python3 test/viewer.py IP SEGUNDOS [abas]  # imita o painel aberto; anota quedas e reinícios
python3 test/tlsmem.py IP [conexoes] [abas] # RAM com conexões SIP/TLS e HTTPS abertas
PBX_PASS=... node tools/panel_open.js http://IP/ SEGUNDOS   # Chrome real no painel
python3 test/mempanel.py IP ; python3 tools/status.py IP
tools/ab.sh NOME "-DPBX_TOS=0xA0"          # compara variantes de compilação
```

`secrets.h` e `data/config.txt` têm senhas reais: nunca exibir, copiar para relatórios ou versionar.
O ASan não está instalado neste PC; o build de PC usa `-D_GLIBCXX_DEBUG`.
Os testes na placa alteram a configuração e a restauram ao fim; um teste interrompido pode deixá-la alterada.
Não rode testes de carga enquanto alguém usa o PBX.

Na placa, `fila_espera_distribui_em_rodizio` e `fila_cheia_espera_atendente_livre` exigem a fila 300 com os ramais
103 e 104; em 2026-12-05 a configuração tinha só o 100 e as duas falharam (no PC passam).

## Invariantes que não podem quebrar

- `rtpPorts` é lida pela thread do lwIP: escrever só com `RtpLock`; dentro da trava, nada de sockets.
- Memória alocada por `plat_alloc32` só aceita acesso de 32 bits (usar `mem32_read/write`).
- Medir memória com `MALLOC_CAP_8BIT`; `ESP.getFreeHeap()` inclui IRAM e engana (já causou reinício).
- `MIN_HEAP` (40000) recusa chamada nova com 503; sem isso a placa aborta por falta de memória.
- O firmware usa o SDK recompilado (`tools/sdk/build_sdk.sh` → `~/esp/pbx32-sdk`, ajustes em
  `tools/sdk/defconfig.pbx32`); `make firmware SDK=` usa o original. No original o TLS não cabe (buffers fixos de 16 KB).
- No máximo 24 sockets (SIP UDP, TCP e TLS, até 10 conexões SIP, HTTP/HTTPS, clientes web, mDNS); RTP não usa sockets.
- Nunca `CONFIG_MBEDTLS_DYNAMIC_FREE_CONFIG_DATA`: libera certificado e chave depois do 1º handshake e todos os
  seguintes falham (`handshake failure`). Já aconteceu em 2026-12-06.
- TLS: escrita interrompida (`WANT_WRITE`) repete com o mesmo tamanho (`Conn::wlen`); poucos handshakes por vez
  (um por IP); conexão sem ramal registrado fecha em 20 s; `plat_tls_free` manda close_notify (sem ele o cliente
  descarta a sessão e todo pedido do painel custava ~0,5 s de CPU).
- `Addr::tp` diz o transporte: `tls()` é "cifrado" (só ele leva chave SRTP e passa no `tls_only`), `stream()` é
  "conexão" (TCP ou TLS). Não trocar um pelo outro. SIP por TCP (5060) divide as vagas com o TLS, com no máximo 4
  conexões sem ramal, e nunca tira uma TLS. Ramal em UDP pode mandar mensagem grande por TCP (RFC 3261 18.1.1, o
  PJSIP faz): no mesmo diálogo UDP e TCP se misturam, TLS não.
- A fila UDP do socket SIP guarda 16 pacotes (`CONFIG_LWIP_UDP_RECVMBOX_SIZE=16`; eram 6 no SDK original):
  nada de rajadas. `directTick` manda no máximo 2 re-INVITE/OPTIONS a cada 250 ms (sem isso o 32º INVITE se perdia).
- Nunca enviar RTP a um telefone em mídia direta (nem com re-INVITE pendente): o pjsua aprende o endereço de
  origem do áudio (latching) e os dois voltavam a falar com a placa (falhou 1 em 3 antes da correção).
- Não gravar na flash com áudio passando pela placa: o envio de áudio é recusado (409) e `applyConfig` não grava
  configuração idêntica.
- O LittleFS não apaga arquivo aberto: `closeAudio()` antes de apagar ou trocar áudio.

## Medições (PC na rede cabeada, placa no Wi-Fi 2,4 GHz a −59 dBm, painel aberto)

Critério: perda < 1 % e atraso p99 < 80 ms, pacotes G.711 sintéticos, 10 a 15 s por degrau.

| Cenário | Chamadas limpas | Observação |
|---|---|---|
| Pela placa, 20 ms | 12 (antes 14) | 14: 1,7 %; 16: 8 %. Erros em `udp_sendto` (rádio) |
| Pela placa, 20 ms, PCMU↔PCMA | 12 | transcodificar não custa nada medível |
| Pela placa, 60 ms | 32 com 96 canais | hoje `MAX_MEDIA=32` limita a 16 chamadas |
| Mídia direta, 20 ms | 40 com 96 canais | limite foi a RAM (44 KB livres, `MIN_HEAP` 40 KB); hoje 16 por canais |
| Envio de 350 KB durante 4 chamadas pela placa | 12–15 % de perda, p99 141–273 ms | o tráfego sozinho: 0 %; é a flash. Agora recusado |
| 5 gravações de configuração em 20 s, 8 chamadas | 2,5 % | ~150 ms de engasgo por gravação |

DRAM livre ociosa ~156–161 KB (era ~147 KB com correio de voz e 96 canais); ~2,5 KB por chamada.
`stress.py`: 300 chamadas sem vazamento, 1500 pacotes malformados, INVITE de 2,2 KB: ok.
pjsua na placa: 5/5 cenários (direta com espera e retomada, sem direta, PCMU↔PCMA, transferência cega pelo
telefone, URA por DTMF RFC 2833 e eco), conferindo os tons nas gravações. O cenário de mídia direta passou 6/6
depois da correção do latching.
Visualizador SSE aberto ~2 h: 7 reinícios, todos gravações de firmware (motivo "energia"); nenhuma pane.

## Instabilidades observadas e não explicadas (investigar primeiro)

1. O dono relatou que "ainda cai com o painel aberto". Não reproduzido depois da reconexão automática.
   Hipótese (não confirmada): coincidiu com regravações e testes de carga, ou o `EventSource` desistiu.
2. Uma rodada a 60 ms com painel: 9,4 % de perda em 32 chamadas. Não se repetiu.
3. Uma rodada a 20 ms logo após a suíte, com visualizador: ~4 % já em 8 chamadas. Não se repetiu.
4. Uma rodada de capacidade não imprimiu nenhum degrau (a saída filtrada escondeu o erro).
5. A capacidade a 20 ms pela placa caiu de 14 para 12 entre sessões; pode ser variação do Wi-Fi. Não investigado.
6. `rename` dentro de `/littlefs/p/` devolve `EBUSY`; o envio de áudio grava direto no destino (não atômico).

7. 2026-12-05: uma consulta a `/api/status` expirou (8 s) uma vez, sem reinício da placa; na repetição, com ping em
   paralelo, nenhuma falhou.

## Nunca verificado

- Aparelho IP físico ou outro softphone (Zoiper, Linphone, Grandstream, Yealink). pjsua é real e independente,
  mas é uma pilha só. Aparelhos podem recusar o re-INVITE da mídia direta (aí seguem pela placa: `noDirect`).
- O app Echo (Tauri) já foi testado no PC e num Galaxy S23 FE; o que falta nele está em `PENDENCIAS.md`.
- Tronco só com operadora simulada na mesma rede; sem NAT/STUN.
- Telefones no mesmo Wi-Fi (o áudio ocuparia o rádio duas vezes; espere menos chamadas).
- Estabilidade por horas ou dias, queda e volta do Wi-Fi, troca de IP, falta de energia durante gravação.
- Conferência com mais de 3, muitas esperas em fila vindas do tronco, 8 ramais registrados de uma vez.
- Mídia direta com telefones em sub-redes diferentes ou atrás de NAT (pressupõe a mesma LAN).
- Carga com transcodificação A-law/µ-law.

## Pontos para revisão de código e segurança

- Painel em HTTPS com certificado autoassinado (o navegador avisa); o HTTP só serve `/prov/` e redireciona o resto
  (302). Um navegador com Basic em cache manda a senha uma vez em HTTP antes do redirecionamento. Não expor à internet.
- SIP/TLS: o Echo fixa o certificado pelo QR. Telefones de terceiros normalmente não conferem certificado
  autoassinado. Telefone que reconecta por outra porta no meio de uma chamada: `moveConn` leva diálogos, transações
  e registro para a conexão nova (no REGISTER ou no primeiro pedido dentro do diálogo). Diálogo aberto por TLS não
  aceita pedido por UDP ou TCP, nem o contrário.
- SRTP só em mídia direta e só com os dois ramais em TLS: o PBX repassa `a=crypto` e conhece as chaves. A resposta
  do telefone pode trazer chave nova, então `directTick` repete o re-INVITE até os dois terem a chave atual
  (`toldCrypto`); depois de 4 rodadas só de chave, segue direto sem cifra (`noSrtp`).
- `/prov/TOKEN` (login do Echo por QR) responde sem a senha do painel, uma vez só (5 min, até 4 ativos, só na RAM),
  com a conta cifrada em AES-128-GCM pela chave do QR. O painel em HTTP transmite token e chave ao navegador:
  quem ouvir o carregamento do painel (que já expõe a senha de admin no Basic) consegue a conta.
- Digest MD5; nonce reaproveitável por ~5 min; `uri` do digest não é comparada com a do pedido.
- Tronco é aceito sem senha pelo par IP:porta (falsificável na LAN).
- Limite de tentativas por IP zera quando a tabela passa de 32 entradas.
- `ipreasm.cpp` troca `netif->input` sem trava e aloca 4 KB por datagrama fragmentado (2 simultâneos).
- `statusJson` lê contadores de `rtpPorts` sem trava.
- `std::string` por toda parte: fragmentação em uso longo é um risco não medido.
- Mídia direta: o PBX confia no endereço do SDP; um ramal autenticado pode apontar o áudio do outro para
  qualquer IP da rede (o mesmo vale para qualquer PBX com mídia direta).

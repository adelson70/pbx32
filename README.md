# PBX32

PBX SIP de um só cliente rodando num ESP32, para até **8 ramais**. Só para rede local.

## Acesso

- Painel: `https://pbx.local` (ou o IP que aparece na serial; o HTTP redireciona). Usuário `admin`; senha em
  `secrets.h` (`PBX_ADMIN_PASSWORD`). O certificado é próprio da placa (gerado no primeiro boot, guardado em
  `/littlefs/tls.*`): o navegador avisa na primeira vez.
- Telefone SIP: servidor = IP da placa, porta 5061 **TLS** (ou 5060 UDP ou TCP), usuário = número do ramal, senha na
  tela Ramais. Codec G.711 (PCMU ou PCMA); DTMF RFC 2833 ou SIP INFO. Em Ajustes, "Ramais só por SIP/TLS"
  recusa ramal por UDP ou TCP (403); o tronco segue em UDP.

Reserve o IP da placa no roteador para os telefones não perderem o servidor.

## Telas

| Tela | Para quê |
|---|---|
| Painel | ao vivo: chamadas (perda e jitter, ou "direto"; derrubar), filas, as 8 vagas de ramal, memória |
| Histórico | últimas 40 chamadas e exportação CSV (zera ao reiniciar) |
| Ramais | 8 vagas em cartões: criar, senha (escondida; mostrar, gerar, copiar), desvios, não perturbe e **QR para o celular** |
| Grupos | um número que toca vários ramais, juntos ou em sequência |
| Filas | quem liga espera com música até um atendente ficar livre |
| URA | menu "digite 1 para…" com anúncio próprio |
| Áudios | trocar música de espera e anúncios; mostra o espaço livre |
| Rotas | plano de discagem: regras de saída (padrão, tirar/incluir dígitos, ramais permitidos) e de entrada (número discado, bina, dias, horário, destino), com teste |
| Geral | tempo de toque, pacote de áudio, áudio direto entre ramais, um só ramal por aparelho, fuso horário, tronco da operadora, códigos |

**Um ramal por aparelho** (ligado por padrão, `one_per_device=1`): quando um endereço IP com um ramal registrado
registra outro, o último vale e o anterior sai.

**Telefone que some:** se ele manda keep-alive CRLF (o Echo manda) e para, o painel mostra `desconectado` em cerca
de 50 s. O registro continua até vencer, então chamadas ainda são tentadas (um celular dormindo não fica inacessível).

## QR para o celular (login do Echo)

O botão "QR para o celular" gera um login de uso único para o app Echo: `echo://login?h=IP&t=TOKEN&k=CHAVE`
(token e chave aleatórios de 128 bits, válidos por 5 minutos, um por ramal; gerar outro invalida o anterior).
O app busca `/prov/TOKEN` sem a senha do painel; a placa apaga o token na primeira leitura e responde com a conta
(usuário, senha, servidor, porta, porta TLS e a impressão digital SHA-256 do certificado) cifrada em
AES-128-GCM com a chave do QR. O Echo entra por SIP/TLS e só aceita aquele certificado. A chave não passa pela rede no login,
então quem só escuta o Wi-Fi não pega a senha; quem fotografar o QR antes do uso, sim. No PC, "Copiar link" e colar
na tela de entrada do Echo. O celular precisa estar na mesma rede (o link usa o IP da placa; `/prov/` é a única
rota servida em HTTP).
O gerador de QR fica no próprio painel (modo byte, correção M, versões 1 a 10).

## Rotas (plano de discagem)

As regras valem de cima para baixo; a primeira que servir é usada (como no FreePBX e no Yeastar). Números internos
(ramais, grupos, filas, URAs, 70x, 80x, `*`) sempre vencem as regras de saída.

```
out=nome|padrão|tirar|incluir_na_frente|ramais_permitidos      # vazio = todos os ramais
in=nome|número_discado|bina|dias|HH:MM-HH:MM|destino           # vazio = qualquer; dias 1=seg..7=dom
tz=-3                                                          # fuso para os horários
```

Padrões: `X` 0–9, `Z` 1–9, `N` 2–9, `[1-5]` faixa, `.` um ou mais, `!` zero ou mais; vírgula separa padrões.
Regras com dia ou horário só valem depois que a placa acerta o relógio pelo NTP. Sem regra de entrada que sirva,
a chamada da operadora é recusada; sem regra de saída, o ramal ouve "número inexistente".
O formato antigo `trunk=host|porta|usuário|senha|prefixo|destino` ainda é lido e vira uma regra de cada.

O tempo real só fica conectado com a aba visível no Painel ou no Histórico; nas outras telas aparece "pausado".

## Áudio direto entre ramais

Ligado por padrão (`direct_media=1`). Cerca de 1 s depois do atendimento, a placa manda um re-INVITE a cada
telefone com o endereço do outro: o áudio passa a ir de telefone para telefone e a placa só cuida da sinalização.
Continua pela placa quando os codecs são diferentes, quando há tronco, ou quando o telefone recusa o re-INVITE.
Em espera, transferência, estacionamento ou conferência o áudio volta para a placa (música de espera etc.).
A cada 60 s sem áudio para medir, a placa manda um OPTIONS; se o telefone não responder, a chamada é encerrada.
No painel essas chamadas aparecem como "direto" (sem perda e jitter, que a placa não vê).

## Áudios enviados

O navegador converte qualquer formato que ele toque (MP3, WAV, OGG, M4A…) para G.711 u-law, 8 kHz, mono:
8 KB por segundo, sem compressão (é o formato que vai direto no RTP, sem gastar CPU). Até 45 s por arquivo.
A partição de dados tem 1,9 MB; os anúncios de fábrica ocupam ~75 KB e ficam sempre 64 KB livres de folga.
Na prática cabem ~4 áudios de 45 s. O anúncio de uma URA apagada é removido junto.
O envio é recusado enquanto houver chamada com áudio passando pela placa: gravar na flash para os dois
núcleos e derrubou 12–15 % do áudio por ~8 s nos testes.

## Códigos

| Código | Faz |
|---|---|
| `*43` | teste de eco |
| `*8` | capturar uma chamada que está tocando |
| `*72N` / `*73` | desviar tudo para N / cancelar |
| `*78` / `*79` | ligar / desligar não perturbe |
| `701`–`704` | estacionar (transfira para lá) e retirar (disque) |
| `800`, `801` | salas de conferência |

Transferência cega e assistida e espera são feitas pelos botões do telefone.

## Capacidade medida

Com 8 ramais, no máximo 4 chamadas entre ramais (mais as de tronco) existem de uma vez; tudo abaixo sobra.

| Cenário (painel aberto) | Chamadas sem degradação |
|---|---|
| Pior: áudio pela placa, 20 ms | 12–14 (limite: transmissão Wi-Fi) |
| Pela placa com transcodificação A-law/u-law | 12 (mesmo custo) |
| Pela placa, 60 ms | 16 (teto de 32 canais; com 96 canais chegou a 32) |
| Melhor: áudio direto entre ramais | 16 (limite de 32 canais); com 96 canais chegou a 40, limitado pela RAM |
| Envio de áudio durante chamadas pela placa | recusado (perdia 12–15 %) |
| Salvar configuração durante chamadas pela placa | ~150 ms de engasgo por gravação |

Detalhes e ressalvas em `DESENVOLVIMENTO.md`.

## Limites

SRTP só em mídia direta entre dois ramais por TLS (o resto do áudio segue em claro; ver PENDENCIAS); sem presença/BLF, vídeo, Opus ou correio de voz. Um aparelho por ramal. Até 8 ramais,
16 grupos, 8 filas, 8 URAs, 32 canais de áudio. Testado com pjsua (PJSIP 2.18, a versão do softphone Echo);
nenhum aparelho físico ainda.
O que falta e o plano: [PENDENCIAS.md](PENDENCIAS.md).

## Instalar do zero

Crie fora do repositório um arquivo com a sua rede Wi-Fi (2,4 GHz):

```c
#define WIFI_SSID "nome da rede"
#define WIFI_PASSWORD "senha da rede"
```

```sh
git clone https://github.com/adelson70/pbx32.git && cd pbx32
tools/sdk/build_sdk.sh            # recompila o SDK do ESP32 em ~/esp/pbx32-sdk (necessário para o TLS caber na RAM)
python3 tools/prompts.py          # gera os anúncios (espeak-ng + ffmpeg)
python3 tools/setup.py CAMINHO/secrets_com_wifi.h   # cria secrets.h e data/config.txt com senhas aleatórias
make flash && make fs             # firmware e dados (make fs apaga a configuração e os áudios enviados)
make monitor                      # mostra o IP
```

Precisa de `arduino-cli` com o core `esp32:esp32` 3.3.12 (a versão do SDK recompilado). A senha do painel fica em
`secrets.h` e as dos ramais em `data/config.txt`; os dois ficam fora do Git.

Para experimentar sem a placa, `make test` compila o mesmo núcleo no PC e roda a suíte (precisa de `g++` e OpenSSL).

## Licença

[MIT](LICENSE): use, modifique e distribua à vontade, mantendo o aviso de copyright. Sem garantia. Projeto em
desenvolvimento, só para rede local: não exponha a placa à internet.

#!/usr/bin/env bash
# Recompila as bibliotecas do ESP-IDF usadas pelo Arduino ESP32 3.3.12 com tools/sdk/defconfig.pbx32.
# Saída: $SDK_OUT (padrão ~/esp/pbx32-sdk), usada pelo Makefile (make firmware SDK=...).
# O núcleo instalado pelo arduino-cli não é alterado: sem SDK=, o firmware usa o SDK original.
# Versões fixadas pelo versions.txt do esp32-libs 3.3.12 (o lib-builder sozinho pega o master de cada componente).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${SDK_WORK:-$HOME/esp/esp32-arduino-lib-builder}"
OUT="${SDK_OUT:-$HOME/esp/pbx32-sdk}"
LB_COMMIT=6671d0b
IDF_COMMIT=b774170ff46  # ESP-IDF v5.5.5
AR_COMMIT=e7c1e8cd4
TINYUSB_COMMIT=88c7f0b81

if [ ! -d "$WORK/.git" ]; then
  git clone https://github.com/espressif/esp32-arduino-lib-builder.git "$WORK"
fi
cd "$WORK"
git checkout -q "$LB_COMMIT"
git checkout -q -- configs/defconfig.esp32 tools/update-components.sh tools/install-arduino.sh
cat "$HERE/defconfig.pbx32" >> configs/defconfig.esp32
# Fixa TinyUSB e arduino-esp32 nos commits do 3.3.12, em vez de puxar o master.
sed -i "s|git -C \"\$TINYUSB_REPO_DIR\" pull --ff-only|git -C \"\$TINYUSB_REPO_DIR\" checkout -q $TINYUSB_COMMIT|" tools/update-components.sh
sed -i "/^if \[ \$? -ne 0 \]; then exit 1; fi/{x;s/^/x/;/^x$/{x;a git -C \"\$TINYUSB_REPO_DIR\" checkout -q $TINYUSB_COMMIT || exit 1
;b};x}" tools/update-components.sh
sed -i "s|git -C \"\$AR_COMPS/arduino\" pull --ff-only|git -C \"\$AR_COMPS/arduino\" checkout -q $AR_COMMIT|" tools/install-arduino.sh
grep -q "checkout -q $TINYUSB_COMMIT || exit 1" tools/update-components.sh
grep -q "checkout -q $AR_COMMIT" tools/install-arduino.sh

./build.sh -t esp32 -i "$IDF_COMMIT" -A master

rm -rf "$OUT"
mkdir -p "$OUT"
cp -a out/tools/esp32-arduino-libs/. "$OUT/"
echo "SDK pronto em $OUT"
grep -E "MBEDTLS_DYNAMIC_BUFFER|LWIP_MAX_SOCKETS|LWIP_UDP_RECVMBOX" "$OUT/esp32/sdkconfig" || true

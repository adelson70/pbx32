#!/usr/bin/env bash
# Compila o pjsua (app de linha de comando do PJSIP) usado por test/pjsua_test.py.
# Mesma versão do softphone Echo (PJSIP 2.18, tarball baixado por softphone/scripts/build-pjsip.sh),
# mas com a config padrão: o perfil enxuto do Echo tem PJSUA_MAX_RECORDERS 0 e o teste grava áudio.
# Com TLS (OpenSSL do sistema): o cenário de SRTP registra os telefones por SIP/TLS.
# Saída: build/pjsua
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PJ_VER=2.18
TARBALL="${PJ_TARBALL:-$ROOT/../softphone/native/deps/src/pjproject-$PJ_VER.tar.gz}"
[ -f "$TARBALL" ] || { echo "tarball não encontrado: $TARBALL (rode softphone/scripts/build-pjsip.sh ou defina PJ_TARBALL)" >&2; exit 1; }
SRC="$ROOT/build/pjproject-$PJ_VER"
rm -rf "$SRC" && mkdir -p "$SRC" && tar -xzf "$TARBALL" -C "$SRC" --strip-components=1
cd "$SRC"
echo '#include <pj/config_site_sample.h>' > pjlib/include/pj/config_site.h
./configure --disable-video --disable-pjsua2 --disable-shared --disable-sdl --disable-ffmpeg --disable-v4l2 \
  --disable-openh264 --disable-vpx --disable-libyuv --disable-opencore-amr --disable-silk --disable-bcg729 \
  --disable-lyra --disable-upnp >/dev/null
make dep >/dev/null
make -j "$(nproc)" >/dev/null
cp -f pjsip-apps/bin/pjsua-* "$ROOT/build/pjsua"
echo "pjsua $PJ_VER em $ROOT/build/pjsua"

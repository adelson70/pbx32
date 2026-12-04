#!/bin/sh
# Compara uma variante de compilação: tools/ab.sh NOME "flags" [passos] [ptime]
cd "$(dirname "$0")/.." || exit 1
for i in 1 2 3; do make flash EXTRA="$2" > build/flash.log 2>&1 && break; done
python3 -c 'import select; select.select([],[],[],10)'
echo "=== $1 ($2) ==="
python3 test/capacity.py --device 192.168.10.147 --steps "${3:-12,16,20}" --ptime "${4:-20}" --secs 12 2>&1 | grep -v montagem_x

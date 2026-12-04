#!/usr/bin/env python3
"""Cria data/config.txt (ramais com senhas aleatórias) e secrets.h, se ainda não existirem."""
import os, pathlib, re, secrets, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

def write_private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)

cfg = ROOT / "data" / "config.txt"
if not cfg.exists():
    lines = [f"ext={n}|Ramal {n}|{secrets.token_hex(6)}|||||1" for n in range(100, 106)]
    lines += ["group=200|100,101,102|all|0|Comercial", "queue=300|Suporte|103,104|rr|15|120|103",
              "ivr=600|Principal|1:100,2:300,9:200|", "ring_seconds=20"]
    write_private(cfg, "\n".join(lines) + "\n")
    print("criado", cfg)

sec = ROOT / "secrets.h"
if not sec.exists():
    src = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT.parent / "esp32" / "secrets.h"
    wifi = [l for l in src.read_text().splitlines() if re.match(r"\s*#define\s+WIFI_(SSID|PASSWORD)\b", l)]
    if len(wifi) != 2:
        sys.exit("não achei WIFI_SSID/WIFI_PASSWORD em " + str(src))
    write_private(sec, "#pragma once\n// NÃO versionar.\n" + "\n".join(wifi) +
                  f'\n#define PBX_ADMIN_PASSWORD "{secrets.token_urlsafe(12)}"\n')
    print("criado", sec)

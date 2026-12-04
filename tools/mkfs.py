#!/usr/bin/env python3
"""Monta e grava a imagem LittleFS (data/). APAGA configuração e áudios enviados que estejam na placa."""
import csv, glob, os, pathlib, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
tools = pathlib.Path.home() / ".arduino15/packages/esp32/tools"
mk = sorted(glob.glob(str(tools / "mklittlefs/*/mklittlefs")))[-1]
esptool = sorted(glob.glob(str(tools / "esptool_py/*/esptool")))[-1]
port = sys.argv[1] if len(sys.argv) > 1 else "/dev/ttyUSB0"

rows = csv.reader(l for l in (ROOT / "build/fw/partitions.csv").read_text().splitlines() if not l.startswith("#"))
part = next(r for r in rows if r and r[0].strip() == "spiffs")
offset, size = int(part[3], 0), int(part[4], 0)
img = ROOT / "build/littlefs.bin"
os.umask(0o077)
subprocess.run([mk, "-c", str(ROOT / "data"), "-b", "4096", "-p", "256", "-s", str(size), str(img)], check=True)
if port != "--build-only":
    subprocess.run([esptool, "--chip", "esp32", "--port", port, "--baud", "460800", "write-flash", hex(offset), str(img)],
                   check=True)

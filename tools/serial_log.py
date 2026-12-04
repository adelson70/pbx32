#!/usr/bin/env python3
"""Reinicia a placa e mostra a serial por N segundos (padrão 20)."""
import serial, sys, time
s = serial.Serial("/dev/ttyUSB0", 115200, timeout=0.2)
if "--no-reset" not in sys.argv:
    s.dtr = False; s.rts = True; time.sleep(0.1); s.rts = False
end = time.time() + float(sys.argv[1] if len(sys.argv) > 1 else 20)
while time.time() < end:
    line = s.readline()
    if line:
        print(line.decode(errors="replace").rstrip(), flush=True)

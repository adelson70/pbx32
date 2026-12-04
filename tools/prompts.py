#!/usr/bin/env python3
"""Gera os anúncios em português (u-law 8 kHz) com espeak-ng + ffmpeg."""
import pathlib, subprocess, tempfile

OUT = pathlib.Path(__file__).resolve().parent.parent / "data" / "p"
PROMPTS = {
    "ivr": "Bem vindo. Digite o ramal desejado.",
    "ok": "Operação concluída.",
    "qwait": "Aguarde na linha. Em breve você será atendido.",
}
OUT.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory() as tmp:
    for name, text in PROMPTS.items():
        wav = f"{tmp}/{name}.wav"
        subprocess.run(["espeak-ng", "-v", "pt-br", "-s", "150", "-w", wav, text], check=True)
        subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-i", wav, "-ar", "8000", "-ac", "1",
                        "-f", "mulaw", str(OUT / f"{name}.ul")], check=True)
        print(name, (OUT / f"{name}.ul").stat().st_size, "bytes")

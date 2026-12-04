#!/usr/bin/env python3
"""Embute web/index.html (gzip) em src/web_page.h."""
import gzip, pathlib
ROOT = pathlib.Path(__file__).resolve().parent.parent
data = gzip.compress((ROOT / "web/index.html").read_bytes(), 9, mtime=0)
body = ",".join(str(b) for b in data)
(ROOT / "src/web_page.h").write_text(
    "#pragma once\n// Gerado por tools/web_page.py — edite web/index.html.\n"
    f"static const unsigned char WEB_PAGE_GZ[] = {{{body}}};\n")
print(len(data), "bytes")

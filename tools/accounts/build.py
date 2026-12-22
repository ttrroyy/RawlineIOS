"""Builds from extract.js (reading the page), qr.js and ui.js:
  accounts.js  the bookmarklet's source (qr.js + extract.js + ui.js),
  shortcut.js  the script for the Shortcuts action "Run JavaScript on Web Page" (extract.js + completion),
  index.html   page.html with the bookmarklet inlined.
Run: python build.py"""
import pathlib, re
here = pathlib.Path(__file__).parent
read = lambda name: (here / name).read_text(encoding="utf-8").strip()
qr, extract, ui = read("qr.js"), read("extract.js"), read("ui.js")
def compact(code):
    """Without block comments and indentation: shorter in a bookmark. Statements end with ';' or '}', so
    lines stay as they are otherwise."""
    code = re.sub(r"/\*.*?\*/", "", code, flags=re.S)
    return "\n".join(l.strip() for l in code.splitlines() if l.strip()) + "\n"
bookmarklet = "\n".join([qr, extract, ui]) + "\n"
light = compact("\n".join([extract, ui]))
full = compact(bookmarklet)
for name, code in (("bookmarklet-light.js", light), ("bookmarklet-full.js", full)):
    assert "</script" not in code.lower()
    (here / name).write_text(code, encoding="utf-8", newline="\n")
assert "//" not in "".join(l.split("https://")[0].split("http://")[0] for l in bookmarklet.splitlines() if "*/" not in l and "/*" not in l), "line comment in the bookmarklet"
assert "</script" not in bookmarklet.lower()
(here / "accounts.js").write_text(bookmarklet, encoding="utf-8", newline="\n")
shortcut = extract + "\n/* Shortcuts: the profile's text for Rawline's \"Импортировать профиль аккаунтов Rawline\", or\n" \
    "   AUTHORIZE:<url> (Safari is sent there; run again after \u00abРазрешить\u00bb) or ERROR:<what to do>. */\n" \
    "(function () { var r; try { r = rawlineExtract(); } catch (e) { r = { ok: false, error: 'Не удалось прочитать страницу: ' + e }; }\n" \
    "if (r.authorize) location.href = r.authorize;\n" \
    "completion(r.ok ? JSON.stringify(r.profile) : r.authorize ? 'AUTHORIZE:' + r.authorize : 'ERROR:' + r.error); })();\n"
for mark in ("||", "__", "**", "~~", "`"):
    assert mark not in shortcut, f"{mark}: a messenger removes it from the script"
(here / "shortcut.js").write_text(shortcut, encoding="utf-8", newline="\n")
page = (here / "page.html").read_text(encoding="utf-8").replace("@@BOOKMARKLET_LIGHT@@", light).replace("@@BOOKMARKLET_FULL@@", full) \
    .replace("@@QR@@", qr)
(here / "index.html").write_text(page, encoding="utf-8", newline="\n")
from urllib.parse import quote
for name, code in (("light", light), ("full", full)):
    print(name, len(code), "chars; javascript: URL", len("javascript:" + quote(code, safe="")), "bytes")

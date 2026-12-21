"""Builds index.html: page.html with accounts.js inlined as the bookmarklet. Run: python build.py"""
import pathlib
here = pathlib.Path(__file__).parent
src = (here / "accounts.js").read_text(encoding="utf-8")
assert "</script" not in src.lower()
page = (here / "page.html").read_text(encoding="utf-8").replace("@@BOOKMARKLET@@", src)
(here / "index.html").write_text(page, encoding="utf-8", newline="\n")

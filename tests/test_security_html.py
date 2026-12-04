# SPDX-License-Identifier: GPL-3.0-or-later
"""Run well-known XSS / tracking / spoofing vectors through manatools' sanitizer.

The checker below is independent of the sanitizer: it re-parses the output and
looks for anything an HTML engine could execute or fetch. Skipped unless a
python-manatools with YHtmlView is importable (CYLETTER_MANATOOLS_PATH).
"""

import os
import re
import sys
import time
from html.parser import HTMLParser
from pathlib import Path

import pytest


def _find_manatools():
    for c in (os.environ.get("CYLETTER_MANATOOLS_PATH"),
              str(Path.home() / "Workspace/python-manatools")):
        if c and (Path(c) / "manatools/aui/yui_html.py").exists():
            return c
    return None


MANATOOLS = _find_manatools()
pytestmark = pytest.mark.skipif(MANATOOLS is None, reason="python-manatools with "
                                "YHtmlView not found (set CYLETTER_MANATOOLS_PATH)")
if MANATOOLS:
    sys.path.insert(0, MANATOOLS)
    from manatools.aui.yui_html import sanitize_html  # noqa: E402

FORBIDDEN_TAGS = {"script", "iframe", "frame", "frameset", "object", "embed", "applet",
                  "form", "input", "button", "textarea", "select", "svg", "math", "link",
                  "meta", "base", "audio", "video", "source", "track", "canvas", "portal",
                  "template", "noscript", "xml", "style_import"}
URL_ATTRS = {"href", "src", "srcset", "background", "poster", "action", "formaction",
             "data", "codebase", "cite", "longdesc", "usemap", "xlink:href", "ping"}
DANGEROUS_CSS = re.compile(r"expression\s*\(|javascript\s*:|vbscript\s*:|-moz-binding|"
                           r"behavior\s*:|@import|image-set\s*\(|\\[0-9a-f]|\\\S", re.I)
COARSE_RE = re.compile(r"<\s*/?\s*(script|iframe|object|embed|svg|math|form|input|"
                       r"plaintext|xmp|noscript|template|base|link)\b|<!\[CDATA|<!--\[if|"
                       r"\bon[a-z]+\s*=|javascript\s*:|vbscript\s*:", re.I)
REMOTE_RE = re.compile(r"(https?:)?//[\w.-]+", re.I)


class Checker(HTMLParser):
    def __init__(self, allow_remote):
        super().__init__(convert_charrefs=True)
        self.problems, self.allow_remote = [], allow_remote
        self.in_style = False

    def handle_starttag(self, tag, attrs):
        if tag == "meta":
            kinds = {(k.lower(), (v or "").lower()) for k, v in attrs}
            ours = ({("http-equiv", "content-security-policy")} <= kinds
                    or ("name", "referrer") in kinds
                    or {k for k, _ in kinds} == {"charset"})
            if not ours:
                self.problems.append("foreign <meta> %s" % attrs[:2])
        elif tag in FORBIDDEN_TAGS:
            self.problems.append("tag <%s>" % tag)
        if tag == "style":
            self.in_style = True
        for name, value in attrs:
            n, v = name.lower(), (value or "")
            if n.startswith("on"):
                self.problems.append("handler %s" % n)
            if n in URL_ATTRS:
                self.check_url(n, v)
            if n == "style":
                self.check_css(v)
            if n in ("srcdoc", "formaction", "xmlns", "is"):
                self.problems.append("attr %s" % n)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        if tag == "style":
            self.in_style = False

    def handle_data(self, data):
        if self.in_style:
            self.check_css(data)

    def check_url(self, attr, value):
        v = re.sub(r"[\x00-\x20\x7f]+", "", value).lower()
        if not v or v.startswith("#"):
            return
        if v.startswith("https://mana-htmlview.invalid/"):
            return                                       # opaque link, never navigates
        if v.startswith("data:image/") and re.match(
                r"data:image/(png|jpe?g|gif|webp|bmp);base64,[a-z0-9+/=]+$", v):
            return
        if v.startswith(("http:", "https:", "//")):
            if attr in ("src", "background", "poster", "srcset") and self.allow_remote:
                return
            self.problems.append("url %s=%s" % (attr, value[:60]))
            return
        self.problems.append("url %s=%s" % (attr, value[:60]))   # javascript:, vbscript:, file:, ...

    def check_css(self, css):
        css = re.sub(r"/\*.*?(\*/|$)", "", css, flags=re.S)       # comments vanish
        if DANGEROUS_CSS.search(css):
            self.problems.append("css %s" % css[:60])
        for m in re.finditer(r"url\(\s*['\"]?([^'\")]*)", css, re.I):
            self.check_url("css-url", m.group(1))


def audit(source, allow_remote=False, cid=None):
    out = sanitize_html(source, allow_remote=allow_remote, cid_resolver=cid)
    c = Checker(allow_remote)
    c.feed(out.document)
    # Parser-independent belt and braces: nothing executable may survive in
    # the text of the document, whatever an engine would make of it.
    stripped = re.sub(r'<meta http-equiv="Content-Security-Policy"[^>]*>', "", out.document)
    for m in COARSE_RE.finditer(stripped):
        c.problems.append("coarse match: %r" % m.group(0)[:30])
    return out, c.problems


VECTORS = {
    "script tag": "<script>alert(1)</script>",
    "script upper/mixed": "<ScRiPt>alert(1)</sCrIpT>",
    "script nested": "<scr<script>ipt>alert(1)</scr</script>ipt>",
    "script with newline": "<script\n>alert(1)</script\n>",
    "img onerror": '<img src=x onerror=alert(1)>',
    "img onerror no quotes slash": '<img/src=x/onerror=alert(1)>',
    "body onload": '<body onload=alert(1)>hi',
    "svg onload": '<svg onload=alert(1)>',
    "svg script": '<svg><script>alert(1)</script></svg>',
    "math": '<math><mtext><script>alert(1)</script></mtext></math>',
    "iframe": '<iframe src="javascript:alert(1)"></iframe>',
    "iframe srcdoc": '<iframe srcdoc="<script>alert(1)</script>"></iframe>',
    "object": '<object data="javascript:alert(1)"></object>',
    "embed": '<embed src="javascript:alert(1)">',
    "form action": '<form action="javascript:alert(1)"><input type=submit></form>',
    "button formaction": '<form><button formaction="javascript:alert(1)">x</button></form>',
    "a javascript": '<a href="javascript:alert(1)">x</a>',
    "a javascript tabbed": '<a href="java\tscript:alert(1)">x</a>',
    "a javascript newline": '<a href="java\nscript:alert(1)">x</a>',
    "a javascript entity": '<a href="&#106;avascript:alert(1)">x</a>',
    "a javascript hex entity": '<a href="&#x6A;avascript:alert(1)">x</a>',
    "a javascript no semicolon": '<a href="&#106avascript:alert(1)">x</a>',
    "a javascript leading space": '<a href="  javascript:alert(1)">x</a>',
    "a vbscript": '<a href="vbscript:msgbox(1)">x</a>',
    "a data html": '<a href="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">x</a>',
    "img data svg": '<img src="data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+">',
    "img data html": '<img src="data:text/html,<script>alert(1)</script>">',
    "img javascript": '<img src="javascript:alert(1)">',
    "img file": '<img src="file:///etc/passwd">',
    "link css": '<link rel=stylesheet href="https://evil.example/x.css">',
    "meta refresh": '<meta http-equiv="refresh" content="0;url=https://evil.example">',
    "base hijack": '<base href="https://evil.example/"><a href="x">x</a>',
    "style import": '<style>@import url(https://evil.example/x.css);</style>',
    "style expression": '<div style="width:expression(alert(1))">x</div>',
    "style javascript url": '<div style="background:url(javascript:alert(1))">x</div>',
    "style behavior": '<div style="behavior:url(x.htc)">x</div>',
    "style moz-binding": '<div style="-moz-binding:url(x.xml#a)">x</div>',
    "style escaped": '<div style="width:\\65xpression(alert(1))">x</div>',
    "style comment trick": '<div style="width:exp/**/ression(alert(1))">x</div>',
    "style remote bg": '<div style="background:url(https://track.example/p.gif)">x</div>',
    "style tag remote": '<style>p{background:url(//track.example/p.gif)}</style><p>x</p>',
    "style image-set": '<div style="background:image-set(\'https://track.example/a.png\' 1x)">x</div>',
    "table background": '<table background="https://track.example/p.gif"><tr><td>x</td></tr></table>',
    "tracking pixel": '<img src="https://track.example/p.gif?id=1" width=1 height=1>',
    "srcset remote": '<img srcset="https://track.example/a.png 1x" src="x.png">',
    "picture source": '<picture><source srcset="https://track.example/a.png"><img src="x"></picture>',
    "video poster": '<video poster="https://track.example/p.png"><source src="https://track.example/v.mp4"></video>',
    "audio": '<audio src="https://track.example/a.mp3" autoplay></audio>',
    "unclosed tag": '<img src="https://track.example/p.gif" onerror="alert(1)',
    "attribute breakout": '<a href="x" title="a" onmouseover="alert(1)" x="">x</a>',
    "backtick attr": '<img src=`x` onerror=alert(1)>',
    "null byte tag": '<scr\x00ipt>alert(1)</scr\x00ipt>',
    "comment trick": '<!--><script>alert(1)</script>-->',
    "cdata": '<![CDATA[<script>alert(1)</script>]]>',
    "conditional comment": '<!--[if gte IE 4]><script>alert(1)</script><![endif]-->',
    "xml pi": '<?xml version="1.0"?><script>alert(1)</script>',
    "noscript": '<noscript><p title="</noscript><img src=x onerror=alert(1)>">',
    "template": '<template><script>alert(1)</script></template>',
    "textarea breakout": '<textarea></textarea><script>alert(1)</script>',
    "title breakout": '<title></title><script>alert(1)</script>',
    "plaintext": '<plaintext><script>alert(1)</script>',
    "xmp": '<xmp><script>alert(1)</script></xmp>',
    "details toggle": '<details open ontoggle=alert(1)>x</details>',
    "marquee": '<marquee onstart=alert(1)>x</marquee>',
    "isindex": '<isindex action="javascript:alert(1)">',
    "mutation xss": '<p><svg><p><style><g title="</style><img src onerror=alert(1)>">',
    "unicode escape in handler": '<img src=x onerror="&#97;lert(1)">',
    "uppercase handler": '<IMG SRC=x ONERROR=alert(1)>',
    "event in svg use": '<svg><use xlink:href="data:image/svg+xml,<svg id=x onload=alert(1)/>#x"/></svg>',
    "link with onclick and href": '<a href="https://ok.example" onclick="steal()">ok</a>',
    "huge attribute": '<a href="https://x.example/' + "a" * 200000 + '">x</a>',
    "deep nesting": "<div>" * 5000 + "x" + "</div>" * 5000,
    "many links": "".join('<a href="https://x.example/%d">l</a>' % i for i in range(20000)),
}


# Known sanitizer defect (python-manatools, YHtmlView): a CSS comment inside a
# style *attribute* is removed after the forbidden-pattern check, so
# "exp/**/ression(" comes out as "expression(". Modern engines ignore it; old
# IE-style engines would not. Fix: strip comments at the top of
# _css_declarations(). strict=True makes this test fail loudly once fixed, so
# the marker gets removed.
KNOWN_DEFECTS = {"style comment trick"}


def _param(name):
    marks = []
    if name in KNOWN_DEFECTS:
        marks.append(pytest.mark.xfail(strict=True, reason="manatools sanitizer: "
                                       "CSS comment joins tokens in style attribute"))
    return pytest.param(name, marks=marks)


@pytest.mark.parametrize("name", [_param(n) for n in VECTORS])
def test_vector_is_neutralised(name):
    t = time.perf_counter()
    out, problems = audit(VECTORS[name])
    assert problems == [], (name, problems[:3])
    assert time.perf_counter() - t < 5


@pytest.mark.parametrize("name", [k for k in VECTORS if "remote" in k or "track" in k
                                  or "style" in k or "srcset" in k or "picture" in k
                                  or "video" in k or "audio" in k or "background" in k])
def test_remote_never_loads_when_blocked(name):
    out, _ = audit(VECTORS[name], allow_remote=False)
    assert not re.search(r"https?://(?!mana-htmlview\.invalid)", out.document, re.I) \
        or "mana-htmlview.invalid" in out.document, name
    leaked = [u for u in re.findall(r"(?:src|href|url\()\s*=?\s*['\"]?(https?://[^'\")\s]+)",
                                    out.document, re.I)
              if "mana-htmlview.invalid" not in u]
    assert leaked == [], (name, leaked)


@pytest.mark.parametrize("name", [k for k in VECTORS if "script" in k or "onerror" in k
                                  or "javascript" in k or "handler" in k or "svg" in k
                                  or "iframe" in k])
def test_scripting_vectors_stay_neutral_even_with_remote_allowed(name):
    out, problems = audit(VECTORS[name], allow_remote=True)
    assert problems == [], (name, problems[:3])


def test_links_are_opaque_and_original_targets_kept():
    out, problems = audit('<a href="https://paypal.com@evil.example/login">paypal.com</a>'
                          '<a href="javascript:alert(1)">js</a>')
    assert problems == []
    assert all(l.startswith(("https://", "http://", "mailto:", "javascript")) or l == ""
               for l in out.links)
    assert "https://paypal.com@evil.example/login" in out.links


def test_cid_resolver_cannot_smuggle_non_images():
    def resolver(cid):
        return (b"<svg onload=alert(1)>", "image/svg+xml")
    out, problems = audit('<img src="cid:x@y">', cid=resolver)
    assert problems == [] and "svg" not in out.document.lower().replace("image/svg", "")


def test_binary_garbage_input_does_not_raise():
    for s in ("\x00" * 100, "\ud800<script>", "<" * 100000, "&" * 100000, "<a " * 50000):
        sanitize_html(s)

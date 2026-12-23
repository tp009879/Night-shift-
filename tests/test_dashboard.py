"""The dashboard shows text that attackers chose, so most of these tests are hostile."""

import base64
import hashlib
import re
from html.parser import HTMLParser

import pytest

from nightshift.config import DEFAULT_LOCATIONS, load_config
from nightshift.dashboard import build_dashboard
from nightshift.engine import scan
from nightshift.geo import Locations
from nightshift.safe_text import Html, element, visible

PAYLOADS = [
    "<script>alert(1)</script>",
    "\"><img src=x onerror=alert(1)>",
    "' onmouseover='alert(1)",
    "</style><script>alert(1)</script>",
    "</code></details><svg/onload=alert(1)>",
    "<a href=\"javascript:alert(1)\">click</a>",
    "&lt;script&gt;alert(1)&lt;/script&gt;",
    "\u202e\u2066gpj.exe\x1b[2J\x00\ud800",
]
ALLOWED_TAGS = set("""html head meta title style body header main footer section nav div p span h1 h2 h4 a ul ol li
    table caption thead tbody tr th td details summary fieldset legend label input code svg rect""".split())


class Page(HTMLParser):
    """Reads a page the way a browser would and records what is really in it."""

    def __init__(self, text):
        super().__init__()
        self.tags, self.attributes, self.text = [], [], ""
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attributes += [(tag, name, value) for name, value in attrs]

    def handle_data(self, data):
        self.text += data


def check_nothing_was_injected(html):
    page = Page(html)
    assert set(page.tags) <= ALLOWED_TAGS, set(page.tags) - ALLOWED_TAGS
    for tag, name, value in page.attributes:
        assert not name.startswith("on") and name not in ("src", "style", "srcdoc"), (tag, name, value)
        if name == "href":
            assert value.startswith(("#", "https://attack.mitre.org/techniques/T")), value
    assert page.tags.count("style") == 1
    return page


def scan_folder(folder):
    return scan(folder, load_config(), Locations.load(DEFAULT_LOCATIONS))


@pytest.mark.parametrize("payload", PAYLOADS[:-1])
def test_hostile_username_goes_through_the_whole_pipeline_harmlessly(payload, tmp_path):
    line = "Nov  4 08:15:{:02d} web-01 sshd[1]: Failed password for invalid user {} from 203.0.113.9 port 1 ssh2\n"
    (tmp_path / "auth.log").write_text("".join(line.format(i, payload) for i in range(20)), encoding="utf-8")
    result = scan_folder(tmp_path)
    assert len(result["alerts"]) == 1
    page = check_nothing_was_injected(build_dashboard(result))
    assert payload in page.text             # shown to the reader as plain text


@pytest.mark.parametrize("payload", PAYLOADS)
def test_every_text_field_is_escaped(payload, simulated):
    """Pretend an attacker controlled every single word in the saved scan."""
    result = scan_folder(simulated[0] / "logs")
    clean_tags = Page(build_dashboard(result)).tags
    for item in result["files"]:
        item["file"] = payload
    for rule in result["rules"]:
        rule["title"] = payload
    for attacker in result["attackers"]:
        attacker.update(ip=payload, location=payload)
    for alert in result["alerts"]:
        alert.update(title=payload, explanation=payload, next_step=payload, users=[payload], hosts=[payload])
        for item in alert["evidence"]:
            item.update(file=payload, text=payload)
    html = build_dashboard(result)
    page = check_nothing_was_injected(html)
    assert page.tags == clean_tags          # not one element more or less than before
    html.encode("utf-8")


def test_scorecard_text_is_escaped(simulated):
    result = scan_folder(simulated[0] / "logs")
    bad = PAYLOADS[0]
    card = {
        "rules": [{"id": "x", "title": bad, "status": "on", "hidden": 1, "caught": 0, "missed": 1, "false_alarms": 0}],
        "totals": {"caught": 0, "hidden": 1, "false_alarms": 0, "alerts": 1},
        "by_style": {bad: {"hidden": 1, "caught": 0}},
        "missed": [{"rule": bad, "attack": bad, "style": bad, "story": bad, "start": bad}],
        "verdicts": {result["alerts"][0]["id"]: {"verdict": "caught", "why": bad}},
    }
    assert bad in check_nothing_was_injected(build_dashboard(result, card)).text


def test_browser_is_told_to_refuse_scripts_and_the_internet(simulated):
    html = build_dashboard(scan_folder(simulated[0] / "logs"))
    policy = next(v for _, n, v in Page(html).attributes if n == "content" and "default-src" in v)
    assert "default-src 'none'" in policy and "script" not in policy
    style = re.search(r"<style>(.*?)</style>", html, re.DOTALL).group(1)
    digest = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
    assert f"'sha256-{digest}'" in policy           # or the browser would drop our own styles
    assert set(re.findall(r"url\(([^;)]*)", style)) == {"data:font/woff2"}


def test_every_link_inside_the_page_goes_somewhere(simulated):
    page = Page(build_dashboard(scan_folder(simulated[0] / "logs")))
    ids = [value for _, name, value in page.attributes if name == "id"]
    assert len(ids) == len(set(ids))
    for _, name, value in page.attributes:
        if name == "href" and value.startswith("#"):
            assert value[1:] in ids


def test_empty_and_quiet_logs_still_make_a_page(tmp_path):
    assert "Nothing suspicious found" in build_dashboard(scan_folder(tmp_path))
    (tmp_path / "auth.log").write_text("Nov  4 08:15:01 a sshd[1]: Accepted password for bob from 192.0.2.10 port 1 ssh2\n")
    html = build_dashboard(scan_folder(tmp_path))
    assert "Nothing suspicious found" in html and "no scorecard" in html


def test_invisible_characters_become_visible():
    assert visible("a\x1b[31mb") == "a\\u001b[31mb"
    assert visible("abc\u202e") == "abc\\u202e"
    assert visible("São Paulo") == "São Paulo"


def test_element_escapes_by_default():
    assert element("a", "<b>", href='"x"') == '<a href="&quot;x&quot;">&lt;b&gt;</a>'
    assert element("p", Html("<b>ok</b>")) == "<p><b>ok</b></p>"
    assert element("td", "x", title=Html('"><script>')) == '<td title="&quot;&gt;&lt;script&gt;">x</td>'

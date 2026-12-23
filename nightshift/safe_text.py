"""Makes untrusted log text safe to show, in HTML and in a terminal.

Attackers choose some of the text in a login log, usernames above all. Two risks:

1. HTML. A username like <script>...</script> would run in the browser of
   whoever opens the report. So every piece of text goes through escape().
2. Invisible characters. Some can move the cursor in a terminal, or make text
   read backwards to disguise it. So those are shown as visible codes instead.
"""

import html
import unicodedata

# Cc: control characters   Cf: invisible formatting, such as right-to-left override
# Cs: broken halves of characters   Zl, Zp: unusual line breaks
HIDDEN_CATEGORIES = {"Cc", "Cf", "Cs", "Zl", "Zp"}


def visible(text):
    """Replace invisible characters with codes such as \\u202e."""
    text = str(text)
    if text.isascii() and text.isprintable():
        return text
    return "".join(
        f"\\u{ord(c):04x}" if unicodedata.category(c) in HIDDEN_CATEGORIES else c for c in text)


class Html(str):
    """Text that is already safe HTML. Only element() should create this."""


def escape(text):
    """Turn any text into safe HTML. Html objects pass through unchanged."""
    return text if isinstance(text, Html) else Html(html.escape(visible(text), quote=True))


def element(tag, *children, **attributes):
    """Build one HTML element. Everything inside is escaped unless it is Html.

        element("a", "click <me>", href="#top")  ->  <a href="#top">click &lt;me&gt;</a>

    Because escaping is the default, forgetting about it is safe.
    Write class_ and http_equiv for names Python cannot use directly.
    """
    parts = []
    for name, value in attributes.items():
        name = name.rstrip("_").replace("_", "-")
        if value is True:
            parts.append(f" {name}")
        elif value is not None and value is not False:
            # Attributes are always escaped, even if someone passes Html.
            parts.append(f' {name}="{html.escape(visible(value), quote=True)}"')
    opening = f"<{tag}{''.join(parts)}>"
    if tag in ("meta", "input", "br"):
        return Html(opening)
    return Html(opening + "".join(escape(child) for child in children) + f"</{tag}>")


def join(items):
    return Html("".join(escape(item) for item in items))

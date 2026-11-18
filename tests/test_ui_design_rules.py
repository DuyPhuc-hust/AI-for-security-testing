"""Checks the parts of the UI design guidance that a machine can check (see docs/ui_design_principles.md)."""
import re
from pathlib import Path

STATIC = Path(__file__).resolve().parent.parent / "secai" / "static"
CSS = (STATIC / "app.css").read_text(encoding="utf-8")
JS = (STATIC / "app.js").read_text(encoding="utf-8")
HTML = (STATIC / "index.html").read_text(encoding="utf-8")


def _tokens(block: str) -> dict:
    return dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})", block))


def _blocks():
    light = re.search(r":root \{(.*?)\n\}", CSS, re.S).group(1)
    dark = re.search(r"prefers-color-scheme: dark\) \{\s*:root:not\(\[data-theme=\"light\"\]\) \{(.*?)\}", CSS, re.S).group(1)
    lt = _tokens(light)
    dk = {**lt, **_tokens(dark)}
    return lt, dk


def _lum(hexc):
    def ch(v):
        v /= 255
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
    r, g, b = (int(hexc[i:i + 2], 16) for i in (1, 3, 5))
    return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b)


def _ratio(a, b):
    la, lb = sorted((_lum(a), _lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


TEXT_PAIRS = [("ink", "bg"), ("ink", "surface"), ("ink-2", "bg"), ("ink-2", "surface"), ("ink-2", "surface-2"), ("ink-2", "code-bg"),
              ("accent", "surface"), ("accent", "accent-soft"), ("accent-ink", "accent"),
              ("ok", "ok-soft"), ("warn", "warn-soft"), ("bad", "bad-soft"), ("crit", "crit-soft"),
              ("ok", "surface"), ("warn", "surface"), ("bad", "surface")]


def test_text_contrast_is_at_least_aa_in_both_themes():
    for name, theme in zip(("light", "dark"), _blocks()):
        for fg, bg in TEXT_PAIRS:
            assert _ratio(theme[fg], theme[bg]) >= 4.5, (name, fg, bg, _ratio(theme[fg], theme[bg]))


def test_control_borders_are_visible_against_their_surface():
    for name, theme in zip(("light", "dark"), _blocks()):
        for bg in ("surface", "bg"):
            assert _ratio(theme["input-border"], theme[bg]) >= 3.0, (name, bg)


def test_no_ai_slop_tells_in_css():
    assert "linear-gradient" not in CSS and "radial-gradient" not in CSS
    assert "uppercase" not in CSS            # tracked ALL-CAPS labels
    for sel in re.findall(r"([^{}]+)\{[^}]*box-shadow", CSS):
        assert re.search(r"menu-pop|dialog", sel), f"shadow on a surface: {sel.strip()}"


def test_motion_and_focus_are_handled():
    assert "prefers-reduced-motion" in CSS and ":focus-visible" in CSS
    assert re.search(r"input\[type=checkbox\]\s*\{[^}]*width:\s*18px[^}]*margin:\s*3px", CSS)   # 24px hit area


def test_fonts_are_same_origin_and_present():
    for url in re.findall(r'url\("([^"]+)"\)', CSS):
        assert not url.startswith(("http", "//")), url
        assert (STATIC / url).is_file(), url


def test_no_decorative_punctuation_in_visible_strings():
    for token in ("▾", " — ", " · "):
        assert token not in JS.replace("// ", ""), token
    assert 'class="logo"' not in HTML and "<span class=\"logo\"" not in HTML


def test_dialog_cancel_skips_form_validation():
    # a required field left empty must not stop Cancel from closing the dialog
    assert re.search(r'value: "cancel", formnovalidate: true', JS)

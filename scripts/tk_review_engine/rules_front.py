"""Phase 3b front-end rules: accessible controls (F1), no hard-coded hosts (F3), no inline colours (F4).

WHAT:       F1 — an added <img> has alt, an <input> has a label (label for= / aria-label / aria-labelledby / title /
            wrapping <label>), a <button> has text or a label. F3 — shipped front-end code names no localhost, loopback
            or IP:port address. F4 — an added inline style sets no literal colour (hex / rgb / hsl).
WHY:        Code standard spec F1, F3, F4 + A3b, A12 step 4 (phase 3b). Owner 01/12/2026: follow the international
            standard — WCAG 2.2 for F1 / F4, Twelve-Factor Config for F3.
RUNS WHEN:  engine.review(), once per change, over front-end files (config frontend_suffixes) that are not tests.
AFFECTS:    Reads changed files under ctx.root. Writes nothing.
CAUTION:    There is no HTML / JS syntax tree here (spec A0.6): tags are found by regex over the whole new file, so
            F1 is SURE only in .html / .htm and SUSPECT in script / component files (templates built at run time).
            F3 skips comment lines; a host built from parts ("local" + "host") is not seen.
CHANGED:    2026-12-03 · LilCheesy · code standard phase 3b · new
"""
from __future__ import annotations

import fnmatch
import re
from pathlib import PurePosixPath
from typing import List, Optional, Tuple

from .core import BLOCK, SURE, SUSPECT, WARN, Context, Evidence, Finding
from .diff_model import FileDiff
from .rules_data import _read
from .rules_hygiene import _excluded, _is_test
from .rules_text import ChangeRule

TAG = re.compile(r"<(img|input|button)\b([^>]*)>", re.I | re.S)
HOST = re.compile(r"\blocalhost\b|\b127\.0\.0\.1\b|\b0\.0\.0\.0\b|\b\d{1,3}(?:\.\d{1,3}){3}:\d+")
COLOUR = re.compile(r"style\s*=\s*[\"'][^\"']*\b(?:color|background(?:-color)?|border(?:-color)?|fill|stroke)\s*:\s*"
                    r"(#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\()", re.I)
COMMENT_START = ("//", "/*", "*", "<!--", "#")
NO_LABEL_TYPES = ("hidden", "submit", "button", "reset")
HTML_SUFFIXES = (".html", ".htm")


def _frontend(d: FileDiff, ctx: Context) -> bool:
    """WHAT:       True for a changed, shipped front-end file (suffix in frontend_suffixes, not a test, not excluded).
    WHY:          F rules judge only what reaches the browser.
    RUNS WHEN:    every rule here, per file.
    PARAMS:       d: file diff; ctx: run context.
    RETURNS:      bool.
    TEST:         tests/test_review_rules_phase3b.py::test_f_rules_skip_docs_pages
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new · docs pages excluded (frontend_exclude, backtest)"""
    suffix = PurePosixPath(d.path).suffix.lower()
    docs = any(fnmatch.fnmatch(d.path, g) for g in ctx.config["frontend_exclude"])  # reports are not shipped UI
    return d.status != "deleted" and suffix in ctx.config["frontend_suffixes"] and not _is_test(d.path) \
        and not _excluded(d.path, ctx) and not docs


class AccessibleControl(ChangeRule):
    """WHAT:       F1 (see module docstring).
    WHY:          spec F1: a screen reader reads an unlabeled image / field / button as nothing; the user is stuck.
    RUNS WHEN:    engine.review(), once.
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    id = "F1"
    group = "F"
    severity = WARN
    certainty = SURE
    algorithm = "tag regex over the new file; tags starting on added lines; alt / label / text attribute checks"
    standard = "WCAG 2.2 SC 1.1.1 Non-text Content, 1.3.1 Info and Relationships, 4.1.2 Name, Role, Value"
    title = "images, fields and buttons have a text alternative"

    def detect_change(self, ctx: Context) -> List[Finding]:
        out: List[Finding] = []
        for d in (d for d in ctx.diff_files if _frontend(d, ctx)):
            text = _read(ctx, d.path)
            sure = SURE if PurePosixPath(d.path).suffix.lower() in HTML_SUFFIXES else SUSPECT
            for m in TAG.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                why = _missing_name(m, text) if line in d.added else None
                if why:
                    out.append(self.make(d.path, line, [Evidence(1, d.path, line, m.group(0)[:120], "DECL")], why,
                                         "Give it a text alternative: alt=\"…\" (alt=\"\" if decorative), a <label "
                                         "for=…>, aria-label, or visible button text.", certainty=sure))
        return out


def _missing_name(m: re.Match, text: str) -> Optional[str]:
    """WHAT:       the WCAG reason a matched tag has no accessible name, or None.
    WHY:          spec A3b F1 — one check per tag kind.
    RUNS WHEN:    AccessibleControl.detect_change(), per tag on an added line.
    PARAMS:       m: TAG match; text: whole file text.
    RETURNS:      reason or None.
    TEST:         tests/test_review_rules_phase3b.py::test_f1_img_input_button_without_text_warn
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    tag, attrs = m.group(1).lower(), m.group(2)
    if re.search(r"\b(aria-label|aria-labelledby|title)\s*=", attrs, re.I) and tag != "img":
        return None
    if tag == "img":
        return None if re.search(r"\balt\s*=", attrs, re.I) else "WCAG 1.1.1: <img> has no alt text."
    if tag == "input":
        return _input_reason(attrs, text, m.start())
    end = text.find("</button>", m.end())
    inner = re.sub(r"<[^>]*>", "", text[m.end():end] if end >= 0 else "")
    return None if inner.strip() else "WCAG 4.1.2: <button> has no text or label."


def _input_reason(attrs: str, text: str, start: int) -> Optional[str]:
    """WHAT:       WCAG reason for an <input> without a label, or None (hidden / button-like types need none).
    WHY:          WCAG 1.3.1 / 4.1.2; split from _missing_name for the complexity limit (spec C7).
    RUNS WHEN:    _missing_name() for inputs.
    PARAMS:       attrs: the input's attributes; text: file text; start: offset of the tag.
    RETURNS:      reason or None.
    TEST:         tests/test_review_rules_phase3b.py::test_f1_img_input_button_without_text_warn
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    kind = re.search(r"\btype\s*=\s*[\"']?(\w+)", attrs, re.I)
    if (kind and kind.group(1).lower() in NO_LABEL_TYPES) or _labelled(attrs, text, start):
        return None
    return "WCAG 1.3.1 / 4.1.2: <input> has no label."


def _labelled(attrs: str, text: str, start: int) -> bool:
    """WHAT:       True when an <input> is named by <label for="its id"> or sits inside an open <label>.
    WHY:          the two label forms of WCAG technique H44.
    RUNS WHEN:    _missing_name() for inputs.
    PARAMS:       attrs: the input's attributes; text: file text; start: offset of the input tag.
    RETURNS:      bool.
    TEST:         tests/test_review_rules_phase3b.py::test_f1_img_input_button_without_text_warn
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    ident = re.search(r"\bid\s*=\s*[\"']([^\"']+)[\"']", attrs)
    if ident and re.search(rf"<label\b[^>]*\bfor\s*=\s*[\"']{re.escape(ident.group(1))}[\"']", text, re.I):
        return True
    before = text[:start].lower()
    return before.rfind("<label") > before.rfind("</label>")


class NoHardcodedHost(ChangeRule):
    """WHAT:       F3 (see module docstring).
    WHY:          spec F3: a shipped page that calls localhost works on the developer's machine only.
    RUNS WHEN:    engine.review(), once.
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    id = "F3"
    group = "F"
    severity = BLOCK
    certainty = SURE
    algorithm = "regex localhost | 127.0.0.1 | 0.0.0.0 | IPv4:port on added non-comment lines of shipped front-end files"
    standard = "The Twelve-Factor App, III. Config (deploy-specific values come from config, not code)"
    title = "no hard-coded hosts in shipped front-end code"

    def detect_change(self, ctx: Context) -> List[Finding]:
        return [self.make(d.path, ln, [Evidence(1, d.path, ln, t.strip(), "SINK")],
                          f"`{m.group(0)}` is hard-coded in shipped front-end code: every other deployment calls the "
                          "wrong host.", "Use a relative URL (/api/…) or a value from runtime config.")
                for d in ctx.diff_files if _frontend(d, ctx) for ln, t, m in _host_lines(d)]


def _host_lines(d: FileDiff) -> List[Tuple[int, str, re.Match]]:
    """WHAT:       (line, text, match) for added non-comment lines naming a host address.
    WHY:          spec F3 — comment lines are not shipped behaviour; kept apart so detect_change() stays one expression.
    RUNS WHEN:    NoHardcodedHost.detect_change(), per front-end file.
    PARAMS:       d: file diff.
    RETURNS:      sorted list.
    TEST:         tests/test_review_rules_phase3b.py::test_f3_localhost_and_ip_in_frontend_block
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    return [(ln, t, m) for ln, t in sorted(d.added.items()) if not t.lstrip().startswith(COMMENT_START)
            for m in [HOST.search(t)] if m]


class NoInlineColour(ChangeRule):
    """WHAT:       F4 (see module docstring).
    WHY:          spec F4: a literal colour ignores the light / dark theme and can drop below the contrast minimum.
    RUNS WHEN:    engine.review(), once.
    CHANGED:      2026-12-03 · LilCheesy · code standard phase 3b · new"""
    id = "F4"
    group = "F"
    severity = WARN
    certainty = SURE
    algorithm = "regex: style=\"… color|background|border|fill|stroke: #hex | rgb( | hsl(\" on added lines"
    standard = "WCAG 2.2 SC 1.4.3 Contrast (Minimum), 1.4.11 Non-text Contrast; W3C CSS Custom Properties"
    title = "no literal colours in inline styles"

    def detect_change(self, ctx: Context) -> List[Finding]:
        return [self.make(d.path, ln, [Evidence(1, d.path, ln, t.strip()[:120], "DECL")],
                          f"Inline colour `{m.group(1)}` bypasses the theme: in dark mode it can become unreadable.",
                          "Use a theme variable (color: var(--fg)) or a class from the stylesheet.")
                for d in ctx.diff_files if _frontend(d, ctx)
                for ln, t in sorted(d.added.items()) for m in [COLOUR.search(t)] if m]


CHANGE_RULES = [AccessibleControl, NoHardcodedHost, NoInlineColour]

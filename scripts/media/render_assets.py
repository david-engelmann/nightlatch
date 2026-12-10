#!/usr/bin/env python3
"""Deterministic brand SVG, icon PNG, social preview PNG, and real-output demo GIF generator for nightlatch."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import xml.etree.ElementTree as ET

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCS_MEDIA = REPO_ROOT / "docs" / "media"
DOCS_ASSETS = REPO_ROOT / "docs" / "assets"
VERSION = "0.5.0"
VERSION_TAG = f"v{VERSION}"

THEMES = {
    "dark": {
        "bg0": "#0b101b",
        "bg1": "#0f172a",
        "bg2": "#0b1120",
        "surface": "#151f32",
        "surface2": "#131c2e",
        "frame": "#243247",
        "stroke": "#334155",
        "title": "#f8fafc",
        "head": "#e2e8f0",
        "body": "#cbd5e1",
        "muted": "#94a3b8",
        "accent": "#10b981",
        "accent2": "#38bdf8",
        "green_bg": "#0c291a",
        "green_ink": "#6ee7b7",
        "blue_bg": "#0d2538",
        "blue_ink": "#7dd3fc",
        "teal_bg": "#112625",
        "teal_ink": "#5eead4",
        "red_bg": "#311217",
        "red_ink": "#fca5a5",
        "purple_bg": "#1e1538",
        "purple_ink": "#ddd6fe",
        "amber_bg": "#2a2009",
        "amber_ink": "#fde68a",
    },
    "light": {
        "bg0": "#f8fafc",
        "bg1": "#f1f5f9",
        "bg2": "#e2e8f0",
        "surface": "#ffffff",
        "surface2": "#f1f5f9",
        "frame": "#cbd5e1",
        "stroke": "#cbd5e1",
        "title": "#0f172a",
        "head": "#1e293b",
        "body": "#334155",
        "muted": "#475569",
        "accent": "#059669",
        "accent2": "#0284c7",
        "green_bg": "#ecfdf5",
        "green_ink": "#047857",
        "blue_bg": "#f0f9ff",
        "blue_ink": "#0369a1",
        "teal_bg": "#f0fdfa",
        "teal_ink": "#0f766e",
        "red_bg": "#fef2f2",
        "red_ink": "#b91c1c",
        "purple_bg": "#f5f3ff",
        "purple_ink": "#6d28d9",
        "amber_bg": "#fffbeb",
        "amber_ink": "#b45309",
    },
}

FONT_SANS = 'ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif'
FONT_MONO = 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace'


def _latch_glyph(tx: float, ty: float, accent: str, bg: str) -> str:
    return (
        f'  <rect x="{tx}" y="{ty}" width="84" height="84" rx="20" fill="{bg}" stroke="{accent}" stroke-width="2"/>\n'
        f'  <rect x="{tx + 19}" y="{ty + 37}" width="46" height="31" rx="7" fill="none" stroke="{accent}" stroke-width="3.2"/>\n'
        f'  <path d="M {tx + 28} {ty + 37} L {tx + 28} {ty + 27} A 14 14 0 0 1 {tx + 56} {ty + 27} L {tx + 56} {ty + 37}" '
        f'fill="none" stroke="{accent}" stroke-width="3.2" stroke-linecap="round"/>\n'
        f'  <circle cx="{tx + 42}" cy="{ty + 50}" r="4.2" fill="{accent}"/>\n'
        f'  <path d="M {tx + 42} {ty + 53} L {tx + 42} {ty + 60}" stroke="{accent}" stroke-width="3.2" stroke-linecap="round"/>'
    )


def render_lockup_svg(mode: str) -> str:
    p = THEMES[mode]
    glyph = _latch_glyph(34, 34, p["accent"], p["green_bg"])
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 168" width="960" height="168" role="img" aria-label="nightlatch {VERSION_TAG} brand lockup">
  <defs>
    <linearGradient id="nl-lk-bg-{mode}" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="{p['bg0']}"/>
      <stop offset="55%" stop-color="{p['bg1']}"/>
      <stop offset="100%" stop-color="{p['bg2']}"/>
    </linearGradient>
    <linearGradient id="nl-lk-acc-{mode}" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="{p['accent']}"/>
      <stop offset="100%" stop-color="{p['accent2']}"/>
    </linearGradient>
    <pattern id="nl-lk-grid-{mode}" width="24" height="24" patternUnits="userSpaceOnUse">
      <circle cx="2" cy="2" r="1" fill="{p['muted']}" fill-opacity="0.12"/>
    </pattern>
  </defs>
  <rect x="4" y="4" width="952" height="160" rx="18" fill="url(#nl-lk-bg-{mode})" stroke="{p['frame']}" stroke-width="1.5"/>
  <rect x="4" y="4" width="952" height="160" rx="18" fill="url(#nl-lk-grid-{mode})"/>
  <path d="M 24 4.75 L 936 4.75" stroke="url(#nl-lk-acc-{mode})" stroke-width="2.5" stroke-linecap="round"/>

{glyph}

  <text x="142" y="78" font-family='{FONT_SANS}' font-size="44" font-weight="800" fill="{p['title']}" letter-spacing="-1.2">nightlatch</text>
  <rect x="358" y="49" width="76" height="26" rx="13" fill="{p['green_bg']}" stroke="{p['accent']}" stroke-width="1.2"/>
  <text x="396" y="66" text-anchor="middle" font-family='{FONT_MONO}' font-size="13" font-weight="700" fill="{p['green_ink']}">{VERSION_TAG}</text>

  <text x="142" y="114" font-family='{FONT_SANS}' font-size="17" font-weight="500" fill="{p['muted']}">Sealed credential broker issuing short-lived scoped tokens.</text>

  <rect x="646" y="42" width="280" height="32" rx="10" fill="{p['green_bg']}" stroke="{p['green_ink']}" stroke-width="1"/>
  <text x="786" y="62" text-anchor="middle" font-family='{FONT_MONO}' font-size="12.5" font-weight="700" fill="{p['green_ink']}">1.9 us open | 2.6 us seal</text>
  <rect x="646" y="88" width="280" height="32" rx="10" fill="{p['blue_bg']}" stroke="{p['blue_ink']}" stroke-width="1"/>
  <text x="786" y="108" text-anchor="middle" font-family='{FONT_MONO}' font-size="12.5" font-weight="700" fill="{p['blue_ink']}">Zero tokens in stdout | Fails closed</text>
</svg>
"""


def render_how_it_works_svg(mode: str) -> str:
    p = THEMES[mode]
    stages = [
        ("1. SEAL VAULT", "XChaCha20-Poly1305", "2.6 us seal", p["green_bg"], p["green_ink"], p["accent"]),
        ("2. KEY CUSTODY", "OS Keychain or Argon2id", "85.0 ms KDF", p["teal_bg"], p["teal_ink"], p["teal_ink"]),
        ("3. MINT GRANT", "Scoped TTL + SHA-256", "Token hash only", p["blue_bg"], p["blue_ink"], p["accent2"]),
        ("4. REDEEM CALL", "Scope + TTL + revoke check", "1.9 us open", p["purple_bg"], p["purple_ink"], p["purple_ink"]),
        ("5. CUTOFF &amp; AUDIT", "1-command run kill + log", "Locked JSON", p["red_bg"], p["red_ink"], p["red_ink"]),
    ]
    cards = []
    for idx, (title, sub, metric, bg, ink, border) in enumerate(stages):
        x = 32 + idx * 230
        cards.append(
            f'  <rect x="{x}" y="94" width="210" height="214" rx="14" fill="{p["surface"]}" stroke="{border}" stroke-width="1.4"/>\n'
            f'  <rect x="{x + 14}" y="112" width="182" height="30" rx="8" fill="{bg}"/>\n'
            f'  <text x="{x + 105}" y="131" text-anchor="middle" font-family=\'{FONT_MONO}\' font-size="12" font-weight="700" fill="{ink}">{title}</text>\n'
            f'  <text x="{x + 105}" y="178" text-anchor="middle" font-family=\'{FONT_SANS}\' font-size="14" font-weight="600" fill="{p["head"]}">{sub}</text>\n'
            f'  <rect x="{x + 22}" y="246" width="166" height="34" rx="17" fill="{p["surface2"]}" stroke="{p["stroke"]}" stroke-width="1"/>\n'
            f'  <text x="{x + 105}" y="267" text-anchor="middle" font-family=\'{FONT_MONO}\' font-size="12" font-weight="600" fill="{p["body"]}">{metric}</text>'
        )
        if idx < 4:
            ax1 = x + 212
            ax2 = x + 228
            cards.append(
                f'  <line x1="{ax1}" y1="201" x2="{ax2}" y2="201" stroke="{p["accent"]}" stroke-width="2" stroke-linecap="round"/>'
            )
    body = "\n".join(cards)
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 350" width="1200" height="350" role="img" aria-label="nightlatch five-stage custody and grant pipeline">
  <defs>
    <linearGradient id="nl-hw-bg-{mode}" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="{p['bg0']}"/>
      <stop offset="55%" stop-color="{p['bg1']}"/>
      <stop offset="100%" stop-color="{p['bg2']}"/>
    </linearGradient>
    <pattern id="nl-hw-grid-{mode}" width="24" height="24" patternUnits="userSpaceOnUse">
      <circle cx="2" cy="2" r="1" fill="{p['muted']}" fill-opacity="0.12"/>
    </pattern>
  </defs>
  <rect x="4" y="4" width="1192" height="342" rx="18" fill="url(#nl-hw-bg-{mode})" stroke="{p['frame']}" stroke-width="1.5"/>
  <rect x="4" y="4" width="1192" height="342" rx="18" fill="url(#nl-hw-grid-{mode})"/>
  <text x="34" y="44" font-family='{FONT_SANS}' font-size="22" font-weight="700" fill="{p['title']}">How Nightlatch Separates Secrets from Agent Prompts</text>
  <text x="34" y="68" font-family='{FONT_SANS}' font-size="14" fill="{p['muted']}">Authenticated XChaCha20-Poly1305 custody, SHA-256 token digests, and exclusive-flock atomic state updates.</text>
{body}
</svg>
"""


def render_custody_envelope_svg(mode: str) -> str:
    p = THEMES[mode]
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 330" width="1200" height="330" role="img" aria-label="nightlatch envelope and custody model">
  <defs>
    <linearGradient id="nl-ce-bg-{mode}" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="{p['bg0']}"/>
      <stop offset="55%" stop-color="{p['bg1']}"/>
      <stop offset="100%" stop-color="{p['bg2']}"/>
    </linearGradient>
    <pattern id="nl-ce-grid-{mode}" width="24" height="24" patternUnits="userSpaceOnUse">
      <circle cx="2" cy="2" r="1" fill="{p['muted']}" fill-opacity="0.12"/>
    </pattern>
  </defs>
  <rect x="4" y="4" width="1192" height="322" rx="18" fill="url(#nl-ce-bg-{mode})" stroke="{p['frame']}" stroke-width="1.5"/>
  <rect x="4" y="4" width="1192" height="322" rx="18" fill="url(#nl-ce-grid-{mode})"/>
  <text x="34" y="44" font-family='{FONT_SANS}' font-size="22" font-weight="700" fill="{p['title']}">Sealed Envelope &amp; Custody Isolation (nightlatch-envelope/1)</text>
  <text x="34" y="68" font-family='{FONT_SANS}' font-size="14" fill="{p['muted']}">Every state file commits its header bytes as XChaCha20-Poly1305 AAD and enforces 0600 permissions before decode.</text>

  <rect x="34" y="96" width="356" height="196" rx="14" fill="{p['surface']}" stroke="{p['accent']}" stroke-width="1.4"/>
  <rect x="52" y="114" width="320" height="28" rx="8" fill="{p['green_bg']}"/>
  <text x="212" y="132" text-anchor="middle" font-family='{FONT_MONO}' font-size="12" font-weight="700" fill="{p['green_ink']}">CUSTODY ROUTES</text>
  <text x="52" y="172" font-family='{FONT_SANS}' font-size="14" font-weight="600" fill="{p['head']}">Two zero-plaintext key paths</text>
  <text x="52" y="198" font-family='{FONT_MONO}' font-size="12" fill="{p['body']}">keychain  -> OS keychain custody</text>
  <text x="52" y="220" font-family='{FONT_MONO}' font-size="12" fill="{p['body']}">passphrase -> Argon2id 64 MiB t=3</text>
  <text x="52" y="242" font-family='{FONT_MONO}' font-size="12" fill="{p['body']}">rekey     -> atomic temp + fsync</text>
  <text x="52" y="270" font-family='{FONT_MONO}' font-size="11.5" fill="{p['muted']}">Zeroize buffers on drop</text>

  <rect x="422" y="96" width="356" height="196" rx="14" fill="{p['surface']}" stroke="{p['accent2']}" stroke-width="1.4"/>
  <rect x="440" y="114" width="320" height="28" rx="8" fill="{p['blue_bg']}"/>
  <text x="600" y="132" text-anchor="middle" font-family='{FONT_MONO}' font-size="12" font-weight="700" fill="{p['blue_ink']}">CHILD INJECTION &amp; SCRUB</text>
  <text x="440" y="172" font-family='{FONT_SANS}' font-size="14" font-weight="600" fill="{p['head']}">Secrets bypass shell &amp; stdout</text>
  <text x="440" y="200" font-family='{FONT_MONO}' font-size="12.5" fill="{p['green_ink']}">redeem --env VAR -- cmd -&gt; injects once</text>
  <text x="440" y="224" font-family='{FONT_MONO}' font-size="12.5" fill="{p['amber_ink']}">strips NIGHTLATCH_* vars before exec</text>
  <text x="440" y="248" font-family='{FONT_MONO}' font-size="12.5" fill="{p['red_ink']}">explain &amp; mcp -&gt; never touch raw key</text>
  <text x="440" y="272" font-family='{FONT_MONO}' font-size="11.5" fill="{p['muted']}">Strict grant scope equality guard</text>

  <rect x="810" y="96" width="356" height="196" rx="14" fill="{p['surface']}" stroke="{p['teal_ink']}" stroke-width="1.4"/>
  <rect x="828" y="114" width="320" height="28" rx="8" fill="{p['teal_bg']}"/>
  <text x="988" y="132" text-anchor="middle" font-family='{FONT_MONO}' font-size="12" font-weight="700" fill="{p['teal_ink']}">INSPECTION &amp; CUTOFF</text>
  <text x="828" y="172" font-family='{FONT_SANS}' font-size="14" font-weight="600" fill="{p['head']}">Non-secret operator plane</text>
  <text x="828" y="200" font-family='{FONT_MONO}' font-size="12" fill="{p['body']}">nightlatch doctor  -&gt; perm &amp; store</text>
  <text x="828" y="224" font-family='{FONT_MONO}' font-size="12" fill="{p['body']}">nightlatch explain -&gt; dry-run trace</text>
  <text x="828" y="248" font-family='{FONT_MONO}' font-size="12" fill="{p['body']}">nightlatch cutoff  -&gt; stop run/cred</text>
  <text x="828" y="272" font-family='{FONT_MONO}' font-size="11.5" fill="{p['muted']}">Safe for Claude, Codex, and Cursor</text>
</svg>
"""


def render_safety_stack_media_svg(mode: str) -> str:
    p = THEMES[mode]
    layers = [
        ("HARNESS INTEGRATIONS", "nightlatch mcp | Claude Code hook | Codex | Cursor | Shell wrapper", p["green_bg"], p["green_ink"]),
        ("NIGHTLATCH CORE BROKER", "XChaCha20-Poly1305 | Keychain or Argon2id | Grant TTL | Explain &amp; doctor", p["teal_bg"], p["teal_ink"]),
        ("OPTIONAL SUITE STACK", "ironpost (pre-call gate) | arvin (staged cutoff) | mayflybox (sandbox)", p["blue_bg"], p["blue_ink"]),
    ]
    rows = []
    for idx, (label, detail, bg, ink) in enumerate(layers):
        y = 90 + idx * 54
        rows.append(
            f'  <rect x="34" y="{y}" width="1132" height="44" rx="10" fill="{bg}" stroke="{p["stroke"]}" stroke-width="1"/>\n'
            f'  <text x="54" y="{y + 27}" font-family=\'{FONT_MONO}\' font-size="13" font-weight="700" fill="{ink}">{label}</text>\n'
            f'  <text x="1146" y="{y + 27}" text-anchor="end" font-family=\'{FONT_SANS}\' font-size="13.5" font-weight="600" fill="{p["head"]}">{detail}</text>'
        )
    joined = "\n".join(rows)
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 264" width="1200" height="264" role="img" aria-label="nightlatch defense stack">
  <defs>
    <linearGradient id="nl-st-bg-{mode}" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="{p['bg0']}"/>
      <stop offset="55%" stop-color="{p['bg1']}"/>
      <stop offset="100%" stop-color="{p['bg2']}"/>
    </linearGradient>
    <pattern id="nl-st-grid-{mode}" width="24" height="24" patternUnits="userSpaceOnUse">
      <circle cx="2" cy="2" r="1" fill="{p['muted']}" fill-opacity="0.12"/>
    </pattern>
  </defs>
  <rect x="4" y="4" width="1192" height="256" rx="18" fill="url(#nl-st-bg-{mode})" stroke="{p['frame']}" stroke-width="1.5"/>
  <rect x="4" y="4" width="1192" height="256" rx="18" fill="url(#nl-st-grid-{mode})"/>
  <text x="34" y="44" font-family='{FONT_SANS}' font-size="21" font-weight="700" fill="{p['title']}">Standalone Credential Broker with Native Client Surfaces</text>
  <text x="34" y="68" font-family='{FONT_SANS}' font-size="13.5" fill="{p['muted']}">Runs standalone against OS Keychain or Argon2id files and pairs cleanly with ironpost, arvin, and mayflybox.</text>
{joined}
</svg>
"""


ICON_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body {
    width: 256px;
    height: 256px;
    overflow: hidden;
    background: #0b101b;
    display: flex;
    align-items: center;
    justify-content: center;
  }
  .badge {
    width: 228px;
    height: 228px;
    border-radius: 52px;
    background: radial-gradient(circle at 25% 20%, rgba(16, 185, 129, 0.24), transparent 55%), #0d2538;
    border: 5px solid #10b981;
    display: flex;
    align-items: center;
    justify-content: center;
  }
</style>
</head>
<body>
  <div class="badge">
    <svg width="144" height="144" viewBox="0 0 84 84">
      <rect x="19" y="37" width="46" height="31" rx="7" fill="none" stroke="#6ee7b7" stroke-width="4.2"/>
      <path d="M 28 37 L 28 27 A 14 14 0 0 1 56 27 L 56 37" fill="none" stroke="#6ee7b7" stroke-width="4.2" stroke-linecap="round"/>
      <circle cx="42" cy="50" r="4.6" fill="#38bdf8"/>
      <path d="M 42 53 L 42 61" stroke="#38bdf8" stroke-width="4.2" stroke-linecap="round"/>
    </svg>
  </div>
</body>
</html>
"""


SOCIAL_CARD_HTML = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  html, body {{
    width: 1280px;
    height: 640px;
    overflow: hidden;
    background: #0b101b;
    color: #f8fafc;
    font-family: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
  }}
  .canvas {{
    position: relative;
    width: 1280px;
    height: 640px;
    background:
      radial-gradient(circle at 82% 20%, rgba(16, 185, 129, 0.16), transparent 45%),
      radial-gradient(circle at 18% 85%, rgba(56, 189, 248, 0.12), transparent 45%),
      linear-gradient(135deg, #0b101b 0%, #0f172a 60%, #0b1120 100%);
    padding: 46px 56px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }}
  .grid-overlay {{
    position: absolute;
    inset: 0;
    background-image: radial-gradient(rgba(148, 163, 184, 0.14) 1px, transparent 1px);
    background-size: 26px 26px;
    pointer-events: none;
  }}
  .top-rule {{
    position: relative;
    display: flex;
    justify-content: space-between;
    align-items: center;
    z-index: 1;
  }}
  .repo {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 17px;
    color: #94a3b8;
    font-weight: 600;
  }}
  .ver-badge {{
    padding: 6px 16px;
    border-radius: 999px;
    background: #0c291a;
    border: 1.5px solid #10b981;
    color: #6ee7b7;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 16px;
    font-weight: 700;
  }}
  .main-grid {{
    position: relative;
    z-index: 1;
    display: grid;
    grid-template-columns: 1.12fr 0.88fr;
    gap: 38px;
    align-items: center;
  }}
  .brand-row {{
    display: flex;
    align-items: center;
    gap: 20px;
    margin-bottom: 22px;
  }}
  h1 {{
    font-size: 72px;
    font-weight: 800;
    letter-spacing: -2px;
    line-height: 1;
  }}
  .headline {{
    font-size: 29px;
    font-weight: 700;
    color: #e2e8f0;
    line-height: 1.25;
    margin-bottom: 14px;
  }}
  .sub {{
    font-size: 19px;
    color: #94a3b8;
    line-height: 1.48;
  }}
  .panel {{
    background: rgba(15, 23, 42, 0.92);
    border: 1.5px solid #293548;
    border-radius: 18px;
    padding: 20px;
    display: flex;
    flex-direction: column;
    gap: 12px;
    box-shadow: 0 24px 60px rgba(0, 0, 0, 0.45);
  }}
  .row {{
    border-radius: 10px;
    padding: 12px 15px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 14px;
  }}
  .r-seal {{ background: #0c291a; border: 1px solid #10b981; color: #6ee7b7; }}
  .r-grant {{ background: #0d2538; border: 1px solid #38bdf8; color: #7dd3fc; }}
  .r-exp {{ background: #1e1538; border: 1px solid #a855f7; color: #ddd6fe; }}
  .r-cut {{ background: #311217; border: 1px solid #ef4444; color: #fca5a5; }}
  .tag {{ font-weight: 800; letter-spacing: 0.04em; }}
  .footer {{
    position: relative;
    z-index: 1;
    display: flex;
    gap: 14px;
    flex-wrap: wrap;
  }}
  .pill {{
    padding: 10px 18px;
    border-radius: 999px;
    background: #131c2e;
    border: 1px solid #334155;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 15px;
    color: #cbd5e1;
    font-weight: 600;
  }}
  .pill.acc {{
    background: #0c291a;
    border-color: #10b981;
    color: #6ee7b7;
  }}
</style>
</head>
<body>
  <div class="canvas">
    <div class="grid-overlay"></div>
    <div class="top-rule">
      <div class="repo">github.com/david-engelmann/nightlatch</div>
      <div class="ver-badge">{VERSION_TAG}</div>
    </div>
    <div class="main-grid">
      <div>
        <div class="brand-row">
          <svg width="78" height="78" viewBox="0 0 84 84">
            <rect x="2" y="2" width="80" height="80" rx="18" fill="#0c291a" stroke="#10b981" stroke-width="2.5"/>
            <rect x="19" y="37" width="46" height="31" rx="7" fill="none" stroke="#10b981" stroke-width="3.4"/>
            <path d="M 28 37 L 28 27 A 14 14 0 0 1 56 27 L 56 37" fill="none" stroke="#10b981" stroke-width="3.4" stroke-linecap="round"/>
            <circle cx="42" cy="50" r="4.2" fill="#38bdf8"/>
            <path d="M 42 53 L 42 60" stroke="#38bdf8" stroke-width="3.4" stroke-linecap="round"/>
          </svg>
          <h1>nightlatch</h1>
        </div>
        <div class="headline">Sealed credential broker for agent tool calls</div>
        <div class="sub">XChaCha20-Poly1305 vault sealing, OS Keychain or Argon2id custody, short-lived scoped tokens, one-command run cutoff, and non-secret MCP server.</div>
      </div>
      <div class="panel">
        <div class="row r-seal"><span>enroll storage -> vault</span><span class="tag">SEALED (2.6 us)</span></div>
        <div class="row r-grant"><span>grant artifacts ttl=300</span><span class="tag">SHA-256 HASH ONLY</span></div>
        <div class="row r-exp"><span>explain &amp; doctor check</span><span class="tag">0 SECRET LEAK</span></div>
        <div class="row r-cut"><span>cutoff --run agent-7</span><span class="tag">REVOKED INSTANTLY</span></div>
      </div>
    </div>
    <div class="footer">
      <div class="pill acc">cargo install nightlatch</div>
      <div class="pill">nightlatch mcp</div>
      <div class="pill">OS Keychain + Argon2id</div>
      <div class="pill">0600 Fail-Closed</div>
      <div class="pill">zero stdout secrets</div>
    </div>
  </div>
</body>
</html>
"""


def png_dimensions(path: Path) -> tuple[int, int]:
    raw = path.read_bytes()
    assert raw[:8] == b"\x89PNG\r\n\x1a\n", f"{path} is not a valid PNG"
    width, height = struct.unpack(">II", raw[16:24])
    return width, height


def update_docs_assets_versions() -> None:
    for rel in ("hero.svg", "hero-dark.svg", "hero-light.svg", "social-card.svg"):
        path = DOCS_ASSETS / rel
        if path.exists():
            text = path.read_text(encoding="utf-8")
            for old in (">v0.2.0</text>", ">v0.3.0</text>"):
                text = text.replace(old, f">{VERSION_TAG}</text>")
            path.write_text(text, encoding="utf-8")


def _chrome_screenshot(html: str, out_png: Path, width: int, height: int) -> None:
    chrome = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
    if not chrome.exists():
        raise FileNotFoundError("Google Chrome not found for PNG rendering")
    with tempfile.TemporaryDirectory(dir=REPO_ROOT) as tmpdir:
        tmp = Path(tmpdir)
        html_path = tmp / "render.html"
        profile_dir = tmp / "chrome-profile"
        profile_dir.mkdir(parents=True, exist_ok=True)
        html_path.write_text(html, encoding="utf-8")
        subprocess.run(
            [
                str(chrome),
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--hide-scrollbars",
                f"--user-data-dir={profile_dir}",
                f"--window-size={width},{height}",
                f"--screenshot={out_png}",
                f"file://{html_path}",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def render_png_brand_assets() -> None:
    with tempfile.TemporaryDirectory(dir=REPO_ROOT) as tmpdir:
        tmp = Path(tmpdir)
        icon_tmp = tmp / "icon.png"
        _chrome_screenshot(ICON_HTML, icon_tmp, 256, 256)
        assert png_dimensions(icon_tmp) == (256, 256)
        shutil.copyfile(icon_tmp, DOCS_MEDIA / "icon.png")

        sc_tmp = tmp / "social-card-dark.png"
        _chrome_screenshot(SOCIAL_CARD_HTML, sc_tmp, 1280, 640)
        assert png_dimensions(sc_tmp) == (1280, 640)
        shutil.copyfile(sc_tmp, DOCS_MEDIA / "social-card-dark.png")
        shutil.copyfile(sc_tmp, DOCS_ASSETS / "social-card.png")


def build_real_demo_cast(binary: Path, scratch: Path) -> Path:
    """Run real nightlatch commands with synthetic credentials inside scratch to build demo.cast."""
    vault_name = "vault.json"
    value_file = scratch / "secret.txt"
    value_file.write_text("SYNTHETIC-TEST-SECRET-value-01\n", encoding="utf-8")
    env = dict(os.environ)
    env["NIGHTLATCH_PASSPHRASE"] = "SYNTHETIC-TEST-PASS-demo-01"

    def run_cli(args: list[str], extra_env: dict[str, str] | None = None) -> tuple[int, str]:
        run_env = dict(env)
        if extra_env:
            run_env.update(extra_env)
        proc = subprocess.run(
            [str(binary), *args],
            stdin=subprocess.DEVNULL,
            text=True,
            capture_output=True,
            cwd=scratch,
            env=run_env,
        )
        return proc.returncode, (proc.stdout or proc.stderr).rstrip()

    _, ver_out = run_cli(["--version"])
    rc_enroll, enroll_out = run_cli(
        [
            "--state",
            vault_name,
            "--route",
            "passphrase",
            "enroll",
            "--name",
            "storage-api",
            "--value-file",
            "secret.txt",
            "--scope",
            "artifacts:read",
        ]
    )
    value_file.unlink()
    assert rc_enroll == 0, f"enroll failed during demo capture: {enroll_out}"

    rc_doc, doc_out = run_cli(["doctor", "--state", vault_name])
    assert rc_doc == 0, f"doctor failed during demo capture: {doc_out}"
    doc_obj = json.loads(doc_out)

    rc_grant, grant_out = run_cli(
        [
            "--state",
            vault_name,
            "grant",
            "--credential",
            "storage-api",
            "--scope",
            "artifacts:read",
            "--ttl",
            "300",
            "--run",
            "demo-run",
        ]
    )
    assert rc_grant == 0, f"grant failed during demo capture: {grant_out}"
    grant_obj = json.loads(grant_out)
    token = grant_obj["token"]

    rc_exp, exp_out = run_cli(
        ["explain", "--state", vault_name, "--token", token, "--scope", "artifacts:read", "--pretty"]
    )
    assert rc_exp == 0, f"explain failed: {exp_out}"

    rc_cut, cut_out = run_cli(
        [
            "--state",
            vault_name,
            "cutoff",
            "--run",
            "demo-run",
        ]
    )
    assert rc_cut == 0, f"cutoff failed during demo capture: {cut_out}"
    cut_obj = json.loads(cut_out)

    rc_after, after_out = run_cli(
        ["explain", "--state", vault_name, "--token", token, "--scope", "artifacts:read"]
    )
    assert rc_after == 0, f"post-cutoff explain failed: {after_out}"
    after_obj = json.loads(after_out)
    assert after_obj["verdict"] == "revoked" and after_obj["exit_advisory"] == 1

    events: list[list[object]] = []
    t = 0.0

    def emit(text: str, dt: float = 0.04) -> None:
        nonlocal t
        t = round(t + dt, 3)
        events.append([t, "o", text.replace("\n", "\r\n")])

    def type_cmd(cmd: str) -> None:
        emit("\x1b[1;36m$\x1b[0m ", 0.25)
        for ch in cmd:
            emit(ch, 0.022)
        emit("\r\n", 0.14)

    emit("\x1b[2J\x1b[H\x1b[1;32m# nightlatch v0.5.0 | sealed credential broker demo\x1b[0m\r\n\r\n", 0.1)

    type_cmd("nightlatch --version")
    emit(f"\x1b[1;32m{ver_out}\x1b[0m\r\n\r\n", 0.45)

    type_cmd("nightlatch doctor --state vault.json")
    emit(
        f'\x1b[32m{{"store_exists":{json.dumps(doc_obj["store_exists"])},"permissions_ok":{json.dumps(doc_obj["permissions_ok"])},"route":"{doc_obj["route"]}","kdf":"{doc_obj["kdf"]["algorithm"]}","envelope":"{doc_obj["envelope_format"]}"}}\x1b[0m\r\n\r\n',
        0.95,
    )

    type_cmd("nightlatch --state vault.json grant --credential storage-api --scope artifacts:read --ttl 300 --run demo-run")
    emit(
        f'\x1b[36mgrant_id={grant_obj["grant_id"]} expires_at={grant_obj["expires_at"]} token=<redacted>\x1b[0m\r\n\r\n',
        1.1,
    )

    type_cmd("nightlatch explain --state vault.json --token <token> --scope artifacts:read --pretty")
    pretty_lines = [line for line in exp_out.splitlines()[:6]]
    emit("\x1b[33m" + "\r\n".join(pretty_lines) + "\x1b[0m\r\n\r\n", 1.5)

    type_cmd("nightlatch --state vault.json cutoff --run demo-run")
    run_label = cut_obj.get("run") or cut_obj.get("run_id") or "demo-run"
    emit(
        f'\x1b[1;31mrevoked=run run={run_label} grants_ended={cut_obj["grants_ended"]}\x1b[0m\r\n\r\n',
        1.0,
    )

    type_cmd("nightlatch explain --state vault.json --token <token> --scope artifacts:read")
    emit(
        f'\x1b[1;31m{{"verdict":"{after_obj["verdict"]}","scope_matches":{json.dumps(after_obj["scope_matches"])},"exit_advisory":{after_obj["exit_advisory"]}}}\x1b[0m\r\n',
        1.8,
    )

    cast_path = scratch / "demo.cast"
    header = json.dumps({"version": 2, "width": 100, "height": 24, "title": "nightlatch v0.5.0"})
    lines = [header, *(json.dumps(ev) for ev in events)]
    cast_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return cast_path


def render_demo_gif_and_poster() -> None:
    agg = shutil.which("agg") or "/opt/homebrew/bin/agg"
    ffmpeg = shutil.which("ffmpeg") or "/opt/homebrew/bin/ffmpeg"
    binary = REPO_ROOT / "target" / "release" / "nightlatch"
    assert binary.is_file(), f"build release binary first at {binary}"
    with tempfile.TemporaryDirectory(dir=REPO_ROOT) as tmpdir:
        scratch = Path(tmpdir)
        cast_path = build_real_demo_cast(binary, scratch)
        gif_path = DOCS_MEDIA / "demo.gif"
        poster_path = DOCS_MEDIA / "demo-poster.png"
        subprocess.run(
            [
                agg,
                "--theme",
                "monokai",
                "--font-size",
                "16",
                "--cols",
                "100",
                "--rows",
                "24",
                str(cast_path),
                str(gif_path),
            ],
            check=True,
        )
        frames_dir = scratch / "frames"
        frames_dir.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                ffmpeg,
                "-y",
                "-i",
                str(gif_path),
                str(frames_dir / "frame_%04d.png"),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        all_frames = sorted(frames_dir.glob("frame_*.png"))
        assert all_frames, "ffmpeg extracted zero frames from demo.gif"
        shutil.copyfile(all_frames[-1], poster_path)
        assert gif_path.stat().st_size < 2_500_000, f"demo.gif too large: {gif_path.stat().st_size}"
        png_dimensions(poster_path)


def generated_svgs() -> dict[Path, str]:
    out: dict[Path, str] = {}
    for mode in ("dark", "light"):
        out[DOCS_MEDIA / f"nightlatch-lockup-{mode}.svg"] = render_lockup_svg(mode)
        out[DOCS_MEDIA / f"how-it-works-{mode}.svg"] = render_how_it_works_svg(mode)
        out[DOCS_MEDIA / f"custody-envelope-{mode}.svg"] = render_custody_envelope_svg(mode)
        out[DOCS_MEDIA / f"safety-stack-{mode}.svg"] = render_safety_stack_media_svg(mode)
    return out


def validate_svg_file(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert "\u2014" not in text and "\u2013" not in text, f"typographic dash in {path}"
    root = ET.fromstring(text)
    assert root.tag in ("{http://www.w3.org/2000/svg}svg", "svg"), f"invalid svg tag in {path}"
    assert "viewBox" in root.attrib, f"missing viewBox in {path}"


def check_all() -> None:
    for path, expected in generated_svgs().items():
        actual = path.read_text(encoding="utf-8")
        assert actual == expected, f"stale generated asset: {path}"
        validate_svg_file(path)

    for rel in ("hero.svg", "architecture.svg", "safety-stack.svg", "social-card.svg"):
        validate_svg_file(DOCS_ASSETS / rel)
    for rel in ("hero.svg", "hero-dark.svg", "hero-light.svg", "social-card.svg"):
        assert f">{VERSION_TAG}</text>" in (DOCS_ASSETS / rel).read_text(encoding="utf-8"), f"{rel} stale version"

    assert png_dimensions(DOCS_MEDIA / "icon.png") == (256, 256)
    sc_dark = DOCS_MEDIA / "social-card-dark.png"
    sc_asset = DOCS_ASSETS / "social-card.png"
    assert png_dimensions(sc_dark) == (1280, 640)
    assert sc_dark.read_bytes() == sc_asset.read_bytes(), "social-card.png out of sync"

    pw, ph = png_dimensions(DOCS_MEDIA / "demo-poster.png")
    assert pw >= 640 and ph >= 320, f"unexpected demo-poster.png dimensions {pw}x{ph}"
    demo_gif = DOCS_MEDIA / "demo.gif"
    gif_bytes = demo_gif.read_bytes()
    assert gif_bytes[:6] in (b"GIF87a", b"GIF89a"), "demo.gif missing GIF header"
    assert 10_000 < len(gif_bytes) < 2_500_000, f"unexpected demo.gif size {len(gif_bytes)}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Render and verify nightlatch brand visual assets")
    parser.add_argument("--check", action="store_true", help="Verify assets without regenerating binaries")
    args = parser.parse_args()

    DOCS_MEDIA.mkdir(parents=True, exist_ok=True)
    if args.check:
        check_all()
        print("render_assets: all visual assets verified cleanly")
        return 0

    for path, content in generated_svgs().items():
        path.write_text(content, encoding="utf-8")
    update_docs_assets_versions()
    render_png_brand_assets()
    render_demo_gif_and_poster()
    check_all()
    print("render_assets: generated and verified all SVGs, icon.png, social-card-dark.png, demo.gif, and demo-poster.png")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

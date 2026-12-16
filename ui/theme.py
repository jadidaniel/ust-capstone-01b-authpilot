"""Visual layer for the Streamlit dashboard: CSS, badges, banners and cards.

Only fixed labels and values passed through ``html.escape`` are rendered as HTML; memo text from the
model is always shown with Streamlit's normal (escaped) text widgets.
"""
from __future__ import annotations

from html import escape

import streamlit as st

PALETTE = {
    "APPROVE": ("#1f7a3a", "#e6f4ea", "✅", "Approve"),
    "DENY": ("#a12d2d", "#fbe9e9", "⛔", "Deny"),
    "PEND_FOR_INFO": ("#9a5b00", "#fff4e0", "⏳", "Pend for info"),
}
DARK_FG = {"#1f7a3a": "#5fd38a", "#a12d2d": "#ff8a8a", "#9a5b00": "#ffc061", "#0f6e7a": "#4cc3cf", "#5b6475": "#b5c0cc"}

CSS = """
<style>
__VARS__
/* Streamlit's top bar is ~3.75rem tall: start the page below it so the header card is never clipped */
[data-testid="stHeader"] { background: transparent; }
.block-container { padding-top: 4.6rem; padding-bottom: 3rem; max-width: 1400px; }
[data-testid="stSidebar"] { background: linear-gradient(180deg, var(--ap-dark) 0%, var(--ap-dark2) 100%); }
[data-testid="stSidebar"] * { color: #e8f1f4; }
[data-testid="stSidebar"] h2 { font-size: 1.42rem; }  /* AuthPilot brand: 20px + 2pt */
[data-testid="stSidebar"] code { background: rgba(255,255,255,.12); color: #ffffff; }
[data-testid="stSidebar"] .stButton button { background: rgba(255,255,255,.08); border: 1px solid rgba(255,255,255,.25); }
[data-testid="stSidebar"] .stButton button[kind="primary"] { background: var(--ap-accent); border-color: var(--ap-accent); }
[data-testid="stSidebar"] input, [data-testid="stSidebar"] [data-baseweb="select"] div,
[data-testid="stSidebar"] [data-baseweb="select"] span { color: #1d2433 !important; -webkit-text-fill-color: #1d2433 !important; }
[data-testid="stSidebar"] button[role="radio"] { background: rgba(255,255,255,.10) !important; border-color: rgba(255,255,255,.25) !important; }
[data-testid="stSidebar"] button[role="radio"], [data-testid="stSidebar"] button[role="radio"] * { color: #e8f1f4 !important; }
[data-testid="stSidebar"] button[role="radio"][aria-checked="true"] { background: var(--ap-accent) !important; border-color: var(--ap-accent) !important; }
[data-testid="stSidebar"] button[role="radio"][aria-checked="true"] * { color: #ffffff !important; font-weight: 700; }
[data-testid="stSidebar"] hr { border-color: rgba(255,255,255,.18); }
[data-testid="stMetric"] { background: var(--ap-card); border: 1px solid var(--ap-line); border-radius: 12px; padding: 12px 16px;
                           box-shadow: 0 1px 2px rgba(16,24,40,.04); }
[data-testid="stMetricValue"] { font-size: 1.7rem; }
[data-testid="stMetricLabel"] p { color: var(--ap-muted); font-weight: 600; text-transform: uppercase; font-size: .72rem;
                                  letter-spacing: .04em; }
[data-testid="stVerticalBlockBorderWrapper"] { border-radius: 12px; }
/* Clickable KPI tiles: an invisible button covers the whole metric card */
[class*="st-key-tile_"] { position: relative; }
[class*="st-key-tile_"] [data-testid="stMetric"] { transition: border-color .15s, box-shadow .15s, transform .15s; min-height: 92px; }
[class*="st-key-tile_"]:hover [data-testid="stMetric"] { border-color: var(--ap-accent); transform: translateY(-1px);
                                                      box-shadow: 0 4px 12px rgba(16,24,40,.10); }
[class*="st-key-tile_"] [data-testid="stElementContainer"]:has([data-testid="stButton"]),
[class*="st-key-tile_"] .element-container:has(.stButton) { position: absolute; inset: 0; z-index: 2; margin: 0; width: 100% !important; }
[class*="st-key-tile_"] [data-testid="stButton"], [class*="st-key-tile_"] .stButton { width: 100%; height: 100%; }
[class*="st-key-tile_"] [data-testid="stButton"] button, [class*="st-key-tile_"] .stButton button {
    width: 100%; height: 100%; opacity: 0; cursor: pointer; }
[class*="st-key-tile_"][class*="__on"] [data-testid="stMetric"] { border: 2px solid var(--ap-accent);
    background: color-mix(in srgb, var(--ap-accent) 10%, var(--ap-card)); box-shadow: 0 0 0 3px color-mix(in srgb, var(--ap-accent) 22%, transparent); }
[class*="st-key-tile_"][class*="__on"] [data-testid="stMetricLabel"] p { color: var(--ap-accent); }
[class*="st-key-tile_"][class*="__on"] [data-testid="stMetric"]::after { content: "✓ selected"; position: absolute; bottom: 8px; right: 12px;
    font-size: .7rem; font-weight: 700; color: var(--ap-accent); }

.ap-hero { background: linear-gradient(120deg, var(--ap-primary) 0%, var(--ap-dark2) 55%, var(--ap-hero2) 100%); color: #fff; border-radius: 16px;
           padding: 18px 24px; margin-bottom: 14px; display: flex; justify-content: space-between; align-items: center;
           flex-wrap: wrap; gap: 10px; box-shadow: 0 6px 18px rgba(16,24,40,.16); }
.ap-hero .ap-title { font-size: 1.45rem; font-weight: 700; line-height: 1.3; margin: 0; color: #fff; }
.ap-hero p { margin: 2px 0 0; color: #d4ecef; font-size: .9rem; }
.ap-pills { display: flex; gap: 6px; flex-wrap: wrap; }
.ap-pill { background: rgba(255,255,255,.14); border: 1px solid rgba(255,255,255,.25); color: #fff; border-radius: 999px;
           padding: 3px 10px; font-size: .78rem; white-space: nowrap; }
.ap-badge { display: inline-block; border-radius: 999px; padding: 2px 10px; font-size: .78rem; font-weight: 600; }
.ap-banner { border-radius: 14px; padding: 16px 20px; margin: 6px 0 12px; display: flex; align-items: center; gap: 16px;
             border: 1px solid; }
.ap-banner .ap-icon { font-size: 2rem; }
.ap-banner .ap-title { font-size: 1.35rem; font-weight: 700; }
.ap-banner .ap-sub { color: var(--ap-muted); font-size: .88rem; }
.ap-card { background: var(--ap-card); border: 1px solid var(--ap-line); border-radius: 14px; padding: 16px 18px; height: 100%;
           box-shadow: 0 1px 2px rgba(16,24,40,.04); }
.ap-card h4 { margin: 0 0 4px; font-size: 1rem; color: var(--ap-teal); padding: 0; }
.ap-card p { margin: 0; color: var(--ap-muted); font-size: .88rem; }
.ap-step { display: flex; gap: 10px; align-items: center; margin-bottom: 6px; }
.ap-step h4 { margin: 0; }
.ap-step b { background: var(--ap-teal); color: #fff; border-radius: 50%; width: 26px; height: 26px; display: inline-flex;
             align-items: center; justify-content: center; flex: none; font-size: .85rem; }
/* main-area widgets follow the admin theme */
.block-container .stButton button[kind="primary"], .block-container [data-testid="stFormSubmitButton"] button[kind="primary"],
.block-container [data-testid="stBaseButton-primary"], .block-container [data-testid="stBaseButton-primaryFormSubmit"] {
  background: var(--ap-primary) !important; border-color: var(--ap-primary) !important; color: #fff !important; }
.block-container button[role="radio"][aria-checked="true"] { border-color: var(--ap-primary) !important;
  color: var(--ap-primary) !important; background: color-mix(in srgb, var(--ap-primary) 12%, transparent) !important; }
.block-container button[role="radio"][aria-checked="true"] * { color: var(--ap-primary) !important; }
[data-baseweb="tab-highlight"] { background-color: var(--ap-primary) !important; }
.block-container label[data-baseweb="radio"]:has(input:checked) > div:first-child,
.block-container label[data-baseweb="checkbox"]:has(input:checked) > span:first-of-type,
.block-container label[data-baseweb="checkbox"]:has(input[role="switch"]:checked) > div:first-child {
  background-color: var(--ap-primary) !important; border-color: var(--ap-primary) !important; }
[data-testid="stSlider"] [role="slider"] { background-color: var(--ap-primary) !important; }
button[role="tab"][aria-selected="true"] p { color: var(--ap-primary) !important; }
.block-container a { color: var(--ap-primary); }
/* equal-height card grids (welcome screen) */
.ap-grid { display: grid; gap: 12px; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); margin: 4px 0 14px; }
.ap-grid.fixed { grid-template-columns: repeat(var(--cols), minmax(0, 1fr)); }
@media (max-width: 1000px) { .ap-grid.fixed { grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); } }
.ap-grid .ap-card { height: auto; display: flex; flex-direction: column; }
.ap-grid .ap-card .ap-role { margin-top: auto; padding-top: 10px; }
.ap-swatches { display: flex; gap: 10px; flex-wrap: wrap; margin: 4px 0 10px; }
.ap-swatch { border: 1px solid var(--ap-line); border-radius: 12px; padding: 8px 10px; background: var(--ap-card);
             font-size: .8rem; color: var(--ap-ink); min-width: 140px; }
.ap-swatch.on { outline: 2px solid var(--ap-primary); }
.ap-swatch .bar { height: 18px; border-radius: 6px; margin-bottom: 6px; }
.ap-section { font-size: 1.05rem; font-weight: 700; color: var(--ap-ink); margin: 8px 0 4px; }
.ap-muted { color: var(--ap-muted); font-size: .85rem; }
</style>
"""


LIGHT_VARS = ":root { --ap-ink:#1d2433; --ap-muted:#5b6475; --ap-line:#dfe5ec; --ap-card:#ffffff; }"
DARK_VARS = ":root { --ap-ink:#e6edf3; --ap-muted:#9fb0bf; --ap-line:#2c3a47; --ap-card:#17222c; }"
DEFAULT_PALETTE = {"primary": "#0F6E7A", "accent": "#18A0AE", "dark": "#0F2F3A", "dark2": "#16424F", "hero2": "#1D2B53"}
_HEX = set("0123456789abcdefABCDEF")


def _hex(v: object, fallback: str) -> str:
    """Only accept #RRGGBB values from the API, so nothing else can be injected into the CSS."""
    return v if isinstance(v, str) and len(v) == 7 and v[0] == "#" and set(v[1:]) <= _HEX else fallback


def palette_vars(palette: dict | None) -> str:
    pal = {k: _hex((palette or {}).get(k), d) for k, d in DEFAULT_PALETTE.items()}
    # in dark mode the accent reads better than the deep primary for text, tabs and links
    teal = pal["accent"] if is_dark() else pal["primary"]
    return (":root { " + f"--ap-primary:{teal}; --ap-teal:{teal}; --ap-accent:{pal['accent']}; "
            f"--ap-dark:{pal['dark']}; --ap-dark2:{pal['dark2']}; --ap-hero2:{pal['hero2']};" + " }")
COMPACT = """<style>
.block-container [data-testid="stVerticalBlock"] { gap: .55rem; }
[data-testid="stMetric"] { padding: 6px 12px; }
[data-testid="stMetricValue"] { font-size: 1.35rem; }
.ap-card { padding: 10px 12px; }
.ap-hero { padding: 12px 18px; }
</style>"""


def is_dark() -> bool:
    try:
        return st.context.theme.type == "dark"
    except AttributeError:  # older Streamlit
        return False


def inject_css(compact: bool = False, palette: dict | None = None) -> None:
    global _PRIMARY, _ACCENT
    _PRIMARY = _hex((palette or {}).get("primary"), DEFAULT_PALETTE["primary"])
    _ACCENT = _hex((palette or {}).get("accent"), DEFAULT_PALETTE["accent"])
    variables = (DARK_VARS if is_dark() else LIGHT_VARS) + "\n" + palette_vars(palette)
    st.markdown(CSS.replace("__VARS__", variables), unsafe_allow_html=True)
    if compact:
        st.markdown(COMPACT, unsafe_allow_html=True)


def _soft(fg: str, bg: str) -> str:
    """Light theme: the pastel background; dark theme: a translucent tint of the foreground colour."""
    return f"{fg}33" if is_dark() else bg


_PRIMARY = DEFAULT_PALETTE["primary"]
_ACCENT = DEFAULT_PALETTE["accent"]


def primary() -> str:
    """The admin theme's primary colour (used for charts)."""
    return _PRIMARY


def badge(text: str, fg: str | None = None, bg: str | None = None) -> str:
    if fg is None:  # default badge follows the admin theme
        fg = _ACCENT if is_dark() else _PRIMARY
        bg = f"{fg}1f"
    if is_dark():
        fg = DARK_FG.get(fg, fg)
    return f'<span class="ap-badge" style="color:{fg};background:{_soft(fg, bg)}">{escape(str(text))}</span>'


def rec_badge(rec: str) -> str:
    fg, bg, icon, label = PALETTE.get(rec, ("#5b6475", "#eef1f5", "•", rec))
    return badge(f"{icon} {label}", fg, bg)


def hero(title: str, subtitle: str, pills: list[str] | None = None) -> None:
    pills_html = "".join(f'<span class="ap-pill">{escape(p)}</span>' for p in (pills or []))
    st.markdown(f'<div class="ap-hero"><div><div class="ap-title" role="heading" aria-level="1">{escape(title)}</div><p>{escape(subtitle)}</p></div>'
                f'<div class="ap-pills">{pills_html}</div></div>', unsafe_allow_html=True)


def rec_banner(rec: str, subtitle: str, title: str = "Draft recommendation") -> None:
    fg, bg, icon, label = PALETTE.get(rec, ("#5b6475", "#eef1f5", "•", rec))
    if is_dark():
        fg = DARK_FG.get(fg, fg)
    st.markdown(f'<div class="ap-banner" style="background:{_soft(fg, bg)};border-color:{fg}55">'
                f'<div class="ap-icon">{icon}</div><div><div class="ap-title" style="color:{fg}">'
                f'{escape(title)}: {escape(label)}</div><div class="ap-sub">{escape(subtitle)}</div></div></div>',
                unsafe_allow_html=True)


def card(title: str, body: str) -> str:
    return f'<div class="ap-card"><h4>{escape(title)}</h4><p>{escape(body)}</p></div>'


def step(n: int, title: str, body: str) -> str:
    return (f'<div class="ap-card"><div class="ap-step"><b>{n}</b><h4>{escape(title)}</h4></div>'
            f'<p>{escape(body)}</p></div>')


def grid(cards: list[str], cols: int | None = None) -> str:
    """Equal-height card grid (avoids ragged rows from st.columns). ``cols`` keeps all cards on one row on wide
    screens, so no card is left alone on a second row."""
    if cols:
        return f'<div class="ap-grid fixed" style="--cols:{int(cols)}">' + "".join(cards) + "</div>"
    return '<div class="ap-grid">' + "".join(cards) + "</div>"


def user_card(name: str, desc: str, role: str) -> str:
    return (f'<div class="ap-card"><h4>{escape(name)}</h4><p>{escape(desc)}</p>'
            f'<div class="ap-role">{badge(role)}</div></div>')


def swatch(label: str, primary_c: str, dark2: str, accent: str, active: bool) -> str:
    p, d, a = (_hex(x, "#000000") for x in (primary_c, dark2, accent))
    return (f'<div class="ap-swatch{" on" if active else ""}"><div class="bar" style="background:linear-gradient('
            f'90deg,{p},{d} 60%,{a})"></div>{escape(label)}{" ✓" if active else ""}</div>')

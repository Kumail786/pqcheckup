"""A small SVG grade badge for embedding a result on another site or README.

The shareable grade is the growth loop this category already proved (SSL Labs A+,
securityheaders): the badge shows a result's grade and is tied to one scan id, so it only
ever shows the grade of a scan the embedder actually ran — never an arbitrary domain.
"""

from __future__ import annotations

# Grade letter -> fill colour, mirroring the grade palette in static/app.css.
_GRADE_FILL = {
    "A": "#1f7a4d",
    "B": "#4d7c0f",
    "C": "#a15c07",
    "D": "#c2410c",
    "F": "#b42318",
}
_UNKNOWN_FILL = "#5b6170"
_LABEL_FILL = "#14161a"

_ESCAPE = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;"}


def _esc(s: str) -> str:
    return "".join(_ESCAPE.get(c, c) for c in s)


def _text_width(s: str) -> int:
    """Rough advance width of ``s`` at 11px Verdana, padded — good enough for badge layout."""
    return round(len(s) * 6.6) + 12


def grade_badge_svg(grade: str | None, label: str = "post-quantum") -> str:
    """Return a self-contained shields-style SVG for ``grade`` (``None``/unknown -> ``?``)."""
    g = (grade or "?").upper()
    right_fill = _GRADE_FILL.get(g)
    if right_fill is None:
        g, right_fill = "?", _UNKNOWN_FILL
    lw = _text_width(label)
    rw = max(_text_width(g), 26)
    w = lw + rw
    label_e = _esc(label)
    lx, rx = lw / 2, lw + rw / 2
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="20" '
        f'role="img" aria-label="{label_e}: {g}">'
        f"<title>{label_e}: {g}</title>"
        '<linearGradient id="g" x2="0" y2="100%">'
        '<stop offset="0" stop-color="#bbb" stop-opacity=".1"/>'
        '<stop offset="1" stop-opacity=".1"/></linearGradient>'
        f'<clipPath id="r"><rect width="{w}" height="20" rx="3" fill="#fff"/></clipPath>'
        '<g clip-path="url(#r)">'
        f'<rect width="{lw}" height="20" fill="{_LABEL_FILL}"/>'
        f'<rect x="{lw}" width="{rw}" height="20" fill="{right_fill}"/>'
        f'<rect width="{w}" height="20" fill="url(#g)"/></g>'
        '<g fill="#fff" text-anchor="middle" '
        'font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">'
        f'<text x="{lx}" y="15" fill="#010101" fill-opacity=".3">{label_e}</text>'
        f'<text x="{lx}" y="14">{label_e}</text>'
        f'<text x="{rx}" y="15" fill="#010101" fill-opacity=".3" font-weight="bold">{g}</text>'
        f'<text x="{rx}" y="14" font-weight="bold">{g}</text></g></svg>'
    )

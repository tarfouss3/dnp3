from __future__ import annotations

from dataclasses import dataclass

from PyQt6.QtGui import QColor, QFont, QFontDatabase, QPalette
from PyQt6.QtWidgets import QApplication


@dataclass(frozen=True)
class Theme:
    dark: bool
    text: QColor
    base: QColor
    muted: QColor
    tx: QColor
    rx: QColor
    ok: QColor
    warn: QColor
    error: QColor
    highlight: QColor
    flash: QColor
    crc: QColor


def _blend(front: QColor, back: QColor, amount: float) -> QColor:
    return QColor(
        round(front.red() * amount + back.red() * (1 - amount)),
        round(front.green() * amount + back.green() * (1 - amount)),
        round(front.blue() * amount + back.blue() * (1 - amount)),
    )


def current_theme() -> Theme:
    palette = QApplication.palette()
    base = palette.color(QPalette.ColorRole.Base)
    text = palette.color(QPalette.ColorRole.Text)
    dark = base.lightness() < 128
    tx = QColor("#5aa9f0") if dark else QColor("#1565c0")
    rx = QColor("#4cc38a") if dark else QColor("#1b7f4b")
    warn = QColor("#f5a524") if dark else QColor("#a15c00")
    error = QColor("#ff6b6b") if dark else QColor("#c62828")
    accent = QColor("#5aa9f0") if dark else QColor("#1e88e5")
    return Theme(
        dark=dark,
        text=text,
        base=base,
        muted=_blend(text, base, 0.55),
        tx=tx,
        rx=rx,
        ok=rx,
        warn=warn,
        error=error,
        highlight=_blend(accent, base, 0.45),
        flash=_blend(QColor("#f5a524"), base, 0.35),
        crc=_blend(text, base, 0.38),
    )


def mono_font(delta: int = 0) -> QFont:
    font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    if delta:
        font.setPointSize(max(font.pointSize() + delta, 6))
    return font

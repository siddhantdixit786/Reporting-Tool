"""Render a simple vulnerability-distribution bar chart with PIL (no matplotlib)."""
from __future__ import annotations

import os
import tempfile
from typing import Dict

from PIL import Image, ImageDraw, ImageFont

from .. import config


def _font(size: int):
    for path in (
        "/usr/share/fonts/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ):
        if os.path.exists(path):
            try:
                return ImageFont.truetype(path, size)
            except OSError:
                pass
    return ImageFont.load_default()


def _hex(rgb_hex: str):
    return tuple(int(rgb_hex[i:i + 2], 16) for i in (0, 2, 4))


def render_distribution_chart(counts: Dict[str, int], out_path: str = None) -> str:
    """Render a bar chart of severity counts and return the image path."""
    if out_path is None:
        fd, out_path = tempfile.mkstemp(suffix=".png", prefix="chart_")
        os.close(fd)

    W, H = 760, 420
    margin_l, margin_b, margin_t = 60, 60, 40
    plot_w = W - margin_l - 30
    plot_h = H - margin_b - margin_t

    img = Image.new("RGB", (W, H), "white")
    d = ImageDraw.Draw(img)
    f_label = _font(16)
    f_value = _font(18)
    f_title = _font(20)

    sevs = config.SEVERITY_ORDER
    values = [counts.get(s, 0) for s in sevs]
    max_v = max(values) if any(values) else 1

    # title
    title = "Vulnerability Distribution"
    tw = d.textlength(title, font=f_title)
    d.text(((W - tw) / 2, 8), title, fill="black", font=f_title)

    # axes
    d.line([(margin_l, margin_t), (margin_l, margin_t + plot_h)], fill="black", width=2)
    d.line([(margin_l, margin_t + plot_h), (margin_l + plot_w, margin_t + plot_h)],
           fill="black", width=2)

    n = len(sevs)
    slot = plot_w / n
    bar_w = slot * 0.55
    for i, sev in enumerate(sevs):
        val = values[i]
        bar_h = (val / max_v) * (plot_h - 20)
        x0 = margin_l + i * slot + (slot - bar_w) / 2
        y0 = margin_t + plot_h - bar_h
        x1 = x0 + bar_w
        y1 = margin_t + plot_h
        color = _hex(config.SEVERITY_COLORS[sev])
        d.rectangle([x0, y0, x1, y1], fill=color, outline="black")
        # value above bar
        vs = str(val)
        vw = d.textlength(vs, font=f_value)
        d.text((x0 + (bar_w - vw) / 2, y0 - 24), vs, fill="black", font=f_value)
        # label below axis
        label = sev.capitalize()
        lw = d.textlength(label, font=f_label)
        d.text((x0 + (bar_w - lw) / 2, y1 + 8), label, fill="black", font=f_label)

    img.save(out_path)
    return out_path

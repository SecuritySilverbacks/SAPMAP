"""Issue #319 — Open Ports in the system details modal renders as a
vertical two-column list (port on left, description on right), not a
horizontal chip row with description on hover.

Operator UX: a scanned ABAP system often has 10-20 open ports.  The
pre-#319 chip-row layout was dense and hid the per-port role behind a
hover tooltip — hard to scan at a glance, impossible to screenshot, and
inconsistent with the Clients and Instances sections that already use
the detail-row / detail-key / detail-val pattern.

The new layout reuses the SAME detail-row pattern so every section
inside the details modal looks and behaves the same way.
"""
from __future__ import annotations

from pathlib import Path

_HTML_PATH = Path(__file__).resolve().parent.parent / "modules" / "core" / "sapmap_html.py"


def _open_ports_section() -> str:
    """Return the Open Ports section slice so assertions don't collide
    with the sibling Instances / Clients blocks that use the same
    detail-row / detail-key / detail-val pattern."""
    src = _HTML_PATH.read_text()
    start = src.index("<h4>Open Ports</h4>")
    # Next sibling header in the detail panel is "<h4>Clients</h4>".
    end = src.index("<h4>Clients</h4>", start)
    return src[start:end]


def test_open_ports_renders_as_detail_row_not_chip():
    """Pin the structural flip: the port template is a detail-row, not
    a free-floating inline-block chip."""
    section = _open_ports_section()
    # New shape: detail-row + detail-key + detail-val.
    assert 'class="detail-row"' in section
    assert 'class="detail-key"' in section
    assert 'class="detail-val"' in section
    # Old shape (chip row with hover tooltip) must be gone from this
    # section — the previous ``inline-block`` chip with ``background:
    # #21262d; border: 1px solid #30363d; border-radius: 4px`` used
    # ``margin:2px`` and ``padding:1px 6px`` as distinctive markers.
    assert 'display:inline-block;background:#21262d' not in section
    assert "padding:1px 6px" not in section


def test_open_ports_port_number_is_monospace_in_key_column():
    """Port numbers belong in the key column (left) in monospace so
    they line up vertically."""
    section = _open_ports_section()
    assert ('<span class="detail-key" style="font-family:monospace">'
            in section)


def test_open_ports_description_lands_in_val_column():
    """The description comes from the scanner-stored service slug
    (``labelForSapService``) with a port-arithmetic fallback
    (``describeSapPort``); it goes in the val column so operators can
    scan role by role."""
    section = _open_ports_section()
    assert "labelForSapService(entry.svc)" in section
    assert "describeSapPort(p, entry.nr)" in section
    # The result lands in the val column (not a title=... hover
    # tooltip, which is the pre-#319 UX).
    assert '<span class="detail-val">' in section
    # Guard against a half-migration where someone leaves a ``title=``
    # attribute on the port row (the operator asked for the
    # description to be VISIBLE, not hover-only).
    assert ' title="${escHtml(desc)}"' not in section
    assert " title=\"${escHtml(desc)}\"" not in section


def test_open_ports_blank_description_shows_placeholder():
    """When neither the service slug nor port arithmetic yields a
    label (unknown / scanner missed it), still render the port row
    with a visible placeholder so the two-column alignment is
    preserved and the operator can see the port exists."""
    section = _open_ports_section()
    # Placeholder em-dash in the muted color we use elsewhere for
    # "empty" rows (same shade as "None detected").
    assert ('<span style="color:#484f58">—</span>' in section
            or '<span style="color:#484f58">&mdash;</span>' in section
            or '<span style="color:#484f58">—</span>' in section)


def test_open_ports_preserves_sort_and_dedup_semantics():
    """Issue #319 is UX-only — the underlying port enumeration must not
    change.  Pin the two invariants: numeric sort of ports, and
    first-instance wins when the same port appears on multiple
    instances (because keeping all would double-render the port with
    conflicting services)."""
    section = _open_ports_section()
    assert "sort((a,b)=>a-b)" in section
    assert "if (!portInst.has(pn))" in section


def test_open_ports_empty_state_message_preserved():
    """Nodes with no scanned ports still get the "None detected"
    sentinel (same wording / styling as before) instead of an empty
    section."""
    section = _open_ports_section()
    assert ('<div style="color:#484f58">None detected</div>' in section)

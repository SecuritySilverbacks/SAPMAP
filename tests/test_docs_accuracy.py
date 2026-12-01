#!/usr/bin/env python3
"""Documentation accuracy fixes (feature-surfacing audit, docs group).

- The GUI SNC-posture detail tooltip pointed operators at a "README SNC
  Posture Classification section" that does not exist — a dangling
  cross-reference.  It now points at the SNC-Posture wiki page (which does).
- CLAUDE.md's architecture section never listed modules/core/sap_port_scheme.py
  (the canonical port-scheme single source of truth).
- The README SNC bullet said "8-value" but enumerated only 7 verdicts; the
  unclassified 8th state is now accounted for.
- The map-viz trio (Kill-Chain Player / Blast Radius / Defense-in-Depth
  Rings) was link-only with no in-README description.
"""

import sys
import os
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

_ROOT = Path(__file__).resolve().parent.parent


def test_gui_tooltip_no_dangling_readme_ref():
    html = (_ROOT / "modules/core/sapmap_html.py").read_text()
    # the dead cross-reference must be gone
    assert "README SNC Posture Classification section" not in html
    # and replaced by the wiki page that exists
    assert "SNC-Posture wiki page" in html


def test_claude_md_lists_port_scheme_module():
    doc = (_ROOT / "CLAUDE.md").read_text()
    assert "sap_port_scheme.py" in doc


def test_readme_snc_count_accounts_for_the_8th_state():
    readme = (_ROOT / "README.md").read_text()
    # still called 8-value, but the unclassified 8th state is now mentioned
    # so the count and the enumeration agree
    assert "8-value" in readme
    assert "unclassified" in readme


def test_readme_describes_map_viz_trio():
    readme = (_ROOT / "README.md").read_text()
    assert "Map visualisations" in readme
    for feat in ("Kill-Chain Player", "Blast Radius", "Defense-in-Depth Rings"):
        assert feat in readme


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))

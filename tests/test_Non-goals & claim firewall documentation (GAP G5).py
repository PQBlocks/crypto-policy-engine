"""Test for S11: Non-goals & claim firewall documentation (GAP G5).

Slice contract: spec.md §6 written. Test: grep -q "Non-Goals" spec/spec.md
"""
import subprocess
import sys
from pathlib import Path


def _get_spec_path() -> Path:
    p = Path(__file__).parent / "fixtures" / "spec" / "spec.md"
    if p.exists():
        return p
    return Path(__file__).parent.parent / "spec" / "spec.md"


def test_non_goals_section_exists():
    """Verify spec.md contains the Non-Goals section (GAP G5)."""
    spec_path = _get_spec_path()
    assert spec_path.exists(), f"spec.md not found at {spec_path}"

    content = spec_path.read_text(encoding="utf-8")
    assert "Non-Goals" in content, "spec.md must contain 'Non-Goals' section (GAP G5)"


def test_non_goals_section_via_grep():
    """Run the exact test from the feature contract: grep -q 'Non-Goals' spec/spec.md"""
    spec_path = _get_spec_path()
    result = subprocess.run(
        ["grep", "-q", "Non-Goals", str(spec_path)],
        capture_output=True
    )
    assert result.returncode == 0, (
        f"grep -q 'Non-Goals' spec/spec.md failed with exit code {result.returncode}. "
        f"stdout: {result.stdout.decode()}, stderr: {result.stderr.decode()}"
    )


def test_non_goals_content_comprehensive():
    """Verify Non-Goals section has substantive content covering claim firewall."""
    spec_path = _get_spec_path()
    content = spec_path.read_text(encoding="utf-8")

    # Find the Non-Goals section
    non_goals_idx = content.find("# 8. Non-Goals")
    assert non_goals_idx >= 0, "Non-Goals section header not found"

    # Extract section content (from header to next header or end)
    next_header_idx = content.find("\n# ", non_goals_idx + 1)
    if next_header_idx < 0:
        next_header_idx = len(content)
    section = content[non_goals_idx:next_header_idx]

    # Verify key claim firewall points are present
    assert "does not implement any cryptographic primitive" in section, \
        "Non-Goals must state product does not implement cryptographic primitives"
    assert "No CMVP/FIPS validation claim is made for the engine itself" in section, \
        "Non-Goals must disclaim CMVP/FIPS validation of the engine"
    assert "limited to declared/locatable usage" in section, \
        "Non-Goals must scope detection to declared/locatable usage"
    assert "does not manage attestation keys" in section, \
        "Non-Goals must state engine does not manage attestation keys"
    assert "No incremental profile upgrade path" in section, \
        "Non-Goals must state no incremental profile upgrade path"
    assert "No re-implementation of cryptographic operations" in section, \
        "Integration Points must state no re-implementation of cryptographic operations"


if __name__ == "__main__":
    test_non_goals_section_exists()
    test_non_goals_section_via_grep()
    test_non_goals_content_comprehensive()
    print("All S11 tests passed!")
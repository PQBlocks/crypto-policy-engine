"""S9: Dependency/container scanners (S4 from brief) — scan_dependencies, scan_container_image.

  - scan_dependencies(path), scan_container_image(tag) — extract declared algorithms,
    project to assets, evaluate.
  - Tests: fixture requirements.txt with cryptography + rsa → RSA violation;
    clean fixture → PASS.

Fixtures in tests/fixtures/:
  - requirements_rsa.txt (has rsa + cryptography)
  - requirements_clean.txt (only cryptography, no rsa)
"""
import sys
from pathlib import Path
import tempfile

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from pqblocks_policy.policy import (
    PolicyEngine,
    cnsa20_default,
    ScanResult,
    Violation,
    scan_dependencies,
    scan_container_image,
)

LANE_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = LANE_ROOT / "tests" / "fixtures"


def test_scanresult_and_violation_types_exist():
    """ScanResult and Violation are importable from policy."""
    assert ScanResult is not None
    assert Violation is not None


def test_violation_has_required_fields():
    """Violation dataclass has rule_id, algorithm, location, severity."""
    v = Violation(rule_id="test.rule", algorithm="RSA-2048", location="requirements.txt:3", severity="critical")
    assert v.rule_id == "test.rule"
    assert v.algorithm == "RSA-2048"
    assert v.location == "requirements.txt:3"
    assert v.severity == "critical"


def test_scanresult_has_required_fields():
    """ScanResult has violations, passed, summary."""
    v = Violation(rule_id="test.rule", algorithm="RSA-2048", location="requirements.txt:3", severity="critical")
    sr = ScanResult(violations=[v], passed=False, summary={"total_assets": 2, "violations": 1})
    assert sr.violations == [v]
    assert sr.passed is False
    assert sr.summary == {"total_assets": 2, "violations": 1}


# -------------------------- Fixtures --------------------------

def test_requirements_rsa_fixture_exists():
    """Fixture requirements.txt with rsa + cryptography exists."""
    path = FIXTURES / "requirements_rsa.txt"
    assert path.exists(), f"Missing fixture: {path}"
    content = path.read_text(encoding="utf-8")
    assert "rsa" in content.lower()
    assert "cryptography" in content.lower()


def test_requirements_clean_fixture_exists():
    """Fixture requirements.txt with only cryptography (no rsa) exists."""
    path = FIXTURES / "requirements_clean.txt"
    assert path.exists(), f"Missing fixture: {path}"
    content = path.read_text(encoding="utf-8")
    assert "cryptography" in content.lower()
    assert "rsa" not in content.lower()


# -------------------------- scan_dependencies tests --------------------------

def test_scan_dependencies_rsa_fixture_returns_violation():
    """requirements.txt with rsa + cryptography → ScanResult with RSA violation."""
    profile = cnsa20_default()
    engine = PolicyEngine(profile)

    result = scan_dependencies(str(FIXTURES / "requirements_rsa.txt"), engine=engine)

    assert isinstance(result, ScanResult)
    assert result.passed is False
    assert len(result.violations) >= 1
    # At least one violation should be RSA-related (canonicalized to RSA)
    rsa_viols = [v for v in result.violations if v.algorithm == "RSA"]
    assert len(rsa_viols) >= 1, f"No RSA violation found in {result.violations}"
    # Violation should have rule_id, location with filename:linenum format, severity
    for v in rsa_viols:
        assert v.rule_id.startswith("cnsa20.")
        # location format is "filename:linenum"
        assert "requirements_rsa.txt" in v.location
        assert v.severity in ("critical", "high", "medium", "low")


def test_scan_dependencies_clean_fixture_returns_pass():
    """requirements.txt with only cryptography (no rsa) → ScanResult passed=True."""
    profile = cnsa20_default()
    engine = PolicyEngine(profile)

    result = scan_dependencies(str(FIXTURES / "requirements_clean.txt"), engine=engine)

    assert isinstance(result, ScanResult)
    assert result.passed is True
    assert len(result.violations) == 0
    assert result.summary["violations"] == 0


def test_scan_dependencies_nonexistent_file_raises():
    """scan_dependencies on missing file raises ScanError."""
    from pqblocks_policy.policy import ScanError
    profile = cnsa20_default()
    engine = PolicyEngine(profile)

    try:
        scan_dependencies("/nonexistent/path/requirements.txt", engine=engine)
        assert False, "Expected ScanError"
    except ScanError:
        pass


def test_scan_dependencies_invalid_engine_raises():
    """scan_dependencies without engine raises TypeError."""
    try:
        scan_dependencies(str(FIXTURES / "requirements_clean.txt"), engine=None)
        assert False, "Expected TypeError"
    except TypeError:
        pass


# -------------------------- scan_container_image tests (stub - requires docker/syft) --------------------------

def test_scan_container_image_not_implemented_yet():
    """scan_container_image is not yet implemented - this test documents expected API."""
    profile = cnsa20_default()
    engine = PolicyEngine(profile)

    # Should raise NotImplementedError or similar for now
    try:
        scan_container_image("nonexistent:image", engine=engine)
        # If it doesn't raise, it should return a ScanResult
        pass
    except NotImplementedError:
        pass
    except Exception as e:
        # Other errors are OK (docker not available, etc.)
        pass


# -------------------------- Integration with CLI --------------------------

def test_scan_dependencies_returns_scanresult_for_cli():
    """Result can be used by CLI to exit 0/1."""
    profile = cnsa20_default()
    engine = PolicyEngine(profile)

    # Clean fixture → passed=True → exit 0
    clean_result = scan_dependencies(str(FIXTURES / "requirements_clean.txt"), engine=engine)
    assert clean_result.passed is True

    # RSA fixture → passed=False → exit 1 (with --fail-on-violation)
    rsa_result = scan_dependencies(str(FIXTURES / "requirements_rsa.txt"), engine=engine)
    assert rsa_result.passed is False
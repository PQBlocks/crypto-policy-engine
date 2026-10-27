"""S7 CLI scan command & exit codes — PolicyEngine.scan and main per spec/spec.md section 1.2 (CLI)."""

from pathlib import Path
import json
import tempfile

from pqblocks_policy.policy import scan, cnsa20_default, load_profile, load_cbom, Verdict


TESTS_DIR = Path(__file__).resolve().parent
FIXTURES_DIR = TESTS_DIR / "fixtures"
GOLDEN = FIXTURES_DIR / "golden" if (FIXTURES_DIR / "golden").exists() else TESTS_DIR.parent / "verification" / "golden"
SPEC_YAML = FIXTURES_DIR / "spec" / "cnsa20.yaml" if (FIXTURES_DIR / "spec").exists() else TESTS_DIR.parent / "spec" / "cnsa20.yaml"


def test_cli_scan_pass_exits_0():
    """Passing scan (no violations) returns exit code 0."""
    rc = scan(
        str(SPEC_YAML),
        str(GOLDEN / "cnsa20_pass.json"),
    )
    assert rc == 0


def test_cli_scan_fail_exits_1():
    """Failing scan (violations) with --fail-on-violation returns exit code 1."""
    rc = scan(
        str(SPEC_YAML),
        str(GOLDEN / "cnsa20_violation_rsa.json"),
        fail_on_violation=True,
    )
    assert rc == 1


def test_cli_scan_error_exits_2():
    """Operational error (missing file, bad YAML, bad JSON) returns exit code 2."""
    with tempfile.TemporaryDirectory() as tmp:
        # missing profile
        rc = scan(
            str(Path(tmp) / "no.yaml"),
            str(GOLDEN / "cnsa20_pass.json"),
        )
        assert rc == 2
        # missing cbom
        rc = scan(
            str(SPEC_YAML),
            str(Path(tmp) / "no.json"),
        )
        assert rc == 2
        # malformed YAML
        bad_yaml = Path(tmp) / "bad.yaml"
        bad_yaml.write_text("profile: [unclosed", encoding="utf-8")
        rc = scan(
            str(bad_yaml),
            str(GOLDEN / "cnsa20_pass.json"),
        )
        assert rc == 2
        # malformed JSON
        bad_json = Path(tmp) / "bad.json"
        bad_json.write_text("{not json", encoding="utf-8")
        rc = scan(
            str(SPEC_YAML),
            str(bad_json),
        )
        assert rc == 2


def test_json_output_matches_report():
    """--json-out writes the same dict as engine.evaluate()."""
    with tempfile.TemporaryDirectory() as tmp:
        json_out = Path(tmp) / "out.json"
        scan(
            str(SPEC_YAML),
            str(GOLDEN / "cnsa20_pass.json"),
            json_out=str(json_out),
        )
        data = json.loads(json_out.read_text(encoding="utf-8"))
        # Build expected report via engine.evaluate
        profile = load_profile(str(SPEC_YAML))
        from pqblocks_policy.policy import PolicyEngine
        engine = PolicyEngine(profile)
        assets = load_cbom(str(GOLDEN / "cnsa20_pass.json"))
        expected = engine.evaluate(assets).to_dict()
        assert data == expected


def test_sarif_output_valid_schema():
    """--sarif-out writes a SARIF 2.1.0 document with the expected structure."""
    with tempfile.TemporaryDirectory() as tmp:
        sarif_out = Path(tmp) / "out.sarif"
        scan(
            str(SPEC_YAML),
            str(GOLDEN / "cnsa20_violation_rsa.json"),
            sarif_out=str(sarif_out),
        )
        sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
        # Check top-level SARIF version and schema
        assert sarif.get("version") == "2.1.0"
        assert sarif.get("$schema") == "https://json.schemastore.org/sarif-2.1.0.json"
        assert "runs" in sarif and len(sarif["runs"]) == 1
        run = sarif["runs"][0]
        assert "tool" in run
        assert run["tool"]["driver"]["name"] == "pqblocks-policy"
        assert run["tool"]["driver"]["version"] == "1.0"  # from cnsa20_default().version
        assert "results" in run
        # For the violation fixture, we expect exactly one result (RSA-2048)
        assert len(run["results"]) == 1
        result = run["results"][0]
        assert result["ruleId"] == "cnsa20.key_generation.deny-list"
        assert result["level"] == "error"
        assert result["message"]["text"] == "forbidden by policy"
        assert len(result["locations"]) == 1
        loc = result["locations"][0]["physicalLocation"]["artifactLocation"]
        assert loc["uri"] == "kg-1"


# -------------------------- main() "scan" subcommand --------------------------

def test_main_scan_subcommand_pass_exits_0():
    """main(['scan', ...]) routes to scan() and returns its exit code (pass case)."""
    from pqblocks_policy.policy import main
    rc = main([
        "scan",
        "--profile", str(SPEC_YAML),
        str(GOLDEN / "cnsa20_pass.json"),
    ])
    assert rc == 0


def test_main_scan_subcommand_fail_exits_1():
    """main(['scan', ...]) with --fail-on-violation returns 1 on violations."""
    from pqblocks_policy.policy import main
    rc = main([
        "scan",
        "--profile", str(SPEC_YAML),
        "--fail-on-violation",
        str(GOLDEN / "cnsa20_violation_rsa.json"),
    ])
    assert rc == 1


def test_main_scan_subcommand_error_exits_2():
    """main(['scan', ...]) with a missing profile returns 2."""
    from pqblocks_policy.policy import main
    with tempfile.TemporaryDirectory() as tmp:
        rc = main([
            "scan",
            "--profile", str(Path(tmp) / "no.yaml"),
            str(GOLDEN / "cnsa20_pass.json"),
        ])
        assert rc == 2


def test_main_scan_writes_json_and_sarif_outputs():
    """main(['scan', ...]) honours --json-out and --sarif-out."""
    from pqblocks_policy.policy import main
    with tempfile.TemporaryDirectory() as tmp:
        json_out = Path(tmp) / "out.json"
        sarif_out = Path(tmp) / "out.sarif"
        rc = main([
            "scan",
            "--profile", str(SPEC_YAML),
            "--json-out", str(json_out),
            "--sarif-out", str(sarif_out),
            str(GOLDEN / "cnsa20_violation_rsa.json"),
        ])
        assert rc == 0  # no --fail-on-violation: violations alone exit 0
        assert json.loads(json_out.read_text(encoding="utf-8"))["verdict"] == "violation"
        sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"][0]["results"]) == 1
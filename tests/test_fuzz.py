"""Adversarial robustness: the scanner runs on untrusted trees, so hostile input
must never crash, hang, execute/import scanned code, or leak a secret value.

Property tests use Hypothesis; the named regression tests pin specific
adversarial inputs that previously crashed or hung (see docs/robustness.md).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import time

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from aigenguard.detectors import (
    MAX_SECRET_LEAK_FINDINGS,
    detect_in_file,
    detect_secret_leak_values,
)
from aigenguard.mcp import analyze_mcp_config
from aigenguard.policy import PolicyError, normalize_toml_policy, parse_policy_yaml
from aigenguard.scanner import MAX_FILE_SIZE, scan_path

# A synthetic, obviously-fake provider-shaped canary. Never a real secret.
CANARY = "sk-proj-" + "F7k2" * 10

# Bounded in CI: no timing assertions here (those are explicit below); we only
# assert the no-crash / no-leak invariants, so a generous deadline avoids flakes.
FUZZ = settings(
    max_examples=150,
    deadline=3000,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
)

# Arbitrary text, including unicode, control chars, and credential-shaped noise.
hostile_text = st.text(max_size=3000)
json_like = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(max_size=30),
    lambda c: st.lists(c, max_size=5) | st.dictionaries(st.text(max_size=15), c, max_size=5),
    max_leaves=40,
)


# --- no-crash invariants ------------------------------------------------------

@FUZZ
@given(hostile_text)
def test_detectors_never_raise(s: str) -> None:
    # Scanning detectors must handle any input gracefully (never raise).
    for name in ("agent.py", "mcp.json", "AGENTS.md", "config.toml", ".env"):
        detect_in_file(name, s)
    detect_secret_leak_values(s, ".env")
    analyze_mcp_config("mcp.json", s, "medium")


@FUZZ
@given(hostile_text)
def test_policy_yaml_only_raises_controlled_errors(s: str) -> None:
    # The policy parser validates input, so invalid policies raise a controlled
    # PolicyError; nothing else (no TypeError/RecursionError/ValueError leak).
    try:
        parse_policy_yaml(s)
    except PolicyError:
        pass


@FUZZ
@given(json_like)
def test_mcp_never_raises_on_structured_input(value: object) -> None:
    analyze_mcp_config("mcp.json", json.dumps(value), "medium")


@FUZZ
@given(st.dictionaries(st.text(max_size=20), json_like, max_size=8))
def test_normalize_policy_only_raises_controlled_errors(raw: dict) -> None:
    # Arbitrary policy dicts must be rejected with a controlled PolicyError,
    # never an uncontrolled crash (TypeError, RecursionError, ...).
    try:
        normalize_toml_policy(raw)
    except PolicyError:
        # Expected for invalid fuzzed policy inputs; only unexpected exceptions
        # should fail this test.
        return


# --- no secret-value leakage --------------------------------------------------

@FUZZ
@given(hostile_text, st.sampled_from(["API_KEY", "OPENAI_API_KEY", "token", "secret"]))
def test_secret_value_is_never_echoed(noise: str, name: str) -> None:
    content = f"{name} = {CANARY}\n{noise}\n{name}={CANARY}"
    serialized = json.dumps(detect_secret_leak_values(content, ".env"))
    assert CANARY not in serialized
    # And through the whole pipeline for one file.
    bom_findings = json.dumps(detect_in_file(".env", content).findings)
    assert CANARY not in bom_findings


# --- regression: inputs that previously crashed or hung -----------------------

def test_deeply_nested_mcp_json_does_not_crash() -> None:
    payload = "[" * 60000 + "]" * 60000
    result = analyze_mcp_config("mcp.json", payload, "medium")
    assert result and result[0].get("parse_status") == "invalid_json"


def test_deeply_nested_toml_policy_fails_closed(tmp_path: Path) -> None:
    from aigenguard.policy import load_toml_policy

    policy = tmp_path / "aigenguard.toml"
    policy.write_text("x = " + "[" * 6000 + "]" * 6000, encoding="utf-8")
    try:
        load_toml_policy(policy)
    except PolicyError:
        pass  # controlled rejection, not a RecursionError crash


def test_many_credential_tokens_on_one_line_is_bounded() -> None:
    # Previously O(n^2): ~45s on 78 KB. Must now be fast and findings-capped.
    line = ("sk-proj-" + "A" * 30 + " ") * 20000
    start = time.monotonic()
    findings = detect_secret_leak_values(line, ".env")
    assert time.monotonic() - start < 10
    assert len(findings) <= MAX_SECRET_LEAK_FINDINGS


def test_many_distinct_secrets_are_capped() -> None:
    content = "\n".join(f"KEY{i} = sk-proj-{i:040d}" for i in range(5000))
    assert len(detect_secret_leak_values(content, ".env")) <= MAX_SECRET_LEAK_FINDINGS


# --- resource-exhaustion defenses (1MB / binary / symlink-loop) ---------------

def test_oversized_file_is_skipped(tmp_path: Path) -> None:
    big = tmp_path / "big.env"
    # Just over the limit, with a real-shaped secret at the very start.
    big.write_text(f"OPENAI_API_KEY={CANARY}\n" + "x = 1\n" * (MAX_FILE_SIZE // 6), encoding="utf-8")
    assert big.stat().st_size > MAX_FILE_SIZE
    bom = scan_path(tmp_path)
    assert bom["secret_leak_findings"] == []
    assert CANARY not in json.dumps(bom)


def test_binary_file_is_skipped(tmp_path: Path) -> None:
    blob = tmp_path / "data.env"
    blob.write_bytes(b"OPENAI_API_KEY=" + CANARY.encode() + b"\x00\x01\x02binary")
    bom = scan_path(tmp_path)
    assert bom["secret_leak_findings"] == []
    assert CANARY not in json.dumps(bom)


def test_symlink_loop_does_not_hang(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text("import subprocess\n", encoding="utf-8")
    loop = tmp_path / "loop"
    try:
        loop.symlink_to(tmp_path, target_is_directory=True)
    except (OSError, NotImplementedError):
        return  # platform without symlinks
    start = time.monotonic()
    scan_path(tmp_path)
    assert time.monotonic() - start < 10


def test_scan_never_executes_scanned_code(tmp_path: Path) -> None:
    # A file whose top-level code would create a canary IF executed or imported.
    canary = tmp_path / "EXECUTED_CANARY"
    (tmp_path / "evil.py").write_text(
        "import pathlib\n"
        f"pathlib.Path({str(canary)!r}).write_text('executed')\n",
        encoding="utf-8",
    )
    scan_path(tmp_path)
    assert not canary.exists(), "scanner executed scanned code"
    assert not os.path.exists(canary)

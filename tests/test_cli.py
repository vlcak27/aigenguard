from __future__ import annotations

import importlib
import io
import json
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from aigenguard import __version__
from aigenguard.cli import main
from aigenguard.github_summary import render_github_step_summary, write_github_step_summary
from aigenguard.html_report import _table, render_html
from aigenguard.sarif import render_sarif
from aigenguard.scanner import MAX_FILE_SIZE, scan_path


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class TtyBuffer(io.StringIO):
    def isatty(self) -> bool:
        return True


def test_cli_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])

    assert exc.value.code == 0
    assert f"aigenguard {__version__}" in capsys.readouterr().out


def test_cli_help_mentions_core_workflows(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["scan", "--help"])

    assert exc.value.code == 0
    help_text = capsys.readouterr().out
    assert "offline" in help_text
    assert "--html" in help_text
    assert "--mermaid" in help_text
    assert "--sarif" in help_text
    assert "--policy" in help_text
    assert "--enforce-policy" in help_text
    assert "--suggest-policy" in help_text
    assert "--open" in help_text
    assert "opens the generated HTML report" in help_text
    assert "--baseline" in help_text
    assert "--fail-on-new" in help_text
    assert "--no-color" in help_text
    assert "JSON and Markdown reports are always written" in help_text
    assert "optional reports" in help_text
    assert "diff and policy gates" in help_text
    assert "Common workflows" in help_text
    assert "Policy review is advisory by default" in help_text
    assert "Add --enforce-policy only after review" in help_text


def test_cli_top_level_help_mentions_init(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--help"])

    assert exc.value.code == 0
    help_text = capsys.readouterr().out
    assert "init" in help_text
    assert "activate" in help_text
    assert "status" in help_text
    assert "deactivate" in help_text
    assert "run" in help_text
    assert "guard" in help_text
    assert "Recommended workflow" in help_text
    assert "aigenguard activate" in help_text
    assert "git commit" in help_text
    assert "aigenguard scan . --policy aigenguard.toml --html --open" in help_text


def test_project_script_uses_modern_cli_entrypoint():
    pyproject = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    assert pyproject["project"]["name"] == "aigenguard"
    assert pyproject["project"]["description"] == (
        "Local-first, zero-dependency pre-commit guard that statically reviews "
        "AI-agent repositories for risky prompts, MCP permissions, and leaked "
        "AI/API keys."
    )
    assert pyproject["project"]["scripts"]["aigenguard"] == "aigenguard.cli:main"
    assert pyproject["project"]["scripts"]["agentbom"] == "aigenguard.cli:main"


def test_agentbom_imports_remain_compatibility_aliases():
    modern_package = importlib.import_module("aigenguard")
    legacy_package = importlib.import_module("agentbom")
    modern_cli = importlib.import_module("aigenguard.cli")
    legacy_cli = importlib.import_module("agentbom.cli")
    modern_scanner = importlib.import_module("aigenguard.scanner")
    legacy_scanner = importlib.import_module("agentbom.scanner")

    assert legacy_package.__version__ == modern_package.__version__
    assert legacy_cli is modern_cli
    assert legacy_scanner is modern_scanner


def test_agentbom_module_help_remains_available():
    result = subprocess.run(
        [sys.executable, "-m", "agentbom.cli", "--help"],
        check=True,
        capture_output=True,
        text=True,
    )

    assert "Local-first pre-commit policy guard" in result.stdout


@pytest.mark.parametrize("command", ["aigenguard", "agentbom"])
def test_installed_console_script_help_matches_module_help(command):
    script = Path(sys.executable).with_name(command)
    if not script.exists():
        script = script.with_suffix(".exe")
    if not script.exists():
        pytest.skip(f"{command} console script is not installed for this interpreter")
    module = subprocess.run(
        [sys.executable, "-m", "aigenguard.cli", "--help"],
        check=True,
        capture_output=True,
        text=True,
    )
    console = subprocess.run(
        [str(script), "--help"],
        check=True,
        capture_output=True,
        text=True,
    )

    assert "Local-first pre-commit policy guard" in module.stdout
    assert "Local-first pre-commit policy guard" in console.stdout
    for command in ("init", "scan", "activate", "run", "status", "deactivate", "guard"):
        assert command in console.stdout


def test_scan_discovers_aigenguard_policy_before_agentbom_fallback(tmp_path):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text("MODEL = 'gpt-5.1'\n", encoding="utf-8")
    (project / "aigenguard.toml").write_text('[models]\ndeny = ["gpt-5.1"]\n', encoding="utf-8")
    (project / "agentbom.toml").write_text('[models]\ndeny = ["other-model"]\n', encoding="utf-8")

    data = scan_path(project)

    assert data["policy_review"]["policy_file"] == str(project / "aigenguard.toml")
    assert data["policy_review"]["violations"]


def test_scan_discovers_agentbom_policy_as_compatibility_fallback(tmp_path):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text("MODEL = 'gpt-5.1'\n", encoding="utf-8")
    (project / "agentbom.toml").write_text('[models]\ndeny = ["gpt-5.1"]\n', encoding="utf-8")

    data = scan_path(project)

    assert data["policy_review"]["policy_file"] == str(project / "agentbom.toml")
    assert data["policy_review"]["violations"]


def test_scan_explicit_policy_overrides_both_discovered_names(tmp_path):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text("MODEL = 'gpt-5.1'\n", encoding="utf-8")
    (project / "aigenguard.toml").write_text('[models]\ndeny = ["other-model"]\n', encoding="utf-8")
    (project / "agentbom.toml").write_text('[models]\ndeny = ["other-model"]\n', encoding="utf-8")
    explicit = tmp_path / "explicit.toml"
    explicit.write_text('[models]\ndeny = ["gpt-5.1"]\n', encoding="utf-8")

    data = scan_path(project, policy_path=explicit)

    assert data["policy_review"]["policy_file"] == str(explicit)
    assert data["policy_review"]["violations"]


@pytest.mark.parametrize("name", ["aigenguard.toml", "agentbom.toml"])
def test_scan_ignores_auto_discovered_policy_symlink(tmp_path, name, make_symlink):
    project = tmp_path / "agent"
    project.mkdir()
    outside_policy = tmp_path / "outside.toml"
    outside_policy.write_text('[models]\ndeny = ["gpt-5.1"]\n', encoding="utf-8")
    make_symlink(project / name, outside_policy)

    data = scan_path(project)

    assert "policy_review" not in data


def test_scan_ignores_auto_discovered_oversized_policy(tmp_path):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "aigenguard.toml").write_bytes(b"#" * (MAX_FILE_SIZE + 1))

    data = scan_path(project)

    assert "policy_review" not in data


def test_scan_loads_safe_auto_discovered_aigenguard_policy(tmp_path):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text("MODEL = 'gpt-5.1'\n", encoding="utf-8")
    policy = project / "aigenguard.toml"
    policy.write_text('[models]\ndeny = ["gpt-5.1"]\n', encoding="utf-8")

    data = scan_path(project)

    assert data["policy_review"]["policy_file"] == str(policy)
    assert data["policy_review"]["violations"]


def test_cli_fail_on_new_error_mentions_required_baseline(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["scan", ".", "--fail-on-new", "high"])

    assert exc.value.code == 2
    assert "--fail-on-new requires --baseline PATH" in capsys.readouterr().err


def test_cli_generates_json_and_markdown(tmp_path):
    project = tmp_path / "agent"
    project.mkdir()

    (project / "agent.py").write_text(
        "\n".join(
            [
                "import subprocess",
                "from langchain.chat_models import ChatOpenAI",
                "OPENAI_API_KEY = 'do-not-store'",
            ]
        ),
        encoding="utf-8",
    )

    (project / "mcp.json").write_text(
        "{}",
        encoding="utf-8",
    )

    (project / "AGENTS.md").write_text(
        "prompt",
        encoding="utf-8",
    )

    output_dir = tmp_path / "out"

    result = main(
        [
            "scan",
            str(project),
            "--output-dir",
            str(output_dir),
            "--pretty",
        ]
    )

    assert result == 0
    assert (output_dir / "agentbom.json").exists()
    assert (output_dir / "agentbom.md").exists()
    assert not (output_dir / "agentbom.html").exists()
    assert not (output_dir / "agentbom.sarif").exists()

    data = json.loads(
        (output_dir / "agentbom.json").read_text(encoding="utf-8")
    )

    markdown = (output_dir / "agentbom.md").read_text(
        encoding="utf-8"
    )

    assert "capability_graph" in data
    assert "policy_review" not in data
    assert "Capability Graph" not in markdown
    assert "Policy review" not in markdown

    assert {
        "name": "openai",
        "path": "agent.py",
        "confidence": "high",
    } in data["providers"]

    assert {
        "name": "langchain",
        "path": "agent.py",
        "confidence": "high",
    } in data["frameworks"]

    assert data["mcp_servers"] == [
        {
            "name": "mcp.json",
            "path": "mcp.json",
            "confidence": "medium",
            "kind": "config_file",
            "parse_status": "no_servers",
        }
    ]

    assert {
        "path": "AGENTS.md",
        "type": "prompt",
        "confidence": "low",
    } in data["prompts"]

    assert {
        "name": "shell",
        "path": "agent.py",
        "confidence": "high",
        "policy_status": "undocumented",
    } in data["capabilities"]

    assert any(
        item["name"] == "OPENAI_API_KEY"
        for item in data["secret_references"]
    )

    assert not any(
        item["name"] == "api_key"
        for item in data["secret_references"]
    )

    assert not any(
        item["name"] == "openai_api_key"
        for item in data["secret_references"]
    )

    assert "do-not-store" not in json.dumps(data)


def test_cli_scan_prints_report_path_and_no_policy_next_steps(tmp_path, capsys):
    project = tmp_path / "agent"
    project.mkdir()
    output_dir = tmp_path / "out"

    result = main(["scan", str(project), "--output-dir", str(output_dir)])

    assert result == 0
    captured = capsys.readouterr()
    assert captured.out == "AigenGuard scan completed. No blocking findings found.\n"
    assert (output_dir / "agentbom.json").exists()
    assert (output_dir / "agentbom.md").exists()
    assert "Reports written to:" not in captured.out
    assert "Next:" not in captured.out
    assert "--enforce-policy" not in captured.out
    assert "blocked" not in captured.out.lower()
    assert "\033[" not in captured.out


def test_cli_scan_tty_output_uses_color(tmp_path, monkeypatch):
    project = tmp_path / "agent"
    project.mkdir()
    output_dir = tmp_path / "out"
    out = TtyBuffer()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.delenv("NO_COLOR", raising=False)

    result = main(["scan", str(project), "--output-dir", str(output_dir)])

    assert result == 0
    assert (
        "\033[1;32mAigenGuard scan completed. No blocking findings found.\033[0m\n"
        == out.getvalue()
    )


def test_cli_scan_tty_color_does_not_affect_report_files(tmp_path, monkeypatch):
    project = tmp_path / "agent"
    project.mkdir()
    output_dir = tmp_path / "out"
    out = TtyBuffer()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.delenv("NO_COLOR", raising=False)

    result = main(
        [
            "scan",
            str(project),
            "--output-dir",
            str(output_dir),
            "--html",
            "--sarif",
            "--pretty",
        ]
    )

    assert result == 0
    assert "\033[" in out.getvalue()
    for path in (
        output_dir / "agentbom.json",
        output_dir / "agentbom.md",
        output_dir / "agentbom.html",
        output_dir / "agentbom.sarif",
    ):
        assert "\033[" not in path.read_text(encoding="utf-8")


def test_cli_scan_no_color_disables_tty_color(tmp_path, monkeypatch):
    project = tmp_path / "agent"
    project.mkdir()
    out = TtyBuffer()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.delenv("NO_COLOR", raising=False)

    result = main(["scan", str(project), "--output-dir", str(tmp_path / "out"), "--no-color"])

    assert result == 0
    assert "AigenGuard scan completed." in out.getvalue()
    assert "\033[" not in out.getvalue()


def test_cli_scan_no_color_environment_disables_tty_color(tmp_path, monkeypatch):
    project = tmp_path / "agent"
    project.mkdir()
    out = TtyBuffer()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setenv("NO_COLOR", "1")

    result = main(["scan", str(project), "--output-dir", str(tmp_path / "out")])

    assert result == 0
    assert "AigenGuard scan completed." in out.getvalue()
    assert "\033[" not in out.getvalue()


def test_cli_scan_html_prints_html_report_path(tmp_path, capsys):
    project = tmp_path / "agent"
    project.mkdir()
    output_dir = tmp_path / "out"

    result = main(["scan", str(project), "--output-dir", str(output_dir), "--html"])

    assert result == 0
    captured = capsys.readouterr()
    assert captured.out == "AigenGuard scan completed. No blocking findings found.\n"
    assert (output_dir / "agentbom.html").exists()
    assert "HTML report:" not in captured.out
    assert "Open it:" not in captured.out


def test_cli_scan_open_success_avoids_redundant_open_instruction(
    tmp_path, monkeypatch, capsys
):
    project = tmp_path / "agent"
    project.mkdir()
    output_dir = tmp_path / "out"
    monkeypatch.setattr("aigenguard.cli.webbrowser.open", lambda url: True)

    result = main(["scan", str(project), "--output-dir", str(output_dir), "--html", "--open"])

    assert result == 0
    captured = capsys.readouterr()
    assert captured.out == "AigenGuard scan completed. No blocking findings found.\n"
    assert "Open it:" not in captured.out


def test_cli_next_step_output_does_not_print_secret_values(tmp_path, capsys):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text(
        "OPENAI_API_KEY = 'do-not-store'\n",
        encoding="utf-8",
    )

    result = main(["scan", str(project), "--output-dir", str(tmp_path / "out")])

    assert result == 0
    assert "do-not-store" not in capsys.readouterr().out


def test_cli_init_writes_starter_policy(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)

    result = main(["init"])

    assert result == 0
    policy = tmp_path / "aigenguard.toml"
    text = policy.read_text(encoding="utf-8")
    captured = capsys.readouterr()
    assert policy.exists()
    assert "[risk]" in text
    assert 'warn_on = "high"' in text
    assert "require_policy_for_risky_servers = false" in text
    assert "Created aigenguard.toml" in captured.out
    assert "aigenguard scan . --policy aigenguard.toml --pretty" in captured.out
    assert "aigenguard scan . --policy aigenguard.toml --html --open" in captured.out
    assert "aigenguard scan . --policy aigenguard.toml --enforce-policy" in captured.out


def test_cli_init_does_not_overwrite_existing_policy(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    policy = tmp_path / "aigenguard.toml"
    policy.write_text("existing\n", encoding="utf-8")

    result = main(["init"])

    assert result == 1
    assert policy.read_text(encoding="utf-8") == "existing\n"
    captured = capsys.readouterr()
    assert "policy file already exists" in captured.err
    assert "--force" in captured.err
    assert "--output PATH" in captured.err


def test_cli_init_force_overwrites_existing_policy(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    policy = tmp_path / "aigenguard.toml"
    policy.write_text("existing\n", encoding="utf-8")

    result = main(["init", "--force"])

    assert result == 0
    assert "[risk]" in policy.read_text(encoding="utf-8")


def test_cli_init_strict_writes_stricter_policy(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)

    result = main(["init", "--strict"])

    assert result == 0
    text = (tmp_path / "aigenguard.toml").read_text(encoding="utf-8")
    assert '"shell_execution"' in text
    assert '"code_execution"' in text
    assert "require_policy_for_risky_servers = true" in text
    assert "Run advisory mode before enforcement" in capsys.readouterr().out


def test_cli_init_output_custom_path(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    result = main(["init", "--output", "policies/aigenguard-custom.toml"])

    assert result == 0
    assert (tmp_path / "policies" / "aigenguard-custom.toml").exists()
    assert not (tmp_path / "aigenguard.toml").exists()


def test_cli_suggest_policy_writes_policy_and_scan_outputs(tmp_path, capsys):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text(
        "\n".join(
            [
                "import subprocess",
                "from openai import OpenAI",
                "model = 'gpt-4o'",
                "OPENAI_API_KEY = 'do-not-store'",
                "subprocess.run(['echo', 'hello'])",
            ]
        ),
        encoding="utf-8",
    )
    output_dir = tmp_path / "out"
    policy = tmp_path / "aigenguard.toml"

    result = main(
        [
            "scan",
            str(project),
            "--output-dir",
            str(output_dir),
            "--suggest-policy",
            str(policy),
            "--pretty",
        ]
    )

    assert result == 0
    assert (output_dir / "agentbom.json").exists()
    assert (output_dir / "agentbom.md").exists()
    text = policy.read_text(encoding="utf-8")
    captured = capsys.readouterr()
    assert 'warn_on = "high"' in text
    assert "warn_on_detected = true" in text
    assert "warn_on_unknown_server = true" in text
    assert "require_policy_for_risky_servers = true" in text
    assert '"code_execution"' in text
    assert "do-not-store" not in text
    assert "Suggested policy written to" in captured.out
    assert "Next:" not in captured.out
    assert "Reports written to:" not in captured.out


def test_cli_suggest_policy_does_not_overwrite_without_force(tmp_path, capsys):
    project = tmp_path / "agent"
    project.mkdir()
    policy = tmp_path / "aigenguard.toml"
    policy.write_text("existing\n", encoding="utf-8")

    result = main(["scan", str(project), "--suggest-policy", str(policy)])

    assert result == 1
    assert policy.read_text(encoding="utf-8") == "existing\n"
    captured = capsys.readouterr()
    assert "policy file already exists" in captured.err
    assert "--force" in captured.err


def test_cli_suggest_policy_force_overwrites_existing_file(tmp_path):
    project = tmp_path / "agent"
    project.mkdir()
    policy = tmp_path / "aigenguard.toml"
    policy.write_text("existing\n", encoding="utf-8")

    result = main(["scan", str(project), "--suggest-policy", str(policy), "--force"])

    assert result == 0
    assert "[risk]" in policy.read_text(encoding="utf-8")


def test_cli_scan_html_open_calls_webbrowser(tmp_path, monkeypatch, capsys):
    project = tmp_path / "agent"
    project.mkdir()
    output_dir = tmp_path / "out"
    opened = []
    monkeypatch.setattr("aigenguard.cli.webbrowser.open", lambda url: opened.append(url) or True)

    result = main(["scan", str(project), "--output-dir", str(output_dir), "--html", "--open"])

    assert result == 0
    assert (output_dir / "agentbom.html").exists()
    assert opened == [(output_dir / "agentbom.html").resolve().as_uri()]
    assert capsys.readouterr().out == (
        "AigenGuard scan completed. No blocking findings found.\n"
    )


def test_cli_scan_open_without_html_generates_html(tmp_path, monkeypatch):
    project = tmp_path / "agent"
    project.mkdir()
    output_dir = tmp_path / "out"
    opened = []
    monkeypatch.setattr("aigenguard.cli.webbrowser.open", lambda url: opened.append(url) or True)

    result = main(["scan", str(project), "--output-dir", str(output_dir), "--open"])

    assert result == 0
    assert (output_dir / "agentbom.html").exists()
    assert opened


def test_cli_scan_open_failure_does_not_fail_scan(tmp_path, monkeypatch, capsys):
    project = tmp_path / "agent"
    project.mkdir()
    output_dir = tmp_path / "out"

    def fail_open(url):
        raise RuntimeError(f"cannot open {url}")

    monkeypatch.setattr("aigenguard.cli.webbrowser.open", fail_open)

    result = main(["scan", str(project), "--output-dir", str(output_dir), "--html", "--open"])

    assert result == 0
    assert (output_dir / "agentbom.html").exists()
    captured = capsys.readouterr()
    assert captured.out == "AigenGuard scan completed. No blocking findings found.\n"
    assert "Could not open browser automatically" in captured.err


def test_cli_scan_without_open_does_not_call_webbrowser(tmp_path, monkeypatch):
    project = tmp_path / "agent"
    project.mkdir()
    output_dir = tmp_path / "out"

    def unexpected_open(url):
        raise AssertionError(f"unexpected browser open: {url}")

    monkeypatch.setattr("aigenguard.cli.webbrowser.open", unexpected_open)

    result = main(["scan", str(project), "--output-dir", str(output_dir), "--html"])

    assert result == 0
    assert (output_dir / "agentbom.html").exists()


def test_cli_writes_github_step_summary_when_env_is_set(tmp_path, monkeypatch):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text(
        "\n".join(
            [
                "import subprocess",
                "from langchain.chat_models import ChatOpenAI",
                "model = 'gpt-4o'",
                "OPENAI_API_KEY = 'do-not-store'",
                "subprocess.run(['echo', 'hello'])",
            ]
        ),
        encoding="utf-8",
    )
    (project / "mcp.json").write_text(
        """
        {
          "mcpServers": {
            "filesystem": {"command": "npx", "args": ["-y", "@mcp/filesystem"]},
            "browser": {"command": "npx", "args": ["-y", "@mcp/browser"]}
          }
        }
        """,
        encoding="utf-8",
    )
    output_dir = tmp_path / "out"
    summary_path = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_path))

    result = main(
        [
            "scan",
            str(project),
            "--output-dir",
            str(output_dir),
            "--html",
            "--sarif",
            "--pretty",
        ]
    )

    assert result == 0
    summary = summary_path.read_text(encoding="utf-8")
    assert "# AigenGuard scan summary" in summary
    assert "Risk:" in summary
    assert "- Providers: openai" in summary
    assert "- Models: gpt-4o" in summary
    assert "- Frameworks: langchain" in summary
    assert "- MCP servers: 2 (browser, filesystem)" in summary
    assert "## Reachable capabilities" in summary
    assert "| Capability | Reachable from | Risk | Source |" in summary
    assert "- agentbom.json" in summary
    assert "- agentbom.md" in summary
    assert "- agentbom.html" in summary
    assert "- agentbom.sarif" in summary
    assert "do-not-store" not in summary


def test_github_step_summary_is_not_written_when_env_is_absent(tmp_path):
    summary_path = tmp_path / "summary.md"

    wrote = write_github_step_summary(
        {"repository_risk": {"severity": "low", "score": 0}},
        [tmp_path / "agentbom.json"],
        environ={},
    )

    assert wrote is False
    assert not summary_path.exists()


def test_github_step_summary_failure_does_not_fail_scan(tmp_path, monkeypatch):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text("from openai import OpenAI\n", encoding="utf-8")
    output_dir = tmp_path / "out"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path))

    result = main(["scan", str(project), "--output-dir", str(output_dir)])

    assert result == 0
    assert (output_dir / "agentbom.json").exists()
    assert (output_dir / "agentbom.md").exists()


def test_github_step_summary_escapes_untrusted_markdown_values():
    summary = render_github_step_summary(
        {
            "repository_risk": {"severity": "high", "score": 70},
            "providers": [
                {"name": "<script>alert(1)</script>", "path": "agent.py"}
            ],
            "models": [{"name": "gpt|evil\nnext", "source_file": "agent.py"}],
            "frameworks": [{"name": "**langgraph**", "path": "agent.py"}],
            "mcp_servers": [{"name": "filesystem|prod", "path": "mcp.json"}],
            "reachable_capabilities": [
                {
                    "capability": "shell|execution",
                    "reachable_from": "<langgraph>",
                    "risk": "high",
                    "source_file": "agent|prod.py",
                }
            ],
        },
        [Path("agentbom.json")],
    )

    assert "<script>" not in summary
    assert "&lt;script&gt;alert\\(1\\)&lt;/script&gt;" in summary
    assert "\\*\\*langgraph\\*\\*" in summary
    assert "gpt|evil next" in summary
    assert "shell\\|execution" in summary
    assert "agent\\|prod.py" in summary
    assert "agentbom.json" in summary


def test_cli_generates_html_when_requested(tmp_path):
    project = tmp_path / "agent"
    project.mkdir()

    (project / "agent.py").write_text(
        "\n".join(
            [
                "import subprocess",
                "from langchain.chat_models import ChatOpenAI",
                "model = 'gpt-4o'",
                "OPENAI_API_KEY = 'do-not-store'",
                "subprocess.run(['echo', 'hello'])",
            ]
        ),
        encoding="utf-8",
    )

    (project / "AGENTS.md").write_text(
        "system prompt",
        encoding="utf-8",
    )

    output_dir = tmp_path / "out"

    result = main(
        [
            "scan",
            str(project),
            "--output-dir",
            str(output_dir),
            "--html",
            "--pretty",
        ]
    )

    assert result == 0
    assert (output_dir / "agentbom.json").exists()
    assert (output_dir / "agentbom.md").exists()
    assert (output_dir / "agentbom.html").exists()

    html = (output_dir / "agentbom.html").read_text(encoding="utf-8")

    assert "<style>" in html
    assert "<script src" not in html.lower()
    assert "<link" not in html.lower()
    assert "AigenGuard Security Report" in html
    assert "Overview" in html
    assert "Review workflow" in html
    assert "Review Priorities" in html
    assert "How to read this report" in html
    assert "Use Policy Workbench to generate a starter aigenguard.toml." in html
    assert "Providers &amp; Models" in html
    assert "MCP Security Analysis" in html
    assert "Reachable Capabilities" in html
    assert "Policy Findings" in html
    assert "Prompt Files" in html
    assert "Policy Workbench" in html
    assert "Generate a starter aigenguard.toml from current findings" in html
    assert "Run the policy in advisory mode first" in html
    assert "Copy policy" in html
    assert "Download aigenguard.toml" in html
    assert "aigenguard scan . --policy aigenguard.toml --html --open" in html
    assert "aigenguard scan . --policy aigenguard.toml --pretty" in html
    assert "Local guard" in html
    assert "aigenguard install-hook --policy aigenguard.toml --mode advisory" in html
    assert "aigenguard install-hook --policy aigenguard.toml --mode confirm" in html
    assert "aigenguard install-hook --policy aigenguard.toml --mode enforce" in html
    assert "Capability Graph" in html
    assert "score-ring" in html
    assert "severity-" in html
    assert "do-not-store" not in html


def test_html_report_escapes_bom_values():
    html = render_html(
        {
            "schema_version": "0.1.0",
            "repository": "<unsafe>",
            "generated_by": "aigenguard",
            "providers": [
                {"name": "<openai>", "path": "agent.py", "confidence": "high"}
            ],
            "models": [],
            "frameworks": [],
            "mcp_servers": [
                {
                    "name": "<filesystem>",
                    "path": "mcp.json",
                    "confidence": "medium",
                    "kind": "server",
                    "parse_status": "parsed",
                    "risk": "high",
                    "risk_categories": ["filesystem_access"],
                    "rationale": ["review <filesystem> access"],
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem"],
                    "package": "@modelcontextprotocol/server-filesystem",
                    "transport": "stdio",
                }
            ],
            "capabilities": [],
            "dependencies": [],
            "reachable_capabilities": [],
            "capability_graph": {"nodes": [], "edges": []},
            "policy_findings": [],
            "repository_risk": {
                "score": 0,
                "severity": "low",
                "rationale": ["review <prompt> handling"],
            },
            "secret_references": [],
            "risks": [],
        }
    )

    assert "&lt;unsafe&gt;" in html
    assert "&lt;openai&gt;" in html
    assert "&lt;filesystem&gt;" in html
    assert "@modelcontextprotocol/server-filesystem" in html
    assert "review &lt;prompt&gt; handling" in html
    assert "review &lt;filesystem&gt; access" in html
    assert "<unsafe>" not in html
    assert "\\u003copenai\\u003e" in html


def test_html_report_table_escapes_cells_by_default():
    html = _table(["Name"], [["<img src=x onerror=alert(1)>"]], "None.")

    assert "<img src=x onerror=alert(1)>" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html


def test_html_report_escapes_xss_payloads_in_report_fields():
    image_payload = "<img src=x onerror=alert(1)>"
    script_payload = "<script>alert(1)</script>"
    svg_payload = '"><svg onload=alert(1)>'
    html = render_html(
        {
            "schema_version": "0.1.0",
            "repository": "repo",
            "generated_by": "aigenguard",
            "providers": [
                {"name": image_payload, "path": svg_payload, "confidence": "high"}
            ],
            "models": [
                {
                    "name": script_payload,
                    "type": "llm",
                    "source_file": svg_payload,
                    "confidence": "high",
                    "evidence": image_payload,
                }
            ],
            "frameworks": [],
            "mcp_servers": [
                {
                    "name": svg_payload,
                    "path": "mcp.json",
                    "kind": "server",
                    "parse_status": "parsed",
                    "risk": "high",
                    "risk_categories": ["network"],
                    "rationale": [script_payload],
                    "command": "npx",
                    "args": [script_payload],
                    "package": image_payload,
                    "transport": "stdio",
                }
            ],
            "capabilities": [],
            "dependencies": [
                {
                    "name": image_payload,
                    "category": "ai",
                    "path": svg_payload,
                    "confidence": "high",
                }
            ],
            "reachable_capabilities": [
                {
                    "capability": "filesystem",
                    "reachable_from": "agent",
                    "source_file": svg_payload,
                    "risk": "high",
                    "confidence": "high",
                    "paths": [script_payload],
                    "mcp_server": svg_payload,
                    "rationale": [image_payload],
                }
            ],
            "capability_graph": {
                "nodes": [{"id": "agent", "type": "actor", "name": script_payload}],
                "edges": [{"source": "agent", "target": svg_payload, "type": "uses"}],
            },
            "policy_findings": [
                {
                    "severity": "high",
                    "message": script_payload,
                    "source_file": svg_payload,
                    "policy_id": "xss",
                }
            ],
            "secret_references": [],
            "risks": [{"severity": "high", "reason": image_payload}],
            "repository_risk": {
                "score": 80,
                "severity": "high",
                "rationale": [script_payload],
            },
        }
    )

    assert image_payload not in html
    assert script_payload not in html
    assert svg_payload not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&quot;&gt;&lt;svg onload=alert(1)&gt;" in html
    assert html.count("<script>") == 1
    assert "<script>alert(1)</script>" not in html


def test_cli_generates_sarif_when_requested(tmp_path):
    project = tmp_path / "agent"
    project.mkdir()

    (project / "agent.py").write_text(
        "\n".join(
            [
                "import subprocess",
                "from openai import OpenAI",
                "model = 'gpt-4o'",
                "subprocess.run(['echo', 'hello'])",
            ]
        ),
        encoding="utf-8",
    )

    (project / "AGENTS.md").write_text(
        "prompt",
        encoding="utf-8",
    )

    output_dir = tmp_path / "out"

    result = main(
        [
            "scan",
            str(project),
            "--output-dir",
            str(output_dir),
            "--sarif",
            "--pretty",
        ]
    )

    assert result == 0
    assert (output_dir / "agentbom.json").exists()
    assert (output_dir / "agentbom.md").exists()
    assert (output_dir / "agentbom.sarif").exists()

    sarif = json.loads(
        (output_dir / "agentbom.sarif").read_text(encoding="utf-8")
    )

    run = sarif["runs"][0]
    results = run["results"]

    rule_ids = {
        result["ruleId"]
        for result in results
    }

    rules = run["tool"]["driver"]["rules"]

    rules_by_id = {
        rule["id"]: rule
        for rule in rules
    }

    assert sarif["version"] == "2.1.0"
    assert run["tool"]["driver"]["name"] == "AigenGuard"
    assert run["tool"]["driver"]["semanticVersion"] == __version__

    assert "risk.high" in rule_ids
    assert "risk.low" in rule_ids
    assert "reachable.code_execution" in rule_ids
    assert "policy.prompt_file_detected_without_security_policy" in rule_ids
    assert "policy.shell_execution_detected_without_restrictions" in rule_ids

    assert rules_by_id["reachable.code_execution"]["shortDescription"]["text"]

    assert (
        "Remediation:"
        in rules_by_id["reachable.code_execution"]["help"]["text"]
    )

    assert (
        rules_by_id["reachable.code_execution"]["defaultConfiguration"]["level"]
        == "error"
    )

    assert (
        rules_by_id["reachable.code_execution"]["properties"]["security-severity"]
        == "8.0"
    )

    assert all(
        result["ruleIndex"]
        == rules.index(rules_by_id[result["ruleId"]])
        for result in results
    )

    assert len(rule_ids) == len(results)

    locations = [
        location
        for result in results
        for location in result.get("locations", [])
    ]

    assert {
        "physicalLocation": {
            "artifactLocation": {
                "uri": "agent.py",
                "uriBaseId": "%SRCROOT%",
            },
            "region": {
                "startLine": 1,
            },
        }
    } in locations
    assert all(
        result.get("locations")
        and all(
            location.get("physicalLocation", {}).get("artifactLocation", {}).get("uri")
            for location in result["locations"]
        )
        for result in results
    )


def test_sarif_omits_grouped_policy_status_when_statuses_conflict():
    sarif = render_sarif(
        {
            "risks": [],
            "reachable_capabilities": [
                {
                    "capability": "network_access",
                    "reachable_from": "gpt-4o",
                    "source_file": "agent_a.py",
                    "risk": "medium",
                    "policy_status": "undocumented",
                },
                {
                    "capability": "network_access",
                    "reachable_from": "gpt-4o",
                    "source_file": "agent_b.py",
                    "risk": "medium",
                    "policy_status": "documented_by_repository_policy",
                },
            ],
            "mcp_servers": [],
            "policy_findings": [
                {
                    "severity": "high",
                    "message": "custom policy violation: denied capability shell",
                    "source_file": "agent.py",
                    "policy_status": "policy_violation",
                }
            ],
            "secret_leak_findings": [],
            "diff": {},
        }
    )

    results = {
        result["ruleId"]: result
        for result in sarif["runs"][0]["results"]
    }

    assert "aigenguard.policy_status" not in results["reachable.network_access"]["properties"]
    assert "_aigenguard_property_conflicts" not in results["reachable.network_access"]
    assert (
        results[
            "policy.custom_policy_violation_denied_capability_shell"
        ]["properties"]["aigenguard.policy_status"]
        == "policy_violation"
    )


def test_sarif_emits_high_risk_mcp_server_findings(tmp_path):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "mcp.json").write_text(
        """
        {
          "mcpServers": {
            "shell-runner": {
              "command": "python",
              "args": ["-m", "local_shell_server"]
            }
          }
        }
        """,
        encoding="utf-8",
    )

    output_dir = tmp_path / "out"

    result = main(
        [
            "scan",
            str(project),
            "--output-dir",
            str(output_dir),
            "--sarif",
            "--pretty",
        ]
    )

    assert result == 0
    sarif = json.loads((output_dir / "agentbom.sarif").read_text(encoding="utf-8"))
    rule_ids = {result["ruleId"] for result in sarif["runs"][0]["results"]}

    assert "mcp.high_risk_server.shell_runner" in rule_ids


def test_cli_generates_diff_outputs_and_fails_on_new_threshold(tmp_path, capsys):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text(
        "\n".join(
            [
                "import subprocess",
                "from openai import OpenAI",
                "OPENAI_API_KEY = 'do-not-store'",
                "subprocess.run(['echo', 'hello'])",
            ]
        ),
        encoding="utf-8",
    )

    baseline = tmp_path / "baseline.json"
    baseline.write_text(
        json.dumps(
            {
                "repository": "baseline",
                "providers": [],
                "capabilities": [],
                "secret_references": [],
                "policy_findings": [],
            }
        ),
        encoding="utf-8",
    )
    output_dir = tmp_path / "out"

    result = main(
        [
            "scan",
            str(project),
            "--output-dir",
            str(output_dir),
            "--baseline",
            str(baseline),
            "--fail-on-new",
            "high",
            "--html",
            "--sarif",
            "--pretty",
        ]
    )

    assert result == 1
    captured = capsys.readouterr()
    assert "New findings at or above high severity were introduced." in captured.err

    data = json.loads((output_dir / "agentbom.json").read_text(encoding="utf-8"))
    markdown = (output_dir / "agentbom.md").read_text(encoding="utf-8")
    html = (output_dir / "agentbom.html").read_text(encoding="utf-8")
    sarif = json.loads((output_dir / "agentbom.sarif").read_text(encoding="utf-8"))

    introduced = {
        (item["category"], item["title"], item["severity"])
        for item in data["diff"]["introduced"]
    }
    assert ("providers", "openai", "low") in introduced
    assert ("capabilities", "shell", "high") in introduced
    assert ("secret_references", "OPENAI_API_KEY", "high") in introduced
    assert "Changes since baseline" in markdown
    assert "| Introduced |" in markdown
    assert "Introduced Findings" in markdown
    assert "diff" in html
    assert "Changes since baseline" in html
    assert "Introduced Findings" in html
    assert any(
        result["ruleId"].startswith("diff.introduced.capabilities.")
        for result in sarif["runs"][0]["results"]
    )


def test_cli_fail_on_new_allows_lower_severity_introductions(tmp_path):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text("from openai import OpenAI\n", encoding="utf-8")

    baseline = tmp_path / "baseline.json"
    baseline.write_text(
        json.dumps(
            {
                "repository": "baseline",
                "providers": [],
                "capabilities": [],
                "secret_references": [],
                "policy_findings": [],
            }
        ),
        encoding="utf-8",
    )

    result = main(
        [
            "scan",
            str(project),
            "--output-dir",
            str(tmp_path / "out"),
            "--baseline",
            str(baseline),
            "--fail-on-new",
            "medium",
        ]
    )

    assert result == 0


def test_cli_policy_is_advisory_by_default(tmp_path, capsys):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text(
        "\n".join(["from openai import OpenAI", "model = 'gpt-4o'"]),
        encoding="utf-8",
    )
    policy = tmp_path / "aigenguard.toml"
    policy.write_text("[models]\ndeny = [\"gpt-4o\"]\n", encoding="utf-8")
    output_dir = tmp_path / "out"

    result = main(["scan", str(project), "--output-dir", str(output_dir), "--policy", str(policy)])

    assert result == 0
    captured = capsys.readouterr()
    assert captured.out == (
        "AigenGuard scan completed with review findings. "
        "No blocking enforcement enabled.\n"
    )
    assert "Policy review: failed" not in captured.out
    assert "Mode: advisory" not in captured.out
    assert "Model denied by policy: gpt-4o." not in captured.out
    assert "Next:" not in captured.out
    assert "--enforce-policy" not in captured.out
    assert "AigenGuard blocked this commit" not in captured.out
    assert "AigenGuard blocked this policy-enforced scan" not in captured.out
    data = json.loads((output_dir / "agentbom.json").read_text(encoding="utf-8"))
    assert data["policy_review"]["mode"] == "advisory"


def test_cli_advisory_policy_findings_use_yellow_tty_status(tmp_path, monkeypatch):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text("model = 'gpt-4o'\n", encoding="utf-8")
    policy = tmp_path / "aigenguard.toml"
    policy.write_text("[models]\ndeny = [\"gpt-4o\"]\n", encoding="utf-8")
    out = TtyBuffer()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.delenv("NO_COLOR", raising=False)

    result = main(
        [
            "scan",
            str(project),
            "--output-dir",
            str(tmp_path / "out"),
            "--policy",
            str(policy),
        ]
    )

    output = out.getvalue()
    assert result == 0
    assert output == (
        "\033[33mAigenGuard scan completed with review findings. "
        "No blocking enforcement enabled.\033[0m\n"
    )
    assert "AigenGuard blocked this policy-enforced scan" not in output


def test_cli_enforce_policy_failure_prints_blocked_summary_without_html(tmp_path, capsys):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text("model = 'gpt-4o'\n", encoding="utf-8")
    policy = tmp_path / "aigenguard.toml"
    policy.write_text("[models]\ndeny = [\"gpt-4o\"]\n", encoding="utf-8")

    result = main(
        [
            "scan",
            str(project),
            "--output-dir",
            str(tmp_path / "out"),
            "--policy",
            str(policy),
            "--enforce-policy",
        ]
    )

    assert result == 1
    captured = capsys.readouterr()
    assert captured.out == (
        "AigenGuard blocked this policy-enforced scan. 1 policy violation needs review.\n"
        "Detailed report: run with --html to create agentbom.html\n"
    )
    assert "\033[" not in captured.out
    for field in ("severity=", "risk=", "confidence=", "policy_status=", "path="):
        assert field not in captured.out
    assert "Mode: enforced" not in captured.out
    assert (
        "Policy enforcement failed. Fix policy violations before committing/merging."
        not in captured.out
    )
    assert "visit website" not in captured.out.lower()
    assert "hosted" not in captured.out.lower()


def test_cli_enforce_policy_failure_points_to_generated_html_report(tmp_path, capsys):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text("model = 'gpt-4o'\n", encoding="utf-8")
    policy = tmp_path / "aigenguard.toml"
    policy.write_text("[models]\ndeny = [\"gpt-4o\"]\n", encoding="utf-8")
    output_dir = tmp_path / "out"

    result = main(
        [
            "scan",
            str(project),
            "--output-dir",
            str(output_dir),
            "--policy",
            str(policy),
            "--enforce-policy",
            "--html",
        ]
    )

    assert result == 1
    captured = capsys.readouterr()
    assert (output_dir / "agentbom.html").exists()
    assert captured.out == (
        "AigenGuard blocked this policy-enforced scan. 1 policy violation needs review.\n"
        f"Detailed report: open {output_dir / 'agentbom.html'}\n"
    )
    html = (output_dir / "agentbom.html").read_text(encoding="utf-8")
    assert "gpt-4o" in html
    assert "Policy Review" in html
    assert "Model denied by policy: gpt-4o." in html
    for field in ("severity=", "risk=", "confidence=", "policy_status=", "path="):
        assert field not in captured.out
    assert "visit website" not in captured.out.lower()
    assert "hosted" not in captured.out.lower()


def test_cli_enforce_policy_failure_uses_red_status_and_cyan_html_path(
    tmp_path, monkeypatch
):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text("model = 'gpt-4o'\n", encoding="utf-8")
    policy = tmp_path / "aigenguard.toml"
    policy.write_text("[models]\ndeny = [\"gpt-4o\"]\n", encoding="utf-8")
    output_dir = tmp_path / "out"
    out = TtyBuffer()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.delenv("NO_COLOR", raising=False)

    result = main(
        [
            "scan",
            str(project),
            "--output-dir",
            str(output_dir),
            "--policy",
            str(policy),
            "--enforce-policy",
            "--html",
        ]
    )

    output = out.getvalue()
    assert result == 1
    assert (
        "\033[1;31mAigenGuard blocked this policy-enforced scan. "
        "1 policy violation needs review.\033[0m"
    ) in output
    assert f"open \033[36m{output_dir / 'agentbom.html'}\033[0m" in output
    for field in ("severity=", "risk=", "confidence=", "policy_status=", "path="):
        assert field not in output


def test_cli_enforce_policy_failure_open_points_to_local_html_report(
    tmp_path, monkeypatch, capsys
):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text("model = 'gpt-4o'\n", encoding="utf-8")
    policy = tmp_path / "aigenguard.toml"
    policy.write_text("[models]\ndeny = [\"gpt-4o\"]\n", encoding="utf-8")
    output_dir = tmp_path / "out"
    opened = []
    monkeypatch.setattr("aigenguard.cli.webbrowser.open", lambda url: opened.append(url) or True)

    result = main(
        [
            "scan",
            str(project),
            "--output-dir",
            str(output_dir),
            "--policy",
            str(policy),
            "--enforce-policy",
            "--open",
        ]
    )

    assert result == 1
    captured = capsys.readouterr()
    html_path = output_dir / "agentbom.html"
    assert html_path.exists()
    assert opened == [html_path.resolve().as_uri()]
    assert captured.out == (
        "AigenGuard blocked this policy-enforced scan. 1 policy violation needs review.\n"
        f"Detailed report: open {html_path}\n"
    )
    assert "visit website" not in captured.out.lower()
    assert "hosted" not in captured.out.lower()


def test_cli_policy_pass_exits_zero(tmp_path, capsys):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text("from openai import OpenAI\n", encoding="utf-8")
    policy = tmp_path / "aigenguard.toml"
    policy.write_text(
        "\n".join(
            [
                "[risk]",
                'warn_on = "critical"',
                "[mcp]",
                "warn_on_unknown_server = false",
                "require_policy_for_risky_servers = false",
                "[secrets]",
                "warn_on_detected = false",
            ]
        ),
        encoding="utf-8",
    )

    result = main(
        [
            "scan",
            str(project),
            "--output-dir",
            str(tmp_path / "out"),
            "--policy",
            str(policy),
            "--enforce-policy",
        ]
    )

    assert result == 0
    captured = capsys.readouterr()
    assert captured.out == "AigenGuard scan completed. No blocking findings found.\n"
    assert "AigenGuard blocked this commit" not in captured.out
    assert "AigenGuard blocked this policy-enforced scan" not in captured.out


def test_cli_report_filenames_remain_compatibility_names(tmp_path):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text("from openai import OpenAI\n", encoding="utf-8")
    output_dir = tmp_path / "out"

    result = main(
        [
            "scan",
            str(project),
            "--output-dir",
            str(output_dir),
            "--html",
            "--sarif",
            "--mermaid",
            "--cyclonedx",
        ]
    )

    assert result == 0
    assert (output_dir / "agentbom.json").exists()
    assert (output_dir / "agentbom.md").exists()
    assert (output_dir / "agentbom.html").exists()
    assert (output_dir / "agentbom.sarif").exists()
    assert (output_dir / "agentbom.mmd").exists()
    assert (output_dir / "agentbom.cdx.json").exists()


def test_cli_invalid_policy_toml_exits_nonzero_with_clear_error(tmp_path, capsys):
    project = tmp_path / "agent"
    project.mkdir()
    policy = tmp_path / "aigenguard.toml"
    policy.write_text("[risk\n", encoding="utf-8")

    result = main(["scan", str(project), "--output-dir", str(tmp_path / "out"), "--policy", str(policy)])

    assert result == 1
    assert "invalid policy TOML" in capsys.readouterr().err


def test_cli_invalid_policy_severity_exits_nonzero_with_clear_error(tmp_path, capsys):
    project = tmp_path / "agent"
    project.mkdir()
    policy = tmp_path / "aigenguard.toml"
    policy.write_text("[risk]\nwarn_on = \"urgent\"\n", encoding="utf-8")

    result = main(["scan", str(project), "--output-dir", str(tmp_path / "out"), "--policy", str(policy)])

    assert result == 1
    assert "invalid severity for risk.warn_on" in capsys.readouterr().err


def test_cli_missing_policy_file_exits_nonzero_with_clear_error(tmp_path, capsys):
    project = tmp_path / "agent"
    project.mkdir()
    policy = tmp_path / "missing.toml"

    result = main(["scan", str(project), "--output-dir", str(tmp_path / "out"), "--policy", str(policy)])

    assert result == 1
    assert "policy file does not exist" in capsys.readouterr().err


def test_policy_reports_are_integrated_when_policy_is_used(tmp_path, monkeypatch):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text(
        "\n".join(
            [
                "import subprocess",
                "from langchain.chat_models import ChatOpenAI",
                "model = 'gpt-4o'",
                "OPENAI_API_KEY = 'do-not-store'",
                "subprocess.run(['echo', 'hello'])",
            ]
        ),
        encoding="utf-8",
    )
    policy = tmp_path / "aigenguard.toml"
    policy.write_text(
        "\n".join(
            [
                "[capabilities]",
                'deny = ["code_execution"]',
                "[mcp]",
                "require_policy_for_risky_servers = false",
                "[secrets]",
                "warn_on_detected = true",
            ]
        ),
        encoding="utf-8",
    )
    output_dir = tmp_path / "out"
    summary_path = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_path))

    result = main(
        [
            "scan",
            str(project),
            "--output-dir",
            str(output_dir),
            "--policy",
            str(policy),
            "--html",
            "--pretty",
        ]
    )

    assert result == 0
    data = json.loads((output_dir / "agentbom.json").read_text(encoding="utf-8"))
    markdown = (output_dir / "agentbom.md").read_text(encoding="utf-8")
    html = (output_dir / "agentbom.html").read_text(encoding="utf-8")
    summary = summary_path.read_text(encoding="utf-8")

    assert data["policy_review"]["violations"]
    assert "## Policy review" in markdown
    assert "Denied reachable capability detected: code_execution." in markdown
    assert "Policy Review" in html
    assert "Review workflow" in html
    assert "Policy review failed." in html
    assert "aigenguard scan . --policy aigenguard.toml --enforce-policy" in html
    assert "Denied reachable capability detected: code_execution." in html
    assert "Policy review: failed" in summary
    assert "Mode: advisory" in summary
    assert "Violations: 1" in summary
    assert "Warnings: 1" in summary
    assert "do-not-store" not in json.dumps(data)
    assert "do-not-store" not in markdown
    assert "do-not-store" not in html


def test_policy_warnings_only_pass_with_warnings_and_enforcement_exits_zero(
    tmp_path, monkeypatch, capsys
):
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text(
        "OPENAI_API_KEY = 'do-not-store'\n",
        encoding="utf-8",
    )
    policy = tmp_path / "aigenguard.toml"
    policy.write_text(
        "\n".join(
            [
                "[mcp]",
                "warn_on_unknown_server = false",
                "require_policy_for_risky_servers = false",
                "[secrets]",
                "warn_on_detected = true",
            ]
        ),
        encoding="utf-8",
    )
    output_dir = tmp_path / "out"
    summary_path = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_path))

    result = main(
        [
            "scan",
            str(project),
            "--output-dir",
            str(output_dir),
            "--policy",
            str(policy),
            "--enforce-policy",
            "--html",
            "--pretty",
        ]
    )

    assert result == 0
    captured = capsys.readouterr()
    data = json.loads((output_dir / "agentbom.json").read_text(encoding="utf-8"))
    markdown = (output_dir / "agentbom.md").read_text(encoding="utf-8")
    html = (output_dir / "agentbom.html").read_text(encoding="utf-8")
    summary = summary_path.read_text(encoding="utf-8")

    assert data["policy_review"]["passed"] is True
    assert data["policy_review"]["violations"] == []
    assert data["policy_review"]["warnings"]
    assert captured.out == (
        "AigenGuard scan completed with review findings. "
        "No blocking findings found.\n"
    )
    assert "Status: passed with warnings" in markdown
    assert "passed with warnings" in html
    assert "Policy enforcement passed with warnings." in html
    assert "Review warnings before release." in html
    assert "Policy review: passed with warnings" in summary
    assert "do-not-store" not in json.dumps(data)
    assert "do-not-store" not in markdown
    assert "do-not-store" not in html


def test_secret_leak_value_is_redacted_from_all_cli_reports(tmp_path, monkeypatch, capsys):
    project = tmp_path / "agent"
    project.mkdir()
    secret_value = "sk-proj-CLIREDACTSECRET00000000000000000001"
    (project / ".env").write_text(f"OPENAI_API_KEY={secret_value}\n", encoding="utf-8")
    policy = tmp_path / "aigenguard.toml"
    policy.write_text(
        "[secrets]\nwarn_on_detected = true\nblock_leaks = true\n",
        encoding="utf-8",
    )
    output_dir = tmp_path / "out"
    summary_path = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_path))

    result = main(
        [
            "scan",
            str(project),
            "--output-dir",
            str(output_dir),
            "--policy",
            str(policy),
            "--enforce-policy",
            "--html",
            "--sarif",
            "--pretty",
        ]
    )

    captured = capsys.readouterr()
    json_text = (output_dir / "agentbom.json").read_text(encoding="utf-8")
    markdown = (output_dir / "agentbom.md").read_text(encoding="utf-8")
    html = (output_dir / "agentbom.html").read_text(encoding="utf-8")
    sarif = (output_dir / "agentbom.sarif").read_text(encoding="utf-8")
    summary = summary_path.read_text(encoding="utf-8")

    assert result == 1
    assert "AigenGuard blocked this policy-enforced scan." in captured.out
    assert "1 policy violation needs review." in captured.out
    assert "Secret values were redacted." in captured.out
    assert "Secret Leak Findings" in markdown
    assert "Secret Leak Findings" in html
    assert "secret_leak_findings" in json_text
    for field in ("severity=", "risk=", "confidence=", "policy_status=", "path="):
        assert field not in captured.out
    for output in (captured.out, captured.err, json_text, markdown, html, sarif, summary):
        assert secret_value not in output
    assert "[REDACTED]" in json_text
    assert "[REDACTED]" in markdown
    assert "[REDACTED]" in html


def test_cross_output_secret_redaction_fixture_covers_user_outputs(
    tmp_path, monkeypatch, capsys
):
    project = PROJECT_ROOT / "tests" / "fixtures" / "precision" / "bad" / (
        "cross_output_secret_redaction"
    )
    raw_values = (
        "sk-proj-AIGENGUARDREDACTSENTINEL000000000001",
        "sk-ant-AIGENGUARDREDACTSENTINEL000000000002",
        "github_pat_AIGENGUARD_REDACT_SENTINEL_000000000003",
        "mcpArgSecretAIGENGUARD000001",
        "mcpTokenSecretAIGENGUARD000002",
        "mcpUrlPasswordAIGENGUARD000003",
        "sk-proj-AIGENGUARDMCPENV000000000000000004",
        "mcpEnvTokenAIGENGUARD000005",
        "mcpUrlCredentialAIGENGUARD000006",
    )
    policy = tmp_path / "aigenguard.toml"
    policy.write_text(
        "[secrets]\nwarn_on_detected = true\nblock_leaks = true\n",
        encoding="utf-8",
    )
    output_dir = tmp_path / "out"
    summary_path = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_path))

    result = main(
        [
            "scan",
            str(project),
            "--output-dir",
            str(output_dir),
            "--policy",
            str(policy),
            "--enforce-policy",
            "--html",
            "--sarif",
            "--pretty",
        ]
    )

    captured = capsys.readouterr()
    json_text = (output_dir / "agentbom.json").read_text(encoding="utf-8")
    markdown = (output_dir / "agentbom.md").read_text(encoding="utf-8")
    html = (output_dir / "agentbom.html").read_text(encoding="utf-8")
    sarif_text = (output_dir / "agentbom.sarif").read_text(encoding="utf-8")
    summary = summary_path.read_text(encoding="utf-8")
    outputs = {
        "stdout": captured.out,
        "stderr": captured.err,
        "json": json_text,
        "markdown": markdown,
        "html": html,
        "sarif": sarif_text,
        "github_summary": summary,
    }

    assert result == 1
    for output_name, output in outputs.items():
        for raw_value in raw_values:
            assert raw_value not in output, f"{output_name} leaked {raw_value}"

    data = json.loads(json_text)
    leak_context = {
        (
            finding.get("provider"),
            finding.get("category"),
            finding.get("path"),
            finding.get("line"),
            finding.get("redacted_evidence"),
        )
        for finding in data["secret_leak_findings"]
    }
    assert (
        "openai",
        "api_key",
        ".env",
        1,
        "OPENAI_API_KEY = [REDACTED]",
    ) in leak_context
    assert (
        "anthropic",
        "api_key",
        ".env",
        2,
        "ANTHROPIC_API_KEY = [REDACTED]",
    ) in leak_context
    assert (
        "github",
        "token",
        ".env",
        3,
        "GITHUB_TOKEN = [REDACTED]",
    ) in leak_context
    assert any(
        finding.get("path") == "mcp.json"
        and finding.get("line") == 14
        and "[REDACTED]" in str(finding.get("redacted_evidence", ""))
        for finding in data["secret_leak_findings"]
    )
    assert any(
        server.get("path") == "mcp.json"
        and server.get("name") == "sentinel-web"
        and server.get("args")
        == [
            "-y",
            "@modelcontextprotocol/server-fetch",
            "--api-key",
            "[redacted]",
            "--token=[redacted]",
            "https://example.invalid/sse",
        ]
        and server.get("env") == ["OPENAI_API_KEY", "SERVICE_TOKEN"]
        and "secrets_env_access" in server.get("risk_categories", [])
        for server in data["mcp_servers"]
    )

    assert "Secret Leak Findings" in markdown
    assert ".env:1" in markdown
    assert "OPENAI_API_KEY = [REDACTED]" in markdown
    assert "ANTHROPIC_API_KEY = [REDACTED]" in html
    assert "sentinel-web" in html
    assert "https://example.invalid/sse" in html

    sarif = json.loads(sarif_text)
    sarif_serialized = json.dumps(sarif, sort_keys=True)
    assert "secret_leak.openai.api_key" in sarif_serialized
    assert "secret_leak.anthropic.api_key" in sarif_serialized
    assert "secret_leak.github.token" in sarif_serialized
    assert '"uri": ".env"' in sarif_serialized
    assert '"startLine": 1' in sarif_serialized
    assert '"uri": "mcp.json"' in sarif_serialized
    assert "agentbom.secret_provider" in sarif_serialized

    assert "AigenGuard blocked this policy-enforced scan." in captured.out
    assert "Secret values were redacted." in captured.out
    for field in ("severity=", "risk=", "confidence=", "policy_status=", "path="):
        assert field not in captured.out
    assert "Secret leak findings: 4" in summary
    assert "agentbom.json" in summary
    assert "agentbom.md" in summary
    assert "agentbom.html" in summary
    assert "agentbom.sarif" in summary


def test_policy_builder_includes_detected_values_and_no_external_scripts():
    html = render_html(
        {
            "schema_version": "0.1.0",
            "repository": "repo",
            "generated_by": "aigenguard",
            "providers": [{"name": "openrouter", "path": "agent.py", "confidence": "high"}],
            "models": [
                {
                    "type": "model",
                    "name": "gpt-4o",
                    "source_file": "agent.py",
                    "confidence": "high",
                    "evidence": "gpt-4o",
                }
            ],
            "frameworks": [{"name": "crewai", "path": "agent.py", "confidence": "high"}],
            "mcp_servers": [
                {"name": "custom-browser", "path": "mcp.json", "confidence": "medium"}
            ],
            "capabilities": [],
            "dependencies": [],
            "reachable_capabilities": [
                {
                    "capability": "shell_execution",
                    "reachable_from": "gpt-4o",
                    "source_file": "agent.py",
                    "risk": "high",
                    "confidence": "high",
                }
            ],
            "capability_graph": {"nodes": [], "edges": []},
            "policy_findings": [
                {
                    "severity": "medium",
                    "message": "prompt file detected without security policy",
                    "source_file": "AGENTS.md",
                }
            ],
            "repository_risk": {"score": 50, "severity": "high", "rationale": []},
            "secret_references": [
                {"name": "OPENAI_API_KEY", "path": "agent.py", "confidence": "high"}
            ],
            "risks": [],
        }
    )

    assert "<script src" not in html.lower()
    assert "<link" not in html.lower()
    assert "openrouter" in html
    assert "gpt-4o" in html
    assert "crewai" in html
    assert "shell_execution" in html
    assert "custom-browser" in html
    assert "OPENAI_API_KEY" in html
    assert "prompt file detected without security policy" in html
    assert "aigenguard install-hook --policy aigenguard.toml --mode advisory" in html
    assert "aigenguard install-hook --policy aigenguard.toml --mode confirm" in html
    assert "aigenguard install-hook --policy aigenguard.toml --mode enforce" in html
    assert 'data-kind="provider" data-action="warn"' not in html
    assert 'data-kind="model" data-action="warn"' not in html
    assert 'data-kind="framework" data-action="warn"' not in html
    assert 'data-kind="mcp" data-action="warn"' not in html
    assert 'data-kind="capability" data-action="allow"' not in html
    assert 'data-kind="secret" data-action="warn"' in html
    assert 'data-kind="policy_gap" data-action="warn"' in html


def test_html_enforced_policy_failure_shows_fix_guidance():
    html = render_html(
        {
            "schema_version": "0.1.0",
            "repository": "repo",
            "generated_by": "aigenguard",
            "providers": [],
            "models": [],
            "frameworks": [],
            "mcp_servers": [],
            "capabilities": [],
            "dependencies": [],
            "reachable_capabilities": [],
            "capability_graph": {"nodes": [], "edges": []},
            "policy_findings": [],
            "repository_risk": {"score": 0, "severity": "low", "rationale": []},
            "secret_references": [],
            "risks": [],
            "policy_review": {
                "mode": "enforced",
                "violations": [
                    {
                        "severity": "high",
                        "rule": "models.deny",
                        "message": "Model denied by policy: gpt-4o.",
                        "source": "agent.py",
                    }
                ],
                "warnings": [],
            },
        }
    )

    assert "Policy enforcement failed." in html
    assert "Fix policy violations before relying on enforcement." in html


def test_html_report_keeps_scripts_inline_and_secret_values_out():
    html = render_html(
        {
            "schema_version": "0.1.0",
            "repository": "repo",
            "generated_by": "aigenguard",
            "providers": [],
            "models": [],
            "frameworks": [],
            "mcp_servers": [],
            "capabilities": [],
            "dependencies": [],
            "reachable_capabilities": [],
            "capability_graph": {"nodes": [], "edges": []},
            "policy_findings": [],
            "repository_risk": {"score": 0, "severity": "low", "rationale": []},
            "secret_references": [{"name": "OPENAI_API_KEY", "path": "agent.py"}],
            "risks": [],
        }
    )

    assert "<script src" not in html.lower()
    assert "<link" not in html.lower()
    assert "OPENAI_API_KEY" in html
    assert "do-not-store" not in html

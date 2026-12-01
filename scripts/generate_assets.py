#!/usr/bin/env python3
"""Regenerate AigenGuard's README demo assets from a real scan.

Usage:

    python scripts/generate_assets.py

Everything is produced from the bundled ``examples/mcp-risky-agent`` example
plus a single synthetic API-key canary (never a real secret):

  docs/assets/blocked-commit.svg
      A terminal transcript rendered from *captured* command output: a real
      ``aigenguard activate``, a real blocked ``git commit``, and a real
      advisory preview that shows the Why/Fix/redaction behind the block.

  docs/assets/html-report.png
      A screenshot of the HTML report generated for the same example.

The terminal SVG is rendered with the standard library only, so it always
regenerates. The HTML screenshot uses the Node Playwright + Chromium that ship
with the development environment; when they are unavailable the script keeps the
existing PNG and explains how to regenerate it.

The synthetic canary matches the detector's key shape but is clearly fake, and
AigenGuard redacts it everywhere, so no secret value is ever written to an asset.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "mcp-risky-agent"
ASSETS = ROOT / "docs" / "assets"
TERMINAL_SVG = ASSETS / "blocked-commit.svg"
REPORT_PNG = ASSETS / "html-report.png"
DEMO_CAST = ASSETS / "demo.cast"

# Synthetic, obviously-fake canary. Never a real secret; always redacted.
CANARY = "sk-proj-AIGENGUARDDEMOCANARY00000000000000000001"
COMMIT_MESSAGE = "Wire up MCP tools and add service credentials"


def run(args: list[str], cwd: Path, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(
        args,
        cwd=str(cwd),
        env=env,
        text=True,
        capture_output=True,
    )
    return (result.stdout + result.stderr).rstrip("\n")


def aigenguard() -> str:
    found = shutil.which("aigenguard")
    if not found:
        raise SystemExit("aigenguard is not on PATH; run `pip install -e .[dev]` first")
    return found


def git_env() -> dict[str, str]:
    import os

    env = dict(os.environ)
    env.update(
        {
            "GIT_AUTHOR_NAME": "Demo",
            "GIT_AUTHOR_EMAIL": "demo@example.invalid",
            "GIT_COMMITTER_NAME": "Demo",
            "GIT_COMMITTER_EMAIL": "demo@example.invalid",
            "NO_COLOR": "1",
        }
    )
    return env


def build_repo(tmp: Path) -> Path:
    repo = tmp / "risky-agent"
    shutil.copytree(EXAMPLE, repo)
    env = git_env()
    run(["git", "init", "-q"], repo, env)
    run(["git", "add", "-A"], repo, env)
    run(["git", "commit", "-qm", "Seed risky agent example"], repo, env)
    (repo / ".env").write_text(f"OPENAI_API_KEY={CANARY}\n", encoding="utf-8")
    return repo


def strip_until(lines: list[str], marker: str) -> list[str]:
    out: list[str] = []
    for line in lines:
        if line.strip() == marker:
            break
        out.append(line)
    while out and not out[-1].strip():
        out.pop()
    return out


def capture_transcript(repo: Path) -> list[str]:
    env = git_env()
    cli = aigenguard()

    activate = run(
        [cli, "activate", "--preset", "strict", "--mode", "enforce", "--force"], repo, env
    )
    activate_lines = strip_until(activate.splitlines(), "Next:")

    run(["git", "add", ".env", "mcp.json", "aigenguard.toml"], repo, env)
    commit = run(["git", "commit", "-m", COMMIT_MESSAGE], repo, env)
    commit_lines = [line for line in commit.splitlines() if line.strip()]

    advisory = run(
        [cli, "guard", ".", "--policy", "aigenguard.toml", "--mode", "advisory"], repo, env
    )
    advisory_lines = strip_until(advisory.splitlines(), "To block commits, run:")

    assert CANARY not in "\n".join(activate_lines + commit_lines + advisory_lines), (
        "canary value leaked into captured output"
    )

    transcript: list[str] = []
    transcript.append("$ aigenguard activate --preset strict --mode enforce")
    transcript.extend(activate_lines)
    transcript.append("")
    transcript.append("$ git add .env mcp.json aigenguard.toml")
    transcript.append(f'$ git commit -m "{COMMIT_MESSAGE}"')
    transcript.extend(commit_lines)
    transcript.append("")
    transcript.append(
        "$ aigenguard guard . --policy aigenguard.toml --mode advisory   # preview the findings"
    )
    transcript.extend(advisory_lines)
    return transcript


# --- terminal SVG rendering (standard library only) -------------------------

FONT = "ui-monospace, SFMono-Regular, Menlo, Consolas, 'DejaVu Sans Mono', monospace"
FONT_SIZE = 15
CHAR_W = 9.02
LINE_H = 23
PAD_X = 24
BAR_H = 44
TOP = BAR_H + 26
BG = "#0d1117"
BAR = "#161b22"
DEFAULT = "#c9d1d9"
DIM = "#8b949e"
GREEN = "#3fb950"
RED = "#ff7b72"
ORANGE = "#ffa657"
YELLOW = "#e3b341"
BLUE = "#58a6ff"


def _escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _line_color(line: str) -> str:
    stripped = line.strip()
    if stripped.startswith("CRITICAL") or stripped.startswith("AigenGuard blocked"):
        return RED
    if stripped.startswith("HIGH"):
        return ORANGE
    if stripped.startswith("MEDIUM"):
        return YELLOW
    if stripped.startswith(("Why:", "Fix:", "Secret values", "Detailed report:")):
        return DIM
    if stripped.startswith(("Commit allowed", "Commit blocked")) or "more policy item" in stripped:
        return DIM
    if stripped in {"AigenGuard activated", "AigenGuard found policy violations"}:
        return DEFAULT
    if ":" in stripped and " " not in stripped and not stripped.startswith("$"):
        return BLUE  # location like .env:1
    if stripped in {"mcp.json", "agent.py"}:
        return BLUE
    return DEFAULT


def _render_line(line: str, y: int) -> str:
    if not line:
        return ""
    if line.startswith("$ "):
        body = line[2:]
        comment = ""
        if "   #" in body:
            body, comment = body.split("   #", 1)
            comment = "   #" + comment
        spans = [
            f'<tspan fill="{GREEN}">$ </tspan>',
            f'<tspan fill="{DEFAULT}">{_escape(body)}</tspan>',
        ]
        if comment:
            spans.append(f'<tspan fill="{DIM}">{_escape(comment)}</tspan>')
        inner = "".join(spans)
        return f'<text x="{PAD_X}" y="{y}">{inner}</text>'
    color = _line_color(line)
    weight = ' font-weight="600"' if color in {RED, ORANGE} else ""
    return f'<text x="{PAD_X}" y="{y}" fill="{color}"{weight}>{_escape(line)}</text>'


def render_terminal_svg(lines: list[str], out_path: Path) -> None:
    max_cols = max(len(line) for line in lines)
    width = int(PAD_X * 2 + max_cols * CHAR_W)
    height = int(TOP + len(lines) * LINE_H + 18)

    body = []
    for index, line in enumerate(lines):
        y = TOP + index * LINE_H
        rendered = _render_line(line, y)
        if rendered:
            body.append("    " + rendered)

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" \
viewBox="0 0 {width} {height}" role="img" aria-label="AigenGuard blocking a risky commit">
  <rect width="{width}" height="{height}" rx="10" fill="{BG}"/>
  <rect width="{width}" height="{BAR_H}" rx="10" fill="{BAR}"/>
  <rect y="{BAR_H - 10}" width="{width}" height="10" fill="{BAR}"/>
  <circle cx="22" cy="22" r="6" fill="#ff5f56"/>
  <circle cx="42" cy="22" r="6" fill="#ffbd2e"/>
  <circle cx="62" cy="22" r="6" fill="#27c93f"/>
  <text x="{width // 2}" y="27" text-anchor="middle" fill="{DIM}" \
font-family="{FONT}" font-size="13">bash — aigenguard</text>
  <g font-family="{FONT}" font-size="{FONT_SIZE}">
{chr(10).join(body)}
  </g>
</svg>
"""
    out_path.write_text(svg, encoding="utf-8")


# --- asciinema v2 cast (standard library only) ------------------------------

_ANSI_RESET = "\x1b[0m"


def _ansi_for_line(line: str) -> str:
    stripped = line.strip()
    if stripped.startswith("CRITICAL") or stripped.startswith("AigenGuard blocked"):
        return "\x1b[1;31m"  # bold red
    if stripped.startswith("HIGH"):
        return "\x1b[1;33m"  # bold yellow
    if stripped.startswith("MEDIUM"):
        return "\x1b[33m"
    if stripped.startswith(("Why:", "Fix:", "Secret values", "Detailed report:")):
        return "\x1b[90m"  # dim
    if stripped.startswith(("Commit allowed", "Commit blocked")) or "more policy item" in stripped:
        return "\x1b[90m"
    if stripped in {"mcp.json", "agent.py"} or (
        ":" in stripped and " " not in stripped and not stripped.startswith("$")
    ):
        return "\x1b[34m"  # blue location
    return ""


def render_cast(lines: list[str], out_path: Path) -> None:
    """Emit an asciinema v2 cast replaying the captured transcript, with typing."""
    cols = max(len(line) for line in lines) + 2
    rows = len(lines) + 2
    header = {
        "version": 2,
        "width": cols,
        "height": rows,
        "timestamp": 0,
        "env": {"TERM": "xterm-256color", "SHELL": "/bin/bash"},
    }
    events: list[tuple[float, str, str]] = []
    t = 0.0

    def emit(data: str) -> None:
        events.append((round(t, 3), "o", data))

    for line in lines:
        if line.startswith("$ "):
            t += 0.45
            emit("\x1b[32m$ \x1b[0m")
            body = line[2:]
            comment = ""
            if "   #" in body:
                body, tail = body.split("   #", 1)
                comment = "   #" + tail
            for char in body:
                t += 0.035
                emit(char)
            if comment:
                t += 0.1
                emit("\x1b[90m" + comment + _ANSI_RESET)
            t += 0.12
            emit("\r\n")
            t += 0.5
        else:
            t += 0.09
            color = _ansi_for_line(line)
            emit(f"{color}{line}{_ANSI_RESET}\r\n" if color else f"{line}\r\n")
    t += 1.5  # hold the final frame

    with out_path.open("w", encoding="utf-8") as handle:
        handle.write(json.dumps(header) + "\n")
        for stamp, kind, data in events:
            handle.write(json.dumps([stamp, kind, data]) + "\n")


# --- HTML report screenshot (Node Playwright) -------------------------------

NODE_SCRIPT = """
const { chromium } = require('playwright');
(async () => {
  const [htmlPath, outPath] = process.argv.slice(2);
  const browser = await chromium.launch({ args: ['--no-sandbox'] });
  const page = await browser.newPage({
    viewport: { width: 1200, height: 860 },
    deviceScaleFactor: 2,
  });
  await page.goto('file://' + htmlPath, { waitUntil: 'load' });
  await page.screenshot({ path: outPath });
  await browser.close();
})().catch((err) => { console.error(err); process.exit(1); });
"""


def screenshot_report(tmp: Path) -> bool:
    if shutil.which("node") is None:
        print("  node not found; keeping existing html-report.png")
        return False

    report_dir = tmp / "report"
    example_rel = EXAMPLE.relative_to(ROOT).as_posix()
    run(
        [aigenguard(), "scan", example_rel, "--output-dir", str(report_dir), "--html"],
        ROOT,
        git_env(),
    )
    html = report_dir / "agentbom.html"
    if not html.is_file():
        print("  HTML report was not generated; keeping existing html-report.png")
        return False

    script = tmp / "shot.js"
    script.write_text(NODE_SCRIPT, encoding="utf-8")
    result = subprocess.run(
        ["node", str(script), str(html), str(REPORT_PNG)],
        text=True,
        capture_output=True,
    )
    if result.returncode != 0:
        print("  Playwright screenshot failed; keeping existing html-report.png")
        print("  " + result.stderr.strip().replace("\n", "\n  "))
        return False
    return True


def main() -> int:
    ASSETS.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)
        repo = build_repo(tmp)
        transcript = capture_transcript(repo)
        render_terminal_svg(transcript, TERMINAL_SVG)
        print(f"Wrote {TERMINAL_SVG.relative_to(ROOT)} ({len(transcript)} lines, real output)")
        render_cast(transcript, DEMO_CAST)
        print(f"Wrote {DEMO_CAST.relative_to(ROOT)} (asciinema v2 cast)")
        if screenshot_report(tmp):
            print(f"Wrote {REPORT_PNG.relative_to(ROOT)} (real HTML report screenshot)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

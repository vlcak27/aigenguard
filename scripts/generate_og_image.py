#!/usr/bin/env python3
"""Regenerate the 1280x640 social-preview (og:image) PNG.

Usage:
    python scripts/generate_og_image.py

Writes docs/assets/og-image.png. Uses the Node Playwright + Chromium that ship
with the development environment; if they are unavailable it writes the source
HTML and prints how to render it.
"""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "assets" / "og-image.png"

HTML = """<!doctype html>
<html><head><meta charset="utf-8"><style>
  * { margin: 0; box-sizing: border-box; }
  html, body { width: 1280px; height: 640px; }
  body {
    background: radial-gradient(1200px 600px at 78% -10%, #16304a 0%, #0d1117 55%);
    color: #e6edf3;
    font-family: ui-sans-serif, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    padding: 72px 80px; display: flex; flex-direction: column; justify-content: space-between;
  }
  .top { display: flex; align-items: center; gap: 20px; }
  .shield { width: 60px; height: 60px; }
  .name { font-size: 54px; font-weight: 800; letter-spacing: -1px; }
  .tag { font-size: 40px; font-weight: 700; line-height: 1.18; margin-top: 30px; max-width: 1050px; }
  .tag .hl { color: #58a6ff; }
  .sub { font-size: 23px; color: #8b949e; margin-top: 22px; }
  .sub b { color: #c9d1d9; font-weight: 600; }
  .chips { display: flex; gap: 14px; margin-top: 10px; }
  .chip {
    font-size: 21px; color: #adbac7; border: 1px solid #30363d; border-radius: 999px;
    padding: 9px 20px; background: #161b2233;
  }
  .foot { display: flex; justify-content: space-between; align-items: flex-end; }
  .proof { font-size: 22px; color: #3fb950; font-weight: 600; }
  .url { font-size: 22px; color: #6e7681; font-family: ui-monospace, Menlo, Consolas, monospace; }
</style></head><body>
  <div>
    <div class="top">
      <svg class="shield" viewBox="0 0 24 24" fill="none" stroke="#ff7b72" stroke-width="2"
           stroke-linecap="round" stroke-linejoin="round">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
      </svg>
      <div class="name">AigenGuard</div>
    </div>
    <div class="tag">Catch risky prompts, <span class="hl">MCP permissions</span> &amp;
      leaked <span class="hl">AI/API keys</span> before they land in git.</div>
    <div class="sub">A <b>local-first, zero-dependency</b> pre-commit guard that reviews
      AI-agent repos <b>statically</b> &mdash; it never runs the code it scans.</div>
  </div>
  <div>
    <div class="chips">
      <div class="chip">pre-commit</div>
      <div class="chip">GitHub Action</div>
      <div class="chip">MCP</div>
      <div class="chip">SARIF + HTML</div>
      <div class="chip">0 runtime deps</div>
    </div>
    <div class="foot" style="margin-top: 26px;">
      <div class="proof">Validated on 5 real public AI-agent repos</div>
      <div class="url">github.com/vlcak27/aigenguard</div>
    </div>
  </div>
</body></html>
"""

NODE = """
const { chromium } = require('playwright');
(async () => {
  const [htmlPath, outPath] = process.argv.slice(2);
  const browser = await chromium.launch({ args: ['--no-sandbox'] });
  const page = await browser.newPage({ viewport: { width: 1280, height: 640 }, deviceScaleFactor: 1 });
  await page.goto('file://' + htmlPath, { waitUntil: 'load' });
  await page.screenshot({ path: outPath, clip: { x: 0, y: 0, width: 1280, height: 640 } });
  await browser.close();
})().catch((e) => { console.error(e); process.exit(1); });
"""


def main() -> int:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)
        html = tmp / "og.html"
        html.write_text(HTML, encoding="utf-8")
        if shutil.which("node") is None:
            fallback = OUT.with_suffix(".html")
            fallback.write_text(HTML, encoding="utf-8")
            print(f"node not found. Wrote {fallback}; render it to {OUT} at 1280x640.")
            return 0
        script = tmp / "shot.js"
        script.write_text(NODE, encoding="utf-8")
        result = subprocess.run(
            ["node", str(script), str(html), str(OUT)], capture_output=True, text=True
        )
        if result.returncode != 0:
            print("Playwright screenshot failed:\n" + result.stderr)
            return 1
    print(f"Wrote {OUT.relative_to(ROOT)} (1280x640)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# Supply-chain security (of AigenGuard itself)

AigenGuard reviews other people's AI-agent repos, so it should practice the
hygiene it preaches. This page documents what the project does for its own
software supply chain and how you can verify it.

## Pinned GitHub Actions

Every `uses:` in every workflow (and in `action.yml`) is pinned to a **full
commit SHA**, with the human-readable version in a trailing comment, e.g.:

```yaml
uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
```

Policy: **never reference a mutable tag or branch** for a third-party action — a
moved tag is a supply-chain attack vector. `Dependabot` (below) proposes SHA
bumps and updates the `# vX` comment. Verify none slipped in:

```bash
grep -rnE "uses: [^ ]+@v[0-9]" .github/workflows/ action.yml   # expect: no output
```

## Dependabot

[`.github/dependabot.yml`](../.github/dependabot.yml) watches three ecosystems
weekly: `github-actions` (keeps the SHA pins current), `pip` (dev-only
dependencies — the package has **zero runtime dependencies**), and `docker` (the
base image). Enable Dependabot **security** updates in Settings → Code security.

## OpenSSF Scorecard

[`scorecard.yml`](../.github/workflows/scorecard.yml) runs the OpenSSF Scorecard
weekly and on push to `main`, uploads results to code scanning, and publishes to
the public Scorecard API so the README badge works. View the report:

```
https://securityscorecards.dev/viewer/?uri=github.com/vlcak27/aigenguard
```

## CodeQL

[`codeql.yml`](../.github/workflows/codeql.yml) runs GitHub CodeQL
(`security-and-quality` queries) on the Python code on every push/PR to `main`
and weekly. Findings appear under Security → Code scanning.

## Signed, attested releases (SLSA build provenance)

[`release.yml`](../.github/workflows/release.yml) publishes to PyPI via **trusted
publishing** (OIDC — no long-lived token stored), and attests the built wheel and
sdist with `actions/attest-build-provenance` (SLSA-style provenance signed with a
short-lived OIDC identity).

Verify a downloaded artifact against its provenance:

```bash
# Download the wheel from PyPI (or the GitHub Release), then:
gh attestation verify aigenguard-1.0.0-py3-none-any.whl --repo vlcak27/aigenguard
```

A successful verify proves the artifact was built by this repo's release workflow
at a specific commit, not tampered with afterward.

## Self-SBOM (dogfooding)

AigenGuard emits CycloneDX, so each release attaches a CycloneDX SBOM **of
AigenGuard itself** (`aigenguard-sbom.cdx.json`). Regenerate it locally:

```bash
aigenguard scan . --cyclonedx --output-dir sbom
cat sbom/agentbom.cdx.json   # bomFormat: CycloneDX
```

## Vulnerability disclosure

See [SECURITY.md](../SECURITY.md). Maintainers: enable **private vulnerability
reporting** (Settings → Code security → Private vulnerability reporting) so the
"report privately" path in SECURITY.md is live.

## Maintainer checklist

- [ ] Settings → Code security: enable **private vulnerability reporting**,
      **Dependabot alerts + security updates**, and **CodeQL/code scanning**.
- [ ] Confirm the OpenSSF Scorecard badge resolves after the first scheduled run
      (it is pending until then).
- [ ] After the first attested release, run the `gh attestation verify` command
      above and confirm it passes.
- [ ] Keep the SHA-pin grep (above) green — reject PRs that reintroduce tag refs.

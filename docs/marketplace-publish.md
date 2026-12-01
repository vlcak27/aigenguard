# Publishing checklist (maintainer)

These steps need a human with repository admin and PyPI access. AigenGuard is
functional today; this list turns the prepared **1.0.0** line into published,
pinnable releases so the one-line adoption snippets in the README work.

## 0. Clean up stale tags first (important)

The remote currently has misleading tags `v1` and `v1.0.1` that point at an
ancient `0.1.1` commit ("Bump version from 0.1.0 to 0.1.1"), **not** a real 1.x
release. Anyone using `uses: vlcak27/aigenguard@v1` today would run 0.1.1 code.
Delete them before publishing:

```bash
git push origin :refs/tags/v1 :refs/tags/v1.0.1
git tag -d v1 v1.0.1   # local, if present
```

## 1. Tag and publish the PyPI release

The repo is already at version `1.0.0` (`pyproject.toml`,
`src/aigenguard/__init__.py`). After merging to the default branch:

```bash
git tag -a v1.0.0 -m "AigenGuard 1.0.0"
git push origin v1.0.0
```

The release workflow (`.github/workflows/release.yml`) builds and publishes to
PyPI via trusted publishing. Confirm `aigenguard` and the `agentbom` alias both
install from PyPI and run:

```bash
uvx aigenguard==1.0.0 --version   # prints: aigenguard 1.0.0
```

## 2. Move the floating major tag

So `@v1` resolves to the latest 1.x (GitHub Actions best practice):

```bash
git tag -f v1 v1.0.0
git push -f origin v1
```

## 3. List the Action on the GitHub Actions Marketplace

`action.yml` is already marketplace-ready: it has a unique `name`, a clear
`description`, and `branding` (icon `shield`, color `red`).

1. Open the repo on GitHub → **Releases** → **Draft a new release** (or edit the
   `v1.0.0` release).
2. Check **"Publish this Action to the GitHub Marketplace."**
3. Accept the GitHub Marketplace Developer Agreement if prompted.
4. Pick a primary category (**Security** or **Code quality**) and a secondary
   one (**Continuous integration**).
5. GitHub validates `action.yml` (name uniqueness, branding). Fix any reported
   issue, then **Publish release**.
6. Verify the listing renders and the pinned example works:
   `uses: vlcak27/aigenguard@v1.0.0`.

## 4. Update the pinned version references

When you cut a later release, bump the pinned `rev:`/`@vX.Y.Z` in:

- `README.md` (adoption snippets and the full Action example)
- `docs/github-action.md`, `docs/policy.md`
- `examples/config-review/github-actions.yml`

`tests/test_docs.py` asserts the Action tag string, so update it there too and
keep the suite green.

## 5. Announce

Once the release is live, see the
[posting checklist](../outreach/posting-checklist.md) for where and how to
share it.

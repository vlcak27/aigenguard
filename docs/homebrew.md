# Homebrew tap checklist (maintainer)

AigenGuard ships a ready formula at [`homebrew/aigenguard.rb`](../homebrew/aigenguard.rb).
Because the package has **zero runtime dependencies**, the formula is a simple
virtualenv install with no `resource` stanzas. Publishing it is a human step.

> homebrew-core (the default tap) has a notability bar AigenGuard has not cleared
> yet. Start with your own tap; move to homebrew-core later if adoption warrants.

## 1. Create the tap repository

Create a public repo named **`vlcak27/homebrew-aigenguard`** and add the formula
at `Formula/aigenguard.rb` (copy `homebrew/aigenguard.rb` from this repo):

```bash
gh repo create vlcak27/homebrew-aigenguard --public
git clone https://github.com/vlcak27/homebrew-aigenguard
mkdir -p homebrew-aigenguard/Formula
cp homebrew/aigenguard.rb homebrew-aigenguard/Formula/aigenguard.rb
```

## 2. Fill in url + sha256 from the published sdist

After the `1.0.0` PyPI release exists ([marketplace-publish.md](marketplace-publish.md)):

```bash
# Confirm the sdist URL and hash:
curl -s https://pypi.org/pypi/aigenguard/1.0.0/json \
  | python3 -c 'import sys,json; r=[x for x in json.load(sys.stdin)["urls"] if x["packagetype"]=="sdist"][0]; print(r["url"]); print(r["digests"]["sha256"])'
```

Paste the URL into `url` and the hash into `sha256` (replacing the zero
placeholder). Keep the `url` version and the formula in sync on each release.

## 3. Test locally

```bash
brew install --build-from-source ./Formula/aigenguard.rb
aigenguard --version          # aigenguard 1.0.0
brew test aigenguard
brew audit --new --strict --online aigenguard
```

Fix anything `brew audit` reports, then commit and push the tap.

## 4. Document it

Users install with:

```bash
brew install vlcak27/aigenguard/aigenguard
```

That line is already in the README install options.

## 5. On each release

Bump `url` to the new version and refresh `sha256`. A
[`brew bump-formula-pr`](https://docs.brew.sh/Manpage#bump-formula-pr-options-formula)
automates this once the tap is live.

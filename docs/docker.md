# Docker

AigenGuard ships a [`Dockerfile`](../Dockerfile). The image is the
zero-dependency package plus `git` (needed only for `guard --staged`, `review`,
and index-based scans). It runs as a non-root user and scans a repository you
mount read-only.

## Use the published image

Once the [`docker.yml`](../.github/workflows/docker.yml) workflow has run on a
release, the image is on GHCR:

```bash
docker run --rm -v "$PWD:/repo:ro" ghcr.io/vlcak27/aigenguard:latest scan /repo --pretty
```

- Pin a version in CI: `ghcr.io/vlcak27/aigenguard:1.0.0`.
- The entrypoint is `aigenguard`, so pass any subcommand/flags:
  `... ghcr.io/vlcak27/aigenguard:latest review --base HEAD --staged --fail-on high`.
- Generate reports to a mounted, writable directory:

  ```bash
  docker run --rm -v "$PWD:/repo" ghcr.io/vlcak27/aigenguard:latest \
    scan /repo --output-dir /repo/aigenguard-report --html --sarif --pretty
  ```

## Build it yourself

```bash
docker build -t aigenguard .
docker run --rm -v "$PWD:/repo:ro" aigenguard scan /repo --pretty
```

## Notes

- The scan never executes or imports the mounted code — the same static trust
  boundary as every other entry point.
- The image sets `git config --system --add safe.directory '*'` so scanning a
  mounted repo owned by a different UID does not trip Git's ownership check.
- The image is built and pushed by CI, where the base-image package mirrors are
  reachable; see [docker.yml](../.github/workflows/docker.yml).

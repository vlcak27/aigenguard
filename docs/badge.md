# "Guarded by AigenGuard" badge

If your repository actually runs AigenGuard (the pre-commit hook or the GitHub
Action), you can show it in your README.

> **Honesty rule:** only display this badge if AigenGuard genuinely runs on the
> repo. A security badge that isn't backed by a real check is worse than no
> badge. Don't add it to repos that don't run the hook/Action.

## Markdown (shields.io, no hosting)

```markdown
[![Guarded by AigenGuard](https://img.shields.io/badge/guarded%20by-AigenGuard-3fb950?logo=shield&logoColor=white)](https://github.com/vlcak27/aigenguard)
```

Renders as: guarded by **AigenGuard**.

## Markdown (self-hosted SVG)

Uses the committed badge, no dependency on shields.io:

```markdown
[![Guarded by AigenGuard](https://raw.githubusercontent.com/vlcak27/aigenguard/main/docs/assets/guarded-by-aigenguard.svg)](https://github.com/vlcak27/aigenguard)
```

## reStructuredText

```rst
.. image:: https://img.shields.io/badge/guarded%20by-AigenGuard-3fb950
   :target: https://github.com/vlcak27/aigenguard
   :alt: Guarded by AigenGuard
```

## Make it meaningful

Pair the badge with a real signal, e.g. link it to your CI run that invokes the
[AigenGuard Action](github-action.md), or keep the pre-commit hook in your
`.pre-commit-config.yaml`. That way the badge points at something a reader can
verify.

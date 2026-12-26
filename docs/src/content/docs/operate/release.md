---
title: Releases and documentation
description: Build release images on Docker Hub and deploy the documentation to GitHub Pages.
---

## Docker Hub

The Build and publish workflow tests the workspace, then builds the
`linux/amd64` image. Configure GitHub Actions secrets `DOCKERHUB_USERNAME`
and `DOCKERHUB_TOKEN` for publication. Without them, the job builds the image
without pushing it. Set the optional repository variable
`DOCKERHUB_REPOSITORY` to `namespace/repository`; otherwise the workflow uses
`<repository-owner>/qora` with the owner lowercased for Docker Hub.

The default branch publishes `latest` and a tag based on the workspace version
in `Cargo.toml` (for example, `v0.3.0`). Builds from git tags matching `v*` use
the git tag. Update the workspace version for each release. For an exact
rollback target, pin the image digest, since builds of the same workspace
version can update its tag.

## Develop the documentation

The site uses Astro Starlight and is under `docs/`. With Node 24 or newer
installed, run:

```sh
cd docs
npm ci
npm run dev
```

`npm run build` outputs a static site to `docs/dist/`, including the
Pagefind index and the [AI documentation exports](../../start/ai/).
Run `python3 scripts/check-search.py` from `docs/` to verify section
anchors, Markdown links and the downloadable CLI. Use `npm run preview`
after the build to check production output and browser search.

## Publish on GitHub Pages

In the repository's **Settings → Pages**, select **GitHub Actions** as the
source. The **Documentation** workflow builds the site on pull requests and
deploys after merges to `main`. It can also be run manually on the default
branch. The workflow uses the Pages URL and base path, so project pages can
host the site beneath the repository name.

Pages availability for private repositories depends on the GitHub plan and
organization policy. Review the Pages visibility settings before enabling it
for a private repository.

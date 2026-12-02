---
title: Releases and documentation
description: Publish release images to GitHub Container Registry and deploy the documentation to GitHub Pages.
---

## GitHub Container Registry

The Build and publish workflow tests the workspace, then builds the
`linux/amd64` image. It publishes to `ghcr.io/qora-rs/qora` using the
repository's built-in `GITHUB_TOKEN` with package write access. Pull requests
build the image without publishing it.

GitHub creates new packages as private by default. To allow anonymous pulls,
set the package visibility to **Public** in its package settings.

The default branch publishes `latest`, and git tags matching `v*` publish an
image with that tag. Published builds also get `sha-<full-commit>`. Use a `v*`
or SHA tag in production when you need an identifiable rollback target.

## Develop the documentation

The site uses Astro Starlight and is under `docs/`. With Node 24 or newer
installed, run:

```sh
cd docs
npm ci
npm run dev
```

`npm run build` outputs a static site to `docs/dist/`, including the
Pagefind index. Use `npm run preview` after the build to check production
output and search.

## Publish on GitHub Pages

In the repository's **Settings → Pages**, select **GitHub Actions** as the
source. The **Documentation** workflow builds the site on pull requests and
deploys after merges to `main`. It can also be run manually on the default
branch. The workflow uses the Pages URL and base path, so project pages can
host the site beneath the repository name.

Pages availability for private repositories depends on the GitHub plan and
organization policy. Review the Pages visibility settings before enabling it
for a private repository.

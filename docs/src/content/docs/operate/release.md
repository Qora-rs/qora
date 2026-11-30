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

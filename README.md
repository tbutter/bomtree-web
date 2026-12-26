# bomtree-web

Static homepage for **Bomtree** (`bomtree.org`), deployed via GitHub Pages.

- **Package repository:** [`bomtree/bomtree`](https://github.com/bomtree/bomtree)
- **System tooling & docs:** [`bomtree/bomtree-system`](https://github.com/bomtree/bomtree-system)
- **Architecture spec:** [`docs/design.md`](https://github.com/bomtree/bomtree-system/blob/main/docs/design.md)

## Structure

```text
.
├── .github/workflows/pages.yml   # Deploys ./site + bomtree-system installers on push/nightly
├── site/
│   ├── .nojekyll                 # Bypass Jekyll processing
│   ├── favicon.svg               # Minimal Bomtree DAG/checksum mark
│   ├── index.html                # Semantic HTML5 homepage & inline SVG diagrams
│   ├── styles.css                # Dark-first Vanilla CSS design system (+ light theme)
│   └── app.js                    # Theme toggle, accessible tabs, copy buttons, mobile nav
├── LICENSE                       # Apache-2.0
└── README.md
```

On every deploy (and nightly at `04:00 UTC`), `.github/workflows/pages.yml` bundles `/install.sh` (`install-daemon.sh`), `/install-user.sh`, and `/uninstall.sh` directly from [`bomtree/bomtree-system`](https://github.com/bomtree/bomtree-system/tree/main/install).

## Local Preview

No build step or dependencies are required:

```bash
python3 -m http.server 8765 --directory site
```

Open `http://localhost:8765`.

## Custom Domain (`bomtree.org`) & Transfer

To attach `bomtree.org` to GitHub Pages:

1. Add a single-line file `site/CNAME` containing `bomtree.org` and push to `main`.
2. Point DNS `A` records (apex) or `CNAME` (`www`) to GitHub Pages and enable **Enforce HTTPS** in repository **Settings → Pages**.

To move the site under the `bomtree` organization later, transfer the repository in GitHub **Settings → General → Danger Zone → Transfer** (Pages workflow and history move with it).

## License

Apache License, Version 2.0. See [LICENSE](LICENSE).

# bomtree-web

Static homepage for **Bomtree** (`bomtree.org`), deployed via GitHub Pages.

- **Package repository:** [`bomtree/bomtree`](https://github.com/bomtree/bomtree)
- **System tooling & docs:** [`bomtree/bomtree-system`](https://github.com/bomtree/bomtree-system)
- **Architecture spec:** [`docs/design.md`](https://github.com/bomtree/bomtree-system/blob/main/docs/design.md)

## Structure

```text
.
├── .github/workflows/pages.yml   # Builds bomtree, generates site/data/, deploys ./site
├── scripts/
│   ├── generate_data.py          # Generates site/data/packages.json and site/data/cves.json
│   └── test_generate_data.py     # Unit tests for generate_data.py
├── site/
│   ├── .nojekyll                 # Bypass Jekyll processing
│   ├── favicon.svg               # Minimal Bomtree DAG/checksum mark
│   ├── index.html                # Semantic HTML5 homepage & inline SVG diagrams
│   ├── styles.css                # Dark-first Vanilla CSS design system (+ light theme)
│   ├── app.js                    # Theme toggle, accessible tabs, copy buttons, mobile nav
│   ├── packages/
│   │   ├── index.html            # Packages catalog subpage (/packages/)
│   │   └── packages.js           # Client-side search, kind tabs, sorting, pagination
│   └── cves/
│       ├── index.html            # Known CVEs subpage (/cves/)
│       └── cves.js               # Client-side severity/kind/search filtering & advisory details
├── LICENSE                       # Apache-2.0
└── README.md
```

On every deploy (and nightly at `04:00 UTC`), `.github/workflows/pages.yml`:

1. Bundles `/install.sh` (`install-daemon.sh`), `/install-user.sh`, and `/uninstall.sh` from [`bomtree/bomtree-system`](https://github.com/bomtree/bomtree-system/tree/main/install).
2. Builds the `bomtree` CLI from `bomtree/bomtree-system` and runs `scripts/generate_data.py` against `bomtree/bomtree` to emit `site/data/packages.json` and `site/data/cves.json` (excluding CVEs fixed via `patches` with `fixes = [...]` and CVEs suppressed via `ignore_cves`).

## Local Preview

To generate `site/data/` locally before previewing `/packages/` and `/cves/`:

```bash
python3 scripts/generate_data.py \
  --bomtree /path/to/bomtree \
  --repo-dir /path/to/bomtree-repo \
  --out-dir site/data
```

You can also reuse an existing `bomtree cve-check --json-out` report with `--cve-report path/to/cve-report.json` (or `--skip-cves` to preview packages only).

Then serve the static site with no build step:

```bash
python3 -m http.server 8765 --directory site
```

Open `http://localhost:8765`, `http://localhost:8765/packages/`, or `http://localhost:8765/cves/`.

## Custom Domain (`bomtree.org`) & Transfer

To attach `bomtree.org` to GitHub Pages:

1. Add a single-line file `site/CNAME` containing `bomtree.org` and push to `main`.
2. Point DNS `A` records (apex) or `CNAME` (`www`) to GitHub Pages and enable **Enforce HTTPS** in repository **Settings → Pages**.

To move the site under the `bomtree` organization later, transfer the repository in GitHub **Settings → General → Danger Zone → Transfer** (Pages workflow and history move with it).

## License

Apache License, Version 2.0. See [LICENSE](LICENSE).

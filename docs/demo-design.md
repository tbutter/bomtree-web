# Bomtree Live Browser Demo (`demo.bomtree.org`) — Architecture & Design Document

> [!NOTE]
> **Status:** Agreed Architecture Specification (v1.0)  
> **Emulator Engine:** [`gbl08ma/waarm64`](https://github.com/gbl08ma/waarm64) (MIT — whole-system AArch64 emulator in WebAssembly)  
> **Repositories:**
> - `bomtree/bomtree` — Starlark package recipes (`pkgs/l/linux`, `pkgs/s/systemd-boot`)
> - `bomtree/bomtree-system` — `aarch64` VM builder, demo image builder, and CI workflow
> - `tbutter/bomtree-demo` — thin fork of `gbl08ma/waarm64` deployed to Cloudflare Pages (`https://demo.bomtree.org`)
> - `tbutter/bomtree-web` — static `bomtree.org` homepage on GitHub Pages (entry-point links to `https://demo.bomtree.org`)
>
> **Goal:** Let visitors boot a real, unmodified 64-bit ARM **Bomtree Linux** system directly in their browser — 100% client-side with zero server compute — showcasing kernel `composefs`, `systemd-boot` OS generations, ~5 ms isolated dev shells, exact SPDX SBOMs, daemonless OCI image builds, and editable `/etc` with rollbacks.

---

## 1. Why `waarm64`

Unlike syscall-emulated browser sandboxes (WebVM, unkernel) or 32-bit x86 emulators (v86), `waarm64` emulates a multi-core 64-bit ARM machine in WebAssembly (with runtime AArch64-to-Wasm JIT compilation) and boots an **unmodified Linux kernel** through EDK2 UEFI firmware. That lets Bomtree run its real kernel-dependent stack with no mocked CLI output:

- **Real kernel `composefs`** (`erofs` + `overlay`) mounting `/usr` read-only from `/bomtree/objects`
- **Real Linux namespaces, `pivot_root`, and `seccomp`** for `bomtree shell` and `bomtree run`
- **Real EDK2 UEFI + `systemd-boot`** generation picker menu and framebuffer console (`fbcon`)
- **Real `aarch64` `bomtree` CLI & `bomtreed` daemon**
- **Zero-risk, zero-server sandbox:** guest disk writes stay in a browser OPFS overlay and reset cleanly with no backend compute cost

---

## 2. High-Level Architecture

```mermaid
flowchart LR
    subgraph Web["User Entry Points"]
        SITE["bomtree.org<br/>(tbutter/bomtree-web on GitHub Pages)"]
        DEMO["demo.bomtree.org<br/>(tbutter/bomtree-demo on Cloudflare Pages)<br/>COOP: same-origin · COEP: require-corp"]
    end

    subgraph Storage["Immutable Asset Storage"]
        R2["disks.demo.bomtree.org<br/>(Dedicated Cloudflare R2 Bucket)<br/>bomtree-os-&lt;ver&gt;-&lt;sha8&gt;.qcow2<br/>Accept-Ranges: bytes · CORS · CORP"]
    end

    subgraph Browser["Visitor's Browser Tab (Local Wasm VM)"]
        UI["waarm64 Svelte UI + Bomtree Landing<br/>Collapsible Cheat-Sheet · Browser Guard"]
        EMU["waarm64 AArch64 Core + JIT<br/>2 vCPUs · 1 GiB RAM · UEFI (EDK2)"]
        GUEST["Bomtree Linux (aarch64)<br/>systemd-boot (5s) → linux (virt) → composefs /usr<br/>bomtreed + Offline /bomtree Store + 2 Generations"]
    end

    subgraph Build["Build & Release Pipelines"]
        PKGS["bomtree/bomtree<br/>pkgs/l/linux · pkgs/s/systemd-boot"]
        CI["bomtree/bomtree-system<br/>ubuntu-24.04-arm (tag / dispatch)<br/>setup/build-demo-image.sh + QEMU smoke test"]
    end

    SITE -->|"Live Demo CTA"| DEMO
    DEMO --> UI
    UI --> EMU
    EMU -->|"HTTP Range streaming"| R2
    EMU --> GUEST
    PKGS --> CI
    CI -->|"Upload versioned .qcow2"| R2
```

### Repository Ownership & Responsibilities

| Repository | Org | Role |
|---|---|---|
| `bomtree/bomtree` | `bomtree` | Dogfooded Starlark recipes for `pkgs/l/linux` and `pkgs/s/systemd-boot` (one binary package per PR per `AGENTS.md`). |
| `bomtree/bomtree-system` | `bomtree` | `--arch aarch64` VM builder support (`setup/build-vm-image.sh`), offline demo image builder (`setup/build-demo-image.sh`), and `.github/workflows/demo-image.yml`. |
| `tbutter/bomtree-demo` | `tbutter` | Thin fork of `gbl08ma/waarm64` (MIT), custom `deploy/disks/demos.json`, Bomtree landing/cheat-sheet/browser guard, and Cloudflare Pages deployment for `demo.bomtree.org`. |
| `tbutter/bomtree-web` | `tbutter` | Static `bomtree.org` homepage on GitHub Pages (`site/index.html` links to `https://demo.bomtree.org`) and this design document (`docs/demo-design.md`). |

---

## 3. Hosting, Isolation Headers & Storage

### Cross-Origin Isolation (`COOP` / `COEP`)
`waarm64` requires `SharedArrayBuffer` for parallel vCPU workers and shared guest memory, which requires the demo origin to serve:

```http
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Embedder-Policy: require-corp
```

GitHub Pages does not support custom HTTP response headers. To keep `tbutter/bomtree-web` (`bomtree.org`) untouched on GitHub Pages while giving the emulator native headers:

- **Demo app:** Host `tbutter/bomtree-demo` on **Cloudflare Pages** at **`https://demo.bomtree.org`** with a `_headers` file setting both `COOP` and `COEP` headers natively (self-hosting any fonts or assets used on the demo page so nothing violates `COEP: require-corp`).
- **Disk images:** Store versioned `.qcow2` artifacts in a **dedicated Cloudflare R2 bucket** served from **`https://disks.demo.bomtree.org`**, cleanly isolated from `cache.bomtree.org` for CORS, CORP, and lifecycle management:
  - Naming scheme: immutable content-hashed filenames `bomtree-os-<ver>-<sha8>.qcow2`
  - Required response headers:
    - `Accept-Ranges: bytes` (HTTP Range streaming on demand)
    - `Access-Control-Allow-Origin: https://demo.bomtree.org`
    - `Cross-Origin-Resource-Policy: cross-origin`
    - Long-lived cache control (`public, max-age=31536000, immutable`)

---

## 4. Frontend & User Experience (`tbutter/bomtree-demo`)

We deploy a **thin fork of `waarm64`’s full Svelte application**, keeping upstream merges simple while preserving all built-in power features (full VM controls, snapshots, shared folders via `virtio-9p`, clipboard sharing, and BYO networking).

### Customizations Over Upstream `waarm64`
1. **Direct Bomtree Landing:** Replace `waarm64`’s marketing intro page so `demo.bomtree.org` lands directly on the Bomtree demo picker / machine. Include a clear navigation link back to **`https://bomtree.org`** and prominent **`waarm64` (MIT)** attribution.
2. **Custom `deploy/disks/demos.json`:** Configure **Demo 1 (Bomtree Linux OS)** with:
   - Disk URL: `https://disks.demo.bomtree.org/bomtree-os-<ver>-<sha8>.qcow2`
   - VM shape: **`2 vCPUs`**, **`1 GiB RAM`**, UEFI (EDK2), `virtio-blk`, `virtio-gpu` (`fbcon`), `virtio-net`, `virtio-9p`
   - Boot mode: **Cold UEFI boot by default** (~15–30 s) — no pre-baked snapshot
     - Visitors see the real EDK2 firmware, **5-second `systemd-boot` generation menu**, `composefs` initramfs mount, and login banner on every fresh start.
     - Cold boot avoids coupling hosted disk images to `waarm64`’s internal `snapshot::VERSION` binary ABI, so upgrading upstream `waarm64` never invalidates published `.qcow2` images.
3. **Collapsible Cheat-Sheet Bar:** A compact, non-intrusive collapsible bar displaying copyable showcase commands (for pasting into the VM via shared clipboard or typing directly), keeping the Svelte fork diff minimal.
4. **Browser Compatibility & Guard:**
   - **Desktop Chromium (Chrome, Edge, Brave):** Launches cleanly with full feature support.
   - **Desktop Firefox / Safari:** Displays a soft compatibility warning banner (*"Best in Chrome/Edge — running in compatibility mode"*) while still allowing visitors to launch.
   - **Mobile / constrained browsers:** Renders a static preview card with the rootless CLI install one-liner instead of risking a tab OOM crash:
     ```sh
     curl -fsSL https://bomtree.org/install-user.sh | sh
     ```

### Entry Points in `tbutter/bomtree-web`
Add **`Live Demo`** links pointing to `https://demo.bomtree.org` in three locations in [site/index.html](../site/index.html):
- Top navigation bar (and mobile drawer)
- Hero section secondary CTA
- Quickstart section

---

## 5. Dogfooded Package Prerequisites (`bomtree/bomtree`)

To fully dogfood Bomtree’s own recipe repository for Demo 1 (instead of borrowing a distro kernel or EFI binary from the CI runner), add two new binary packages under `bomtree/bomtree` in separate PRs (per `AGENTS.md`’s one-package-per-PR rule):

### PR 1: `pkgs/l/linux` — LTS Linux Kernel
- **Build target:** `x86_64` and `aarch64`
- **Two feature/variant configurations:**
  - **Default (focused virt/VM config):** Optimized for fast CI builds (~5 min) and a lean ~15 MB kernel image for QEMU and `waarm64`, with key drivers built in (`=y`) to avoid initramfs module-loading overhead:
    - Storage & VirtIO: `CONFIG_VIRTIO_PCI`, `CONFIG_VIRTIO_BLK`, `CONFIG_VIRTIO_NET`, `CONFIG_VIRTIO_GPU`, `CONFIG_VIRTIO_INPUT`, `CONFIG_VIRTIO_CONSOLE`, `CONFIG_9P_FS` / `CONFIG_NET_9P_VIRTIO`
    - Display & Serial Console: `CONFIG_DRM_SIMPLEDRM` / `CONFIG_FB_SIMPLE`, `CONFIG_FRAMEBUFFER_CONSOLE` (`fbcon`), `CONFIG_SERIAL_AMBA_PL011` + `CONFIG_SERIAL_AMBA_PL011_CONSOLE`
    - Filesystems & Bomtree Sandbox: `CONFIG_EROFS_FS`, `CONFIG_OVERLAY_FS`, `CONFIG_EXT4_FS`, `CONFIG_VFAT_FS`, `CONFIG_USER_NS`, `CONFIG_SECCOMP`
  - **`[generic]` feature flag:** Deferred broader modular hardware configuration for bare-metal and general-purpose installs later.

### PR 2: `pkgs/s/systemd-boot` — Standalone EFI Bootloader
- Lightweight recipe building only the `systemd-boot` EFI binaries (`systemd-bootx64.efi` and `systemd-bootaa64.efi`).
- Fast, self-contained build matching `bomtree/bomtree-system`’s existing `loader.conf` / `loader/entries/bomtree-gen-<id>.conf` generator in `internal/generation/boot.go` natively.

---

## 6. Demo 1 Guest Image Design (`bomtree-os-<ver>-<sha8>.qcow2`)

Demo 1 is a **Pure Bomtree Linux OS** built with `bomtree image stage` using the existing unprivileged image pipeline in `bomtree/bomtree-system` (`setup/build-vm-image.sh`, `setup/initramfs-init.sh`, `setup/vm-init.sh`).

### Image Specifications

| Property | Value |
|---|---|
| **Architecture & Firmware** | `aarch64`, GPT (`BOMTREE_ESP` FAT32 + `BOMTREE_ROOT` ext4), EDK2 UEFI via `\EFI\BOOT\BOOTAA64.EFI` |
| **Bootloader Config** | `systemd-boot`, `timeout 5`, `console-mode max` — visible 5 s generation picker on cold boot and `reboot` |
| **Kernel Command Line** | `root=LABEL=BOMTREE_ROOT ro console=tty0 console=ttyAMA0,115200` (renders on both graphical `fbcon` and `waarm64` serial tab) |
| **Target Artifact Size** | **Compact Showcase (~150–250 MB compressed `.qcow2`)** |
| **Default Credentials** | Auto-login root console (demo-only, no password prompt) |
| **Networking** | **100% offline-capable out of the box**; no hosted egress proxy. Power users can attach **Tailscale** or **`waarm64-net`** via `waarm64`’s Network UI to pull live packages from `cache.bomtree.org` |

### Pre-Populated Offline `/bomtree` Store
Compiling large C/Go packages inside a browser Wasm JIT takes minutes, so Demo 1 pre-populates `/bomtree/objects` and `/bomtree/realisations` with a curated, self-contained `aarch64` closure:

- **Core tooling & showcase packages:** `bomtree`, `bomtreed` (running on `/run/bomtree/bomtreed.sock`), `bash`, `coreutils`, `tmux`, `jq`, `curl`, `nginx`, `openssl`, `ca-certificates`
- **Local Starlark repository:** Shallow checkout of `bomtree/bomtree` recipes at `/srv/bomtree-repo` plus a pre-configured `/root/demo/bomtree.bt` pointing to `file:///srv/bomtree-repo`
- **2 Staged OS Generations:**
  - **Generation 1:** Minimal base system
  - **Generation 2 (default):** Full showcase closure
  - Enables immediate offline `bomtree generations`, `bomtree etc diff`, `bomtree rollback --with-etc 1`, and switching generations from the `systemd-boot` menu on `reboot`.

### In-Guest Onboarding (`/etc/motd` & `bomtree-tour`)
To keep the `tbutter/bomtree-demo` UI fork lean while still giving first-time visitors a guided experience, onboarding lives inside the guest image:

1. **Concise `/etc/motd`** welcoming the visitor, noting that `/usr` is read-only `composefs`, and inviting them to run `bomtree-tour`.
2. **Interactive `bomtree-tour` script** stepping through 5 hands-on workflows:

| Step | Feature | Commands Demonstrated | What the Visitor Sees |
|---|---|---|---|
| **1** | **Immutable `/usr`, Mutable `/etc`** | `mount \| grep /usr`, `touch /usr/hello`, `ls -lh /bomtree/env/*.cfs` | Real kernel `composefs`/EROFS read-only `/usr` (`Read-only file system`) while `/etc` and `/var` stay writable. |
| **2** | **~5 ms Isolated Dev Shell** | `cd ~/demo && cat bomtree.bt`, `which jq`, `bomtree run bomtree#jq -- jq --version`, `bomtree shell` | Standard merged-`/usr/bin` view inside the shell, instant `composefs` cache hit, zero host rootfs pollution after `exit`. |
| **3** | **DAG & Exact SPDX SBOM** | `bomtree eval --tree bomtree#nginx`, `bomtree why bomtree#openssl`, `bomtree sbom --format spdx bomtree#nginx \| head -n 40` | Deterministic Starlark dependency graph and exact build-graph SPDX 3.0 output. |
| **4** | **Daemonless OCI Image** | `bomtree oci -o /tmp/nginx.tar --sbom spdx bomtree#nginx`, `tar -tvf /tmp/nginx.tar` | Valid OCI Image Layout archive with embedded SPDX SBOM — no Docker daemon or BuildKit. |
| **5** | **Editable `/etc` & Generations** | `echo "# custom edit" >> /etc/motd`, `bomtree etc diff`, `bomtree generations`, `bomtree rollback --with-etc 1` | Local `/etc` edits tracked against `/usr/share/factory/etc`, plus atomic generation rollback and `systemd-boot` reboot picker. |

---

## 7. Build & CI Pipeline (`bomtree/bomtree-system`)

### Script Updates
1. **`setup/build-vm-image.sh`:**
   - Add `--arch x86_64|aarch64` (defaulting to host arch), cross-building static `bomtree` and `bomtreed` (`CGO_ENABLED=0 GOARCH=arm64`).
   - Install `systemd-bootaa64.efi` at `::/EFI/BOOT/BOOTAA64.EFI` on `aarch64`.
   - Set `--timeout 5` for `loader.conf` and support `console=tty0 console=ttyAMA0,115200`.
2. **`setup/build-demo-image.sh`:**
   - Consumes `pkgs/l/linux` and `pkgs/s/systemd-boot` artifacts from `bomtree/bomtree`.
   - Populates the offline `/bomtree` store (compact showcase closure), `/srv/bomtree-repo`, `/root/demo/bomtree.bt`, `bomtreed` startup, `/etc/motd`, and `/usr/bin/bomtree-tour`.
   - Stages **Generation 1** and **Generation 2** via `bomtree image stage`.
   - Converts the raw GPT disk image to compressed `qcow2` (`bomtree-os-<ver>-<sha8>.qcow2`).

### GitHub Actions Workflow (`.github/workflows/demo-image.yml`)
- **Runner:** `ubuntu-24.04-arm` (native `aarch64` build & QEMU smoke test)
- **Triggers:** Tagged releases of `bomtree/bomtree-system` + manual `workflow_dispatch`
- **Verification:** Runs `./setup/run-qemu.sh --uefi --smoke-test` under `qemu-system-aarch64` (verifying `BOMTREE_SMOKE_PASS`, read-only `composefs` `/usr`, mutable `/etc`, both generations present, and `bomtree etc diff`) before publishing.
- **Publish:** Uploads `bomtree-os-<ver>-<sha8>.qcow2` to the `disks.demo.bomtree.org` R2 bucket.

---

## 8. Phase 2 Roadmap (Demo 2 — Graphical Wayland Desktop)

Once Demo 1 is live, add a second entry in `tbutter/bomtree-demo`’s `deploy/disks/demos.json`:

- **Demo 2:** Foreign-distro Wayland desktop (**Debian or Arch Linux ARM + Sway**) with `bomtreed` pre-installed, demonstrating Bomtree’s incremental adoption story as a non-invasive package manager and dev-shell environment on top of a graphical desktop.
- Reuses `waarm64`’s existing VirGL/WebGL2 display acceleration, clipboard sharing, and shared-folder integration (`virtio-9p`).

---

## 9. Implementation Plan & Verification Checklist

1. **PR 1 (`bomtree/bomtree`) — `pkgs/l/linux`**
   - Add LTS Linux kernel recipe with default focused virt/VM config and `[generic]` feature flag placeholder.
   - Verify with `bomtree eval` (both `x86_64` and `aarch64`), `bomtree fetch`, and `bomtree build`.
2. **PR 2 (`bomtree/bomtree`) — `pkgs/s/systemd-boot`**
   - Add minimal `systemd-boot` EFI recipe producing `systemd-bootx64.efi` and `systemd-bootaa64.efi`.
   - Verify on both `x86_64` and `aarch64`.
3. **PR 3 (`bomtree/bomtree-system`) — `aarch64` VM & Demo Image Builder + CI**
   - Update `setup/build-vm-image.sh`, add `setup/build-demo-image.sh`, and add `.github/workflows/demo-image.yml`.
   - Verify UEFI boot, `composefs` `/usr`, `systemd-boot` 2-generation menu, `bomtree-tour` (all 5 steps), and `BOMTREE_SMOKE_PASS` in `qemu-system-aarch64` and locally in `waarm64`.
   - Provision `disks.demo.bomtree.org` R2 bucket with Range/CORS/CORP rules and publish the initial versioned `.qcow2`.
4. **Repo 4 (`tbutter/bomtree-demo`) — Thin `waarm64` Fork & Cloudflare Pages Deploy**
   - Fork `gbl08ma/waarm64` to `tbutter/bomtree-demo`.
   - Apply minimal customizations: Bomtree landing view (`bomtree.org` link + `waarm64` MIT credit), `deploy/disks/demos.json`, collapsible cheat-sheet bar, Firefox/Safari warning banner, and mobile preview guard.
   - Deploy to Cloudflare Pages at `https://demo.bomtree.org` with `_headers` sending `COOP: same-origin` and `COEP: require-corp`.
   - Verify cold boot, `fbcon` + serial output, `reboot` into `systemd-boot` picker, `bomtree shell`/`sbom`/`oci`/`etc diff`/`rollback`, and BYO network UI.
5. **PR 5 (`tbutter/bomtree-web`) — Website Entry Points**
   - Add `Live Demo` links to `https://demo.bomtree.org` in [site/index.html](../site/index.html) (nav, mobile drawer, Hero CTA, Quickstart).

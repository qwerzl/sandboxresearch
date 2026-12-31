# Native Apple Silicon iOS Sandbox (`sandboxresearch`)

Multi-instance iOS 27.2.1 user-mode kernel sandbox for Apple Silicon macOS, built on top of the Darwin/XNU user-space compatibility layer (`imac` / `ikernel`), **APFS Copy-on-Write (`clonefile` / `cp -cR`)**, and **native Apple Silicon Metal GPU virtualization**.

This repository extends `ikernel` with **XNU-aligned dual-path transparent FairPlay Mach-O page decryption** at the virtual memory mapping layer and **zero-injection runtime isolation** for third-party iOS apps.

---

## Key Capabilities & Architecture

### 1. Instant Multi-Instance APFS CoW Sandboxes (`sandboxctl`)
- **Golden Read-Only Base Image (`base/root`)**: Unpacked once from official Apple CDN firmware (iOS 27.2.1 / `24B156` / `iPhone14,7`) and provisioned with guest Metal graphics, CoreAudio HAL, network configuration, and IPA installation daemons.
- **`<1s` Zero-Extra-Block Cloning & Snapshots**: Creates isolated sandbox instances (`root/`, dedicated shared-memory arena, unique device serial, panel control/screenshot port, and GPU Unix socket) in under one second via APFS `clonefile(2)` / `cp -cR`, with sub-second snapshots, rollback, and factory reset.

### 2. Dual-Path Transparent FairPlay VM Page Decryption (Zero Disk Modification)
Instead of modifying encrypted Mach-O binaries on disk prior to installation, decryption is deferred to the exact moment `ikernel` maps executable pages into virtual memory—leaving on-disk files **100% byte-for-byte untouched**:
- **Zero-Disk-Modification Installation** (`imac/guest/installer/idroid-installd.m`, `imac/scripts/ipa-preflight.py`): App bundles carrying `SC_Info/` (`LC_ENCRYPTION_INFO_64` with `cryptid == 1`) are installed without re-signing or binary mutation, preserving original `CodeDirectory` page hashes and ciphertext on disk.
- **Entry A — Main Executable & App Extension `execve` Path** (`imac/kernel/loader.cpp`, `imac/kernel/fairplay.cpp`): Maps encrypted `__TEXT` ranges into private anonymous memory, resolves the 16-byte page key from `SC_Info/*.sinf` (`idfp` atom) or the `fairplay-keys` keybag, decrypts 4 KiB FairPlay pages via ARMv8 Crypto Extension AES-128-CBC instructions, applies `svc #0x80 -> brk #0x7d2` syscall trap rewriting, and transitions permissions to `PROT_READ | PROT_EXEC` while **retaining `mach_header_64.cryptid == 1` in process memory**.
- **Entry B — Embedded `.framework` / `.dylib` BSD Syscall `#489` (`mremap_encrypted`)** (`imac/kernel/bsd.cpp`, `imac/kernel/vm.cpp`): Implements BSD syscall `#489` backed by a fork-safe per-process executable `mmap` table, decrypting 16 KiB guest-page subranges into anonymous executable memory and atomically over-mapping via `mach_vm_remap` so stock iOS `dyld` loads encrypted dynamic frameworks seamlessly while keeping their in-memory `cryptid == 1`.

### 3. Zero-Injection Runtime Isolation for Third-Party Apps
- **Strict Process Isolation** (`imac/kernel/proc.cpp`, `imac/kernel/bsd.cpp`, `imac/kernel/sandbox.h`): Containerized apps under `/var/containers/Bundle/Application/*` are excluded from tweak injection targets, have inherited `DYLD_INSERT_LIBRARIES` scrubbed at `execve`, receive stock `0x11` AMFI `dyld` policy flags (`call 90`), and are blocked at the sandbox path filter from probing `/var/jb`, `/private/var/idroid`, or internal helper paths.

### 4. Host Network Synchronization & Online App Store SEP Boundary
- **Automatic Host Network & TUN/Fake-IP Sync** (`imac/guest/netcfg/idroid_netcfg.m`): Mirrors the active macOS primary interface (`en0` or `utun*`), IPv4 address, router, and DNS servers into guest `SCDynamicStore` and `/var/run/resolv.conf` so `Network.framework` NECP path checks succeed automatically.
- **Online App Store Hardware DRM Boundary**: Because a user-mode macOS sandbox lacks a physical iPhone H2 SEP mailbox, Apple's live `sf-api-token-service` (requiring hardware-attested `Private Access Token` or `fairplayd.H2` Mescal SAP signatures) and raw Apple CDN `.sinf` `priv` hardware keybags cannot be unwrapped purely in software under SIP-enabled macOS. Running `cryptid == 1` bundles requires supplying unwrapped page keys (`idfp` atom in `SC_Info/*.sinf` or `fairplay-keys`) or a one-time decrypted page sidecar exported from a paired physical iOS device.

---

## Repository Layout

```text
.
├── sandboxctl                      # APFS CoW multi-sandbox build, lifecycle, snapshot & IPA CLI
├── imac/
│   ├── kernel/                     # ikernel user-mode Darwin/XNU layer (fairplay.h/.cpp, loader.cpp, bsd.cpp)
│   ├── gpu/                        # Native Apple Silicon Metal / Vulkan GPU host & guest bundle shim
│   ├── guest/                      # iOS guest daemons (idroid-installd, idroid-netcfg, CoreAudio HAL)
│   ├── tools/                      # fwprep IPSW/AEA unpacker & panel.py touch/screenshot controller
│   ├── scripts/                    # macOS build scripts, IPA preflight & widget repair utilities
│   └── tests/                      # Host/kernel unit tests & FairPlay dual-path E2E suite (test_fairplay_e2e.py)
└── screenshots/                    # Live execution screenshots on Apple Silicon Metal GPU
```

---

## Quick Start (Apple Silicon macOS)

### 1. Prerequisites
- Apple Silicon Mac running macOS 15+ with Xcode (including the iPhoneOS SDK)
- Homebrew packages: `cmake`, `ninja`, `go`, `lld`, `llvm`, `rustup` (used when building `reims-vgpu`)

### 2. Build Host Runtime & Guest Drivers

```bash
./sandboxctl build
```

### 3. Initialize Golden Base Image & Boot a Sandbox

```bash
# 1. Fetch official iOS 27.2.1 firmware from Apple CDN and prepare base/root (run once)
./sandboxctl init-base

# 2. Clone an isolated sandbox instance in <1s via APFS CoW (0 extra disk blocks)
./sandboxctl create sbx1

# 3. Boot with native Metal GPU window (pass --headless for background automation)
./sandboxctl boot sbx1
```

### 4. Install IPAs, Manage Snapshots & Automate UI

```bash
# Install an unencrypted IPA or an SC_Info-backed encrypted IPA (zero disk modification)
./sandboxctl install-ipa sbx1 /path/to/App.ipa

# Inspect sandbox instances, PIDs, panel ports, and snapshots
./sandboxctl list

# Capture screenshots or send touch/button input over the panel link
IDROID_PANEL_PORT=27042 python3 imac/tools/panel.py shot screen.png
IDROID_PANEL_PORT=27042 python3 imac/tools/panel.py key home

# Stop, snapshot, roll back, reset, or destroy a sandbox
./sandboxctl stop sbx1
./sandboxctl snapshot sbx1 clean-state
./sandboxctl restore sbx1 clean-state
./sandboxctl reset sbx1
./sandboxctl destroy sbx1
```

### 5. Run the FairPlay Dual-Path VM Decryption & Zero-Injection E2E Test

```bash
python3 imac/tests/test_fairplay_e2e.py
```

---

## Desktop Window Controls

- **Left-Click / Drag**: Touch tap and swipe
- **Scroll Wheel / Two-Finger Trackpad Scroll**: Two-finger pinch zoom centered at cursor
- **`F1` / `F2` / `F3` / `F4`**: Home / Side Power / Volume Down / Volume Up

---

## Live Screenshots

| iOS 27.2.1 Home Screen (Installed Encrypted & Third-Party IPAs) | `FPVerify` Dual-Path VM Decryption & Zero-Injection Audit |
| :---: | :---: |
| ![Home Screen](screenshots/01-homescreen-installed-apps.png) | ![FPVerify](screenshots/02-fpverify-cryptid1-dual-path.png) |

| `Aidoku` (19.1 MB Dual-Binary `cryptid=1` IPA, 0-Byte Disk Mod) | `iSH` (Alpine Linux User-Mode Shell) |
| :---: | :---: |
| ![Aidoku](screenshots/03-aidoku-cryptid1-encrypted-ipa.png) | ![iSH](screenshots/04-ish-linux-shell.png) |

---

## License

Licensed under the [GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)](LICENSE), incorporating upstream `iDroid` / `imac` runtime components (`GPL-3.0-or-later`) pursuant to Section 13 of the GNU GPLv3.

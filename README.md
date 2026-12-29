# exdex-runner (v1.2.0)

ExdexOS's native PySide6 (Qt 6) Windows `.exe` / `.msi` launcher, installer detector, and Wine/Proton manager with full **English** and **Turkish** localization.

## Key Features
- **Installer & App Detection:** Identifies MSI, Inno Setup, NSIS, WiX, InstallShield, Squirrel, and SFX installers, extracts PE icons, and syncs Start Menu / Desktop `.lnk` shortcuts into KDE/GNOME search menus.
- **Named Wine & Proton Runtimes:** Auto-discovers system Wine, Lutris, Heroic, Bottles, Steam/Flatpak, and secondary Steam library Proton builds with clean display names.
- **Automatic Dependency Detector & Bottles-Style Installer:** Scans PE imports, CLR/.NET configs, manifests, sibling DLLs, bundled redistributables, and Wine launch logs; provisions Bottles-aligned profile defaults for new prefixes (`Desktop`/`Low-Spec`: `arial`, `times`, `courier`; `Gaming`: `d3dx9`, `msls31`, `arial`, `times`, `courier`, `d3dcompiler_43`, `d3dcompiler_47`), supports transitive prerequisite/satisfaction resolution, and installs missing runtimes via `winetricks -q` or offline bundled installers (`--deps-scan`, `--install-deps [--profile-defaults]`, and the Bottles-style `Dependencies...` GUI page).
- **Game-Focused Settings:** Hardened **NTSync** (Wine + Proton), **DXVK / VKD3D-Proton**, hybrid-laptop **Discrete GPU** offload (NVIDIA PRIME / AMD `MESA_VK_DEVICE_SELECT`), **HDR** (native Wayland & Gamescope `--hdr-enabled`), CachyOS `game-performance`, GameMode, Gamescope, and MangoHud.
- **Flatseal-Style Sandbox & Lockdown:** Ready-made profiles (`Off`, `Low`, `Standard`, `Maximum`, `Custom`), `Z:` drive removal (`C:\...` path launching), internet/LAN kill switch (`--unshare-net` / `unshare --net`), `--clearenv` secret stripping, minimal `/dev` with full GPU passthrough, private `/tmp`, X11/XWayland socket blocking on Wayland (`allow_x11`), `systemd-run --user --scope` anti-DoS resource limits (`TasksMax`/`MemoryMax`), fail-closed `Maximum` enforcement, sandboxed prefix helpers (`wineboot`/`winecfg`/`winetricks`/bundled redists), customized `pressure-vessel`, optional `pressure-vessel` bypass into ExdexOS `bwrap`, and per-folder Read-Only / Read-Write shares.

> **Security Boundary Notice:** The **Maximum** sandbox profile isolates Windows applications from host files, network access, X11, host processes, and session environment secrets, protecting against **most Windows malware** (info-stealers, ransomware, and destructive payloads). However, container sandboxing is **not absolute protection** against every threat. It cannot stop Linux kernel zero-days, GPU driver exploits, or sandbox escape vulnerabilities. Always use a full virtual machine (e.g. QEMU/KVM) when analyzing known live malware.

## Install on Arch Linux / ExdexOS via `PKGBUILD`

```bash
makepkg -sic
```

After installation, optionally register user-level double-click defaults for your existing user profile:

```bash
exdex-run --register-mime
```

## Local Development & Tests

```bash
# Set up a local virtual environment (optional if system python-pefile/pyside6/pytest are installed)
python -m venv .venv
.venv/bin/pip install -e ".[dev]"

# Run the test suite (offscreen Qt)
QT_QPA_PLATFORM=offscreen .venv/bin/pytest -v

# Or run directly with system Python/pytest on Arch Linux
QT_QPA_PLATFORM=offscreen pytest -v
```

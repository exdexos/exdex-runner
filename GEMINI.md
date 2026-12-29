# exdex-runner — Project Guidelines

## Overview
**exdex-runner** (`v1.1.0`) is ExdexOS's standalone, native **PySide6 (Qt 6)** Windows `.exe` / `.msi` launcher, installer detector, and Wine/Proton prefix & sandbox manager with first-class **English (`en`)** and **Turkish (`tr`)** localization.

## Tech Stack & Packaging
- **Language & GUI:** Python >= 3.11, PySide6 (Qt 6), `pefile`, `pytest`
- **Primary Languages:** **English (`en`)** and **Turkish (`tr`)** (auto-detected from system locale, live switching in Global Preferences, bilingual `.desktop` entries, 100% key/placeholder parity enforced by `tests/test_i18n.py`)
- **Runtimes & Sandboxing:** `wine`, `umu-launcher` (Proton), `bubblewrap` (`bwrap`), `winetricks`, `gamemode`, `gamescope`, `mangohud`
- **Arch Linux Packaging:** `PKGBUILD` + `exdex-runner.install` + `data/*.desktop` + `data/binfmt-exdex-runner.conf`
  - Keep the flat `exdex_runner/` package layout (do not move source into `src/`) so `makepkg`'s `src/` build directory never collides with repository files.

## Git & Commit Rules
- **Always use Conventional Commits** for every commit message:
  ```text
  <type>(<scope>): <short imperative summary>
  ```
- **Examples:**
  - `feat(ui): add Wine prefix settings dialog`
  - `fix(wine): reject renamed DLLs before registered file dispatch`
  - `perf(gaming): add gamescope and gamemode default profile`
  - `chore(docs): update architecture and module reference`
  - `test(sandbox): verify Z: drive staging isolation`
  - `build(pkg): bump pkgrel for desktop entry update`
- **Allowed types:** `feat`, `fix`, `docs`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`
- **Recommended scopes:** `core`, `ui`, `wine`, `gaming`, `sandbox`, `deps`, `i18n`, `pkg`, `docs`, `ci`, `repo`
- Keep commits atomic and focused on a single logical change.

## Documentation Rules
- `docs/` is gitignored and kept local as the persistent reference for future sessions.
- Keep `docs/architecture.md`, `docs/project-structure.md`, and `docs/session-log.md` up to date whenever modules, CLI flags, settings schemas, sandbox rules, dependency detection, or packaging workflows change.

## Engineering & Verification Rules
- **Per-app isolation:** Keep every Windows app/game in its own isolated Wine/Proton prefix under `~/.local/share/exdex/prefixes/<app-id>/` rather than a shared `~/.wine` prefix, and preserve Flatseal-style sandbox defaults (`Standard`).
- **Bilingual parity:** Every new user-facing string added to `exdex_runner/i18n.py` must be added to both `en` and `tr` catalogs with identical format placeholders.
- **Verify before finishing:** Run the automated checks before committing or concluding work:
  ```bash
  QT_QPA_PLATFORM=offscreen pytest -v
  desktop-file-validate data/exdex-runner.desktop data/exdex-manager.desktop
  bash -n PKGBUILD exdex-runner.install
  ```

## Before Doing Anything!

Investigate `docs/project-structure.md` and `docs/architecture.md` to get a grasp of the project.
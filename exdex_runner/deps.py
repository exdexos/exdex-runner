"""Automatic Windows .exe dependency detector, Wine log analyzer, and installer."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

import pefile

from exdex_runner.i18n import t
from exdex_runner.integration import harden_prefix_user_dirs
from exdex_runner.models import AppEntry, SystemCapabilities
from exdex_runner.paths import ExdexPaths
from exdex_runner.runner import (
    _ensure_wine_prefix_initialized,
    _format_dll_overrides,
    _prepare_prefix_dirs,
    _resolve_wine_sibling_tool,
    _wait_for_wineserver,
    build_launch_spec,
    build_sandboxed_helper_command,
)
from exdex_runner.sandbox import (
    SandboxEnforcementError,
    apply_pressure_vessel_sandbox,
    configure_z_drive,
    is_strict_sandbox,
    resolve_wine_launch_target,
)


@dataclass(frozen=True)
class DependencySpec:
    """Static definition of a known Windows runtime dependency."""

    id: str
    name: str
    winetricks_verb: str | None
    tier: str  # "safe" | "heavy" | "advisory"
    category: str  # "essentials" | "vcredist" | "directx" | "dotnet" | "media" | "fonts" | "audio" | "physics" | "graphics_toggle"
    description: str = ""
    provides_dlls: tuple[str, ...] = ()
    requires: tuple[str, ...] = ()
    satisfies: tuple[str, ...] = ()
    proton_builtin: bool = False
    win32_only: bool = False
    recommended_toggle: str | None = None  # "dxvk" | "vkd3d" | None
    notes_key: str | None = None


@dataclass
class DetectedDependency:
    """A single dependency detected for a Windows application or prefix."""

    spec_id: str
    name: str
    winetricks_verb: str | None
    tier: str
    category: str
    source: str  # "pe_import" | "pe_delay_import" | "pe_clr" | "pe_manifest" | "runtimeconfig" | "app_config" | "bundled_redist" | "wine_log"
    evidence: str
    status: str = "missing"  # "missing" | "installed" | "bundled_locally" | "handled_by_proton" | "advisory"
    bundled_installer_path: str | None = None
    recommended_toggle: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DependencyInstallResult:
    """Outcome of installing or applying one detected dependency."""

    spec_id: str
    success: bool
    method: str  # "winetricks" | "bundled_installer" | "profile_toggle" | "skipped"
    returncode: int = 0
    log_path: str | None = None
    error: str | None = None


DEPENDENCY_CATALOG: dict[str, DependencySpec] = {
    "vcrun2022": DependencySpec(
        id="vcrun2022",
        name="Visual C++ 2015-2022",
        winetricks_verb="vcrun2022",
        tier="safe",
        category="vcredist",
        description="Visual C++ 2015-2022 runtime libraries",
        provides_dlls=(
            "vcruntime140.dll",
            "vcruntime140_1.dll",
            "msvcp140.dll",
            "msvcp140_1.dll",
            "concrt140.dll",
            "mfc140u.dll",
            "vcomp140.dll",
        ),
    ),
    "vcrun2013": DependencySpec(
        id="vcrun2013",
        name="Visual C++ 2013",
        winetricks_verb="vcrun2013",
        tier="safe",
        category="vcredist",
        description="Visual C++ 2013 runtime libraries",
        provides_dlls=("msvcr120.dll", "msvcp120.dll", "mfc120u.dll", "vcomp120.dll"),
    ),
    "vcrun2012": DependencySpec(
        id="vcrun2012",
        name="Visual C++ 2012",
        winetricks_verb="vcrun2012",
        tier="safe",
        category="vcredist",
        description="Visual C++ 2012 runtime libraries",
        provides_dlls=("msvcr110.dll", "msvcp110.dll", "mfc110u.dll", "vcomp110.dll"),
    ),
    "vcrun2010": DependencySpec(
        id="vcrun2010",
        name="Visual C++ 2010",
        winetricks_verb="vcrun2010",
        tier="safe",
        category="vcredist",
        description="Visual C++ 2010 runtime libraries",
        provides_dlls=("msvcr100.dll", "msvcp100.dll", "mfc100u.dll", "vcomp100.dll"),
    ),
    "vcrun2008": DependencySpec(
        id="vcrun2008",
        name="Visual C++ 2008",
        winetricks_verb="vcrun2008",
        tier="safe",
        category="vcredist",
        description="Visual C++ 2008 runtime libraries",
        provides_dlls=("msvcr90.dll", "msvcp90.dll"),
    ),
    "vcrun2005": DependencySpec(
        id="vcrun2005",
        name="Visual C++ 2005",
        winetricks_verb="vcrun2005",
        tier="safe",
        category="vcredist",
        description="Visual C++ 2005 runtime libraries",
        provides_dlls=("msvcr80.dll", "msvcp80.dll"),
    ),
    "d3dx9": DependencySpec(
        id="d3dx9",
        name="DirectX 9 (D3DX9)",
        winetricks_verb="d3dx9",
        tier="safe",
        category="directx",
        description="Microsoft DirectX 9 runtime libraries",
        provides_dlls=("d3dx9_43.dll",),
    ),
    "d3dx10": DependencySpec(
        id="d3dx10",
        name="DirectX 10 (D3DX10)",
        winetricks_verb="d3dx10",
        tier="safe",
        category="directx",
        description="Microsoft DirectX 10 runtime libraries",
        provides_dlls=("d3dx10_43.dll",),
    ),
    "d3dx11_42": DependencySpec(
        id="d3dx11_42",
        name="DirectX 11 (D3DX11 42)",
        winetricks_verb="d3dx11_42",
        tier="safe",
        category="directx",
        description="Microsoft d3dx11_42.dll from DirectX 11",
    ),
    "d3dx11_43": DependencySpec(
        id="d3dx11_43",
        name="DirectX 11 (D3DX11)",
        winetricks_verb="d3dx11_43",
        tier="safe",
        category="directx",
        description="Microsoft d3dx11_43.dll from DirectX 11",
        provides_dlls=("d3dx11_43.dll",),
    ),
    "d3dcompiler_42": DependencySpec(
        id="d3dcompiler_42",
        name="DirectX Shader Compiler 42",
        winetricks_verb="d3dcompiler_42",
        tier="safe",
        category="directx",
        description="Microsoft d3dcompiler_42.dll shader compiler",
    ),
    "d3dcompiler_43": DependencySpec(
        id="d3dcompiler_43",
        name="DirectX Shader Compiler 43",
        winetricks_verb="d3dcompiler_43",
        tier="safe",
        category="directx",
        description="Microsoft d3dcompiler_43.dll shader compiler",
        provides_dlls=("d3dcompiler_43.dll",),
    ),
    "d3dcompiler_46": DependencySpec(
        id="d3dcompiler_46",
        name="DirectX Shader Compiler 46",
        winetricks_verb="d3dcompiler_46",
        tier="safe",
        category="directx",
        description="Microsoft d3dcompiler_46.dll shader compiler",
    ),
    "d3dcompiler_47": DependencySpec(
        id="d3dcompiler_47",
        name="DirectX Shader Compiler 47",
        winetricks_verb="d3dcompiler_47",
        tier="safe",
        category="directx",
        description="Microsoft d3dcompiler_47.dll shader compiler",
        provides_dlls=("d3dcompiler_47.dll",),
    ),
    "directplay": DependencySpec(
        id="directplay",
        name="DirectPlay",
        winetricks_verb="directplay",
        tier="safe",
        category="directx",
        description="Microsoft DirectPlay networking runtime",
    ),
    "xna40": DependencySpec(
        id="xna40",
        name="XNA Framework 4.0",
        winetricks_verb="xna40",
        tier="heavy",
        category="directx",
        description="Microsoft XNA Framework 4.0 Redistributable",
    ),
    "xact": DependencySpec(
        id="xact",
        name="DirectX Audio (XACT / XAudio)",
        winetricks_verb="xact",
        tier="safe",
        category="audio",
        description="Microsoft XACT and XAudio sound libraries",
        provides_dlls=("xaudio2_7.dll", "x3daudio1_7.dll", "xapofx1_5.dll"),
    ),
    "faudio": DependencySpec(
        id="faudio",
        name="FAudio",
        winetricks_verb="faudio",
        tier="safe",
        category="audio",
        description="FAudio XAudio2 reimplementation",
    ),
    "openal": DependencySpec(
        id="openal",
        name="OpenAL Audio",
        winetricks_verb="openal",
        tier="safe",
        category="audio",
        description="Creative OpenAL 3D audio runtime",
        provides_dlls=("openal32.dll",),
    ),
    "physx": DependencySpec(
        id="physx",
        name="NVIDIA PhysX",
        winetricks_verb="physx",
        tier="safe",
        category="physics",
        description="NVIDIA PhysX physics simulation runtime",
        provides_dlls=("physxloader.dll",),
    ),
    "allfonts": DependencySpec(
        id="allfonts",
        name="All Essential Fonts",
        winetricks_verb="allfonts",
        tier="safe",
        category="fonts",
        description="All Microsoft and Adobe essential fonts",
        satisfies=(
            "corefonts",
            "arial",
            "times",
            "courier",
            "andale",
            "comicsans",
            "tahoma",
            "trebuchet",
            "verdana",
        ),
    ),
    "andale": DependencySpec(
        id="andale",
        name="Andale Mono Font",
        winetricks_verb="andale",
        tier="safe",
        category="fonts",
        description="Microsoft Andale Mono font",
    ),
    "arial": DependencySpec(
        id="arial",
        name="Arial & Arial Black Fonts",
        winetricks_verb="arial",
        tier="safe",
        category="fonts",
        description="Microsoft Arial and Arial Black fonts",
    ),
    "calibri": DependencySpec(
        id="calibri",
        name="Calibri Font",
        winetricks_verb="calibri",
        tier="safe",
        category="fonts",
        description="Microsoft Calibri font",
    ),
    "cjkfonts": DependencySpec(
        id="cjkfonts",
        name="CJK Fonts",
        winetricks_verb="cjkfonts",
        tier="safe",
        category="fonts",
        description="All Chinese, Japanese, and Korean fonts",
    ),
    "comicsans": DependencySpec(
        id="comicsans",
        name="Comic Sans MS Font",
        winetricks_verb="comicsans",
        tier="safe",
        category="fonts",
        description="Microsoft Comic Sans font",
    ),
    "consolas": DependencySpec(
        id="consolas",
        name="Consolas Font",
        winetricks_verb="consolas",
        tier="safe",
        category="fonts",
        description="Microsoft Consolas console font",
    ),
    "corefonts": DependencySpec(
        id="corefonts",
        name="Windows Core Fonts",
        winetricks_verb="corefonts",
        tier="safe",
        category="fonts",
        description="Microsoft core web fonts (Arial, Courier, Times)",
        satisfies=("arial", "times", "courier"),
    ),
    "courier": DependencySpec(
        id="courier",
        name="Courier New Font",
        winetricks_verb="courier",
        tier="safe",
        category="fonts",
        description="Microsoft Courier New font",
    ),
    "eufonts": DependencySpec(
        id="eufonts",
        name="European Fonts",
        winetricks_verb="eufonts",
        tier="safe",
        category="fonts",
        description="Updated fonts for Eastern European languages",
    ),
    "lucida": DependencySpec(
        id="lucida",
        name="Lucida Console Font",
        winetricks_verb="lucida",
        tier="safe",
        category="fonts",
        description="Microsoft Lucida Console font",
    ),
    "tahoma": DependencySpec(
        id="tahoma",
        name="Tahoma Font",
        winetricks_verb="tahoma",
        tier="safe",
        category="fonts",
        description="Microsoft Tahoma font",
    ),
    "times": DependencySpec(
        id="times",
        name="Times New Roman Font",
        winetricks_verb="times",
        tier="safe",
        category="fonts",
        description="Microsoft Times New Roman font",
    ),
    "trebuchet": DependencySpec(
        id="trebuchet",
        name="Trebuchet MS Font",
        winetricks_verb="trebuchet",
        tier="safe",
        category="fonts",
        description="Microsoft Trebuchet MS font",
    ),
    "verdana": DependencySpec(
        id="verdana",
        name="Verdana Font",
        winetricks_verb="verdana",
        tier="safe",
        category="fonts",
        description="Microsoft Verdana font",
    ),
    "amstream": DependencySpec(
        id="amstream",
        name="DirectShow amstream.dll",
        winetricks_verb="amstream",
        tier="safe",
        category="essentials",
        description="Microsoft amstream.dll DirectShow filter",
    ),
    "atmlib": DependencySpec(
        id="atmlib",
        name="Adobe Type Manager",
        winetricks_verb="atmlib",
        tier="safe",
        category="essentials",
        description="Adobe Type Manager library",
    ),
    "comctl32": DependencySpec(
        id="comctl32",
        name="Common Controls Library",
        winetricks_verb="comctl32",
        tier="safe",
        category="essentials",
        description="Microsoft Common Controls Library",
    ),
    "gdiplus": DependencySpec(
        id="gdiplus",
        name="Windows GDI+",
        winetricks_verb="gdiplus",
        tier="safe",
        category="essentials",
        description="Microsoft GDI+ graphics library",
        provides_dlls=("gdiplus.dll",),
    ),
    "msls31": DependencySpec(
        id="msls31",
        name="Microsoft Line Services 3.1",
        winetricks_verb="msls31",
        tier="safe",
        category="essentials",
        description="Microsoft Line Services text layout library",
        provides_dlls=("msls31.dll",),
    ),
    "msxml3": DependencySpec(
        id="msxml3",
        name="MSXML 3.0",
        winetricks_verb="msxml3",
        tier="safe",
        category="essentials",
        description="Microsoft XML Core Services 3.0",
    ),
    "msxml6": DependencySpec(
        id="msxml6",
        name="MSXML 6.0",
        winetricks_verb="msxml6",
        tier="safe",
        category="essentials",
        description="Microsoft XML Core Services 6.0",
    ),
    "riched20": DependencySpec(
        id="riched20",
        name="RichEdit 2.0",
        winetricks_verb="riched20",
        tier="safe",
        category="essentials",
        description="Microsoft RichEdit Control 2.0",
    ),
    "riched30": DependencySpec(
        id="riched30",
        name="RichEdit 3.0",
        winetricks_verb="riched30",
        tier="safe",
        category="essentials",
        description="Microsoft RichEdit Control 3.0",
        requires=("msls31",),
    ),
    "xinput": DependencySpec(
        id="xinput",
        name="Microsoft XInput",
        winetricks_verb="xinput",
        tier="safe",
        category="essentials",
        description="Microsoft XInput controller runtime",
    ),
    "allcodecs": DependencySpec(
        id="allcodecs",
        name="All Codecs",
        winetricks_verb="allcodecs",
        tier="heavy",
        category="media",
        description="Common Windows video and audio codecs",
    ),
    "directshow": DependencySpec(
        id="directshow",
        name="DirectShow Runtime",
        winetricks_verb="directshow",
        tier="safe",
        category="media",
        description="DirectShow runtime DLLs (amstream, quartz)",
        satisfies=("amstream", "quartz"),
    ),
    "lavfilters": DependencySpec(
        id="lavfilters",
        name="LAV Filters",
        winetricks_verb="lavfilters",
        tier="safe",
        category="media",
        description="LAV Filters media splitter and decoders",
    ),
    "mf": DependencySpec(
        id="mf",
        name="Windows Media Foundation",
        winetricks_verb="mf",
        tier="heavy",
        category="media",
        description="Microsoft Media Foundation video playback",
        provides_dlls=("mfplat.dll", "mfreadwrite.dll", "mf.dll"),
        proton_builtin=True,
    ),
    "quartz": DependencySpec(
        id="quartz",
        name="DirectShow quartz.dll",
        winetricks_verb="quartz",
        tier="safe",
        category="media",
        description="Microsoft quartz.dll DirectShow runtime",
    ),
    "webview2": DependencySpec(
        id="webview2",
        name="Microsoft Edge WebView2",
        winetricks_verb="webview2",
        tier="heavy",
        category="media",
        description="Microsoft Edge WebView2 embedded browser",
        provides_dlls=("webview2loader.dll",),
    ),
    "dotnet40": DependencySpec(
        id="dotnet40",
        name=".NET Framework 4.0",
        winetricks_verb="dotnet40",
        tier="advisory",
        category="dotnet",
        description="Microsoft .NET Framework 4.0",
        notes_key="deps.note_dotnet_mono",
    ),
    "dotnet48": DependencySpec(
        id="dotnet48",
        name=".NET Framework 4.8",
        winetricks_verb="dotnet48",
        tier="advisory",
        category="dotnet",
        description="Microsoft .NET Framework 4.8",
        provides_dlls=("mscoree.dll",),
        notes_key="deps.note_dotnet_mono",
    ),
    "dotnet35": DependencySpec(
        id="dotnet35",
        name=".NET Framework 3.5",
        winetricks_verb="dotnet35",
        tier="advisory",
        category="dotnet",
        description="Microsoft .NET Framework 3.5 (32-bit)",
        win32_only=True,
        notes_key="deps.note_dotnet_mono",
    ),
    "dotnetdesktop6": DependencySpec(
        id="dotnetdesktop6",
        name=".NET Desktop Runtime 6",
        winetricks_verb="dotnetdesktop6",
        tier="heavy",
        category="dotnet",
        description="Microsoft .NET Desktop Runtime 6.0 LTS",
    ),
    "dotnetdesktop7": DependencySpec(
        id="dotnetdesktop7",
        name=".NET Desktop Runtime 7",
        winetricks_verb="dotnetdesktop7",
        tier="heavy",
        category="dotnet",
        description="Microsoft .NET Desktop Runtime 7.0",
    ),
    "dotnetdesktop8": DependencySpec(
        id="dotnetdesktop8",
        name=".NET Desktop Runtime 8",
        winetricks_verb="dotnetdesktop8",
        tier="heavy",
        category="dotnet",
        description="Microsoft .NET Desktop Runtime 8.0 LTS",
    ),
    "dotnetdesktop9": DependencySpec(
        id="dotnetdesktop9",
        name=".NET Desktop Runtime 9",
        winetricks_verb="dotnetdesktop9",
        tier="heavy",
        category="dotnet",
        description="Microsoft .NET Desktop Runtime 9.0",
    ),
    "dxvk_hint": DependencySpec(
        id="dxvk_hint",
        name="DXVK (DirectX 9/10/11)",
        winetricks_verb=None,
        tier="advisory",
        category="graphics_toggle",
        description="Enable DXVK Vulkan translation for DirectX 9/10/11",
        provides_dlls=("d3d9.dll", "d3d10.dll", "d3d10core.dll", "d3d11.dll", "dxgi.dll"),
        proton_builtin=True,
        recommended_toggle="dxvk",
    ),
    "vkd3d_hint": DependencySpec(
        id="vkd3d_hint",
        name="VKD3D-Proton (DirectX 12)",
        winetricks_verb=None,
        tier="advisory",
        category="graphics_toggle",
        description="Enable VKD3D-Proton Vulkan translation for DirectX 12",
        provides_dlls=("d3d12.dll",),
        proton_builtin=True,
        recommended_toggle="vkd3d",
    ),
}

BUNDLED_INSTALLER_SUCCESS_CODES: frozenset[int] = frozenset({0, 1638, 1641, 3010, 3011})

# Bottles-aligned default profile dependency recipes (verified winetricks verbs).
# Wine Mono & Wine Gecko are handled natively by Wine/Proton (and wine-mono/wine-gecko packages).
PROFILE_DEFAULT_DEPS: dict[str, tuple[str, ...]] = {
    "desktop": ("arial", "times", "courier"),
    "gaming": ("d3dx9", "msls31", "arial", "times", "courier", "d3dcompiler_43", "d3dcompiler_47"),
    "low_spec": ("arial", "times", "courier"),
    "custom": (),
}


def expand_installed_deps(installed: Iterable[str]) -> set[str]:
    """Expand installed dependency IDs transitively through ``DependencySpec.satisfies``."""
    expanded: set[str] = {str(item).strip().lower() for item in installed if item}
    queue = list(expanded)
    while queue:
        current = queue.pop()
        spec = DEPENDENCY_CATALOG.get(current)
        if spec is None:
            continue
        for sub_id in spec.satisfies:
            sub_lc = sub_id.lower()
            if sub_lc not in expanded:
                expanded.add(sub_lc)
                queue.append(sub_lc)
    return expanded


def expand_dependency_plan(
    deps: list[DetectedDependency],
    installed: Iterable[str] = (),
) -> list[DetectedDependency]:
    """Topologically prepend missing ``DependencySpec.requires`` prerequisites with cycle protection."""
    satisfied = expand_installed_deps(installed)
    explicit_map: dict[str, DetectedDependency] = {d.spec_id: d for d in deps}
    ordered: list[DetectedDependency] = []
    visited: set[str] = set()
    in_stack: set[str] = set()

    def _visit(spec_id: str, explicit_dep: DetectedDependency | None) -> None:
        if spec_id in visited or spec_id in in_stack:
            return
        in_stack.add(spec_id)
        spec = DEPENDENCY_CATALOG.get(spec_id)
        if spec is not None:
            for req_id in spec.requires:
                if req_id.lower() in satisfied:
                    continue
                _visit(req_id, explicit_map.get(req_id))
        in_stack.discard(spec_id)
        visited.add(spec_id)
        if explicit_dep is not None:
            ordered.append(explicit_dep)
        elif spec is not None:
            ordered.append(
                DetectedDependency(
                    spec_id=spec.id,
                    name=spec.name,
                    winetricks_verb=spec.winetricks_verb,
                    tier=spec.tier,
                    category=spec.category,
                    source="catalog",
                    evidence=spec.description or spec.name,
                    status="missing",
                    recommended_toggle=spec.recommended_toggle,
                )
            )

    for dep in deps:
        _visit(dep.spec_id, dep)
    return ordered


_EXACT_DLL_MAP: dict[str, str] = {}
for _spec in DEPENDENCY_CATALOG.values():
    for _dll in _spec.provides_dlls:
        if _dll != "mscoree.dll":
            _EXACT_DLL_MAP[_dll.lower()] = _spec.id

_PREFIX_DLL_RULES: tuple[tuple[str, str], ...] = (
    ("d3dx9_", "d3dx9"),
    ("d3dx10_", "d3dx10"),
    ("d3dx11_", "d3dx11_43"),
    ("physx", "physx"),
)

_MANIFEST_SXS_RULES: dict[str, str] = {
    "microsoft.vc80.crt": "vcrun2005",
    "microsoft.vc90.crt": "vcrun2008",
}

_CLR_VERSION_RE = re.compile(rb"v(\d+\.\d+\.\d+)")
_LOG_IMPORT_DLL_RE = re.compile(
    r"(?:err:module:import_dll\s+Library|err:module:load_so_dll.*|LdrInitializeThunk.*)\s+([A-Za-z0-9._-]+\.dll)\b.*(?:not found|failed to load)",
    re.IGNORECASE,
)
_LOG_MONO_RE = re.compile(
    r"(?:Wine Mono is not installed|could not load Wine Mono|fixme:mscoree:.*not found)",
    re.IGNORECASE,
)
_LOG_MF_RE = re.compile(r"(?:err:mfplat:|mfplat\.dll.*not found|Media Foundation)", re.IGNORECASE)
_LOG_FONT_RE = re.compile(r"err:font:", re.IGNORECASE)
_LOG_GDIPLUS_RE = re.compile(r"gdiplus\.dll.*(?:not found|failed)", re.IGNORECASE)

_REDIST_PRIORITY_DIRS: tuple[str, ...] = ("_commonredist", "redist", "directx", "support", "vcredist")
_SKIP_REDIST_DIRS: set[str] = {".git", "__pycache__", "node_modules", "windows", "users"}


def match_dll_to_spec(dll_name: str) -> DependencySpec | None:
    """Return the :class:`DependencySpec` matching *dll_name*, or ``None``."""
    lower = dll_name.strip().lower()
    if not lower:
        return None
    if not lower.endswith(".dll"):
        lower = f"{lower}.dll"
    spec_id = _EXACT_DLL_MAP.get(lower)
    if spec_id:
        return DEPENDENCY_CATALOG[spec_id]
    for prefix, target_id in _PREFIX_DLL_RULES:
        if lower.startswith(prefix):
            return DEPENDENCY_CATALOG[target_id]
    return None


def _extract_manifest_assemblies(manifest_bytes: bytes) -> list[str]:
    if not manifest_bytes:
        return []
    found: list[str] = []
    try:
        root = ET.fromstring(manifest_bytes.decode("utf-8", errors="ignore"))
        for elem in root.iter():
            if elem.tag.lower().endswith("assemblyidentity"):
                name = elem.attrib.get("name", "").strip()
                if name:
                    found.append(name)
    except ET.ParseError:
        text = manifest_bytes.decode("utf-8", errors="ignore")
        for match in re.finditer(r'assemblyIdentity[^>]*\bname=["\']([^"\']+)["\']', text, re.IGNORECASE):
            found.append(match.group(1).strip())
    return found


def _extract_clr_version(pe: pefile.PE) -> str | None:
    com_dir = getattr(pe, "DIRECTORY_ENTRY_COM_DESCRIPTOR", None)
    if com_dir is None:
        return None
    try:
        meta_rva = com_dir.struct.MetaDataVirtualAddress
        meta_size = min(getattr(com_dir.struct, "MetaDataSize", 256) or 256, 256)
        if meta_rva:
            raw = pe.get_data(meta_rva, meta_size)
            if raw.startswith(b"BSJB"):
                match = _CLR_VERSION_RE.search(raw[:128])
                if match:
                    return "v" + match.group(1).decode("ascii", errors="ignore")
    except Exception:
        pass
    return "v4.0"


def _extract_manifest_from_pe(pe: pefile.PE) -> bytes:
    rsrc = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    if not rsrc:
        return b""
    rt_manifest = pefile.RESOURCE_TYPE.get("RT_MANIFEST", 24)
    for res_type in rsrc.entries:
        if res_type.id == rt_manifest and hasattr(res_type, "directory"):
            for res_id in res_type.directory.entries:
                if hasattr(res_id, "directory"):
                    for res_lang in res_id.directory.entries:
                        data_rva = res_lang.data.struct.OffsetToData
                        size = res_lang.data.struct.Size
                        return pe.get_data(data_rva, size)
    return b""


def extract_pe_dependency_signals(pe_path: Path) -> tuple[set[str], str | None, list[str]]:
    """Extract imported/delay-imported DLLs, CLR version, and manifest SxS assemblies."""
    imports: set[str] = set()
    clr_version: str | None = None
    manifest_assemblies: list[str] = []

    if not pe_path.is_file():
        return imports, clr_version, manifest_assemblies

    pe: pefile.PE | None = None
    try:
        pe = pefile.PE(str(pe_path), fast_load=True)
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
            ]
        )
        for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
            entries = getattr(pe, attr, None) or []
            for entry in entries:
                raw_dll = getattr(entry, "dll", None)
                if raw_dll:
                    dll_name = (
                        raw_dll.decode("utf-8", errors="ignore")
                        if isinstance(raw_dll, (bytes, bytearray))
                        else str(raw_dll)
                    ).strip().lower()
                    if dll_name:
                        imports.add(dll_name)

        clr_version = _extract_clr_version(pe)
        if clr_version is None and "mscoree.dll" in imports:
            clr_version = "v4.0"

        manifest_bytes = _extract_manifest_from_pe(pe)
        manifest_assemblies = _extract_manifest_assemblies(manifest_bytes)
    except (pefile.PEFormatError, OSError, ValueError):
        return imports, clr_version, manifest_assemblies
    finally:
        if pe is not None:
            pe.close()

    return imports, clr_version, manifest_assemblies


def _scan_dotnet_configs(exe_path: Path) -> list[tuple[str, str, str]]:
    """Return ``(spec_id, source, evidence)`` tuples from ``.runtimeconfig.json`` and ``.exe.config``."""
    results: list[tuple[str, str, str]] = []

    rc_candidates = [
        exe_path.with_suffix(".runtimeconfig.json"),
        exe_path.parent / f"{exe_path.name}.runtimeconfig.json",
    ]
    for rc_path in rc_candidates:
        if not rc_path.is_file():
            continue
        try:
            data = json.loads(rc_path.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, json.JSONDecodeError):
            continue
        opts = data.get("runtimeOptions") if isinstance(data, dict) else None
        if not isinstance(opts, dict):
            continue
        frameworks: list[dict[str, Any]] = []
        if isinstance(opts.get("framework"), dict):
            frameworks.append(opts["framework"])
        if isinstance(opts.get("frameworks"), list):
            frameworks.extend(f for f in opts["frameworks"] if isinstance(f, dict))
        for fw in frameworks:
            fw_name = str(fw.get("name", ""))
            fw_ver = str(fw.get("version", ""))
            if fw_name not in ("Microsoft.WindowsDesktop.App", "Microsoft.NETCore.App"):
                continue
            major_match = re.match(r"^(\d+)", fw_ver.strip())
            if major_match:
                major = int(major_match.group(1))
                spec_id = f"dotnetdesktop{major}"
                if spec_id in DEPENDENCY_CATALOG:
                    results.append(
                        (spec_id, "runtimeconfig", f"{rc_path.name} ({fw_name} {fw_ver})")
                    )
        break

    config_path = exe_path.parent / f"{exe_path.name}.config"
    if config_path.is_file():
        try:
            root = ET.fromstring(config_path.read_text(encoding="utf-8", errors="ignore"))
            for elem in root.iter():
                if elem.tag.lower().endswith("supportedruntime"):
                    ver = elem.attrib.get("version", "")
                    sku = elem.attrib.get("sku", "")
                    combined = f"{ver} {sku}".lower()
                    if "v2.0" in combined or "v3.5" in combined:
                        results.append(("dotnet35", "app_config", f"{config_path.name} ({ver or sku})"))
                    elif "v4." in combined:
                        results.append(("dotnet48", "app_config", f"{config_path.name} ({sku or ver})"))
        except (OSError, ET.ParseError):
            pass

    return results


def _match_bundled_redist_file(file_path: Path, arch: str) -> str | None:
    name = file_path.name.lower()
    if name == "dxsetup.exe":
        return "d3dx9"
    if "vcredist" not in name and "vc_redist" not in name:
        return None
    if arch == "x64" and ("x86" in name and "x64" not in name):
        return None
    if arch == "x86" and ("x64" in name and "x86" not in name):
        return None

    parent_chain = " ".join(p.name.lower() for p in file_path.parents[:3])
    combined = f"{parent_chain} {name}"
    for year, spec_id in (
        ("2022", "vcrun2022"),
        ("2019", "vcrun2022"),
        ("2017", "vcrun2022"),
        ("2015", "vcrun2022"),
        ("2013", "vcrun2013"),
        ("2012", "vcrun2012"),
        ("2010", "vcrun2010"),
        ("2008", "vcrun2008"),
        ("2005", "vcrun2005"),
    ):
        if year in combined:
            return spec_id
    return "vcrun2022"


def discover_bundled_redists(app_dir: Path, arch: str = "x64") -> dict[str, Path]:
    """Shallowly discover app-bundled VC++/DirectX redistributable installers."""
    found: dict[str, Path] = {}
    if not app_dir.is_dir():
        return found

    queue: list[tuple[Path, int]] = [(app_dir, 0)]
    visited = 0
    while queue and visited < 120:
        current, depth = queue.pop(0)
        visited += 1
        try:
            children = sorted(current.iterdir(), key=lambda p: (0 if p.name.lower() in _REDIST_PRIORITY_DIRS else 1, p.name.lower()))
        except OSError:
            continue
        for child in children:
            if child.is_symlink():
                continue
            if child.is_dir():
                if depth < 3 and child.name.lower() not in _SKIP_REDIST_DIRS:
                    queue.append((child, depth + 1))
            elif child.is_file() and child.suffix.lower() == ".exe":
                spec_id = _match_bundled_redist_file(child, arch)
                if spec_id and spec_id not in found:
                    found[spec_id] = child
    return found


def scan_binary_dependencies(
    target_path: Path,
    scan_siblings: bool = True,
    max_sibling_pes: int = 64,
    arch: str = "x64",
) -> list[DetectedDependency]:
    """Statically detect Windows runtime dependencies for *target_path* and its directory."""
    target = Path(target_path)
    if not target.is_file():
        return []

    app_dir = target.parent
    local_dlls: set[str] = set()
    sibling_dll_paths: list[Path] = []
    if scan_siblings and app_dir.is_dir():
        scan_dirs = [app_dir]
        for sub_name in ("bin", "Plugins", "plugins"):
            sub = app_dir / sub_name
            if sub.is_dir() and not sub.is_symlink():
                scan_dirs.append(sub)
        for folder in scan_dirs:
            try:
                for item in sorted(folder.iterdir()):
                    if item.is_file() and item.suffix.lower() == ".dll":
                        local_dlls.add(item.name.lower())
                        if len(sibling_dll_paths) < max_sibling_pes:
                            sibling_dll_paths.append(item)
            except OSError:
                continue

    # Collect (spec_id -> (source, set[evidence], set[triggered_dlls]))
    hits: dict[str, tuple[str, list[str], set[str]]] = {}

    def _record(spec_id: str, source: str, evidence: str, dll_name: str | None = None) -> None:
        if spec_id not in DEPENDENCY_CATALOG:
            return
        if spec_id not in hits:
            hits[spec_id] = (source, [evidence], set())
        else:
            prev_source, ev_list, dll_set = hits[spec_id]
            if evidence not in ev_list:
                ev_list.append(evidence)
            hits[spec_id] = (prev_source, ev_list, dll_set)
        if dll_name:
            hits[spec_id][2].add(dll_name.lower())

    pe_targets = [target, *sibling_dll_paths]
    for pe_file in pe_targets:
        imports, clr_ver, assemblies = extract_pe_dependency_signals(pe_file)
        for dll in sorted(imports):
            spec = match_dll_to_spec(dll)
            if spec is not None:
                ev = dll if pe_file == target else f"{dll} ({pe_file.name})"
                _record(spec.id, "pe_import", ev, dll_name=dll)
        if pe_file == target and clr_ver:
            if clr_ver.startswith("v2.") or clr_ver.startswith("v3."):
                _record("dotnet35", "pe_clr", f"CLR {clr_ver}")
            else:
                _record("dotnet48", "pe_clr", f"CLR {clr_ver}")
        for asm in assemblies:
            spec_id = _MANIFEST_SXS_RULES.get(asm.lower())
            if spec_id:
                _record(spec_id, "pe_manifest", asm)

    for spec_id, source, evidence in _scan_dotnet_configs(target):
        _record(spec_id, source, evidence)

    bundled_redists = discover_bundled_redists(app_dir, arch=arch) if scan_siblings else {}
    for spec_id, redist_path in bundled_redists.items():
        if spec_id not in hits:
            _record(spec_id, "bundled_redist", redist_path.name)

    detected: list[DetectedDependency] = []
    for spec_id, (source, ev_list, triggered_dlls) in hits.items():
        spec = DEPENDENCY_CATALOG[spec_id]
        if triggered_dlls and triggered_dlls.issubset(local_dlls):
            status = "bundled_locally"
        elif spec.tier == "advisory":
            status = "advisory"
        else:
            status = "missing"
        bundled_path = bundled_redists.get(spec_id)
        detected.append(
            DetectedDependency(
                spec_id=spec.id,
                name=spec.name,
                winetricks_verb=spec.winetricks_verb,
                tier=spec.tier,
                category=spec.category,
                source=source,
                evidence=", ".join(ev_list[:4]),
                status=status,
                bundled_installer_path=str(bundled_path) if bundled_path else None,
                recommended_toggle=spec.recommended_toggle,
            )
        )

    tier_order = {"safe": 0, "heavy": 1, "advisory": 2}
    detected.sort(key=lambda d: (tier_order.get(d.tier, 9), d.name.lower()))
    return detected


def analyze_wine_log(log_text: str) -> list[DetectedDependency]:
    """Parse Wine/Proton stderr/stdout logs for missing DLLs, Mono, Media Foundation, or font errors."""
    if not log_text:
        return []

    found: dict[str, DetectedDependency] = {}

    def _add(spec_id: str, evidence: str, escalate_heavy: bool = False) -> None:
        spec = DEPENDENCY_CATALOG.get(spec_id)
        if spec is None:
            return
        tier = "heavy" if escalate_heavy else spec.tier
        if spec_id not in found:
            found[spec_id] = DetectedDependency(
                spec_id=spec.id,
                name=spec.name,
                winetricks_verb=spec.winetricks_verb,
                tier=tier,
                category=spec.category,
                source="wine_log",
                evidence=evidence,
                status="missing",
                recommended_toggle=spec.recommended_toggle,
            )

    for match in _LOG_IMPORT_DLL_RE.finditer(log_text):
        dll = match.group(1).strip()
        spec = match_dll_to_spec(dll)
        if spec is not None:
            _add(spec.id, f"wine log: {dll} not found")

    if _LOG_MONO_RE.search(log_text):
        _add("dotnet48", "wine log: Wine Mono missing or failed", escalate_heavy=True)

    if _LOG_MF_RE.search(log_text):
        _add("mf", "wine log: Media Foundation error")

    if _LOG_FONT_RE.search(log_text):
        _add("corefonts", "wine log: missing Windows fonts")

    if _LOG_GDIPLUS_RE.search(log_text):
        _add("gdiplus", "wine log: gdiplus.dll error")

    return list(found.values())


def analyze_app_log(log_path: Path, max_bytes: int = 524_288) -> list[DetectedDependency]:
    """Read the tail of an app's launch log and analyze it for missing dependencies."""
    if not log_path.is_file():
        return []
    try:
        size = log_path.stat().st_size
        with log_path.open("rb") as handle:
            if size > max_bytes:
                handle.seek(size - max_bytes)
            text = handle.read().decode("utf-8", errors="replace")
    except OSError:
        return []
    return analyze_wine_log(text)


def read_prefix_installed_deps(
    prefix_path: Path,
    state_dir: Path | None = None,
) -> set[str]:
    """Return dependency IDs/verbs recorded as installed for *prefix_path*.

    Deliberately does NOT check raw file existence in ``drive_c/windows/system32``
    because Wine populates ``system32`` with builtin stub DLLs on prefix init.
    """
    installed: set[str] = set()
    markers: list[Path] = []
    if state_dir is not None:
        markers.append(state_dir / "deps.json")
    if prefix_path.is_dir():
        markers.append(prefix_path / ".exdex-deps.json")

    for marker in markers:
        if marker.is_file():
            try:
                data = json.loads(marker.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    installed.update(str(x).strip().lower() for x in data if x)
                elif isinstance(data, dict) and isinstance(data.get("installed"), list):
                    installed.update(str(x).strip().lower() for x in data["installed"] if x)
            except (OSError, json.JSONDecodeError):
                pass

    if prefix_path.is_dir():
        wt_log = prefix_path / "winetricks.log"
        if wt_log.is_file():
            try:
                for line in wt_log.read_text(encoding="utf-8", errors="ignore").splitlines():
                    verb = line.strip().lower()
                    if verb:
                        installed.add(verb)
            except OSError:
                pass

    return installed


def _record_prefix_installed_dep(
    prefix_path: Path,
    spec_id: str,
    state_dir: Path | None = None,
) -> None:
    existing = read_prefix_installed_deps(prefix_path, state_dir=state_dir)
    existing.add(spec_id.lower())
    if state_dir is not None:
        state_dir.mkdir(parents=True, exist_ok=True)
        marker = state_dir / "deps.json"
    else:
        prefix_path.mkdir(parents=True, exist_ok=True)
        marker = prefix_path / ".exdex-deps.json"
    marker.write_text(
        json.dumps({"installed": sorted(existing)}, indent=2) + "\n",
        encoding="utf-8",
    )


def resolve_dependency_statuses(
    detected: list[DetectedDependency],
    entry: AppEntry,
    effective_runner: str,
    state_dir: Path | None = None,
) -> list[DetectedDependency]:
    """Resolve final status of each detected dependency against *entry* and its prefix."""
    prefix_path = Path(entry.prefix_path) if entry.prefix_path else Path("")
    prefix_installed = (
        read_prefix_installed_deps(prefix_path, state_dir=state_dir)
        if entry.prefix_path
        else set()
    )
    tracked = expand_installed_deps({d.lower() for d in entry.installed_deps} | prefix_installed)

    resolved: list[DetectedDependency] = []
    for dep in detected:
        spec = DEPENDENCY_CATALOG.get(dep.spec_id)
        from_log = dep.source == "wine_log"
        verb_lc = (dep.winetricks_verb or "").lower()

        if dep.status == "bundled_locally" and not from_log:
            status = "bundled_locally"
        elif dep.spec_id.lower() in tracked or (verb_lc and verb_lc in tracked):
            status = "installed"
        elif dep.recommended_toggle == "dxvk" and entry.dxvk:
            status = "installed"
        elif dep.recommended_toggle == "vkd3d" and entry.vkd3d:
            status = "installed"
        elif effective_runner == "umu" and spec is not None and spec.proton_builtin and not from_log:
            status = "handled_by_proton"
        elif spec is not None and spec.tier == "advisory" and not from_log:
            status = "advisory"
        else:
            status = "missing"

        resolved.append(replace(dep, status=status))
    return resolved


def merge_and_resolve_dependencies(
    static_deps: list[DetectedDependency],
    log_deps: list[DetectedDependency],
    entry: AppEntry,
    effective_runner: str,
    state_dir: Path | None = None,
) -> list[DetectedDependency]:
    """Merge static scan findings with Wine log findings (allowing log escalation) and resolve statuses."""
    merged: dict[str, DetectedDependency] = {d.spec_id: d for d in static_deps}
    for log_dep in log_deps:
        if log_dep.spec_id in merged:
            prev = merged[log_dep.spec_id]
            merged[log_dep.spec_id] = replace(
                prev,
                source="wine_log",
                tier=log_dep.tier,
                status="missing",
                evidence=f"{prev.evidence}; {log_dep.evidence}",
            )
        else:
            merged[log_dep.spec_id] = log_dep

    tier_order = {"safe": 0, "heavy": 1, "advisory": 2}
    ordered = sorted(merged.values(), key=lambda d: (tier_order.get(d.tier, 9), d.name.lower()))
    return resolve_dependency_statuses(ordered, entry, effective_runner, state_dir=state_dir)


def build_catalog_dependencies(
    detected: list[DetectedDependency],
    entry: AppEntry,
    effective_runner: str,
    state_dir: Path | None = None,
) -> list[DetectedDependency]:
    """Return *detected* items followed by all remaining ``DEPENDENCY_CATALOG`` items alphabetically."""
    prefix_path = Path(entry.prefix_path) if entry.prefix_path else Path("")
    prefix_installed = (
        read_prefix_installed_deps(prefix_path, state_dir=state_dir)
        if entry.prefix_path
        else set()
    )
    tracked = expand_installed_deps({d.lower() for d in entry.installed_deps} | prefix_installed)

    result: list[DetectedDependency] = []
    seen_ids: set[str] = set()
    for dep in detected:
        if dep.spec_id in seen_ids:
            continue
        seen_ids.add(dep.spec_id)
        result.append(dep)

    for spec_id in sorted(DEPENDENCY_CATALOG.keys()):
        if spec_id in seen_ids:
            continue
        spec = DEPENDENCY_CATALOG[spec_id]
        verb_lc = (spec.winetricks_verb or "").lower()
        if spec.id.lower() in tracked or (verb_lc and verb_lc in tracked):
            status = "installed"
        elif spec.recommended_toggle == "dxvk" and entry.dxvk:
            status = "installed"
        elif spec.recommended_toggle == "vkd3d" and entry.vkd3d:
            status = "installed"
        elif effective_runner == "umu" and spec.proton_builtin:
            status = "handled_by_proton"
        else:
            status = "available"
        result.append(
            DetectedDependency(
                spec_id=spec.id,
                name=spec.name,
                winetricks_verb=spec.winetricks_verb,
                tier=spec.tier,
                category=spec.category,
                source="catalog",
                evidence=spec.description or spec.name,
                status=status,
                recommended_toggle=spec.recommended_toggle,
            )
        )
    return result


def resolve_proton_wine_binaries(proton_path: str | Path) -> tuple[str | None, str | None]:
    """Locate ``wine`` and ``wineserver`` inside a Proton installation directory."""
    root = Path(proton_path).expanduser()
    for rel in (("files", "bin"), ("dist", "bin")):
        bin_dir = root.joinpath(*rel)
        wine_bin = bin_dir / "wine"
        if wine_bin.is_file():
            ws = bin_dir / "wineserver"
            return str(wine_bin), str(ws) if ws.is_file() else None
    return None, None


def build_winetricks_command(
    spec: DependencySpec,
    entry: AppEntry,
    capabilities: SystemCapabilities,
) -> tuple[list[str], dict[str, str]]:
    """Build ``winetricks -q <verb>`` argv and environment for plain Wine or Proton prefixes."""
    if not spec.winetricks_verb:
        raise ValueError(f"Dependency {spec.id!r} has no winetricks verb.")
    winetricks_bin = capabilities.winetricks or shutil.which("winetricks")
    if not winetricks_bin:
        raise FileNotFoundError("winetricks is not installed.")
    if not entry.prefix_path or not entry.prefix_path.strip():
        raise ValueError("Cannot install dependencies without a prefix_path.")

    effective_runner = "wine" if (entry.runner == "umu" and not capabilities.umu_run) else entry.runner
    env = dict(os.environ)
    env["WINEPREFIX"] = entry.prefix_path
    env["WINEARCH"] = "win64" if effective_runner == "umu" else entry.wine_arch
    env["WINEDLLOVERRIDES"] = _format_dll_overrides(entry.dll_overrides)

    if effective_runner == "umu":
        discovered = capabilities.resolved_proton_runtimes()
        proton_path = entry.proton_path or (discovered[0].path if discovered else None)
        if not proton_path:
            raise RuntimeError("No local Proton installation found for winetricks on umu prefix.")
        wine_bin, ws_bin = resolve_proton_wine_binaries(proton_path)
        if not wine_bin:
            raise RuntimeError(f"Could not find wine binary inside Proton directory: {proton_path}")
        env["WINE"] = wine_bin
        if ws_bin:
            env["WINESERVER"] = ws_bin
    else:
        wine_bin = entry.wine_binary or capabilities.wine
        if wine_bin:
            env["WINE"] = wine_bin
        ws_bin = _resolve_wine_sibling_tool(wine_bin, "wineserver")
        if ws_bin:
            env["WINESERVER"] = ws_bin

    return [winetricks_bin, "-q", spec.winetricks_verb], env


def _bundled_installer_args(installer_path: Path, spec_id: str) -> list[str]:
    name = installer_path.name.lower()
    if name == "dxsetup.exe":
        return ["/silent"]
    if spec_id == "vcrun2022" or name.startswith("vc_redist"):
        return ["/install", "/quiet", "/norestart"]
    return ["/q", "/norestart"]


def _run_bundled_installer(
    installer_path: Path,
    spec: DependencySpec,
    entry: AppEntry,
    capabilities: SystemCapabilities,
    log_handle: Any,
    log_callback: Callable[[str], None] | None = None,
) -> int:
    prefix_path = Path(entry.prefix_path)
    sandbox_cfg = entry.resolved_sandbox_config()
    effective_runner = "wine" if (entry.runner == "umu" and not capabilities.umu_run) else entry.runner
    silent_args = _bundled_installer_args(installer_path, spec.id)

    configure_z_drive(prefix_path, sandbox_cfg.is_enabled and sandbox_cfg.disable_z_drive)
    if sandbox_cfg.is_enabled and sandbox_cfg.disable_z_drive:
        use_bwrap = (effective_runner == "wine" and bool(capabilities.bwrap)) or (
            effective_runner == "umu" and sandbox_cfg.bypass_pressure_vessel and bool(capabilities.bwrap)
        )
        rt_str = os.environ.get("XDG_RUNTIME_DIR")
        resolve_wine_launch_target(
            target_path=installer_path,
            prefix_path=prefix_path,
            disable_z_drive=True,
            bwrap_mode=use_bwrap,
            create_stage_dirs=True,
            runtime_dir=Path(rt_str) if rt_str else None,
            env=os.environ,
        )

    installer_entry = replace(
        entry,
        extra_args=silent_args,
        gamescope=False,
        gamemode=False,
        game_performance=False,
        mangohud=False,
        virtual_desktop=None,
    )
    launch_spec = build_launch_spec(
        entry=installer_entry,
        target_path=installer_path,
        capabilities=capabilities,
        is_msi=False,
        die_with_parent=True,
    )

    header = f"[ExdexOS deps] Running bundled installer: {' '.join(launch_spec.argv)}\n"
    log_handle.write(header)
    log_handle.flush()
    if log_callback:
        log_callback(header)

    proc = subprocess.run(
        launch_spec.argv,
        env=launch_spec.env,
        cwd=str(installer_path.parent) if installer_path.parent.exists() else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        check=False,
    )
    if proc.stdout:
        log_handle.write(proc.stdout)
        log_handle.flush()
        if log_callback:
            log_callback(proc.stdout)
    used_isolated_bwrap = (
        sandbox_cfg.is_enabled
        and bool(capabilities.bwrap)
        and (sandbox_cfg.private_tmp or sandbox_cfg.isolate_namespaces)
    )
    if launch_spec.effective_runner == "wine" and not used_isolated_bwrap:
        _wait_for_wineserver(prefix_path, launch_spec.env, wine_binary=entry.wine_binary)
    return int(proc.returncode)


def _ensure_prefix_ready_for_deps(
    entry: AppEntry,
    capabilities: SystemCapabilities,
    state_dir: Path | None = None,
) -> None:
    prefix_path = Path(entry.prefix_path)
    sandbox_cfg = entry.resolved_sandbox_config()
    _prepare_prefix_dirs(prefix_path, sandbox_cfg.is_enabled and sandbox_cfg.isolate_home)
    effective_runner = "wine" if (entry.runner == "umu" and not capabilities.umu_run) else entry.runner
    if effective_runner == "wine":
        _ensure_wine_prefix_initialized(prefix_path, entry, capabilities, state_dir=state_dir)
    else:
        sys32 = prefix_path / "drive_c" / "windows" / "system32"
        if not sys32.is_dir() and capabilities.umu_run:
            discovered = capabilities.resolved_proton_runtimes()
            proton_path = entry.proton_path or (discovered[0].path if discovered else None)
            proton_script = Path(proton_path) / "proton" if proton_path else None
            sandbox_home = prefix_path / "sandbox_home"
            strict = is_strict_sandbox(sandbox_cfg)

            if sandbox_cfg.is_enabled and sandbox_cfg.bypass_pressure_vessel:
                if not capabilities.bwrap:
                    if strict:
                        raise SandboxEnforcementError(t("sandbox.error_bwrap_missing"))
                elif proton_script is not None and proton_script.is_file() and proton_path is not None:
                    cmd, env = build_sandboxed_helper_command(
                        entry,
                        [str(proton_script), "run", "wineboot", "-u"],
                        capabilities,
                        allow_network=False,
                        extra_ro_roots=(Path(proton_path),),
                        env_overrides={
                            "PROTONPATH": proton_path,
                            "STEAM_COMPAT_DATA_PATH": str(prefix_path),
                            "STEAM_COMPAT_CLIENT_INSTALL_PATH": str(sandbox_home / ".steam"),
                        },
                        die_with_parent=True,
                    )
                    subprocess.run(cmd, env=env, check=False, capture_output=True)
                    return
                elif strict:
                    raise SandboxEnforcementError(t("sandbox.error_proton_missing_maximum"))

            env = dict(os.environ)
            host_home = Path(env.get("HOME") or Path.home())
            env["WINEPREFIX"] = str(prefix_path)
            env["WINEARCH"] = "win64"
            env["WINEDLLOVERRIDES"] = "winemenubuilder.exe=d"
            if proton_path:
                env["PROTONPATH"] = proton_path
            cmd = [capabilities.umu_run, "wineboot", "-u"]
            if sandbox_cfg.is_enabled:
                sandbox_home.mkdir(parents=True, exist_ok=True)
                env.setdefault("XDG_DATA_HOME", str(host_home / ".local" / "share"))
                env.setdefault("XDG_CACHE_HOME", str(host_home / ".cache"))
                apply_pressure_vessel_sandbox(env, sandbox_cfg, sandbox_home, env_source=env)
                if not sandbox_cfg.allow_network:
                    if capabilities.unshare:
                        env["UMU_RUNTIME_UPDATE"] = "0"
                        cmd = [
                            capabilities.unshare,
                            "--user",
                            "--map-current-user",
                            "--net",
                            "--",
                            *cmd,
                        ]
                    elif strict:
                        raise SandboxEnforcementError(t("sandbox.error_unshare_missing_maximum"))
            subprocess.run(cmd, env=env, check=False, capture_output=True)


def install_dependency(
    dep: DetectedDependency,
    entry: AppEntry,
    paths: ExdexPaths,
    capabilities: SystemCapabilities,
    prefer_bundled: bool = True,
    log_callback: Callable[[str], None] | None = None,
) -> DependencyInstallResult:
    """Install a single dependency into *entry*'s prefix."""
    spec = DEPENDENCY_CATALOG.get(dep.spec_id)
    if spec is None:
        return DependencyInstallResult(
            spec_id=dep.spec_id,
            success=False,
            method="skipped",
            returncode=1,
            error=f"Unknown dependency: {dep.spec_id}",
        )

    if spec.recommended_toggle in ("dxvk", "vkd3d"):
        return DependencyInstallResult(
            spec_id=spec.id,
            success=True,
            method="profile_toggle",
            returncode=0,
        )

    paths.ensure_dirs()
    log_path = paths.logs_dir / f"{entry.id}-deps.log"
    prefix_path = Path(entry.prefix_path)
    state_dir = paths.app_state_dir(entry.id)
    sandbox_cfg = entry.resolved_sandbox_config()
    strict_sandbox = is_strict_sandbox(sandbox_cfg)

    try:
        _ensure_prefix_ready_for_deps(entry, capabilities, state_dir=state_dir)
    except SandboxEnforcementError as exc:
        return DependencyInstallResult(
            spec_id=spec.id,
            success=False,
            method="skipped",
            returncode=1,
            log_path=str(log_path),
            error=str(exc),
        )

    try:
        with log_path.open("a", encoding="utf-8", errors="replace") as log_handle:
            # 1. Try bundled offline redistributable first if preferred, present, and NOT in Maximum lockdown
            if prefer_bundled and dep.bundled_installer_path:
                bundled = Path(dep.bundled_installer_path)
                if bundled.is_file():
                    if strict_sandbox:
                        skip_msg = (
                            "[ExdexOS deps] Skipping untrusted bundled installer in Maximum sandbox profile.\n"
                        )
                        log_handle.write(skip_msg)
                        log_handle.flush()
                        if log_callback:
                            log_callback(skip_msg)
                    else:
                        rc = _run_bundled_installer(
                            bundled, spec, entry, capabilities, log_handle, log_callback=log_callback
                        )
                        if rc in BUNDLED_INSTALLER_SUCCESS_CODES:
                            _record_prefix_installed_dep(prefix_path, spec.id, state_dir=state_dir)
                            if sandbox_cfg.is_enabled:
                                harden_prefix_user_dirs(prefix_path)
                            return DependencyInstallResult(
                                spec_id=spec.id,
                                success=True,
                                method="bundled_installer",
                                returncode=rc,
                                log_path=str(log_path),
                            )
                        fallback_msg = (
                            f"[ExdexOS deps] Bundled installer exited with {rc}; "
                            f"falling back to winetricks.\n"
                        )
                        log_handle.write(fallback_msg)
                        log_handle.flush()
                        if log_callback:
                            log_callback(fallback_msg)

            # 2. Fall back to winetricks -q <verb> (sandboxed when sandbox is enabled)
            try:
                cmd, env = build_winetricks_command(spec, entry, capabilities)
                if sandbox_cfg.is_enabled:
                    extra_ro: list[Path] = []
                    extra_rw: list[Path] = []
                    env_overrides: dict[str, str] = {}
                    for k in ("WINE", "WINESERVER"):
                        if k in env:
                            env_overrides[k] = env[k]
                    if entry.runner == "umu":
                        discovered = capabilities.resolved_proton_runtimes()
                        proton_path = entry.proton_path or (
                            discovered[0].path if discovered else None
                        )
                        if proton_path:
                            extra_ro.append(Path(proton_path))
                    w_cache = Path(os.environ.get("HOME") or Path.home()) / ".cache" / "winetricks"
                    w_cache.mkdir(parents=True, exist_ok=True)
                    extra_rw.append(w_cache)
                    env_overrides["W_CACHE"] = str(w_cache)
                    cmd, env = build_sandboxed_helper_command(
                        entry,
                        cmd,
                        capabilities,
                        allow_network=sandbox_cfg.allow_network,
                        extra_ro_roots=extra_ro,
                        extra_rw_roots=extra_rw,
                        env_overrides=env_overrides,
                        die_with_parent=True,
                    )
            except (FileNotFoundError, RuntimeError, ValueError, SandboxEnforcementError) as exc:
                return DependencyInstallResult(
                    spec_id=spec.id,
                    success=False,
                    method="winetricks",
                    returncode=1,
                    log_path=str(log_path),
                    error=str(exc),
                )

            header = f"[ExdexOS deps] Running: {' '.join(cmd)}\n"
            log_handle.write(header)
            log_handle.flush()
            if log_callback:
                log_callback(header)

            # winetricks executes downloaded installers from $W_CACHE outside drive_c, which
            # requires dosdevices/z: inside the bwrap jail. Temporarily restore z: and re-remove
            # it immediately afterward so disable_z_drive remains enforced for app launches.
            restore_z_disabled = sandbox_cfg.is_enabled and sandbox_cfg.disable_z_drive
            if restore_z_disabled:
                configure_z_drive(prefix_path, False)
            try:
                proc = subprocess.run(
                    cmd,
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    errors="replace",
                    check=False,
                )
            finally:
                if restore_z_disabled:
                    configure_z_drive(prefix_path, True)
            if proc.stdout:
                log_handle.write(proc.stdout)
                log_handle.flush()
                if log_callback:
                    log_callback(proc.stdout)

            if sandbox_cfg.is_enabled:
                harden_prefix_user_dirs(prefix_path)

            if proc.returncode == 0:
                _record_prefix_installed_dep(prefix_path, spec.id, state_dir=state_dir)
                return DependencyInstallResult(
                    spec_id=spec.id,
                    success=True,
                    method="winetricks",
                    returncode=0,
                    log_path=str(log_path),
                )
            return DependencyInstallResult(
                spec_id=spec.id,
                success=False,
                method="winetricks",
                returncode=int(proc.returncode),
                log_path=str(log_path),
                error=f"winetricks exited with code {proc.returncode}",
            )
    except (OSError, SandboxEnforcementError) as exc:
        return DependencyInstallResult(
            spec_id=spec.id,
            success=False,
            method="winetricks",
            returncode=1,
            log_path=str(log_path),
            error=str(exc),
        )


def install_dependencies(
    deps: list[DetectedDependency],
    entry: AppEntry,
    paths: ExdexPaths,
    capabilities: SystemCapabilities,
    prefer_bundled: bool = True,
    progress_callback: Callable[[int, int, DetectedDependency], None] | None = None,
    log_callback: Callable[[str], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[AppEntry, list[DependencyInstallResult]]:
    """Install *deps* sequentially into *entry*'s prefix and return updated ``AppEntry`` + results."""
    updated = replace(entry, installed_deps=list(entry.installed_deps))
    prefix_path = Path(entry.prefix_path) if entry.prefix_path else Path("")
    already_installed = (
        read_prefix_installed_deps(prefix_path, state_dir=paths.app_state_dir(entry.id))
        if entry.prefix_path
        else set()
    ) | {d.lower() for d in entry.installed_deps}
    planned = expand_dependency_plan(deps, installed=already_installed)
    results: list[DependencyInstallResult] = []
    total = len(planned)

    for idx, dep in enumerate(planned, start=1):
        if cancel_check and cancel_check():
            results.append(
                DependencyInstallResult(
                    spec_id=dep.spec_id,
                    success=False,
                    method="skipped",
                    returncode=0,
                    error="Cancelled",
                )
            )
            continue
        if progress_callback:
            progress_callback(idx, total, dep)

        res = install_dependency(
            dep=dep,
            entry=updated,
            paths=paths,
            capabilities=capabilities,
            prefer_bundled=prefer_bundled,
            log_callback=log_callback,
        )
        results.append(res)
        if res.success:
            if res.method == "profile_toggle":
                spec = DEPENDENCY_CATALOG.get(dep.spec_id)
                if spec and spec.recommended_toggle == "dxvk":
                    updated = replace(updated, dxvk=True)
                elif spec and spec.recommended_toggle == "vkd3d":
                    updated = replace(updated, vkd3d=True)
            elif dep.spec_id not in updated.installed_deps:
                updated = replace(updated, installed_deps=[*updated.installed_deps, dep.spec_id])

    return updated, results


def profile_default_dependencies(
    profile: str,
    entry: AppEntry,
    effective_runner: str,
    state_dir: Path | None = None,
) -> list[DetectedDependency]:
    """Return Bottles-style default dependencies for *profile* with resolved statuses."""
    spec_ids = PROFILE_DEFAULT_DEPS.get(profile, ())
    if not spec_ids:
        return []

    raw: list[DetectedDependency] = []
    for spec_id in spec_ids:
        spec = DEPENDENCY_CATALOG.get(spec_id)
        if spec is None:
            continue
        raw.append(
            DetectedDependency(
                spec_id=spec.id,
                name=spec.name,
                winetricks_verb=spec.winetricks_verb,
                tier=spec.tier,
                category=spec.category,
                source="profile_default",
                evidence=f"Profile preset ({profile})",
                status="missing",
                recommended_toggle=spec.recommended_toggle,
            )
        )
    return resolve_dependency_statuses(raw, entry, effective_runner, state_dir=state_dir)


def provision_profile_dependencies(
    entry: AppEntry,
    paths: ExdexPaths,
    capabilities: SystemCapabilities,
    *,
    prefer_bundled: bool = True,
    progress_callback: Callable[[int, int, DetectedDependency], None] | None = None,
    log_callback: Callable[[str], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
    installer_fn: Callable[..., tuple[AppEntry, list[DependencyInstallResult]]] | None = None,
) -> tuple[AppEntry, list[DependencyInstallResult]]:
    """Install missing Bottles-style profile default dependencies for *entry*'s prefix."""
    if not capabilities.winetricks:
        return entry, []

    sandbox_cfg = entry.resolved_sandbox_config()
    if sandbox_cfg.is_enabled and not sandbox_cfg.allow_network:
        return entry, []

    effective_runner = "wine" if (entry.runner == "umu" and not capabilities.umu_run) else entry.runner
    if effective_runner == "umu":
        has_local_proton = bool(entry.proton_path) or bool(capabilities.resolved_proton_runtimes())
        if not has_local_proton:
            return entry, []

    defaults = profile_default_dependencies(
        entry.profile,
        entry,
        effective_runner,
        state_dir=paths.app_state_dir(entry.id),
    )
    missing = [d for d in defaults if d.status == "missing"]
    if not missing:
        return entry, []

    runner = installer_fn or install_dependencies
    return runner(
        deps=missing,
        entry=entry,
        paths=paths,
        capabilities=capabilities,
        prefer_bundled=prefer_bundled,
        progress_callback=progress_callback,
        log_callback=log_callback,
        cancel_check=cancel_check,
    )

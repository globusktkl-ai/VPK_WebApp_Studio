"""Core utility helpers for portable execution, paths, hashing, atomic writes, and WebView2 checks."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

WEBVIEW2_EVERGREEN_URL = (
    "https://developer.microsoft.com/en-us/microsoft-edge/webview2/#download-section"
)
WEBVIEW2_GUID = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"


def is_frozen() -> bool:
    """Return True when running inside a PyInstaller bundle."""
    return bool(getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"))


def get_app_base_dir() -> Path:
    """Return the directory where the executable (or app.py) resides."""
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def get_resource_path(relative_path: str) -> Path:
    """Resolve bundled resources cleanly for both PyInstaller and source runs."""
    if is_frozen():
        base = Path(sys._MEIPASS)  # type: ignore[attr-defined]
    else:
        base = Path(__file__).resolve().parent.parent
    return (base / relative_path).resolve()


def _is_dir_writable(path: Path) -> bool:
    """Verify whether a directory can be created and written without admin privileges."""
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / ".vpk_write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def get_portable_data_dir(custom_dir: Optional[str] = None) -> Path:
    """
    Resolve a writable portable data directory (`VPK_Studio_Data`).

    Priority:
    1. Explicitly configured user directory (`custom_dir`) if writable.
    2. `VPK_Studio_Data` beside the executable / application folder (true portable mode).
    3. User local app data fallback (`%LOCALAPPDATA%/VPK_Studio_Data` or `~/.vpk_studio_data`)
       when the executable sits in a read-only folder (e.g., Program Files).
    """
    candidates = []
    if custom_dir:
        candidates.append(Path(custom_dir).expanduser().resolve())
    candidates.append(get_app_base_dir() / "VPK_Studio_Data")

    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        candidates.append(Path(local_app_data) / "VPK_Studio_Data")
    candidates.append(Path.home() / ".vpk_studio_data")

    for candidate in candidates:
        if _is_dir_writable(candidate):
            for sub in ("backups", "exports", "logs"):
                (candidate / sub).mkdir(parents=True, exist_ok=True)
            return candidate

    raise PermissionError(
        "Unable to locate or create a writable VPK_Studio_Data directory."
    )


def normalize_rel_path(path: Path | str, root: Optional[Path] = None) -> str:
    """Normalize a file path to forward-slash relative form while preserving Unicode."""
    p = Path(path)
    if root is not None:
        p = p.resolve().relative_to(root.resolve())
    rel = p.as_posix()
    while rel.startswith("./"):
        rel = rel[2:]
    return rel


def safe_resolve_within(root: Path | str, rel_path: str) -> Path:
    """
    Resolve `rel_path` safely inside `root`, rejecting directory traversal attempts.
    """
    root_path = Path(root).resolve()
    cleaned = rel_path.replace("\\", "/").lstrip("/")
    target = (root_path / cleaned).resolve()
    try:
        target.relative_to(root_path)
    except ValueError as exc:
        raise ValueError(f"Path escapes project root: {rel_path}") from exc
    return target


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path | str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def atomic_write_bytes(target: Path | str, data: bytes) -> Path:
    """Write bytes atomically via a temporary file in the same directory."""
    dest = Path(target)
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".vpk_tmp_", dir=str(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, dest)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return dest


def atomic_write_text(
    target: Path | str, content: str, encoding: str = "utf-8"
) -> Path:
    """Write UTF-8 text atomically via a temporary file."""
    return atomic_write_bytes(target, content.encode(encoding))


def read_text_safe(path: Path | str) -> tuple[str, str]:
    """
    Read text file without throwing on minor encoding variations.
    Returns (text, encoding_used).
    """
    raw = Path(path).read_bytes()
    for enc in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace"), "utf-8-replace"


def read_json_safe(path: Path | str, default: Any = None) -> Any:
    p = Path(path)
    if not p.exists():
        return default
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return default


def write_json_atomic(path: Path | str, payload: Any) -> Path:
    return atomic_write_text(
        path, json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    )


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def timestamp_slug() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def check_webview2_runtime() -> Dict[str, Any]:
    """
    Inspect the host OS for Microsoft Edge WebView2 Runtime availability.

    - Preferred mode: Evergreen Runtime (auto-updated by Microsoft, minimal EXE footprint).
    - Fallback mode: Fixed Version Runtime placed inside `WebView2FixedRuntime/` beside EXE
      only when offline/locked-down enterprise PCs cannot install Evergreen.
    """
    system = platform.system()
    fixed_dir = get_app_base_dir() / "WebView2FixedRuntime"
    has_fixed = fixed_dir.exists() and any(fixed_dir.glob("msedgewebview2.exe"))

    if system != "Windows":
        return {
            "platform": system,
            "available": False,
            "mode": "non_windows",
            "version": None,
            "fixed_runtime_path": str(fixed_dir) if has_fixed else None,
            "evergreen_download_url": WEBVIEW2_EVERGREEN_URL,
            "message": (
                "Microsoft Edge WebView2 Runtime check applies on Windows 10/11. "
                f"Current OS: {system}."
            ),
            "guidance": (
                "On Windows 10/11, install the Microsoft Edge WebView2 Evergreen Runtime "
                "(recommended). Only bundle Fixed Version in WebView2FixedRuntime/ for "
                "offline/managed environments."
            ),
        }

    evergreen_version: Optional[str] = None
    try:
        import winreg  # type: ignore

        reg_paths = [
            (
                winreg.HKEY_LOCAL_MACHINE,
                rf"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{WEBVIEW2_GUID}",
            ),
            (
                winreg.HKEY_LOCAL_MACHINE,
                rf"SOFTWARE\Microsoft\EdgeUpdate\Clients\{WEBVIEW2_GUID}",
            ),
            (
                winreg.HKEY_CURRENT_USER,
                rf"Software\Microsoft\EdgeUpdate\Clients\{WEBVIEW2_GUID}",
            ),
        ]
        for hive, subkey in reg_paths:
            try:
                with winreg.OpenKey(hive, subkey) as key:
                    pv, _ = winreg.QueryValueEx(key, "pv")
                    if pv and pv != "0.0.0.0":
                        evergreen_version = str(pv)
                        break
            except OSError:
                continue
    except Exception:
        evergreen_version = None

    if evergreen_version:
        return {
            "platform": "Windows",
            "available": True,
            "mode": "evergreen",
            "version": evergreen_version,
            "fixed_runtime_path": str(fixed_dir) if has_fixed else None,
            "evergreen_download_url": WEBVIEW2_EVERGREEN_URL,
            "message": f"WebView2 Evergreen Runtime detected (v{evergreen_version}).",
            "guidance": "Evergreen Runtime is active and preferred for automatic security updates.",
        }

    if has_fixed:
        return {
            "platform": "Windows",
            "available": True,
            "mode": "fixed",
            "version": "Fixed Version (Local Folder)",
            "fixed_runtime_path": str(fixed_dir),
            "evergreen_download_url": WEBVIEW2_EVERGREEN_URL,
            "message": f"Using local Fixed Version WebView2 Runtime at {fixed_dir}.",
            "guidance": (
                "Fixed Version is active for offline compatibility. Consider installing "
                "Evergreen Runtime on internet-connected machines for automatic security updates."
            ),
        }

    return {
        "platform": "Windows",
        "available": False,
        "mode": "missing",
        "version": None,
        "fixed_runtime_path": None,
        "evergreen_download_url": WEBVIEW2_EVERGREEN_URL,
        "message": "Microsoft Edge WebView2 Runtime was not found on this Windows PC.",
        "guidance": (
            "Please install the free Microsoft Edge WebView2 Evergreen Bootstrapper from "
            f"{WEBVIEW2_EVERGREEN_URL} (no administrator rights needed for per-user install, "
            "or use the Evergreen Standalone Installer). For air-gapped PCs only, extract "
            "the Microsoft WebView2 Fixed Version package into a 'WebView2FixedRuntime' "
            "folder next to VPK_WebApp_Studio_Portable.exe."
        ),
    }


def is_git_installed() -> Dict[str, Any]:
    """Check if Git is available on PATH without invoking credential prompts."""
    git_bin = shutil.which("git")
    return {"installed": bool(git_bin), "path": git_bin}

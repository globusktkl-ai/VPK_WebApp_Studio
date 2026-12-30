"""VPK WebApp Studio & Batch Publisher - Windows Portable Desktop Entry Point.

Uses PyWebView with Microsoft Edge WebView2 (Evergreen preferred, optional Fixed Version
fallback) and modular Python backend services under `core/`.
"""

from __future__ import annotations

import atexit
import os
import platform
import sys
import traceback
import webbrowser
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from core import __app_name__, __version__
from core.backup_manager import BackupManager
from core.branding_editor import (
    PIN_SECURITY_DISCLAIMER,
    apply_branding_overrides,
    batch_replace_text,
    generate_brand_icons,
)
from core.comparison_engine import compare_projects, get_file_diff
from core.dependency_analyzer import build_dependency_graph, repair_link_in_file
from core.file_scanner import scan_project
from core.local_server import LocalPreviewServer, is_port_available
from core.merge_engine import SmartMergeEngine
from core.project_manager import ProjectManager
from core.pwa_manager import (
    apply_pwa_configuration,
    inspect_pwa,
    preview_service_worker_update,
)
from core.publishing import (
    check_git_preflight,
    execute_git_publish,
    export_project_zip,
    export_single_file,
    generate_publish_summary,
)
from core.security_inspector import compare_backend_configs, inspect_project_security
from core.utils import (
    WEBVIEW2_EVERGREEN_URL,
    check_webview2_runtime,
    get_resource_path,
    is_frozen,
    is_git_installed,
)


def _safe_call(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Dict[str, Any]:
    try:
        return {"ok": True, "data": fn(*args, **kwargs)}
    except Exception as exc:
        return {
            "ok": False,
            "error": str(exc),
            "error_type": type(exc).__name__,
            "traceback": traceback.format_exc(limit=4),
        }


class StudioAPI:
    """JS-to-Python API bridge exposed to `ui/studio.html` via PyWebView."""

    def __init__(self, data_dir: Optional[str] = None) -> None:
        self.project_manager = ProjectManager(data_dir=data_dir)
        self.backup_manager = BackupManager(self.project_manager.data_dir)
        self.merge_engine = SmartMergeEngine()
        self.local_server = LocalPreviewServer()
        self._window: Any = None
        atexit.register(self._cleanup)

    def bind_window(self, window: Any) -> None:
        self._window = window

    def _cleanup(self) -> None:
        try:
            self.local_server.stop()
        except Exception:
            pass

    def _active_project_or_path(self, project_path: Optional[str] = None) -> str:
        if project_path and str(project_path).strip():
            return str(Path(project_path).expanduser().resolve())
        active = self.project_manager.get_project()
        if not active or not active.get("old_path"):
            raise ValueError("No active project selected. Please add or select a project first.")
        return active["old_path"]

    # ---- System / Bootstrap / Settings ----
    def get_system_status(self) -> Dict[str, Any]:
        return _safe_call(
            lambda: {
                "app_name": __app_name__,
                "version": __version__,
                "frozen": is_frozen(),
                "platform": platform.platform(),
                "python_version": platform.python_version(),
                "data_dir": str(self.project_manager.data_dir),
                "webview2": check_webview2_runtime(),
                "git": is_git_installed(),
                "settings": self.project_manager.get_settings(),
                "server": self.local_server.status(),
                "pin_disclaimer": PIN_SECURITY_DISCLAIMER,
            }
        )

    def get_settings(self) -> Dict[str, Any]:
        return _safe_call(self.project_manager.get_settings)

    def update_settings(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        def _run() -> Dict[str, Any]:
            res = self.project_manager.update_settings(updates)
            self.backup_manager = BackupManager(self.project_manager.data_dir)
            return res

        return _safe_call(_run)

    def open_external_url(self, url: str) -> Dict[str, Any]:
        def _open() -> bool:
            if not url.startswith(("http://", "https://")):
                raise ValueError("Only http/https URLs can be opened.")
            return webbrowser.open(url)

        return _safe_call(_open)

    # ---- Native OS File / Folder Pickers ----
    def pick_folder(self, title: str = "Select Folder") -> Dict[str, Any]:
        def _pick() -> Optional[str]:
            if self._window is None:
                return None
            import webview  # type: ignore

            result = self._window.create_file_dialog(webview.FOLDER_DIALOG)
            if result and len(result) > 0:
                return str(result[0])
            return None

        return _safe_call(_pick)

    def pick_image_file(self) -> Dict[str, Any]:
        def _pick() -> Optional[str]:
            if self._window is None:
                return None
            import webview  # type: ignore

            result = self._window.create_file_dialog(
                webview.OPEN_DIALOG,
                file_types=("Image Files (*.png;*.jpg;*.jpeg;*.webp;*.bmp;*.ico)", "All files (*.*)"),
            )
            if result and len(result) > 0:
                return str(result[0])
            return None

        return _safe_call(_pick)

    def pick_save_zip(self, default_name: str = "vpk_webapp_export.zip") -> Dict[str, Any]:
        def _pick() -> Optional[str]:
            if self._window is None:
                return None
            import webview  # type: ignore

            result = self._window.create_file_dialog(
                webview.SAVE_DIALOG,
                save_filename=default_name,
                file_types=("ZIP Archives (*.zip)",),
            )
            if isinstance(result, (list, tuple)) and result:
                return str(result[0])
            return str(result) if result else None

        return _safe_call(_pick)

    def pick_save_file(self, default_name: str = "index.html") -> Dict[str, Any]:
        def _pick() -> Optional[str]:
            if self._window is None:
                return None
            import webview  # type: ignore

            result = self._window.create_file_dialog(
                webview.SAVE_DIALOG,
                save_filename=default_name,
            )
            if isinstance(result, (list, tuple)) and result:
                return str(result[0])
            return str(result) if result else None

        return _safe_call(_pick)

    # ---- Projects ----
    def list_projects(self) -> Dict[str, Any]:
        return _safe_call(self.project_manager.list_projects)

    def get_active_project(self) -> Dict[str, Any]:
        return _safe_call(self.project_manager.get_project)

    def save_project(
        self,
        name: str,
        old_path: str,
        new_path: str = "",
        github_subpath: str = "",
        notes: str = "",
        project_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        return _safe_call(
            self.project_manager.create_or_update_project,
            name=name,
            old_path=old_path,
            new_path=new_path,
            github_subpath=github_subpath,
            notes=notes,
            project_id=project_id,
        )

    def set_active_project(self, project_id: str) -> Dict[str, Any]:
        return _safe_call(self.project_manager.set_active_project, project_id)

    def delete_project_profile(self, project_id: str) -> Dict[str, Any]:
        return _safe_call(self.project_manager.delete_project_profile, project_id)

    def save_manual_remaps(self, project_id: str, remaps: Dict[str, str]) -> Dict[str, Any]:
        return _safe_call(self.project_manager.save_manual_remaps, project_id, remaps)

    # ---- Scanner ----
    def scan_active_project(
        self, project_path: Optional[str] = None, github_subpath: Optional[str] = None
    ) -> Dict[str, Any]:
        def _run() -> Dict[str, Any]:
            active = self.project_manager.get_project()
            target = self._active_project_or_path(project_path)
            sub = github_subpath if github_subpath is not None else (active or {}).get("github_subpath", "")
            return scan_project(target, github_subpath=sub)

        return _safe_call(_run)

    # ---- Comparison ----
    def compare_active_projects(
        self,
        old_path: Optional[str] = None,
        new_path: Optional[str] = None,
        manual_remaps: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        def _run() -> Dict[str, Any]:
            active = self.project_manager.get_project() or {}
            o_path = old_path or active.get("old_path")
            n_path = new_path or active.get("new_path")
            if not o_path or not n_path:
                raise ValueError("Both OLD PROJECT and NEW PROJECT folders must be set to compare.")
            remaps = manual_remaps if manual_remaps is not None else active.get("manual_remaps", {})
            return compare_projects(
                o_path,
                n_path,
                manual_remaps=remaps,
                github_subpath=active.get("github_subpath", ""),
            )

        return _safe_call(_run)

    def get_side_by_side_diff(
        self,
        old_rel: Optional[str],
        new_rel: Optional[str],
        old_path: Optional[str] = None,
        new_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        def _run() -> Dict[str, Any]:
            active = self.project_manager.get_project() or {}
            o_path = old_path or active.get("old_path")
            n_path = new_path or active.get("new_path")
            if not o_path or not n_path:
                raise ValueError("Both OLD and NEW project paths are required.")
            return get_file_diff(o_path, n_path, old_rel, new_rel)

        return _safe_call(_run)

    # ---- Smart Merge ----
    def generate_merge_plan(
        self, old_path: Optional[str] = None, new_path: Optional[str] = None
    ) -> Dict[str, Any]:
        def _run() -> Dict[str, Any]:
            active = self.project_manager.get_project() or {}
            o_path = old_path or active.get("old_path")
            n_path = new_path or active.get("new_path")
            if not o_path or not n_path:
                raise ValueError("Both OLD and NEW project folders must be configured.")
            return self.merge_engine.generate_merge_plan(
                o_path,
                n_path,
                manual_remaps=active.get("manual_remaps", {}),
                github_subpath=active.get("github_subpath", ""),
            )

        return _safe_call(_run)

    def update_merge_proposal(
        self,
        session_id: str,
        proposal_id: str,
        approval_status: str,
        custom_final_content: Optional[str] = None,
        use_new_content: bool = False,
    ) -> Dict[str, Any]:
        return _safe_call(
            self.merge_engine.update_proposal,
            session_id=session_id,
            proposal_id=proposal_id,
            approval_status=approval_status,
            custom_final_content=custom_final_content,
            use_new_content=use_new_content,
        )

    def apply_merge_plan(self, session_id: str, confirmed: bool = False) -> Dict[str, Any]:
        return _safe_call(
            self.merge_engine.apply_approved_proposals,
            session_id=session_id,
            backup_manager=self.backup_manager,
            confirmed=confirmed,
        )

    # ---- Dependencies & Links ----
    def analyze_dependencies(
        self, project_path: Optional[str] = None, github_subpath: Optional[str] = None
    ) -> Dict[str, Any]:
        def _run() -> Dict[str, Any]:
            active = self.project_manager.get_project() or {}
            target = self._active_project_or_path(project_path)
            sub = github_subpath if github_subpath is not None else active.get("github_subpath", "")
            return build_dependency_graph(target, github_subpath=sub)

        return _safe_call(_run)

    def repair_broken_link(
        self,
        source_rel: str,
        old_ref: str,
        new_ref: str,
        confirmed: bool = False,
        project_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        def _run() -> Dict[str, Any]:
            if not confirmed:
                raise PermissionError("Explicit confirmation required before repairing a file link.")
            target = self._active_project_or_path(project_path)
            bkp = self.backup_manager.create_backup(target, label="pre_link_repair")
            res = repair_link_in_file(target, source_rel, old_ref, new_ref, dry_run=False)
            res["backup"] = bkp
            return res

        return _safe_call(_run)

    # ---- Backend Security Inspector ----
    def inspect_security(self, project_path: Optional[str] = None) -> Dict[str, Any]:
        return _safe_call(
            lambda: inspect_project_security(self._active_project_or_path(project_path))
        )

    def compare_security_configs(
        self, old_path: Optional[str] = None, new_path: Optional[str] = None
    ) -> Dict[str, Any]:
        def _run() -> Dict[str, Any]:
            active = self.project_manager.get_project() or {}
            o_path = old_path or active.get("old_path")
            n_path = new_path or active.get("new_path")
            if not o_path or not n_path:
                raise ValueError("Both OLD and NEW project paths are required.")
            return compare_backend_configs(o_path, n_path)

        return _safe_call(_run)

    # ---- Branding Studio ----
    def generate_icons_from_logo(
        self, logo_path: str, project_path: Optional[str] = None
    ) -> Dict[str, Any]:
        return _safe_call(
            lambda: generate_brand_icons(
                self._active_project_or_path(project_path),
                logo_path,
                backup_manager=self.backup_manager,
            )
        )

    def apply_branding(
        self,
        options: Dict[str, Any],
        target_html_files: Optional[List[str]] = None,
        confirmed: bool = False,
        project_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        return _safe_call(
            lambda: apply_branding_overrides(
                self._active_project_or_path(project_path),
                options=options,
                backup_manager=self.backup_manager,
                target_html_files=target_html_files,
                confirmed=confirmed,
            )
        )

    def batch_text_replace(
        self,
        find_text: str,
        replace_text: str,
        dry_run: bool = True,
        confirmed: bool = False,
        project_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        return _safe_call(
            lambda: batch_replace_text(
                self._active_project_or_path(project_path),
                find_text=find_text,
                replace_text=replace_text,
                backup_manager=self.backup_manager,
                dry_run=dry_run,
                confirmed=confirmed,
            )
        )

    # ---- PWA Manager ----
    def inspect_pwa_status(self, project_path: Optional[str] = None) -> Dict[str, Any]:
        return _safe_call(lambda: inspect_pwa(self._active_project_or_path(project_path)))

    def preview_sw_update(
        self,
        cache_version: str,
        strategy: str = "network-first",
        base_path: str = "",
        project_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        return _safe_call(
            lambda: preview_service_worker_update(
                self._active_project_or_path(project_path),
                cache_version=cache_version,
                strategy=strategy,
                base_path=base_path,
            )
        )

    def apply_pwa(
        self,
        config: Dict[str, Any],
        approve_sw_overwrite: bool = False,
        confirmed: bool = False,
        project_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        return _safe_call(
            lambda: apply_pwa_configuration(
                self._active_project_or_path(project_path),
                config=config,
                backup_manager=self.backup_manager,
                approve_sw_overwrite=approve_sw_overwrite,
                confirmed=confirmed,
            )
        )

    # ---- Local Preview Server ----
    def get_server_status(self) -> Dict[str, Any]:
        return _safe_call(self.local_server.status)

    def check_port(self, port: int) -> Dict[str, Any]:
        return _safe_call(lambda: {"port": int(port), "available": is_port_available(int(port))})

    def start_preview_server(
        self,
        port: int = 8765,
        enable_lan: bool = False,
        lan_permission_granted: bool = False,
        project_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        return _safe_call(
            lambda: self.local_server.start(
                self._active_project_or_path(project_path),
                port=int(port),
                enable_lan=bool(enable_lan),
                lan_permission_granted=bool(lan_permission_granted),
            )
        )

    def stop_preview_server(self) -> Dict[str, Any]:
        return _safe_call(self.local_server.stop)

    # ---- Backups & Rollback ----
    def list_backups(self, project_path: Optional[str] = None) -> Dict[str, Any]:
        def _run() -> List[Dict[str, Any]]:
            active = self.project_manager.get_project()
            path = project_path or (active["old_path"] if active else None)
            return self.backup_manager.list_backups(path)

        return _safe_call(_run)

    def create_backup(self, label: str = "manual", project_path: Optional[str] = None) -> Dict[str, Any]:
        return _safe_call(
            lambda: self.backup_manager.create_backup(
                self._active_project_or_path(project_path), label=label
            )
        )

    def restore_backup(
        self, backup_id: str, clean_extra_files: bool = False, confirmed: bool = False
    ) -> Dict[str, Any]:
        def _run() -> Dict[str, Any]:
            if not confirmed:
                raise PermissionError("Explicit confirmation required before restoring backup.")
            return self.backup_manager.restore_backup(
                backup_id=backup_id,
                create_safety_snapshot=True,
                clean_extra_files=clean_extra_files,
            )

        return _safe_call(_run)

    def export_backup(self, backup_id: str, destination_zip: str) -> Dict[str, Any]:
        return _safe_call(self.backup_manager.export_backup_zip, backup_id, destination_zip)

    # ---- Publishing & Git ----
    def get_publish_summary(self, project_path: Optional[str] = None) -> Dict[str, Any]:
        def _run() -> Dict[str, Any]:
            active = self.project_manager.get_project() or {}
            target = self._active_project_or_path(project_path)
            return generate_publish_summary(target, github_subpath=active.get("github_subpath", ""))

        return _safe_call(_run)

    def export_project_zip(
        self, destination_zip: str, project_path: Optional[str] = None
    ) -> Dict[str, Any]:
        return _safe_call(
            lambda: export_project_zip(self._active_project_or_path(project_path), destination_zip)
        )

    def export_single_file(
        self, rel_path: str, destination_path: str, project_path: Optional[str] = None
    ) -> Dict[str, Any]:
        return _safe_call(
            lambda: export_single_file(
                self._active_project_or_path(project_path), rel_path, destination_path
            )
        )

    def git_preflight(self, project_path: Optional[str] = None) -> Dict[str, Any]:
        return _safe_call(
            lambda: check_git_preflight(
                self._active_project_or_path(project_path),
                backup_manager=self.backup_manager,
            )
        )

    def git_publish(
        self,
        commit_message: str,
        push_to_remote: bool = False,
        confirmed: bool = False,
        project_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        return _safe_call(
            lambda: execute_git_publish(
                self._active_project_or_path(project_path),
                commit_message=commit_message,
                backup_manager=self.backup_manager,
                push_to_remote=bool(push_to_remote),
                confirmed=bool(confirmed),
            )
        )


def _show_windows_webview2_missing_dialog(check: Dict[str, Any]) -> None:
    """Display a clear bilingual Windows dialog explaining WebView2 Evergreen installation."""
    message = (
        "VPK WebApp Studio requires Microsoft Edge WebView2 Runtime.\n\n"
        "English:\n"
        "Microsoft Edge WebView2 Evergreen Runtime was not detected on this Windows PC. "
        "Please install the free Evergreen Runtime (recommended, auto-updated, no admin required "
        "for per-user install).\n\n"
        "മലയാളം:\n"
        "ഈ ആപ്പ് പ്രവർത്തിക്കാൻ Microsoft Edge WebView2 Runtime ആവശ്യമാണ്. "
        "ദയവായി സൗജന്യ Evergreen Runtime ഇൻസ്റ്റാൾ ചെയ്യുക.\n\n"
        "Click OK to open the official Microsoft WebView2 download page, or Cancel to exit."
    )
    if platform.system() == "Windows":
        try:
            import ctypes

            MB_OKCANCEL = 0x00000001
            MB_ICONWARNING = 0x00000030
            IDOK = 1
            res = ctypes.windll.user32.MessageBoxW(
                0, message, f"{__app_name__} - WebView2 Required", MB_OKCANCEL | MB_ICONWARNING
            )
            if res == IDOK:
                webbrowser.open(WEBVIEW2_EVERGREEN_URL)
            return
        except Exception:
            pass
    print(check["message"], file=sys.stderr)
    print(check["guidance"], file=sys.stderr)


def main() -> int:
    wv2 = check_webview2_runtime()
    if platform.system() == "Windows":
        if not wv2["available"]:
            _show_windows_webview2_missing_dialog(wv2)
            return 1
        if wv2["mode"] == "fixed" and wv2.get("fixed_runtime_path"):
            os.environ["WEBVIEW2_BROWSER_EXECUTABLE_FOLDER"] = wv2["fixed_runtime_path"]

    try:
        import webview  # type: ignore
    except ImportError:
        print(
            "pywebview is not installed. Run `pip install -r requirements.txt` first.",
            file=sys.stderr,
        )
        return 1

    api = StudioAPI()
    ui_file = get_resource_path("ui/studio.html")
    if not ui_file.is_file():
        print(f"UI entry file missing: {ui_file}", file=sys.stderr)
        return 1

    window = webview.create_window(
        title=f"{__app_name__} v{__version__}",
        url=ui_file.as_uri(),
        js_api=api,
        width=1360,
        height=860,
        min_size=(1060, 680),
        text_select=True,
    )
    api.bind_window(window)

    def _on_closing() -> None:
        api._cleanup()

    window.events.closing += _on_closing

    gui_backend = "edgechromium" if platform.system() == "Windows" else None
    webview.start(gui=gui_backend, debug=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

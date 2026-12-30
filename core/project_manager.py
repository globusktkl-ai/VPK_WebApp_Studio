"""Persistent project profile and application settings management."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from .utils import get_portable_data_dir, read_json_safe, utc_now_iso, write_json_atomic


DEFAULT_SETTINGS: Dict[str, Any] = {
    "language": "en",  # "en" or "ml"
    "theme": "dark",   # "dark" or "light"
    "data_dir": "",
    "default_port": 8765,
    "auto_backup_before_save": True,
    "default_github_subpath": "",
    "max_compare_files": 500,
    "ignore_dirs": [".git", "node_modules", "__pycache__", ".vpk_backups", ".venv", "dist"],
}


class ProjectManager:
    """Manages project profiles and persistent portable configuration."""

    def __init__(self, data_dir: Optional[str] = None) -> None:
        self.data_dir = get_portable_data_dir(data_dir)
        self.settings_path = self.data_dir / "settings.json"
        self.profiles_path = self.data_dir / "profiles.json"
        self._ensure_initialized()

    def _ensure_initialized(self) -> None:
        if not self.settings_path.exists():
            initial = dict(DEFAULT_SETTINGS)
            initial["data_dir"] = str(self.data_dir)
            write_json_atomic(self.settings_path, initial)
        if not self.profiles_path.exists():
            write_json_atomic(
                self.profiles_path,
                {"active_project_id": None, "projects": []},
            )

    def get_settings(self) -> Dict[str, Any]:
        saved = read_json_safe(self.settings_path, default={}) or {}
        merged = dict(DEFAULT_SETTINGS)
        merged.update(saved)
        merged["data_dir"] = str(self.data_dir)
        return merged

    def update_settings(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        current = self.get_settings()
        allowed = set(DEFAULT_SETTINGS.keys())
        for key, value in updates.items():
            if key in allowed:
                current[key] = value
        # If user changed data_dir to a new writable folder, migrate/repoint safely
        new_dir = str(updates.get("data_dir") or "").strip()
        if new_dir and Path(new_dir).resolve() != self.data_dir.resolve():
            target = get_portable_data_dir(new_dir)
            self.data_dir = target
            self.settings_path = self.data_dir / "settings.json"
            self.profiles_path = self.data_dir / "profiles.json"
            current["data_dir"] = str(self.data_dir)
            if not self.profiles_path.exists():
                write_json_atomic(
                    self.profiles_path,
                    {"active_project_id": None, "projects": []},
                )
        write_json_atomic(self.settings_path, current)
        return current

    def _load_store(self) -> Dict[str, Any]:
        store = read_json_safe(
            self.profiles_path, default={"active_project_id": None, "projects": []}
        )
        if not isinstance(store, dict):
            store = {"active_project_id": None, "projects": []}
        store.setdefault("projects", [])
        store.setdefault("active_project_id", None)
        return store

    def _save_store(self, store: Dict[str, Any]) -> None:
        write_json_atomic(self.profiles_path, store)

    def list_projects(self) -> Dict[str, Any]:
        store = self._load_store()
        enriched = []
        for proj in store["projects"]:
            p_copy = dict(proj)
            p_copy["old_exists"] = bool(
                p_copy.get("old_path") and Path(p_copy["old_path"]).is_dir()
            )
            p_copy["new_exists"] = bool(
                p_copy.get("new_path") and Path(p_copy["new_path"]).is_dir()
            )
            enriched.append(p_copy)
        return {
            "active_project_id": store.get("active_project_id"),
            "projects": enriched,
        }

    def get_project(self, project_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        store = self._load_store()
        target_id = project_id or store.get("active_project_id")
        if not target_id:
            return None
        for proj in store["projects"]:
            if proj.get("id") == target_id:
                return dict(proj)
        return None

    def create_or_update_project(
        self,
        name: str,
        old_path: str,
        new_path: str = "",
        github_subpath: str = "",
        notes: str = "",
        project_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("Project name cannot be empty.")
        old_dir = Path(old_path).expanduser().resolve()
        if not old_dir.is_dir():
            raise FileNotFoundError(f"Project folder does not exist: {old_path}")

        new_dir_str = ""
        if new_path.strip():
            new_dir = Path(new_path).expanduser().resolve()
            if not new_dir.is_dir():
                raise FileNotFoundError(f"New/updated folder does not exist: {new_path}")
            new_dir_str = str(new_dir)

        subpath = github_subpath.strip()
        if subpath and not subpath.startswith("/"):
            subpath = "/" + subpath
        if subpath and subpath != "/" and subpath.endswith("/"):
            subpath = subpath.rstrip("/")

        store = self._load_store()
        now = utc_now_iso()

        if project_id:
            for proj in store["projects"]:
                if proj["id"] == project_id:
                    proj["name"] = clean_name
                    proj["old_path"] = str(old_dir)
                    proj["new_path"] = new_dir_str
                    proj["github_subpath"] = subpath
                    proj["notes"] = notes.strip()
                    proj["updated_at"] = now
                    store["active_project_id"] = project_id
                    self._save_store(store)
                    return dict(proj)

        new_proj = {
            "id": f"proj_{uuid.uuid4().hex[:10]}",
            "name": clean_name,
            "old_path": str(old_dir),
            "new_path": new_dir_str,
            "github_subpath": subpath,
            "notes": notes.strip(),
            "manual_remaps": {},
            "approved_backend_hashes": {},
            "created_at": now,
            "updated_at": now,
        }
        store["projects"].append(new_proj)
        store["active_project_id"] = new_proj["id"]
        self._save_store(store)
        return dict(new_proj)

    def set_active_project(self, project_id: str) -> Dict[str, Any]:
        store = self._load_store()
        for proj in store["projects"]:
            if proj["id"] == project_id:
                store["active_project_id"] = project_id
                proj["updated_at"] = utc_now_iso()
                self._save_store(store)
                return dict(proj)
        raise KeyError(f"Project profile not found: {project_id}")

    def delete_project_profile(self, project_id: str) -> bool:
        """Remove a profile entry from VPK_Studio_Data. Never deletes user files."""
        store = self._load_store()
        before = len(store["projects"])
        store["projects"] = [p for p in store["projects"] if p.get("id") != project_id]
        if store.get("active_project_id") == project_id:
            store["active_project_id"] = (
                store["projects"][0]["id"] if store["projects"] else None
            )
        self._save_store(store)
        return len(store["projects"]) < before

    def save_manual_remaps(
        self, project_id: str, remaps: Dict[str, str]
    ) -> Dict[str, Any]:
        store = self._load_store()
        for proj in store["projects"]:
            if proj["id"] == project_id:
                proj["manual_remaps"] = dict(remaps)
                proj["updated_at"] = utc_now_iso()
                self._save_store(store)
                return dict(proj)
        raise KeyError(f"Project profile not found: {project_id}")

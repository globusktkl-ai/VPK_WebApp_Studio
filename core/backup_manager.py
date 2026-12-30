"""Automatic timestamped ZIP backup, checksum manifest, and one-click rollback engine."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import uuid
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from .file_scanner import DEFAULT_IGNORE_DIRS
from .utils import (
    atomic_write_bytes,
    normalize_rel_path,
    read_json_safe,
    safe_resolve_within,
    sha256_bytes,
    sha256_file,
    timestamp_slug,
    utc_now_iso,
    write_json_atomic,
)

MANIFEST_ENTRY_NAME = "__vpk_backup_manifest__.json"


class BackupManager:
    """Manages verified ZIP backups and atomic project rollback."""

    def __init__(self, data_dir: str | Path) -> None:
        self.data_dir = Path(data_dir).expanduser().resolve()
        self.backups_dir = self.data_dir / "backups"
        self.backups_dir.mkdir(parents=True, exist_ok=True)
        self.index_path = self.backups_dir / "backup_history.json"
        if not self.index_path.exists():
            write_json_atomic(self.index_path, {"backups": []})

    def _load_index(self) -> Dict[str, Any]:
        data = read_json_safe(self.index_path, default={"backups": []})
        if not isinstance(data, dict):
            return {"backups": []}
        data.setdefault("backups", [])
        return data

    def _save_index(self, data: Dict[str, Any]) -> None:
        write_json_atomic(self.index_path, data)

    def create_backup(
        self, project_path: str | Path, label: str = "manual"
    ) -> Dict[str, Any]:
        """
        Create a complete timestamped ZIP backup with per-file SHA-256 checksums,
        written via a temporary file and verified before returning.
        """
        root = Path(project_path).expanduser().resolve()
        if not root.is_dir():
            raise FileNotFoundError(f"Project folder not found: {project_path}")

        backup_id = f"bkp_{timestamp_slug()}_{uuid.uuid4().hex[:6]}"
        safe_label = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in label)[:40]
        zip_name = f"{backup_id}_{safe_label}.zip"
        dest_zip = self.backups_dir / zip_name

        file_records: List[Dict[str, Any]] = []
        fd, tmp_name = tempfile.mkstemp(prefix=".vpk_bkp_", suffix=".zip", dir=str(self.backups_dir))
        os.close(fd)
        tmp_zip = Path(tmp_name)

        try:
            with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for dirpath, dirnames, filenames in os.walk(root):
                    dirnames[:] = sorted(d for d in dirnames if d not in DEFAULT_IGNORE_DIRS)
                    for fname in sorted(filenames):
                        full_path = Path(dirpath) / fname
                        if not full_path.is_file():
                            continue
                        rel = normalize_rel_path(full_path, root)
                        data = full_path.read_bytes()
                        file_records.append(
                            {
                                "rel_path": rel,
                                "size_bytes": len(data),
                                "sha256": sha256_bytes(data),
                            }
                        )
                        zf.writestr(rel, data)

                manifest = {
                    "backup_id": backup_id,
                    "created_at": utc_now_iso(),
                    "label": label,
                    "project_path": str(root),
                    "file_count": len(file_records),
                    "files": file_records,
                }
                zf.writestr(
                    MANIFEST_ENTRY_NAME,
                    json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8"),
                )

            os.replace(tmp_zip, dest_zip)
        except Exception:
            tmp_zip.unlink(missing_ok=True)
            raise

        verification = self.verify_backup(dest_zip)
        if not verification["valid"]:
            dest_zip.unlink(missing_ok=True)
            raise RuntimeError(f"Backup ZIP failed integrity check: {verification['errors']}")

        record = {
            "backup_id": backup_id,
            "label": label,
            "created_at": utc_now_iso(),
            "project_path": str(root),
            "zip_path": str(dest_zip),
            "zip_size_bytes": dest_zip.stat().st_size,
            "zip_sha256": sha256_file(dest_zip),
            "file_count": len(file_records),
            "verified": True,
        }
        idx = self._load_index()
        idx["backups"].insert(0, record)
        self._save_index(idx)
        return record

    def verify_backup(self, zip_path: str | Path) -> Dict[str, Any]:
        """Verify ZIP CRC integrity and validate every file against its manifest SHA-256."""
        zpath = Path(zip_path)
        errors: List[str] = []
        if not zpath.is_file():
            return {"valid": False, "errors": ["Backup ZIP file not found."], "file_count": 0}

        try:
            with zipfile.ZipFile(zpath, "r") as zf:
                bad_entry = zf.testzip()
                if bad_entry is not None:
                    errors.append(f"Corrupt ZIP entry: {bad_entry}")
                if MANIFEST_ENTRY_NAME not in zf.namelist():
                    errors.append("Missing backup manifest inside ZIP.")
                    return {"valid": False, "errors": errors, "file_count": 0}

                manifest = json.loads(zf.read(MANIFEST_ENTRY_NAME).decode("utf-8"))
                for rec in manifest.get("files", []):
                    rel = rec["rel_path"]
                    if rel not in zf.namelist():
                        errors.append(f"Missing archived file: {rel}")
                        continue
                    actual_hash = sha256_bytes(zf.read(rel))
                    if actual_hash != rec["sha256"]:
                        errors.append(f"Checksum mismatch for {rel}")
                return {
                    "valid": len(errors) == 0,
                    "errors": errors,
                    "file_count": len(manifest.get("files", [])),
                    "manifest": manifest,
                }
        except Exception as exc:
            return {"valid": False, "errors": [str(exc)], "file_count": 0}

    def list_backups(self, project_path: Optional[str] = None) -> List[Dict[str, Any]]:
        idx = self._load_index()
        target = str(Path(project_path).expanduser().resolve()) if project_path else None
        results = []
        for rec in idx["backups"]:
            if target and rec.get("project_path") != target:
                continue
            item = dict(rec)
            item["exists"] = Path(rec["zip_path"]).is_file()
            results.append(item)
        return results

    def get_backup(self, backup_id: str) -> Optional[Dict[str, Any]]:
        for rec in self._load_index()["backups"]:
            if rec.get("backup_id") == backup_id:
                return dict(rec)
        return None

    def restore_backup(
        self,
        backup_id: str,
        target_project_path: Optional[str | Path] = None,
        create_safety_snapshot: bool = True,
        clean_extra_files: bool = False,
    ) -> Dict[str, Any]:
        """
        Restore a verified ZIP backup to the project folder with checksum verification.
        Optionally creates a safety backup of the current state before restoring.
        """
        rec = self.get_backup(backup_id)
        if not rec:
            raise KeyError(f"Backup not found: {backup_id}")

        zpath = Path(rec["zip_path"])
        verification = self.verify_backup(zpath)
        if not verification["valid"]:
            raise RuntimeError(f"Refusing to restore invalid backup: {verification['errors']}")

        dest_root = Path(target_project_path or rec["project_path"]).expanduser().resolve()
        dest_root.mkdir(parents=True, exist_ok=True)

        safety_snapshot = None
        if create_safety_snapshot and any(dest_root.iterdir()):
            safety_snapshot = self.create_backup(dest_root, label="pre_restore_snapshot")

        manifest = verification["manifest"]
        expected_rels = {f["rel_path"] for f in manifest["files"]}
        restored_files: List[str] = []

        with zipfile.ZipFile(zpath, "r") as zf:
            for file_rec in manifest["files"]:
                rel = file_rec["rel_path"]
                target_file = safe_resolve_within(dest_root, rel)
                data = zf.read(rel)
                atomic_write_bytes(target_file, data)
                if sha256_file(target_file) != file_rec["sha256"]:
                    raise RuntimeError(f"Post-restore checksum verification failed for {rel}")
                restored_files.append(rel)

        removed_extra: List[str] = []
        if clean_extra_files:
            for dirpath, dirnames, filenames in os.walk(dest_root):
                dirnames[:] = [d for d in dirnames if d not in DEFAULT_IGNORE_DIRS]
                for fname in filenames:
                    fp = Path(dirpath) / fname
                    rel = normalize_rel_path(fp, dest_root)
                    if rel not in expected_rels:
                        fp.unlink(missing_ok=True)
                        removed_extra.append(rel)

        return {
            "restored": True,
            "backup_id": backup_id,
            "target_project_path": str(dest_root),
            "restored_count": len(restored_files),
            "removed_extra_count": len(removed_extra),
            "safety_snapshot": safety_snapshot,
            "verified": True,
        }

    def export_backup_zip(self, backup_id: str, destination_zip: str | Path) -> Dict[str, Any]:
        """Copy a verified backup ZIP to a user-chosen path."""
        rec = self.get_backup(backup_id)
        if not rec:
            raise KeyError(f"Backup not found: {backup_id}")
        src = Path(rec["zip_path"])
        check = self.verify_backup(src)
        if not check["valid"]:
            raise RuntimeError(f"Cannot export invalid backup: {check['errors']}")
        dest = Path(destination_zip).expanduser().resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dest)
        return {
            "exported": True,
            "backup_id": backup_id,
            "destination": str(dest),
            "size_bytes": dest.stat().st_size,
        }

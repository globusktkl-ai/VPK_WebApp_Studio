"""Export, ZIP packaging, publish summary, and safe optional GitHub publishing."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from .dependency_analyzer import build_dependency_graph
from .file_scanner import DEFAULT_IGNORE_DIRS, scan_project
from .pwa_manager import inspect_pwa
from .security_inspector import inspect_project_security
from .utils import is_git_installed, normalize_rel_path, safe_resolve_within, utc_now_iso

URL_CRED_RE = re.compile(r"(https?://)([^/@\s]+@)", re.IGNORECASE)


def _redact_remote_url(url: str) -> str:
    return URL_CRED_RE.sub(r"\1***@", url.strip())


def export_project_zip(
    project_path: str | Path, output_zip_path: str | Path
) -> Dict[str, Any]:
    """Export a clean, deployable project ZIP (excluding .git and backup metadata)."""
    root = Path(project_path).expanduser().resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Project folder not found: {project_path}")

    dest = Path(output_zip_path).expanduser().resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)

    fd, tmp_name = tempfile.mkstemp(prefix=".vpk_exp_", suffix=".zip", dir=str(dest.parent))
    os.close(fd)
    tmp_zip = Path(tmp_name)
    exported_files: List[str] = []

    try:
        with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = sorted(d for d in dirnames if d not in DEFAULT_IGNORE_DIRS)
                for fname in sorted(filenames):
                    fp = Path(dirpath) / fname
                    if not fp.is_file():
                        continue
                    rel = normalize_rel_path(fp, root)
                    zf.write(fp, arcname=rel)
                    exported_files.append(rel)

        with zipfile.ZipFile(tmp_zip, "r") as zf:
            bad = zf.testzip()
            if bad is not None:
                raise RuntimeError(f"Exported ZIP integrity check failed at: {bad}")

        os.replace(tmp_zip, dest)
    except Exception:
        tmp_zip.unlink(missing_ok=True)
        raise

    return {
        "exported": True,
        "zip_path": str(dest),
        "file_count": len(exported_files),
        "size_bytes": dest.stat().st_size,
        "verified": True,
    }


def export_single_file(
    project_path: str | Path, rel_path: str, destination_path: str | Path
) -> Dict[str, Any]:
    """Copy a single file from the project to a user-selected output path."""
    src = safe_resolve_within(project_path, rel_path)
    if not src.is_file():
        raise FileNotFoundError(f"File not found: {rel_path}")
    dest = Path(destination_path).expanduser().resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dest)
    return {
        "exported": True,
        "source_rel": rel_path,
        "destination": str(dest),
        "size_bytes": dest.stat().st_size,
    }


def generate_publish_summary(
    project_path: str | Path, github_subpath: str = ""
) -> Dict[str, Any]:
    """Generate a comprehensive pre-publish readiness report."""
    root = Path(project_path).expanduser().resolve()
    inv = scan_project(root, github_subpath=github_subpath)
    deps = build_dependency_graph(root, github_subpath=github_subpath)
    sec = inspect_project_security(root)
    pwa = inspect_pwa(root)
    git_preflight = check_git_preflight(root)

    ready = not sec["has_blocking_secrets"]
    warnings: List[str] = []
    if sec["has_blocking_secrets"]:
        warnings.append("BLOCKING: Privileged secret credentials detected in client files.")
    if deps["summary"]["definite_error_count"] > 0:
        warnings.append(
            f"{deps['summary']['definite_error_count']} definite broken link/dependency error(s) found."
        )
    if not pwa["has_nojekyll"]:
        warnings.append("No .nojekyll file present (recommended for GitHub Pages).")

    return {
        "generated_at": utc_now_iso(),
        "project_path": str(root),
        "publish_ready": ready,
        "warnings": warnings,
        "inventory": {
            "total_files": inv["total_files"],
            "total_size_bytes": inv["total_size_bytes"],
            "entry_point": inv["entry_point"],
            "category_counts": inv["category_counts"],
        },
        "dependencies": deps["summary"],
        "security": sec["summary"],
        "has_blocking_secrets": sec["has_blocking_secrets"],
        "pwa": {
            "has_manifest": pwa["has_manifest"],
            "has_service_worker": pwa["has_service_worker"],
            "has_nojekyll": pwa["has_nojekyll"],
        },
        "git": git_preflight,
    }


def _run_git(repo_dir: Path, args: List[str], timeout: int = 30) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    # Prevent interactive credential prompts from hanging the desktop app
    env["GIT_TERMINAL_PROMPT"] = "0"
    return subprocess.run(
        ["git", *args],
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        check=False,
    )


def check_git_preflight(
    project_path: str | Path, backup_manager: Any = None
) -> Dict[str, Any]:
    """
    Inspect Git repository status safely before any Git commit/push operation.
    Never modifies the repo or stores credentials.
    """
    git_info = is_git_installed()
    root = Path(project_path).expanduser().resolve()
    if not git_info["installed"]:
        return {
            "git_installed": False,
            "is_git_repo": False,
            "message": "Git is not installed or not on PATH. You can still export ZIPs manually.",
        }

    probe = _run_git(root, ["rev-parse", "--is-inside-work-tree"])
    if probe.returncode != 0 or probe.stdout.strip().lower() != "true":
        return {
            "git_installed": True,
            "is_git_repo": False,
            "message": "Selected folder is not a local Git repository.",
        }

    branch_res = _run_git(root, ["rev-parse", "--abbrev-ref", "HEAD"])
    status_res = _run_git(root, ["status", "--porcelain"])
    remote_res = _run_git(root, ["remote", "get-url", "origin"])

    changes = [ln for ln in status_res.stdout.splitlines() if ln.strip()]
    latest_backup = None
    if backup_manager is not None:
        bkps = backup_manager.list_backups(str(root))
        latest_backup = bkps[0] if bkps else None

    return {
        "git_installed": True,
        "is_git_repo": True,
        "current_branch": branch_res.stdout.strip() or "unknown",
        "remote_origin": _redact_remote_url(remote_res.stdout) if remote_res.returncode == 0 else None,
        "has_uncommitted_changes": len(changes) > 0,
        "change_count": len(changes),
        "change_summary": changes[:200],
        "has_verified_backup": bool(latest_backup and latest_backup.get("verified")),
        "latest_backup_id": latest_backup.get("backup_id") if latest_backup else None,
    }


def execute_git_publish(
    project_path: str | Path,
    commit_message: str,
    backup_manager: Any,
    push_to_remote: bool = False,
    confirmed: bool = False,
) -> Dict[str, Any]:
    """
    Perform Git add + commit (+ optional push) ONLY after:
    1. Explicit user confirmation (`confirmed=True`)
    2. Security check confirming zero privileged secret leaks
    3. Verified pre-publish ZIP backup
    4. Using system Git's own credential helper (never storing PATs in plaintext)
    """
    if not confirmed:
        raise PermissionError("Explicit confirmation required before Git commit/push.")

    msg = commit_message.strip()
    if not msg:
        raise ValueError("Commit message cannot be empty.")

    root = Path(project_path).expanduser().resolve()
    sec = inspect_project_security(root)
    if sec["has_blocking_secrets"]:
        raise PermissionError(
            "BLOCKED: Privileged secret credentials detected in project files. "
            "Remove secrets before committing or pushing to GitHub."
        )

    preflight = check_git_preflight(root, backup_manager=backup_manager)
    if not preflight.get("git_installed") or not preflight.get("is_git_repo"):
        raise RuntimeError(preflight.get("message", "Git repository unavailable."))

    backup = backup_manager.create_backup(root, label="pre_git_publish")
    if not backup.get("verified"):
        raise RuntimeError("Backup verification failed; aborting Git operation.")

    if not preflight["has_uncommitted_changes"]:
        return {
            "committed": False,
            "pushed": False,
            "branch": preflight["current_branch"],
            "backup": backup,
            "message": "Working tree is already clean; nothing to commit.",
        }

    add_res = _run_git(root, ["add", "-A"])
    if add_res.returncode != 0:
        raise RuntimeError(f"git add failed: {add_res.stderr.strip()}")

    commit_res = _run_git(root, ["commit", "-m", msg])
    if commit_res.returncode != 0:
        raise RuntimeError(f"git commit failed: {commit_res.stderr.strip() or commit_res.stdout.strip()}")

    pushed = False
    push_output = ""
    if push_to_remote:
        push_res = _run_git(root, ["push"], timeout=60)
        if push_res.returncode != 0:
            raise RuntimeError(
                "git push failed (configure Git Credential Manager or SSH keys in your system Git; "
                f"VPK Studio never stores plaintext tokens): {push_res.stderr.strip()}"
            )
        pushed = True
        push_output = push_res.stdout.strip() or push_res.stderr.strip()

    return {
        "committed": True,
        "pushed": pushed,
        "branch": preflight["current_branch"],
        "commit_output": commit_res.stdout.strip(),
        "push_output": push_output,
        "backup": backup,
    }

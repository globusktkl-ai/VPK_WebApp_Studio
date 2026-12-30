"""Non-destructive recursive repository scanner and inventory reporter."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import unquote, urlsplit

from .html_analyzer import analyze_html, extract_css_signals
from .utils import normalize_rel_path, read_text_safe, sha256_file, utc_now_iso

DEFAULT_IGNORE_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".vpk_backups",
    ".venv",
    ".idea",
    ".vscode",
}

EXT_CATEGORIES = {
    ".html": "html",
    ".htm": "html",
    ".css": "css",
    ".js": "js",
    ".mjs": "js",
    ".cjs": "js",
    ".json": "json",
    ".webmanifest": "manifest",
    ".svg": "svg",
    ".png": "image",
    ".jpg": "image",
    ".jpeg": "image",
    ".gif": "image",
    ".webp": "image",
    ".bmp": "image",
    ".avif": "image",
    ".ico": "icon",
    ".woff": "font",
    ".woff2": "font",
    ".ttf": "font",
    ".otf": "font",
    ".eot": "font",
}

TEXT_EXTENSIONS = {
    ".html", ".htm", ".css", ".js", ".mjs", ".cjs", ".json", ".webmanifest",
    ".svg", ".txt", ".md", ".xml", ".csv", ".yml", ".yaml", ".toml", ".nojekyll",
}


def classify_file(rel_path: str) -> str:
    lower = rel_path.lower()
    name = Path(lower).name
    ext = Path(lower).suffix

    if name in ("manifest.json", "site.webmanifest") or ext == ".webmanifest":
        return "manifest"
    if name in ("sw.js", "service-worker.js", "serviceworker.js"):
        return "service_worker"
    if "icon" in name and ext in (".png", ".ico", ".svg"):
        return "icon"
    return EXT_CATEGORIES.get(ext, "other")


def is_text_file(rel_path: str) -> bool:
    name = Path(rel_path).name.lower()
    ext = Path(rel_path).suffix.lower()
    if name in ("_redirects", "_headers", ".nojekyll", "cname"):
        return True
    return ext in TEXT_EXTENSIONS


def _resolve_local_ref(
    source_rel: str, raw_ref: str, project_root: Path, github_subpath: str = ""
) -> Optional[str]:
    """Attempt to resolve a relative or root-relative reference to a project-relative path."""
    ref = raw_ref.strip()
    if not ref or ref.startswith(("#", "mailto:", "tel:", "javascript:", "data:", "blob:")):
        return None
    parsed = urlsplit(ref)
    if parsed.scheme in ("http", "https") or ref.startswith("//"):
        return None

    clean_path = unquote(parsed.path)
    if not clean_path:
        return None

    if github_subpath and clean_path.startswith(github_subpath.rstrip("/") + "/"):
        clean_path = clean_path[len(github_subpath.rstrip("/")):]

    if clean_path.startswith("/"):
        candidate = (project_root / clean_path.lstrip("/")).resolve()
    else:
        source_dir = (project_root / source_rel).parent
        candidate = (source_dir / clean_path).resolve()

    try:
        rel = candidate.relative_to(project_root.resolve()).as_posix()
        return rel
    except ValueError:
        return None


def detect_entry_point(files: List[Dict[str, Any]]) -> Optional[str]:
    """Detect the primary HTML entry point of a static web application."""
    html_files = [f["rel_path"] for f in files if f["category"] == "html"]
    if not html_files:
        return None
    for preferred in ("index.html", "index.htm", "home.html", "app.html"):
        for path in html_files:
            if path.lower() == preferred:
                return path
    # Otherwise pick the shallowest index.html or shallowest HTML file
    sorted_html = sorted(
        html_files,
        key=lambda p: (
            0 if Path(p).name.lower() in ("index.html", "index.htm") else 1,
            p.count("/"),
            len(p),
        ),
    )
    return sorted_html[0]


def scan_project(
    project_path: str | Path,
    ignore_dirs: Optional[Set[str]] = None,
    github_subpath: str = "",
) -> Dict[str, Any]:
    """
    Scan a local web project non-destructively and produce a full Inventory Report.
    Never modifies or deletes any files.
    """
    root = Path(project_path).expanduser().resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Project directory not found: {project_path}")

    ignores = set(DEFAULT_IGNORE_DIRS)
    if ignore_dirs:
        ignores.update(ignore_dirs)

    files: List[Dict[str, Any]] = []
    by_category: Dict[str, int] = {}
    nested_folders: Set[str] = set()
    total_size = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in ignores)
        rel_dir = Path(dirpath).resolve().relative_to(root).as_posix()
        if rel_dir != ".":
            nested_folders.add(rel_dir)

        for fname in sorted(filenames):
            full_path = Path(dirpath) / fname
            if not full_path.is_file():
                continue
            rel = normalize_rel_path(full_path, root)
            size = full_path.stat().st_size
            category = classify_file(rel)
            total_size += size
            by_category[category] = by_category.get(category, 0) + 1
            files.append(
                {
                    "rel_path": rel,
                    "name": fname,
                    "category": category,
                    "size_bytes": size,
                    "is_text": is_text_file(rel),
                    "sha256": sha256_file(full_path),
                    "folder": str(Path(rel).parent.as_posix()) if "/" in rel else ".",
                }
            )

    existing_set = {f["rel_path"] for f in files}
    existing_lower_map = {f["rel_path"].lower(): f["rel_path"] for f in files}
    referenced_files: Set[str] = set()
    missing_resources: List[Dict[str, str]] = []
    html_summaries: List[Dict[str, Any]] = []

    entry_point = detect_entry_point(files)
    if entry_point:
        referenced_files.add(entry_point)

    # Check HTML, CSS, and Manifest references for missing vs unused resource inventory
    for item in files:
        rel = item["rel_path"]
        full_path = root / rel
        if item["category"] == "html":
            text, _ = read_text_safe(full_path)
            analysis = analyze_html(text, rel)
            html_summaries.append(
                {
                    "rel_path": rel,
                    "title": analysis["title"],
                    "scripts": len(analysis["scripts"]),
                    "stylesheets": len(analysis["stylesheets"]),
                    "forms": len(analysis["forms"]),
                    "images": len(analysis["images"]),
                    "has_manifest": bool(analysis["pwa"]["manifest"]),
                }
            )
            refs: List[str] = []
            refs.extend(analysis["stylesheets"])
            refs.extend(s["src"] for s in analysis["scripts"] if s.get("src"))
            refs.extend(img["src"] for img in analysis["images"])
            refs.extend(lk["href"] for lk in analysis["links"])
            refs.extend(analysis["inline_css_urls"])
            if analysis["pwa"]["manifest"]:
                refs.append(analysis["pwa"]["manifest"])
            refs.extend(analysis["pwa"]["apple_touch_icons"])
            refs.extend(analysis["pwa"]["favicons"])
            refs.extend(analysis["pwa"]["service_worker_registrations"])

            for raw_ref in refs:
                resolved = _resolve_local_ref(rel, raw_ref, root, github_subpath)
                if resolved is None:
                    continue
                if resolved in existing_set:
                    referenced_files.add(resolved)
                elif resolved.lower() in existing_lower_map:
                    referenced_files.add(existing_lower_map[resolved.lower()])
                    missing_resources.append(
                        {
                            "source": rel,
                            "reference": raw_ref,
                            "resolved": resolved,
                            "issue": "case_mismatch",
                        }
                    )
                else:
                    # Handle folder links like "about/" -> "about/index.html"
                    folder_index = resolved.rstrip("/") + "/index.html"
                    if folder_index in existing_set:
                        referenced_files.add(folder_index)
                    else:
                        missing_resources.append(
                            {
                                "source": rel,
                                "reference": raw_ref,
                                "resolved": resolved,
                                "issue": "missing_file",
                            }
                        )
        elif item["category"] == "css":
            text, _ = read_text_safe(full_path)
            sig = extract_css_signals(text)
            for raw_ref in sig["urls"] + sig["imports"]:
                resolved = _resolve_local_ref(rel, raw_ref, root, github_subpath)
                if resolved is None:
                    continue
                if resolved in existing_set:
                    referenced_files.add(resolved)
                else:
                    missing_resources.append(
                        {
                            "source": rel,
                            "reference": raw_ref,
                            "resolved": resolved,
                            "issue": "missing_file",
                        }
                    )
        elif item["category"] == "manifest":
            text, _ = read_text_safe(full_path)
            try:
                manifest = json.loads(text)
                for icon in manifest.get("icons", []):
                    src = icon.get("src", "")
                    resolved = _resolve_local_ref(rel, src, root, github_subpath)
                    if resolved:
                        if resolved in existing_set:
                            referenced_files.add(resolved)
                        else:
                            missing_resources.append(
                                {
                                    "source": rel,
                                    "reference": src,
                                    "resolved": resolved,
                                    "issue": "missing_file",
                                }
                            )
            except Exception:
                pass

    # Config/hosting dotfiles and README files aren't considered "unused assets"
    always_valid_names = {
        ".nojekyll",
        "_redirects",
        "_headers",
        "cname",
        "robots.txt",
        "sitemap.xml",
        "readme.md",
        "license",
        "sw.js",
        "service-worker.js",
        "manifest.json",
        "site.webmanifest",
    }

    unused_resources = [
        {
            "rel_path": f["rel_path"],
            "category": f["category"],
            "size_bytes": f["size_bytes"],
        }
        for f in files
        if f["rel_path"] not in referenced_files
        and f["name"].lower() not in always_valid_names
        and f["category"] != "html"
    ]

    return {
        "scanned_at": utc_now_iso(),
        "project_path": str(root),
        "entry_point": entry_point,
        "total_files": len(files),
        "total_size_bytes": total_size,
        "nested_folders": sorted(nested_folders),
        "category_counts": by_category,
        "files": files,
        "html_pages": html_summaries,
        "missing_resources": missing_resources,
        "unused_resources": unused_resources,
    }

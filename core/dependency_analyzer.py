"""Project-wide dependency graph, link validation, subpath analysis, and safe link repair."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote, urlsplit

from .file_scanner import is_text_file, scan_project
from .html_analyzer import analyze_html, extract_css_signals
from .utils import atomic_write_text, read_text_safe, safe_resolve_within, utc_now_iso

# JS import & navigation patterns (read-only analysis)
ES_IMPORT_RE = re.compile(
    r"""(?:import|export)\s+(?:[^;'"]*?from\s+)?['"]([^'"]+)['"]""",
    re.MULTILINE,
)
DYNAMIC_IMPORT_RE = re.compile(r"""import\s*\(\s*([`'"]{1}[^`'"]+[`'"]{1})\s*\)""")
JS_NAV_STATIC_RE = re.compile(
    r"""(?:window\.location(?:\.href|\.assign|\.replace)?|location\.href)\s*(?:=|\()\s*['"]([^'"]+)['"]"""
)
JS_NAV_DYNAMIC_RE = re.compile(
    r"""(?:window\.location(?:\.href|\.assign|\.replace)?|location\.href|fetch)\s*(?:=|\()\s*(`[^`]*\$\{[^`]+`|[^'"`\s;\)]+\s*\+)"""
)
JS_JSON_FETCH_RE = re.compile(r"""fetch\s*\(\s*['"]([^'"]+\.json(?:\?[^'"]*)?)['"]""", re.IGNORECASE)
SW_CACHE_LIST_RE = re.compile(r"""['"]([./A-Za-z0-9_% -]+\.(?:html|css|js|json|png|svg|ico|webp|woff2?))['"]""")


def _classify_url_kind(raw_url: str, default_kind: str) -> str:
    lower = raw_url.lower()
    if lower.startswith(("http://", "https://", "//")):
        if any(tok in lower for tok in ("/api/", "supabase.co", "script.google.com", "firebase")):
            return "external_api"
        return "external_url"
    if lower.endswith((".js", ".mjs", ".cjs")):
        return "script"
    if lower.endswith(".css"):
        return "stylesheet"
    if lower.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".avif")):
        return "image"
    if lower.endswith((".woff", ".woff2", ".ttf", ".otf", ".eot")):
        return "font"
    if lower.endswith(".json") or lower.endswith(".webmanifest"):
        return "json_data"
    if lower.endswith((".html", ".htm")):
        return "html_page"
    return default_kind


def _validate_local_reference(
    source_rel: str,
    raw_ref: str,
    project_root: Path,
    existing_set: set[str],
    existing_lower: Dict[str, str],
    github_subpath: str = "",
    allow_root_fallback: bool = False,
) -> Dict[str, Any]:
    """
    Validate a single reference, distinguishing:
    - external / special schemes
    - valid local paths (accounting for URL encoding, ?query, #fragment, and GitHub Pages subpaths)
    - definite errors (missing file, path escape, case mismatch, broken subpath)
    - uncertain dynamic references (template expressions, runtime variables)
    """
    ref = raw_ref.strip()
    if not ref:
        return {"status": "ignored", "reason": "empty"}

    if "${" in ref or "{{" in ref or ref.startswith("`"):
        return {
            "status": "uncertain_dynamic",
            "reason": "Template expression or runtime-interpolated URL cannot be statically verified.",
        }

    if ref.startswith(("#", "mailto:", "tel:", "sms:", "javascript:", "data:", "blob:")):
        return {"status": "valid_special", "reason": "Special scheme or in-page anchor."}

    parsed = urlsplit(ref)
    if parsed.scheme in ("http", "https") or ref.startswith("//"):
        return {"status": "external", "reason": "External URL or API."}

    decoded_path = unquote(parsed.path)
    if not decoded_path:
        # Pure query or fragment like "?tab=2" or "#section"
        return {"status": "valid_special", "reason": "Same-page query or fragment."}

    subpath_clean = github_subpath.strip().rstrip("/")
    if subpath_clean and not subpath_clean.startswith("/"):
        subpath_clean = "/" + subpath_clean

    # Check GitHub Pages subpath consistency for root-relative paths
    subpath_warning = None
    effective_path = decoded_path
    if decoded_path.startswith("/"):
        if subpath_clean:
            if decoded_path == subpath_clean or decoded_path.startswith(subpath_clean + "/"):
                effective_path = decoded_path[len(subpath_clean):] or "/"
            else:
                subpath_warning = (
                    f"Root-relative URL '{ref}' does not include configured GitHub Pages "
                    f"subpath '{subpath_clean}'."
                )

    try:
        if effective_path.startswith("/"):
            candidate = (project_root / effective_path.lstrip("/")).resolve()
        else:
            candidate = ((project_root / source_rel).parent / effective_path).resolve()
        rel_target = candidate.relative_to(project_root.resolve()).as_posix()
    except ValueError:
        return {
            "status": "definite_error",
            "error_type": "path_escapes_root",
            "reason": f"Reference '{ref}' resolves outside the project folder.",
            "resolved_target": None,
        }

    # Direct file match or directory index match
    if rel_target in existing_set:
        if subpath_warning:
            return {
                "status": "definite_error",
                "error_type": "github_pages_subpath_mismatch",
                "reason": subpath_warning,
                "resolved_target": rel_target,
            }
        return {"status": "valid", "resolved_target": rel_target}

    if rel_target == "." or rel_target == "":
        if "index.html" in existing_set:
            return {"status": "valid", "resolved_target": "index.html"}

    folder_index = rel_target.rstrip("/") + "/index.html"
    if folder_index in existing_set:
        if subpath_warning:
            return {
                "status": "definite_error",
                "error_type": "github_pages_subpath_mismatch",
                "reason": subpath_warning,
                "resolved_target": folder_index,
            }
        return {"status": "valid", "resolved_target": folder_index}

    if rel_target.lower() in existing_lower:
        actual = existing_lower[rel_target.lower()]
        return {
            "status": "definite_error",
            "error_type": "case_mismatch",
            "reason": (
                f"Case mismatch: '{ref}' points to '{rel_target}', but file on disk is '{actual}' "
                "(will break on case-sensitive GitHub Pages Linux servers!)."
            ),
            "resolved_target": actual,
        }

    # Browser fetch() / window.location inside JS files resolves relative to the hosting HTML document (typically project root)
    if allow_root_fallback and not effective_path.startswith("/"):
        try:
            root_cand = (project_root / effective_path.lstrip("./")).resolve()
            root_rel = root_cand.relative_to(project_root.resolve()).as_posix()
            if root_rel in existing_set:
                return {"status": "valid", "resolved_target": root_rel}
            if root_rel.lower() in existing_lower:
                actual = existing_lower[root_rel.lower()]
                return {
                    "status": "definite_error",
                    "error_type": "case_mismatch",
                    "reason": (
                        f"Case mismatch: '{ref}' points to '{root_rel}', but file on disk is '{actual}' "
                        "(will break on case-sensitive GitHub Pages Linux servers!)."
                    ),
                    "resolved_target": actual,
                }
        except ValueError:
            pass

    return {
        "status": "definite_error",
        "error_type": "missing_target",
        "reason": f"Referenced target '{rel_target}' does not exist in project.",
        "resolved_target": rel_target,
    }


def build_dependency_graph(
    project_path: str | Path, github_subpath: str = ""
) -> Dict[str, Any]:
    """
    Build a complete project-wide dependency graph and link health report.
    Reports definite errors strictly separately from uncertain dynamic references.
    """
    root = Path(project_path).expanduser().resolve()
    scan = scan_project(root, github_subpath=github_subpath)
    existing_set = {f["rel_path"] for f in scan["files"]}
    existing_lower = {f["rel_path"].lower(): f["rel_path"] for f in scan["files"]}

    nodes = [
        {"id": f["rel_path"], "category": f["category"], "size": f["size_bytes"]}
        for f in scan["files"]
    ]
    edges: List[Dict[str, Any]] = []
    definite_errors: List[Dict[str, Any]] = []
    uncertain_dynamic_refs: List[Dict[str, Any]] = []
    external_dependencies: List[Dict[str, Any]] = []

    def _record_ref(source_rel: str, raw_ref: str, ref_type: str) -> None:
        allow_root = ref_type in ("json_data", "js_navigation", "sw_precache_asset")
        check = _validate_local_reference(
            source_rel,
            raw_ref,
            root,
            existing_set,
            existing_lower,
            github_subpath,
            allow_root_fallback=allow_root,
        )
        kind = _classify_url_kind(raw_ref, ref_type)
        status = check["status"]

        if status == "valid":
            edges.append(
                {
                    "source": source_rel,
                    "target": check["resolved_target"],
                    "raw_ref": raw_ref,
                    "kind": kind,
                    "status": "valid",
                }
            )
        elif status == "external":
            external_dependencies.append(
                {"source": source_rel, "url": raw_ref, "kind": kind}
            )
        elif status == "uncertain_dynamic":
            uncertain_dynamic_refs.append(
                {
                    "source": source_rel,
                    "expression": raw_ref,
                    "kind": kind,
                    "reason": check["reason"],
                }
            )
        elif status == "definite_error":
            definite_errors.append(
                {
                    "source": source_rel,
                    "raw_ref": raw_ref,
                    "kind": kind,
                    "error_type": check.get("error_type", "missing_target"),
                    "resolved_target": check.get("resolved_target"),
                    "reason": check["reason"],
                }
            )

    for item in scan["files"]:
        if not item["is_text"]:
            continue
        rel = item["rel_path"]
        cat = item["category"]
        text, _ = read_text_safe(root / rel)

        if cat == "html":
            analysis = analyze_html(text, rel)
            for href in analysis["stylesheets"]:
                _record_ref(rel, href, "stylesheet")
            for s in analysis["scripts"]:
                if s.get("src"):
                    _record_ref(rel, s["src"], "script")
            for img in analysis["images"]:
                _record_ref(rel, img["src"], "image")
            for lk in analysis["links"]:
                _record_ref(rel, lk["href"], "internal_url")
            for u in analysis["inline_css_urls"]:
                _record_ref(rel, u, "css_asset")
            if analysis["pwa"]["manifest"]:
                _record_ref(rel, analysis["pwa"]["manifest"], "manifest")
            for sw in analysis["pwa"]["service_worker_registrations"]:
                _record_ref(rel, sw, "service_worker")
            for api in analysis["inline_js_signals"]["api_calls"]:
                _record_ref(rel, api, "api_or_data")
            # Check dynamic nav inside inline HTML script blocks
            for dm in JS_NAV_DYNAMIC_RE.finditer(text):
                uncertain_dynamic_refs.append(
                    {
                        "source": rel,
                        "expression": dm.group(0)[:120],
                        "kind": "dynamic_navigation",
                        "reason": "Dynamic JS navigation or fetch expression; verify at runtime.",
                    }
                )

        elif cat == "css":
            sig = extract_css_signals(text)
            for u in sig["urls"]:
                _record_ref(rel, u, "css_asset")
            for imp in sig["imports"]:
                _record_ref(rel, imp, "stylesheet")

        elif cat in ("js", "service_worker"):
            for m in ES_IMPORT_RE.finditer(text):
                spec = m.group(1)
                if spec.startswith((".", "/", "http://", "https://")):
                    _record_ref(rel, spec, "module_import")
                else:
                    uncertain_dynamic_refs.append(
                        {
                            "source": rel,
                            "expression": spec,
                            "kind": "bare_module_specifier",
                            "reason": "Bare module import (requires bundler or importmap).",
                        }
                    )
            for m in DYNAMIC_IMPORT_RE.finditer(text):
                raw_expr = m.group(1).strip("'\"`")
                _record_ref(rel, raw_expr, "dynamic_import")
            for m in JS_NAV_STATIC_RE.finditer(text):
                _record_ref(rel, m.group(1), "js_navigation")
            for m in JS_JSON_FETCH_RE.finditer(text):
                _record_ref(rel, m.group(1), "json_data")
            for m in JS_NAV_DYNAMIC_RE.finditer(text):
                uncertain_dynamic_refs.append(
                    {
                        "source": rel,
                        "expression": m.group(0)[:120],
                        "kind": "dynamic_navigation",
                        "reason": "Runtime-computed navigation or fetch URL.",
                    }
                )
            if cat == "service_worker":
                for m in SW_CACHE_LIST_RE.finditer(text):
                    _record_ref(rel, m.group(1), "sw_precache_asset")

        elif cat == "manifest":
            try:
                manifest = json.loads(text)
                if manifest.get("start_url"):
                    _record_ref(rel, str(manifest["start_url"]), "manifest_start_url")
                for icon in manifest.get("icons", []):
                    if icon.get("src"):
                        _record_ref(rel, str(icon["src"]), "manifest_icon")
            except Exception as exc:
                definite_errors.append(
                    {
                        "source": rel,
                        "raw_ref": rel,
                        "kind": "manifest",
                        "error_type": "invalid_json",
                        "resolved_target": rel,
                        "reason": f"Manifest JSON parse error: {exc}",
                    }
                )

    return {
        "analyzed_at": utc_now_iso(),
        "project_path": str(root),
        "github_subpath": github_subpath,
        "summary": {
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "definite_error_count": len(definite_errors),
            "uncertain_dynamic_count": len(uncertain_dynamic_refs),
            "external_dependency_count": len(external_dependencies),
        },
        "nodes": nodes,
        "edges": edges,
        "definite_errors": definite_errors,
        "uncertain_dynamic_references": uncertain_dynamic_refs,
        "external_dependencies": external_dependencies,
    }


def repair_link_in_file(
    project_path: str | Path,
    source_rel: str,
    old_ref: str,
    new_ref: str,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """
    User-controlled targeted repair of a broken reference inside a specific file.
    Replaces exact quoted occurrences (`"old_ref"`, `'old_ref'`, or `url(old_ref)`)
    without re-serializing the file.
    """
    root = Path(project_path).expanduser().resolve()
    target_file = safe_resolve_within(root, source_rel)
    if not target_file.is_file():
        raise FileNotFoundError(f"Source file not found: {source_rel}")

    original_text, enc = read_text_safe(target_file)
    updated_text = original_text
    replacements = 0

    for quote in ('"', "'"):
        needle = f"{quote}{old_ref}{quote}"
        replacement = f"{quote}{new_ref}{quote}"
        count = updated_text.count(needle)
        if count > 0:
            updated_text = updated_text.replace(needle, replacement)
            replacements += count

    # Also support CSS url(old_ref) without quotes
    css_needle = f"url({old_ref})"
    if css_needle in updated_text:
        replacements += updated_text.count(css_needle)
        updated_text = updated_text.replace(css_needle, f"url({new_ref})")

    if replacements == 0:
        return {
            "changed": False,
            "replacements": 0,
            "source_rel": source_rel,
            "message": f"Exact reference '{old_ref}' was not found in {source_rel}.",
        }

    if not dry_run:
        atomic_write_text(target_file, updated_text, encoding="utf-8")

    return {
        "changed": True,
        "dry_run": dry_run,
        "replacements": replacements,
        "source_rel": source_rel,
        "old_ref": old_ref,
        "new_ref": new_ref,
    }

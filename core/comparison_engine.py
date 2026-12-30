"""Old vs New project comparison engine supporting 50+ files, remaps, renames, and binary diffs."""

from __future__ import annotations

import difflib
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from PIL import Image

from .file_scanner import classify_file, is_text_file, scan_project
from .utils import read_text_safe, utc_now_iso


def _image_dimensions(path: Path) -> Optional[Tuple[int, int]]:
    try:
        with Image.open(path) as img:
            return img.size
    except Exception:
        return None


def _build_side_by_side(old_text: str, new_text: str, max_rows: int = 800) -> List[Dict[str, Any]]:
    """Build structured side-by-side line diff rows without mutating source text."""
    old_lines = old_text.splitlines()
    new_lines = new_text.splitlines()
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines)
    rows: List[Dict[str, Any]] = []

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            for offset in range(i2 - i1):
                rows.append(
                    {
                        "type": "equal",
                        "old_line": i1 + offset + 1,
                        "old_text": old_lines[i1 + offset],
                        "new_line": j1 + offset + 1,
                        "new_text": new_lines[j1 + offset],
                    }
                )
        elif tag == "replace":
            span = max(i2 - i1, j2 - j1)
            for offset in range(span):
                ol = i1 + offset
                nl = j1 + offset
                rows.append(
                    {
                        "type": "replace",
                        "old_line": ol + 1 if ol < i2 else None,
                        "old_text": old_lines[ol] if ol < i2 else "",
                        "new_line": nl + 1 if nl < j2 else None,
                        "new_text": new_lines[nl] if nl < j2 else "",
                    }
                )
        elif tag == "delete":
            for ol in range(i1, i2):
                rows.append(
                    {
                        "type": "delete",
                        "old_line": ol + 1,
                        "old_text": old_lines[ol],
                        "new_line": None,
                        "new_text": "",
                    }
                )
        elif tag == "insert":
            for nl in range(j1, j2):
                rows.append(
                    {
                        "type": "insert",
                        "old_line": None,
                        "old_text": "",
                        "new_line": nl + 1,
                        "new_text": new_lines[nl],
                    }
                )
        if len(rows) >= max_rows:
            rows = rows[:max_rows]
            rows.append(
                {
                    "type": "truncated",
                    "old_line": None,
                    "old_text": f"... diff truncated at {max_rows} rows ...",
                    "new_line": None,
                    "new_text": f"... diff truncated at {max_rows} rows ...",
                }
            )
            break
    return rows


def compare_projects(
    old_project_path: str | Path,
    new_project_path: str | Path,
    manual_remaps: Optional[Dict[str, str]] = None,
    github_subpath: str = "",
) -> Dict[str, Any]:
    """
    Compare OLD PROJECT (existing repository) with NEW PROJECT (AI-generated updates).

    - Supports arbitrarily large projects (50+ files, no low hard-coded cap).
    - Supports exact path matching, manual remapping ({new_rel: old_rel}), and rename detection.
    - Unmatched old files remain preserved by default (`status = 'old_preserved'`).
    """
    old_root = Path(old_project_path).expanduser().resolve()
    new_root = Path(new_project_path).expanduser().resolve()

    old_scan = scan_project(old_root, github_subpath=github_subpath)
    new_scan = scan_project(new_root, github_subpath=github_subpath)

    old_map = {f["rel_path"]: f for f in old_scan["files"]}
    new_map = {f["rel_path"]: f for f in new_scan["files"]}
    remaps = manual_remaps or {}

    matched_old: Set[str] = set()
    matched_new: Set[str] = set()
    entries: List[Dict[str, Any]] = []

    def _create_pair_entry(
        old_rel: Optional[str],
        new_rel: Optional[str],
        match_mode: str,
    ) -> Dict[str, Any]:
        old_info = old_map.get(old_rel) if old_rel else None
        new_info = new_map.get(new_rel) if new_rel else None

        rel_display = old_rel or new_rel or ""
        category = (new_info or old_info)["category"]
        text_flag = is_text_file(rel_display)

        lines_added = 0
        lines_removed = 0
        binary_meta: Dict[str, Any] = {}

        if old_info and new_info:
            if old_info["sha256"] == new_info["sha256"]:
                status = "renamed" if (old_rel != new_rel) else "unchanged"
            else:
                status = "renamed_and_modified" if (old_rel != new_rel) else "modified"
                if text_flag:
                    ot, _ = read_text_safe(old_root / old_rel)
                    nt, _ = read_text_safe(new_root / new_rel)
                    udiff = list(
                        difflib.unified_diff(
                            ot.splitlines(), nt.splitlines(), lineterm=""
                        )
                    )
                    lines_added = sum(
                        1 for ln in udiff if ln.startswith("+") and not ln.startswith("+++")
                    )
                    lines_removed = sum(
                        1 for ln in udiff if ln.startswith("-") and not ln.startswith("---")
                    )
                else:
                    binary_meta = {
                        "old_size": old_info["size_bytes"],
                        "new_size": new_info["size_bytes"],
                        "size_delta": new_info["size_bytes"] - old_info["size_bytes"],
                        "old_dimensions": _image_dimensions(old_root / old_rel),
                        "new_dimensions": _image_dimensions(new_root / new_rel),
                    }
        elif new_info and not old_info:
            status = "new_file"
            if text_flag:
                nt, _ = read_text_safe(new_root / new_rel)
                lines_added = len(nt.splitlines())
        else:
            status = "old_preserved"

        return {
            "old_rel": old_rel,
            "new_rel": new_rel,
            "target_rel": old_rel if old_rel else new_rel,
            "status": status,
            "match_mode": match_mode,
            "category": category,
            "is_text": text_flag,
            "old_size": old_info["size_bytes"] if old_info else 0,
            "new_size": new_info["size_bytes"] if new_info else 0,
            "old_sha256": old_info["sha256"] if old_info else None,
            "new_sha256": new_info["sha256"] if new_info else None,
            "lines_added": lines_added,
            "lines_removed": lines_removed,
            "binary_meta": binary_meta,
            "default_action": (
                "keep_old" if status in ("unchanged", "old_preserved") else "review_merge"
            ),
        }

    # 1. Manual remappings first: {new_rel: old_rel}
    for new_rel, old_rel in remaps.items():
        if new_rel in new_map and old_rel in old_map:
            matched_new.add(new_rel)
            matched_old.add(old_rel)
            entries.append(_create_pair_entry(old_rel, new_rel, "manual_remap"))

    # 2. Exact relative path matches
    for rel in sorted(new_map.keys()):
        if rel in matched_new:
            continue
        if rel in old_map and rel not in matched_old:
            matched_new.add(rel)
            matched_old.add(rel)
            entries.append(_create_pair_entry(rel, rel, "exact_path"))

    # 3. Rename detection: exact SHA-256 hash match among remaining files
    unmatched_old_by_hash: Dict[str, List[str]] = {}
    for orel in sorted(old_map.keys()):
        if orel not in matched_old:
            unmatched_old_by_hash.setdefault(old_map[orel]["sha256"], []).append(orel)

    for nrel in sorted(new_map.keys()):
        if nrel in matched_new:
            continue
        nhash = new_map[nrel]["sha256"]
        candidates = unmatched_old_by_hash.get(nhash, [])
        if candidates:
            orel = candidates.pop(0)
            matched_new.add(nrel)
            matched_old.add(orel)
            entries.append(_create_pair_entry(orel, nrel, "renamed_hash_match"))

    # 4. Rename detection: high basename or content similarity among remaining same-category files
    remaining_old = [r for r in sorted(old_map.keys()) if r not in matched_old]
    remaining_new = [r for r in sorted(new_map.keys()) if r not in matched_new]

    for nrel in list(remaining_new):
        n_info = new_map[nrel]
        best_old: Optional[str] = None
        best_score = 0.0
        n_name = Path(nrel).name.lower()

        for orel in remaining_old:
            o_info = old_map[orel]
            if o_info["category"] != n_info["category"]:
                continue
            o_name = Path(orel).name.lower()
            o_stem = Path(orel).stem.lower()
            n_stem = Path(nrel).stem.lower()
            name_ratio = difflib.SequenceMatcher(None, o_stem, n_stem).ratio()
            score = name_ratio if name_ratio >= 0.80 else 0.0
            if (
                n_info["is_text"]
                and o_info["is_text"]
                and 250 <= n_info["size_bytes"] < 200_000
                and 250 <= o_info["size_bytes"] < 200_000
            ):
                ot, _ = read_text_safe(old_root / orel)
                nt, _ = read_text_safe(new_root / nrel)
                content_ratio = difflib.SequenceMatcher(None, ot[:4000], nt[:4000]).ratio()
                if content_ratio >= 0.88:
                    score = max(score, content_ratio)
            if score >= 0.80 and score > best_score:
                best_score = score
                best_old = orel

        if best_old:
            matched_new.add(nrel)
            matched_old.add(best_old)
            remaining_old.remove(best_old)
            entries.append(_create_pair_entry(best_old, nrel, "renamed_similarity"))

    # 5. Purely new files
    for nrel in sorted(new_map.keys()):
        if nrel not in matched_new:
            entries.append(_create_pair_entry(None, nrel, "new_unmatched"))

    # 6. Unmatched old files (preserved untouched by default!)
    for orel in sorted(old_map.keys()):
        if orel not in matched_old:
            entries.append(_create_pair_entry(orel, None, "old_unmatched_preserved"))

    # Compute summary metrics
    summary_counts = {
        "total_compared": len(entries),
        "unchanged": sum(1 for e in entries if e["status"] == "unchanged"),
        "modified": sum(1 for e in entries if e["status"] == "modified"),
        "new_files": sum(1 for e in entries if e["status"] == "new_file"),
        "renamed": sum(1 for e in entries if e["status"] in ("renamed", "renamed_and_modified")),
        "old_preserved": sum(1 for e in entries if e["status"] == "old_preserved"),
        "binary_modified": sum(
            1 for e in entries if not e["is_text"] and e["status"] in ("modified", "renamed_and_modified")
        ),
        "total_lines_added": sum(e["lines_added"] for e in entries),
        "total_lines_removed": sum(e["lines_removed"] for e in entries),
        "new_project_missing_dependencies": len(new_scan["missing_resources"]),
    }

    return {
        "compared_at": utc_now_iso(),
        "old_project_path": str(old_root),
        "new_project_path": str(new_root),
        "summary": summary_counts,
        "entries": entries,
        "new_missing_dependencies": new_scan["missing_resources"],
        "old_missing_dependencies": old_scan["missing_resources"],
    }


def get_file_diff(
    old_project_path: str | Path,
    new_project_path: str | Path,
    old_rel: Optional[str],
    new_rel: Optional[str],
) -> Dict[str, Any]:
    """Return full side-by-side and unified diff for a specific compared file pair."""
    old_root = Path(old_project_path).expanduser().resolve()
    new_root = Path(new_project_path).expanduser().resolve()

    ref_name = old_rel or new_rel or ""
    if not is_text_file(ref_name):
        old_p = (old_root / old_rel) if old_rel else None
        new_p = (new_root / new_rel) if new_rel else None
        return {
            "is_text": False,
            "old_rel": old_rel,
            "new_rel": new_rel,
            "old_size": old_p.stat().st_size if old_p and old_p.exists() else 0,
            "new_size": new_p.stat().st_size if new_p and new_p.exists() else 0,
            "old_dimensions": _image_dimensions(old_p) if old_p and old_p.exists() else None,
            "new_dimensions": _image_dimensions(new_p) if new_p and new_p.exists() else None,
            "rows": [],
            "unified_diff": "",
        }

    old_text = read_text_safe(old_root / old_rel)[0] if old_rel and (old_root / old_rel).exists() else ""
    new_text = read_text_safe(new_root / new_rel)[0] if new_rel and (new_root / new_rel).exists() else ""

    udiff = "\n".join(
        difflib.unified_diff(
            old_text.splitlines(),
            new_text.splitlines(),
            fromfile=f"OLD/{old_rel or ''}",
            tofile=f"NEW/{new_rel or ''}",
            lineterm="",
        )
    )

    return {
        "is_text": True,
        "old_rel": old_rel,
        "new_rel": new_rel,
        "rows": _build_side_by_side(old_text, new_text),
        "unified_diff": udiff,
    }

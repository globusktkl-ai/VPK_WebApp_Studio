"""Source-preserving Smart Merge Engine with risk assessment and selective user approval.

Safety Guarantees:
- Read-only HTML/JS/CSS analysis; NEVER re-serializes HTML through a DOM parser.
- NEVER uses uncontrolled regex to rewrite application code.
- NEVER silently removes unknown JS functions, event listeners, forms, storage keys,
  PWA hooks, or backend configurations.
- Every proposed modification exposes old_content, new_content, proposed_final_content,
  reason, impact, risk_level, and explicit approval_status.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .comparison_engine import compare_projects
from .html_analyzer import analyze_html, extract_css_signals, extract_js_signals
from .security_inspector import inspect_text_for_backend
from .utils import atomic_write_bytes, atomic_write_text, read_text_safe, safe_resolve_within, utc_now_iso


def _inspect_text_delta(
    rel_path: str, category: str, old_text: str, new_text: str
) -> Dict[str, Any]:
    """Evaluate functional differences between OLD and NEW text files safely."""
    dropped_functions: List[str] = []
    dropped_listeners: List[str] = []
    dropped_ids: List[str] = []
    dropped_forms: List[str] = []
    dropped_storage: List[str] = []
    dropped_pwa: List[str] = []
    dropped_external_deps: List[str] = []
    dropped_backend: List[str] = []
    new_blocking_secrets: List[str] = []
    reasons: List[str] = []

    old_sec = inspect_text_for_backend(old_text, rel_path)
    new_sec = inspect_text_for_backend(new_text, rel_path)

    old_sec_keys = {(f["provider"], f["kind"], f["value_hash"]): f for f in old_sec}
    new_sec_keys = {(f["provider"], f["kind"], f["value_hash"]): f for f in new_sec}

    for k, f in old_sec_keys.items():
        if k not in new_sec_keys:
            dropped_backend.append(f"{f['provider']}:{f['kind']} ({f['masked_value']})")
    for f in new_sec:
        if f["block_client_publish"]:
            new_blocking_secrets.append(f"{f['provider']}:{f['kind']} ({f['masked_value']})")

    if category == "html":
        old_a = analyze_html(old_text, rel_path)
        new_a = analyze_html(new_text, rel_path)

        dropped_functions = sorted(
            set(old_a["inline_js_signals"]["functions"])
            - set(new_a["inline_js_signals"]["functions"])
        )
        old_ev = {
            f"{e['target']}:{e['event']}" for e in old_a["inline_js_signals"]["event_listeners"]
        } | {f"{h['tag']}#{h['id']}:{h['event']}" for h in old_a["inline_event_handlers"]}
        new_ev = {
            f"{e['target']}:{e['event']}" for e in new_a["inline_js_signals"]["event_listeners"]
        } | {f"{h['tag']}#{h['id']}:{h['event']}" for h in new_a["inline_event_handlers"]}
        dropped_listeners = sorted(old_ev - new_ev)

        dropped_ids = sorted(set(old_a["ids"]) - set(new_a["ids"]))
        old_form_ids = {f.get("id") or f.get("name") or f.get("action") or "form" for f in old_a["forms"]}
        new_form_ids = {f.get("id") or f.get("name") or f.get("action") or "form" for f in new_a["forms"]}
        dropped_forms = sorted(old_form_ids - new_form_ids)

        old_st = {f"{s['type']}.{s['key']}" for s in old_a["inline_js_signals"]["storage_usage"]}
        new_st = {f"{s['type']}.{s['key']}" for s in new_a["inline_js_signals"]["storage_usage"]}
        dropped_storage = sorted(old_st - new_st)

        if old_a["pwa"]["manifest"] and not new_a["pwa"]["manifest"]:
            dropped_pwa.append(f"manifest:{old_a['pwa']['manifest']}")
        if old_a["pwa"]["service_worker_registrations"] and not new_a["pwa"]["service_worker_registrations"]:
            dropped_pwa.append("serviceWorker.register")

        dropped_external_deps = sorted(
            set(old_a["external_dependencies"]) - set(new_a["external_dependencies"])
        )

    elif category in ("js", "service_worker"):
        old_js = extract_js_signals(old_text)
        new_js = extract_js_signals(new_text)
        dropped_functions = sorted(set(old_js["functions"]) - set(new_js["functions"]))
        old_ev = {f"{e['target']}:{e['event']}" for e in old_js["event_listeners"]}
        new_ev = {f"{e['target']}:{e['event']}" for e in new_js["event_listeners"]}
        dropped_listeners = sorted(old_ev - new_ev)
        old_st = {f"{s['type']}.{s['key']}" for s in old_js["storage_usage"]}
        new_st = {f"{s['type']}.{s['key']}" for s in new_js["storage_usage"]}
        dropped_storage = sorted(old_st - new_st)

    elif category == "css":
        old_css = extract_css_signals(old_text)
        new_css = extract_css_signals(new_text)
        removed_vars = sorted(set(old_css["css_variables"]) - set(new_css["css_variables"]))
        if removed_vars:
            reasons.append(f"Removes {len(removed_vars)} CSS custom properties: {', '.join(removed_vars[:5])}")

    if new_blocking_secrets:
        reasons.append(
            "CRITICAL: New file contains privileged secret credentials that must not be published."
        )
    if dropped_backend:
        reasons.append(
            f"New file omits existing backend config(s): {', '.join(dropped_backend[:3])}"
        )
    if dropped_functions:
        reasons.append(
            f"New file removes {len(dropped_functions)} existing JS function(s): {', '.join(dropped_functions[:5])}"
        )
    if dropped_listeners:
        reasons.append(
            f"New file removes {len(dropped_listeners)} event listener(s): {', '.join(dropped_listeners[:5])}"
        )
    if dropped_forms:
        reasons.append(f"New file omits existing form(s): {', '.join(dropped_forms[:4])}")
    if dropped_storage:
        reasons.append(f"New file drops storage access: {', '.join(dropped_storage[:4])}")
    if dropped_pwa:
        reasons.append(f"New file drops PWA integration: {', '.join(dropped_pwa)}")
    if dropped_ids:
        reasons.append(f"New file removes {len(dropped_ids)} DOM element ID(s): {', '.join(dropped_ids[:6])}")
    if dropped_external_deps:
        reasons.append(f"New file drops {len(dropped_external_deps)} external CDN/script URL(s).")

    # Risk scoring
    if new_blocking_secrets or category == "service_worker":
        risk_level = "critical" if new_blocking_secrets else "high"
    elif dropped_backend or dropped_functions or dropped_listeners or dropped_forms:
        risk_level = "high"
    elif dropped_pwa or dropped_storage or dropped_ids or dropped_external_deps:
        risk_level = "medium"
    else:
        risk_level = "low"

    if not reasons:
        reasons.append("Updated content preserves detected functions, listeners, forms, and backend config.")

    return {
        "risk_level": risk_level,
        "reasons": reasons,
        "dropped_functions": dropped_functions,
        "dropped_listeners": dropped_listeners,
        "dropped_ids": dropped_ids,
        "dropped_forms": dropped_forms,
        "dropped_storage": dropped_storage,
        "dropped_pwa": dropped_pwa,
        "dropped_external_deps": dropped_external_deps,
        "dropped_backend": dropped_backend,
        "new_blocking_secrets": new_blocking_secrets,
    }


def _preserve_html_pwa_hooks(old_html: str, new_html: str, dropped_pwa: List[str]) -> Tuple[str, List[str]]:
    """
    Source-preserving targeted insertion: if NEW HTML accidentally omitted the existing
    manifest <link> tag, re-insert the exact original <link ...> line before </head>
    without re-serializing the document.
    """
    if not dropped_pwa:
        return new_html, []

    notes: List[str] = []
    proposed = new_html
    lower_new = proposed.lower()

    for line in old_html.splitlines():
        ll = line.lower()
        if "rel=" in ll and "manifest" in ll and "<link" in ll:
            if 'rel="manifest"' not in lower_new and "rel='manifest'" not in lower_new:
                head_idx = lower_new.rfind("</head>")
                if head_idx != -1:
                    proposed = (
                        proposed[:head_idx]
                        + f"  <!-- VPK-PRESERVED-PWA -->\n{line}\n"
                        + proposed[head_idx:]
                    )
                    lower_new = proposed.lower()
                    notes.append("Preserved original manifest <link> tag before </head>.")
    return proposed, notes


class SmartMergeEngine:
    """Generates, tracks, and applies source-preserving merge proposals."""

    def __init__(self) -> None:
        self.sessions: Dict[str, Dict[str, Any]] = {}

    def generate_merge_plan(
        self,
        old_project_path: str | Path,
        new_project_path: str | Path,
        manual_remaps: Optional[Dict[str, str]] = None,
        github_subpath: str = "",
    ) -> Dict[str, Any]:
        old_root = Path(old_project_path).expanduser().resolve()
        new_root = Path(new_project_path).expanduser().resolve()
        comp = compare_projects(old_root, new_root, manual_remaps, github_subpath)

        session_id = f"merge_{uuid.uuid4().hex[:10]}"
        proposals: List[Dict[str, Any]] = []

        for entry in comp["entries"]:
            status = entry["status"]
            old_rel = entry["old_rel"]
            new_rel = entry["new_rel"]
            target_rel = entry["target_rel"]
            category = entry["category"]
            is_text = entry["is_text"]

            if status == "unchanged":
                continue

            if status == "old_preserved":
                proposals.append(
                    {
                        "proposal_id": f"prop_{uuid.uuid4().hex[:8]}",
                        "target_rel": target_rel,
                        "old_rel": old_rel,
                        "new_rel": None,
                        "category": category,
                        "is_text": is_text,
                        "change_type": "keep_old_unmatched",
                        "old_content": "",
                        "new_content": "",
                        "proposed_final_content": "",
                        "reason": "File exists in OLD project but not in NEW project. Preserved untouched by default.",
                        "impact": "No data loss; existing asset/page stays intact.",
                        "risk_level": "low",
                        "approval_status": "keep_old",
                        "blocked_reason": None,
                        "protection_notes": ["Unmatched old files are never deleted automatically."],
                        "diagnostics": {},
                    }
                )
                continue

            if status == "new_file":
                new_text = read_text_safe(new_root / new_rel)[0] if is_text else ""
                new_sec = inspect_text_for_backend(new_text, new_rel) if is_text else []
                blockers = [f for f in new_sec if f["block_client_publish"]]
                risk = "critical" if blockers else "low"
                proposals.append(
                    {
                        "proposal_id": f"prop_{uuid.uuid4().hex[:8]}",
                        "target_rel": target_rel,
                        "old_rel": None,
                        "new_rel": new_rel,
                        "category": category,
                        "is_text": is_text,
                        "change_type": "add_new_file",
                        "old_content": "",
                        "new_content": new_text[:12000],
                        "proposed_final_content": new_text[:12000],
                        "reason": (
                            "BLOCKED: New file contains privileged secret key."
                            if blockers
                            else "New file introduced in updated project."
                        ),
                        "impact": "Adds a new file without altering existing pages.",
                        "risk_level": risk,
                        "approval_status": "rejected" if blockers else "pending",
                        "blocked_reason": (
                            "Contains privileged secret credential." if blockers else None
                        ),
                        "protection_notes": [],
                        "diagnostics": {"new_blocking_secrets": [b["masked_value"] for b in blockers]},
                    }
                )
                continue

            # Modified or Renamed+Modified
            if not is_text:
                proposals.append(
                    {
                        "proposal_id": f"prop_{uuid.uuid4().hex[:8]}",
                        "target_rel": target_rel,
                        "old_rel": old_rel,
                        "new_rel": new_rel,
                        "category": category,
                        "is_text": False,
                        "change_type": "update_binary",
                        "old_content": f"[Binary file: {entry['old_size']} bytes]",
                        "new_content": f"[Binary file: {entry['new_size']} bytes]",
                        "proposed_final_content": f"[Binary update -> {entry['new_size']} bytes]",
                        "reason": "Binary asset content changed between OLD and NEW project.",
                        "impact": "Replaces binary asset; original is preserved in ZIP backup.",
                        "risk_level": "medium",
                        "approval_status": "pending",
                        "blocked_reason": None,
                        "protection_notes": [],
                        "diagnostics": entry.get("binary_meta", {}),
                    }
                )
                continue

            old_text, _ = read_text_safe(old_root / old_rel)
            new_text, _ = read_text_safe(new_root / new_rel)
            diag = _inspect_text_delta(target_rel, category, old_text, new_text)

            protection_notes: List[str] = []
            proposed_final = new_text
            blocked_reason: Optional[str] = None

            if diag["new_blocking_secrets"]:
                # Never allow silent publish of privileged secrets: keep OLD by default
                proposed_final = old_text
                blocked_reason = (
                    "Blocked: NEW version exposes a privileged secret credential in client code."
                )
                protection_notes.append(
                    "Proposed final content reverted to OLD content to prevent secret leakage."
                )
            elif diag["dropped_backend"] or diag["dropped_functions"] or diag["dropped_listeners"]:
                # Never silently remove unknown functions, event listeners, or backend configs!
                proposed_final = old_text
                protection_notes.append(
                    "SAFETY HOLD: NEW version removes existing functions, event listeners, or backend configuration. "
                    "Proposed content defaults to OLD file until you inspect and explicitly choose or edit the merged content."
                )
            elif category == "html" and diag["dropped_pwa"]:
                proposed_final, pwa_notes = _preserve_html_pwa_hooks(
                    old_text, new_text, diag["dropped_pwa"]
                )
                protection_notes.extend(pwa_notes)
            elif category == "service_worker":
                proposed_final = old_text
                protection_notes.append(
                    "Service Worker updates require explicit comparison and manual approval."
                )

            impact_parts = []
            if diag["dropped_functions"]:
                impact_parts.append(f"{len(diag['dropped_functions'])} JS function(s) at risk")
            if diag["dropped_listeners"]:
                impact_parts.append(f"{len(diag['dropped_listeners'])} event listener(s) at risk")
            if diag["dropped_backend"]:
                impact_parts.append("Backend configuration change detected")
            if not impact_parts:
                impact_parts.append(
                    f"+{entry['lines_added']} / -{entry['lines_removed']} line changes"
                )

            proposals.append(
                {
                    "proposal_id": f"prop_{uuid.uuid4().hex[:8]}",
                    "target_rel": target_rel,
                    "old_rel": old_rel,
                    "new_rel": new_rel,
                    "category": category,
                    "is_text": True,
                    "change_type": "modify_text",
                    "old_content": old_text,
                    "new_content": new_text,
                    "proposed_final_content": proposed_final,
                    "reason": " ".join(diag["reasons"]),
                    "impact": "; ".join(impact_parts),
                    "risk_level": diag["risk_level"],
                    "approval_status": "rejected" if blocked_reason else "pending",
                    "blocked_reason": blocked_reason,
                    "protection_notes": protection_notes,
                    "diagnostics": diag,
                }
            )

        plan = {
            "session_id": session_id,
            "created_at": utc_now_iso(),
            "old_project_path": str(old_root),
            "new_project_path": str(new_root),
            "summary": {
                "total_proposals": len(proposals),
                "critical": sum(1 for p in proposals if p["risk_level"] == "critical"),
                "high": sum(1 for p in proposals if p["risk_level"] == "high"),
                "medium": sum(1 for p in proposals if p["risk_level"] == "medium"),
                "low": sum(1 for p in proposals if p["risk_level"] == "low"),
                "pending": sum(1 for p in proposals if p["approval_status"] == "pending"),
            },
            "proposals": proposals,
        }
        self.sessions[session_id] = plan
        return plan

    def update_proposal(
        self,
        session_id: str,
        proposal_id: str,
        approval_status: str,
        custom_final_content: Optional[str] = None,
        use_new_content: bool = False,
    ) -> Dict[str, Any]:
        """Update user approval status or custom merged text for a single proposal."""
        if session_id not in self.sessions:
            raise KeyError(f"Merge session not found: {session_id}")
        if approval_status not in ("pending", "approved", "rejected", "keep_old"):
            raise ValueError(f"Invalid approval_status: {approval_status}")

        plan = self.sessions[session_id]
        for prop in plan["proposals"]:
            if prop["proposal_id"] == proposal_id:
                if prop.get("blocked_reason") and approval_status == "approved":
                    raise PermissionError(
                        f"Cannot approve blocked proposal: {prop['blocked_reason']}"
                    )
                if custom_final_content is not None and prop["is_text"]:
                    # Re-scan custom content for privileged secrets before accepting
                    sec = inspect_text_for_backend(custom_final_content, prop["target_rel"])
                    if any(f["block_client_publish"] for f in sec):
                        raise PermissionError(
                            "Proposed content still contains a privileged secret key and cannot be approved."
                        )
                    prop["proposed_final_content"] = custom_final_content
                elif use_new_content and prop["is_text"] and prop["new_content"]:
                    prop["proposed_final_content"] = prop["new_content"]
                prop["approval_status"] = approval_status
                return dict(prop)
        raise KeyError(f"Proposal not found: {proposal_id}")

    def apply_approved_proposals(
        self,
        session_id: str,
        backup_manager: Any,
        confirmed: bool = False,
    ) -> Dict[str, Any]:
        """
        Apply ONLY explicitly approved proposals to the OLD project folder.
        Requires `confirmed=True` and ALWAYS creates & verifies a full ZIP backup first.
        """
        if not confirmed:
            raise PermissionError("Explicit user confirmation is required before writing files.")
        if session_id not in self.sessions:
            raise KeyError(f"Merge session not found: {session_id}")

        plan = self.sessions[session_id]
        old_root = Path(plan["old_project_path"])
        new_root = Path(plan["new_project_path"])

        approved = [
            p
            for p in plan["proposals"]
            if p["approval_status"] == "approved"
            and p["change_type"] in ("modify_text", "add_new_file", "update_binary")
        ]
        if not approved:
            return {
                "applied_count": 0,
                "backup": None,
                "applied_files": [],
                "message": "No approved modifications to apply.",
            }

        # Mandatory pre-write backup
        backup_info = backup_manager.create_backup(
            old_root, label=f"pre_merge_{session_id}"
        )
        if not backup_info.get("verified"):
            raise RuntimeError("Backup verification failed. Aborting merge without modifying files.")

        applied_files: List[str] = []
        for prop in approved:
            dest = safe_resolve_within(old_root, prop["target_rel"])
            if prop["is_text"]:
                content = prop["proposed_final_content"]
                atomic_write_text(dest, content, encoding="utf-8")
            else:
                src = safe_resolve_within(new_root, prop["new_rel"])
                atomic_write_bytes(dest, src.read_bytes())
            applied_files.append(prop["target_rel"])

        return {
            "applied_count": len(applied_files),
            "backup": backup_info,
            "applied_files": applied_files,
            "verified": True,
        }

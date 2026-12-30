"""Offline backend configuration security inspector.

Detects Supabase (legacy JWT + modern sb_publishable_/sb_secret_), Firebase,
Google Apps Script, and custom API credentials/endpoints without ever making
outbound network requests. Masks sensitive values in all reports.
"""

from __future__ import annotations

import base64
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from .file_scanner import is_text_file, scan_project
from .utils import read_text_safe, sha256_bytes, utc_now_iso

# Detection regexes (read-only scanning; never rewrites code)
SUPABASE_URL_RE = re.compile(r"https://[a-z0-9-]{8,64}\.supabase\.co(?:/[A-Za-z0-9_./-]*)?", re.IGNORECASE)
SUPABASE_MODERN_PUBLISHABLE_RE = re.compile(r"\bsb_publishable_[A-Za-z0-9_-]{16,120}\b")
SUPABASE_MODERN_SECRET_RE = re.compile(r"\bsb_secret_[A-Za-z0-9_-]{16,120}\b")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
FIREBASE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{30,45}\b")
FIREBASE_DOMAIN_RE = re.compile(r"\b[a-z0-9-]+\.(?:firebaseapp\.com|firebaseio\.com|appspot\.com)\b", re.IGNORECASE)
GAS_URL_RE = re.compile(r"""https://script\.google\.com/macros/(?:u/\d+/)?s/[A-Za-z0-9_-]+/exec(?:\?[^'"\s<>]*)?""", re.IGNORECASE)
CUSTOM_API_RE = re.compile(r"https?://[A-Za-z0-9.-]+(?::\d+)?/(?:api|v[1-9]|graphql|webhook)[A-Za-z0-9_./?&=-]*", re.IGNORECASE)

PRIVILEGED_SECRET_PATTERNS = [
    ("stripe_secret_key", re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("github_pat", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "hardcoded_secret_assignment",
        re.compile(
            r"""(?:service_role_key|supabase_service_role|secret_key|private_key|admin_token)\s*[:=]\s*['"]([^'"]{12,})['"]""",
            re.IGNORECASE,
        ),
    ),
]


def mask_secret(value: str, visible_prefix: int = 4, visible_suffix: int = 4) -> str:
    """Mask sensitive tokens so raw secrets are never printed in reports or UI logs."""
    v = value.strip()
    if len(v) <= visible_prefix + visible_suffix + 2:
        return "*" * max(6, len(v))
    return f"{v[:visible_prefix]}****{v[-visible_suffix:]}"


def _decode_jwt_payload(token: str) -> Optional[Dict[str, Any]]:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        payload_b64 = parts[1]
        padding = "=" * (-len(payload_b64) % 4)
        decoded = base64.urlsafe_b64decode(payload_b64 + padding)
        data = json.loads(decoded.decode("utf-8", errors="replace"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def inspect_text_for_backend(text: str, rel_path: str) -> List[Dict[str, Any]]:
    """Inspect a single file's text for backend endpoints and keys (masked)."""
    findings: List[Dict[str, Any]] = []
    seen_fingerprints = set()

    def _add(
        provider: str,
        kind: str,
        classification: str,
        raw_value: str,
        line_num: int,
        risk: str,
        recommendation: str,
    ) -> None:
        fp = sha256_bytes(f"{rel_path}|{provider}|{kind}|{raw_value}".encode("utf-8"))[:16]
        if fp in seen_fingerprints:
            return
        seen_fingerprints.add(fp)
        is_secret = classification == "privileged_secret"
        display_val = mask_secret(raw_value, 6, 4) if is_secret or kind.endswith("key") or "jwt" in kind else raw_value
        if kind == "jwt_anon_key":
            display_val = mask_secret(raw_value, 8, 4)
        findings.append(
            {
                "id": fp,
                "file": rel_path,
                "line": line_num,
                "provider": provider,
                "kind": kind,
                "classification": classification,  # "public_client" | "endpoint" | "privileged_secret"
                "masked_value": display_val,
                "value_hash": sha256_bytes(raw_value.encode("utf-8"))[:16],
                "risk": risk,  # "info" | "warning" | "critical"
                "block_client_publish": is_secret,
                "recommendation": recommendation,
            }
        )

    lines = text.splitlines()
    for idx, line in enumerate(lines, start=1):
        for m in SUPABASE_URL_RE.finditer(line):
            _add(
                "Supabase",
                "project_url",
                "endpoint",
                m.group(0),
                idx,
                "info",
                "Public Supabase project URL. Require manual approval before modifying.",
            )
        for m in SUPABASE_MODERN_PUBLISHABLE_RE.finditer(line):
            _add(
                "Supabase",
                "modern_publishable_key",
                "public_client",
                m.group(0),
                idx,
                "info",
                "Modern Supabase publishable key (safe for browser with Row-Level Security enabled).",
            )
        for m in SUPABASE_MODERN_SECRET_RE.finditer(line):
            _add(
                "Supabase",
                "modern_secret_key",
                "privileged_secret",
                m.group(0),
                idx,
                "critical",
                "BLOCKED: Modern Supabase secret key (sb_secret_) must NEVER be placed in client-side files! Rotate immediately and move to a server/Edge Function.",
            )
        for m in JWT_RE.finditer(line):
            token = m.group(0)
            payload = _decode_jwt_payload(token) or {}
            role = str(payload.get("role", "")).lower()
            iss = str(payload.get("iss", "")).lower()
            is_supabase = "supabase" in iss or role in ("anon", "service_role")
            if role == "service_role" or "service" in role or "admin" in role:
                _add(
                    "Supabase" if is_supabase else "JWT",
                    "legacy_service_role_jwt",
                    "privileged_secret",
                    token,
                    idx,
                    "critical",
                    "BLOCKED: Privileged service_role JWT bypasses Row-Level Security! Remove from client files immediately and rotate key.",
                )
            elif role == "anon":
                _add(
                    "Supabase",
                    "jwt_anon_key",
                    "public_client",
                    token,
                    idx,
                    "info",
                    "Legacy Supabase anon JWT (public client key; verify RLS policies are enabled).",
                )
            else:
                _add(
                    "JWT",
                    "embedded_jwt_token",
                    "privileged_secret",
                    token,
                    idx,
                    "warning",
                    "Hardcoded JWT detected in client source. Verify it is not a privileged credential.",
                )
        for m in FIREBASE_API_KEY_RE.finditer(line):
            _add(
                "Firebase",
                "firebase_web_api_key",
                "public_client",
                m.group(0),
                idx,
                "info",
                "Firebase web apiKey (public identifier; restrict HTTP referrers and Firestore Security Rules).",
            )
        for m in FIREBASE_DOMAIN_RE.finditer(line):
            _add(
                "Firebase",
                "firebase_domain",
                "endpoint",
                m.group(0),
                idx,
                "info",
                "Firebase project domain. Preserve existing configuration unless explicitly approved.",
            )
        for m in GAS_URL_RE.finditer(line):
            _add(
                "Google Apps Script",
                "web_app_endpoint",
                "endpoint",
                m.group(0),
                idx,
                "info",
                "Google Apps Script Web App endpoint. Preserve exact deployment URL unless manually approved.",
            )
        for m in CUSTOM_API_RE.finditer(line):
            url = m.group(0)
            if "supabase.co" in url.lower() or "script.google.com" in url.lower():
                continue
            _add(
                "Custom API",
                "api_endpoint",
                "endpoint",
                url,
                idx,
                "info",
                "Custom API endpoint detected. Confirm before replacing.",
            )
        for secret_kind, regex in PRIVILEGED_SECRET_PATTERNS:
            for m in regex.finditer(line):
                val = m.group(1) if m.lastindex else m.group(0)
                _add(
                    "Security Policy",
                    secret_kind,
                    "privileged_secret",
                    val,
                    idx,
                    "critical",
                    f"BLOCKED: Privileged secret ({secret_kind}) found in client-side file! Never publish secrets to static hosting.",
                )

    return findings


def inspect_project_security(project_path: str | Path) -> Dict[str, Any]:
    """Scan an entire local project strictly offline for backend configs and secret leaks."""
    root = Path(project_path).expanduser().resolve()
    scan = scan_project(root)
    all_findings: List[Dict[str, Any]] = []

    for item in scan["files"]:
        if not item["is_text"]:
            continue
        full = root / item["rel_path"]
        text, _ = read_text_safe(full)
        all_findings.extend(inspect_text_for_backend(text, item["rel_path"]))

    critical_count = sum(1 for f in all_findings if f["classification"] == "privileged_secret")
    public_count = sum(1 for f in all_findings if f["classification"] == "public_client")
    endpoint_count = sum(1 for f in all_findings if f["classification"] == "endpoint")
    providers = sorted({f["provider"] for f in all_findings})

    return {
        "inspected_at": utc_now_iso(),
        "project_path": str(root),
        "offline_only": True,
        "has_blocking_secrets": critical_count > 0,
        "summary": {
            "total_findings": len(all_findings),
            "critical_secrets": critical_count,
            "public_keys": public_count,
            "endpoints": endpoint_count,
            "providers_detected": providers,
        },
        "findings": all_findings,
    }


def compare_backend_configs(
    old_project_path: str | Path, new_project_path: str | Path
) -> Dict[str, Any]:
    """
    Compare OLD vs NEW backend configurations to guard against accidental
    overwrites, removed endpoints, or leaked secrets.
    """
    old_report = inspect_project_security(old_project_path)
    new_report = inspect_project_security(new_project_path)

    old_by_key = {(f["provider"], f["kind"], f["value_hash"]): f for f in old_report["findings"]}
    new_by_key = {(f["provider"], f["kind"], f["value_hash"]): f for f in new_report["findings"]}

    removed = [f for k, f in old_by_key.items() if k not in new_by_key]
    added = [f for k, f in new_by_key.items() if k not in old_by_key]
    unchanged = [f for k, f in old_by_key.items() if k in new_by_key]

    requires_manual_approval = bool(removed or added or new_report["has_blocking_secrets"])

    return {
        "requires_manual_approval": requires_manual_approval,
        "new_has_blocking_secrets": new_report["has_blocking_secrets"],
        "old_summary": old_report["summary"],
        "new_summary": new_report["summary"],
        "removed_configs": removed,
        "added_configs": added,
        "unchanged_configs": unchanged,
    }

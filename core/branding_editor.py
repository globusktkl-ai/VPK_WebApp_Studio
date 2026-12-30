"""Non-destructive visual & branding editor with idempotent markers and Pillow icon generation."""

from __future__ import annotations

import html
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from PIL import Image

from .file_scanner import scan_project
from .utils import atomic_write_text, read_text_safe, safe_resolve_within

HEAD_MARKER_START = "<!-- VPK-STUDIO-BRANDING-HEAD:START -->"
HEAD_MARKER_END = "<!-- VPK-STUDIO-BRANDING-HEAD:END -->"
BODY_MARKER_START = "<!-- VPK-STUDIO-BRANDING-BODY:START -->"
BODY_MARKER_END = "<!-- VPK-STUDIO-BRANDING-BODY:END -->"

PIN_SECURITY_DISCLAIMER = (
    "IMPORTANT: A client-side PIN screen or copy restriction is ONLY a casual visual "
    "deterrent. It does NOT encrypt or secure HTML, JavaScript, or backend data."
)


def _upsert_marked_block(
    source_html: str,
    start_marker: str,
    end_marker: str,
    new_block: str,
    anchor_tag: str,
) -> str:
    """
    Idempotently insert or replace a uniquely marked block without touching any
    unrelated HTML source lines.
    """
    pattern = re.compile(
        re.escape(start_marker) + r".*?" + re.escape(end_marker),
        flags=re.DOTALL,
    )
    wrapped = f"{start_marker}\n{new_block}\n{end_marker}"
    if pattern.search(source_html):
        return pattern.sub(lambda _: wrapped, source_html, count=1)

    lower = source_html.lower()
    idx = lower.rfind(anchor_tag.lower())
    if idx != -1:
        return source_html[:idx] + wrapped + "\n" + source_html[idx:]
    return source_html + "\n" + wrapped + "\n"


def generate_brand_icons(
    project_path: str | Path,
    logo_source_path: str | Path,
    backup_manager: Any = None,
) -> Dict[str, Any]:
    """Process a user logo via Pillow into crisp PNG PWA icons and multi-size favicon.ico."""
    root = Path(project_path).expanduser().resolve()
    src = Path(logo_source_path).expanduser().resolve()
    if not src.is_file():
        raise FileNotFoundError(f"Logo file not found: {logo_source_path}")

    if backup_manager is not None:
        backup_manager.create_backup(root, label="pre_brand_icons")

    out_dir = safe_resolve_within(root, "assets/vpk_brand")
    out_dir.mkdir(parents=True, exist_ok=True)

    generated: List[str] = []
    with Image.open(src) as img:
        rgba = img.convert("RGBA")
        # Pad non-square logo cleanly into a centered square canvas
        side = max(rgba.width, rgba.height)
        square = Image.new("RGBA", (side, side), (0, 0, 0, 0))
        square.paste(rgba, ((side - rgba.width) // 2, (side - rgba.height) // 2))

        logo_out = out_dir / "brand-logo.png"
        square.resize((512, 512), Image.Resampling.LANCZOS).save(logo_out, format="PNG")
        generated.append("assets/vpk_brand/brand-logo.png")

        sizes = {
            "icon-512.png": 512,
            "icon-192.png": 192,
            "apple-touch-icon.png": 180,
            "favicon-32.png": 32,
            "favicon-16.png": 16,
        }
        for fname, px in sizes.items():
            resized = square.resize((px, px), Image.Resampling.LANCZOS)
            resized.save(out_dir / fname, format="PNG")
            generated.append(f"assets/vpk_brand/{fname}")

        favicon_root = safe_resolve_within(root, "favicon.ico")
        square.save(
            favicon_root,
            format="ICO",
            sizes=[(64, 64), (48, 48), (32, 32), (16, 16)],
        )
        generated.append("favicon.ico")

    return {"generated": generated, "output_dir": "assets/vpk_brand"}


def apply_branding_overrides(
    project_path: str | Path,
    options: Dict[str, Any],
    backup_manager: Any,
    target_html_files: Optional[List[str]] = None,
    confirmed: bool = False,
) -> Dict[str, Any]:
    """
    Apply non-destructive CSS overrides and idempotent UI components across selected HTML pages.
    Requires explicit confirmation and performs a mandatory backup first.
    """
    if not confirmed:
        raise PermissionError("Explicit confirmation required before applying branding changes.")

    root = Path(project_path).expanduser().resolve()
    backup_info = backup_manager.create_backup(root, label="pre_branding_apply")

    primary = html.escape(str(options.get("primary_color", "#0ea5e9")).strip())
    accent = html.escape(str(options.get("accent_color", "#10b981")).strip())
    bg_color = html.escape(str(options.get("bg_color", "")).strip())
    text_color = html.escape(str(options.get("text_color", "")).strip())
    font_family = str(options.get("font_family", "")).strip().replace(";", "")
    safe_area = bool(options.get("iphone_safe_area", False))

    banner_text = str(options.get("announcement_banner", "")).strip()
    header_brand = str(options.get("header_branding", "")).strip()
    footer_brand = str(options.get("footer_branding", "")).strip()
    whatsapp_number = re.sub(r"[^0-9]", "", str(options.get("whatsapp_number", "")))
    phone_number = re.sub(r"[^0-9+]", "", str(options.get("phone_number", "")))
    visual_pin = re.sub(r"[^0-9]", "", str(options.get("visual_pin", "")))

    # 1. Write non-destructive CSS override stylesheet
    css_lines = [
        "/* Generated by VPK WebApp Studio - Non-Destructive Branding Overrides */",
        ":root {",
        f"  --vpk-primary: {primary};",
        f"  --vpk-accent: {accent};",
    ]
    if bg_color:
        css_lines.append(f"  --vpk-bg: {bg_color};")
    if text_color:
        css_lines.append(f"  --vpk-text: {text_color};")
    css_lines.append("}")

    if font_family:
        css_lines.append(f"body {{ font-family: {font_family}, sans-serif; }}")
    if bg_color:
        css_lines.append("body { background-color: var(--vpk-bg); }")
    if text_color:
        css_lines.append("body { color: var(--vpk-text); }")

    if safe_area:
        css_lines.extend(
            [
                "/* Optional iPhone Notch / Home-Indicator Safe-Area Adjustments */",
                "body {",
                "  padding-top: max(0px, env(safe-area-inset-top));",
                "  padding-bottom: max(0px, env(safe-area-inset-bottom));",
                "  padding-left: max(0px, env(safe-area-inset-left));",
                "  padding-right: max(0px, env(safe-area-inset-right));",
                "}",
            ]
        )

    css_lines.extend(
        [
            ".vpk-announcement-bar { background: var(--vpk-primary); color: #fff; text-align: center; padding: 10px 16px; font-size: 14px; font-weight: 600; }",
            ".vpk-brand-header { padding: 10px 16px; border-bottom: 1px solid rgba(128,128,128,0.2); font-weight: 700; }",
            ".vpk-brand-footer { padding: 14px 16px; text-align: center; font-size: 13px; opacity: 0.85; border-top: 1px solid rgba(128,128,128,0.2); margin-top: 24px; }",
            ".vpk-fab-stack { position: fixed; right: 18px; bottom: max(18px, env(safe-area-inset-bottom)); display: flex; flex-direction: column; gap: 10px; z-index: 9998; }",
            ".vpk-fab { width: 52px; height: 52px; border-radius: 50%; display: flex; align-items: center; justify-content: center; color: #fff; text-decoration: none; font-weight: 700; box-shadow: 0 4px 14px rgba(0,0,0,0.28); font-size: 14px; }",
            ".vpk-fab-wa { background: #25D366; }",
            ".vpk-fab-call { background: var(--vpk-primary); }",
            ".vpk-pin-overlay { position: fixed; inset: 0; background: rgba(15,23,42,0.96); color: #fff; display: flex; align-items: center; justify-content: center; z-index: 10000; font-family: system-ui, sans-serif; }",
            ".vpk-pin-card { background: #1e293b; padding: 24px; border-radius: 14px; width: min(320px, 90vw); text-align: center; }",
            ".vpk-pin-card input { width: 100%; padding: 10px; margin: 12px 0; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #fff; text-align: center; font-size: 18px; letter-spacing: 4px; }",
            ".vpk-pin-card button { width: 100%; padding: 10px; border: none; border-radius: 8px; background: var(--vpk-accent); color: #fff; font-weight: 700; cursor: pointer; }",
        ]
    )

    css_rel = "assets/vpk_brand/vpk-branding-overrides.css"
    atomic_write_text(safe_resolve_within(root, css_rel), "\n".join(css_lines) + "\n")

    # Determine target HTML pages
    scan = scan_project(root)
    html_pages = target_html_files or [
        f["rel_path"] for f in scan["files"] if f["category"] == "html"
    ]

    modified_pages: List[str] = []
    for rel in html_pages:
        target = safe_resolve_within(root, rel)
        if not target.is_file():
            continue
        depth = rel.count("/")
        prefix = "../" * depth
        head_parts = [
            f'<link rel="stylesheet" href="{prefix}{css_rel}">',
        ]
        if (root / "favicon.ico").exists():
            head_parts.append(f'<link rel="icon" href="{prefix}favicon.ico">')
        if (root / "assets/vpk_brand/apple-touch-icon.png").exists():
            head_parts.append(
                f'<link rel="apple-touch-icon" href="{prefix}assets/vpk_brand/apple-touch-icon.png">'
            )
        if safe_area:
            head_parts.append(
                '<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">'
            )

        body_parts: List[str] = []
        if banner_text:
            body_parts.append(
                f'<div class="vpk-announcement-bar" role="status">{html.escape(banner_text)}</div>'
            )
        if header_brand:
            body_parts.append(
                f'<div class="vpk-brand-header">{html.escape(header_brand)}</div>'
            )
        if footer_brand:
            body_parts.append(
                f'<footer class="vpk-brand-footer">{html.escape(footer_brand)}</footer>'
            )
        if whatsapp_number or phone_number:
            fabs = []
            if whatsapp_number:
                fabs.append(
                    f'<a class="vpk-fab vpk-fab-wa" href="https://wa.me/{whatsapp_number}" target="_blank" rel="noopener" aria-label="WhatsApp">WA</a>'
                )
            if phone_number:
                fabs.append(
                    f'<a class="vpk-fab vpk-fab-call" href="tel:{phone_number}" aria-label="Call">TEL</a>'
                )
            body_parts.append(f'<div class="vpk-fab-stack">{"".join(fabs)}</div>')

        if visual_pin:
            body_parts.append(
                f"""<!-- {PIN_SECURITY_DISCLAIMER} -->
<div id="vpkPinGate" class="vpk-pin-overlay" data-note="visual-deterrent-only">
  <div class="vpk-pin-card">
    <h3>Enter Visual Access PIN</h3>
    <p style="font-size:12px;opacity:0.75;">Visual screen lock only (does not encrypt app data).</p>
    <input id="vpkPinInput" type="password" inputmode="numeric" placeholder="••••">
    <button type="button" onclick="(function(){{var v=document.getElementById('vpkPinInput').value;if(v==='{visual_pin}'){{document.getElementById('vpkPinGate').remove();}}else{{alert('Incorrect PIN');}}}})()">Unlock</button>
  </div>
</div>"""
            )

        original_html, _ = read_text_safe(target)
        updated = _upsert_marked_block(
            original_html,
            HEAD_MARKER_START,
            HEAD_MARKER_END,
            "\n".join(head_parts),
            "</head>",
        )
        if body_parts:
            updated = _upsert_marked_block(
                updated,
                BODY_MARKER_START,
                BODY_MARKER_END,
                "\n".join(body_parts),
                "</body>",
            )
        atomic_write_text(target, updated, encoding="utf-8")
        modified_pages.append(rel)

    return {
        "applied": True,
        "css_file": css_rel,
        "modified_pages": modified_pages,
        "backup": backup_info,
        "pin_disclaimer": PIN_SECURITY_DISCLAIMER if visual_pin else None,
    }


def batch_replace_text(
    project_path: str | Path,
    find_text: str,
    replace_text: str,
    backup_manager: Any = None,
    file_extensions: Optional[List[str]] = None,
    dry_run: bool = True,
    confirmed: bool = False,
) -> Dict[str, Any]:
    """
    Safe literal (non-regex) batch text replacement with mandatory preview and backup.
    """
    if not find_text:
        raise ValueError("Search text cannot be empty.")
    if not dry_run and not confirmed:
        raise PermissionError("Explicit confirmation is required to apply batch replacement.")

    root = Path(project_path).expanduser().resolve()
    allowed_exts = set(e.lower() for e in (file_extensions or [".html", ".htm", ".json", ".txt"]))
    scan = scan_project(root)

    matches: List[Dict[str, Any]] = []
    for item in scan["files"]:
        if not item["is_text"]:
            continue
        if Path(item["rel_path"]).suffix.lower() not in allowed_exts:
            continue
        full = root / item["rel_path"]
        text, _ = read_text_safe(full)
        count = text.count(find_text)
        if count > 0:
            matches.append({"rel_path": item["rel_path"], "occurrences": count})

    backup_info = None
    if not dry_run and matches:
        if backup_manager is None:
            raise RuntimeError("BackupManager is required before modifying files.")
        backup_info = backup_manager.create_backup(root, label="pre_batch_replace")
        for m in matches:
            target = safe_resolve_within(root, m["rel_path"])
            text, _ = read_text_safe(target)
            atomic_write_text(target, text.replace(find_text, replace_text), encoding="utf-8")

    return {
        "dry_run": dry_run,
        "find_text": find_text,
        "replace_text": replace_text,
        "matched_files": len(matches),
        "total_occurrences": sum(m["occurrences"] for m in matches),
        "details": matches,
        "backup": backup_info,
    }

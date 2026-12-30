"""Automated test suite for VPK WebApp Studio & Batch Publisher."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
import urllib.request
import zipfile
from pathlib import Path

# Ensure project root is importable
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import StudioAPI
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
from core.html_analyzer import analyze_html
from core.local_server import LocalPreviewServer
from core.merge_engine import SmartMergeEngine
from core.project_manager import ProjectManager
from core.pwa_manager import (
    apply_pwa_configuration,
    inspect_pwa,
    preview_service_worker_update,
)
from core.publishing import export_project_zip, export_single_file, generate_publish_summary
from core.security_inspector import compare_backend_configs, inspect_project_security
from core.utils import normalize_rel_path, safe_resolve_within
from tests.sample_projects import _make_fake_jwt, create_rich_old_and_new_projects


class TestVPKWebAppStudio(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.data_dir = self.base / "VPK_Studio_Data"
        self.old_dir, self.new_dir = create_rich_old_and_new_projects(self.base)
        self.backup_mgr = BackupManager(self.data_dir)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    # 1. Nested project scanning, entry point, Malayalam Unicode filenames, non-destructive
    def test_01_scanner_nested_and_malayalam_unicode(self) -> None:
        before_count = sum(1 for _ in self.old_dir.rglob("*") if _.is_file())
        report = scan_project(self.old_dir)
        after_count = sum(1 for _ in self.old_dir.rglob("*") if _.is_file())

        self.assertEqual(before_count, after_count)
        self.assertGreaterEqual(report["total_files"], 55)
        self.assertEqual(report["entry_point"], "index.html")

        rels = {f["rel_path"] for f in report["files"]}
        self.assertIn("പേജ്/വിവരങ്ങൾ.html", rels)
        self.assertIn("ചിത്രങ്ങൾ/ലോഗോ.png", rels)
        self.assertIn("data/products/p045.json", rels)

        # Missing brochure must be reported separately from unused_banner.png
        missing_refs = [m["reference"] for m in report["missing_resources"]]
        self.assertIn("assets/missing-brochure.pdf", missing_refs)
        unused_paths = [u["rel_path"] for u in report["unused_resources"]]
        self.assertIn("assets/unused_banner.png", unused_paths)

    # 2. Read-only HTML analysis
    def test_02_html_analyzer_extracts_signals(self) -> None:
        html_src = (self.old_dir / "index.html").read_text(encoding="utf-8")
        res = analyze_html(html_src, "index.html")
        self.assertEqual(res["title"], "VPK Shop - Home")
        self.assertIn("css/main.css?v=1", res["stylesheets"])
        self.assertIn("validateOrder", res["inline_js_signals"]["functions"])
        self.assertTrue(any(e["event"] == "submit" for e in res["inline_js_signals"]["event_listeners"]))
        self.assertEqual(res["pwa"]["manifest"], "manifest.json")
        self.assertIn("sw.js", res["pwa"]["service_worker_registrations"])
        self.assertIn("orderForm", res["ids"])

    # 3. Dependency graph, CSS/JS imports, definite vs uncertain dynamic, link repair
    def test_03_dependency_graph_and_link_repair(self) -> None:
        graph = build_dependency_graph(self.old_dir)
        edge_pairs = {(e["source"], e["target"]) for e in graph["edges"]}
        self.assertIn(("index.html", "css/main.css"), edge_pairs)
        self.assertIn(("css/main.css", "css/theme.css"), edge_pairs)
        self.assertIn(("css/main.css", "assets/logo.png"), edge_pairs)
        self.assertIn(("js/app.js", "js/helpers.js"), edge_pairs)
        self.assertIn(("js/app.js", "data/catalog.json"), edge_pairs)
        self.assertIn(("index.html", "പേജ്/വിവരങ്ങൾ.html"), edge_pairs)
        self.assertIn(("പേജ്/വിവരങ്ങൾ.html", "ചിത്രങ്ങൾ/ലോഗോ.png"), edge_pairs)

        # Definite error vs uncertain dynamic ref strictly separated
        definite_refs = [e["raw_ref"] for e in graph["definite_errors"]]
        self.assertIn("assets/missing-brochure.pdf", definite_refs)
        self.assertGreaterEqual(len(graph["uncertain_dynamic_references"]), 1)

        # Repair broken link safely without re-serializing HTML
        rep = repair_link_in_file(
            self.old_dir, "index.html", "assets/missing-brochure.pdf", "pages/about.html"
        )
        self.assertTrue(rep["changed"])
        graph_after = build_dependency_graph(self.old_dir)
        self.assertEqual(graph_after["summary"]["definite_error_count"], 0)

    # 4. Repository GitHub Pages subpath handling & Windows path compatibility
    def test_04_github_pages_subpath_and_windows_paths(self) -> None:
        sub_dir = self.base / "gh_subpath_app"
        sub_dir.mkdir()
        (sub_dir / "index.html").write_text(
            '<!DOCTYPE html><html><body>'
            '<a href="/my-kerala-shop/about.html">OK</a>'
            '<a href="/about.html">BrokenSubpath</a>'
            '<img src="Assets/Logo.PNG">'
            '</body></html>',
            encoding="utf-8",
        )
        (sub_dir / "about.html").write_text("<html><body>About</body></html>", encoding="utf-8")
        (sub_dir / "assets").mkdir()
        (sub_dir / "assets" / "logo.png").write_bytes(b"png")

        graph = build_dependency_graph(sub_dir, github_subpath="/my-kerala-shop")
        err_types = {e["error_type"] for e in graph["definite_errors"]}
        self.assertIn("github_pages_subpath_mismatch", err_types)
        self.assertIn("case_mismatch", err_types)

        # Path traversal protection & backslash normalization
        self.assertEqual(normalize_rel_path(sub_dir / "assets" / "logo.png", sub_dir), "assets/logo.png")
        with self.assertRaises(ValueError):
            safe_resolve_within(sub_dir, "../../etc/passwd")

    # 5. Security inspector: Supabase legacy & modern keys, Firebase, GAS, masking, blocking
    def test_05_security_inspector_and_secret_protection(self) -> None:
        sec = inspect_project_security(self.old_dir)
        self.assertTrue(sec["offline_only"])
        self.assertFalse(sec["has_blocking_secrets"])
        providers = set(sec["summary"]["providers_detected"])
        self.assertTrue({"Supabase", "Firebase", "Google Apps Script"}.issubset(providers))

        # Verify masking (raw publishable key must not appear unmasked in masked_value)
        for f in sec["findings"]:
            self.assertNotIn("sb_publishable_demoKey1234567890abcdef", f["masked_value"])

        # Inject privileged secrets (legacy service_role JWT + modern sb_secret_) into NEW project
        svc_jwt = _make_fake_jwt("service_role")
        (self.new_dir / "js" / "leak.js").write_text(
            f"const SRV = '{svc_jwt}';\nconst MOD = 'sb_secret_SuperSensitiveKey9876543210';\n",
            encoding="utf-8",
        )
        sec_new = inspect_project_security(self.new_dir)
        self.assertTrue(sec_new["has_blocking_secrets"])
        self.assertGreaterEqual(sec_new["summary"]["critical_secrets"], 2)
        for f in sec_new["findings"]:
            self.assertNotIn("SuperSensitiveKey9876543210", f["masked_value"])

        diff_sec = compare_backend_configs(self.old_dir, self.new_dir)
        self.assertTrue(diff_sec["requires_manual_approval"])
        self.assertTrue(diff_sec["new_has_blocking_secrets"])

    # 6. Old vs New comparison (50+ files, remaps, renames, binary diff, old preserved)
    def test_06_comparison_engine_50_plus_files(self) -> None:
        comp = compare_projects(
            self.old_dir,
            self.new_dir,
            manual_remaps={"pages/about_redesign.html": "pages/about.html"},
        )
        self.assertGreaterEqual(comp["summary"]["total_compared"], 55)

        by_target = {e["target_rel"]: e for e in comp["entries"]}
        self.assertEqual(by_target["legacy_invoice.html"]["status"], "old_preserved")
        self.assertEqual(by_target["pages/contact.html"]["status"], "new_file")
        self.assertEqual(by_target["notes_old.txt"]["status"], "renamed")
        self.assertEqual(by_target["pages/about.html"]["match_mode"], "manual_remap")
        self.assertEqual(by_target["assets/logo.png"]["binary_meta"]["old_dimensions"], (128, 128))
        self.assertEqual(by_target["assets/logo.png"]["binary_meta"]["new_dimensions"], (256, 256))

        sbs = get_file_diff(self.old_dir, self.new_dir, "index.html", "index.html")
        self.assertTrue(sbs["is_text"])
        self.assertGreater(len(sbs["rows"]), 5)

    # 7. Smart Merge consistency, preservation of unknown functions/backend/PWA, backup before write
    def test_07_smart_merge_safety_and_consistency(self) -> None:
        # Inject a secret file in NEW to verify merge blocks approving it
        (self.new_dir / "js" / "secret_bad.js").write_text(
            "const k = 'sb_secret_NeverAllowPublish1234567890';\n", encoding="utf-8"
        )
        engine = SmartMergeEngine()
        plan = engine.generate_merge_plan(self.old_dir, self.new_dir)
        by_target = {p["target_rel"]: p for p in plan["proposals"]}

        # js/app.js dropped customBusinessCalculation & backend configs -> MUST default to OLD
        app_prop = by_target["js/app.js"]
        self.assertEqual(app_prop["risk_level"], "high")
        self.assertIn("customBusinessCalculation", app_prop["proposed_final_content"])
        self.assertIn("SUPABASE_URL", app_prop["proposed_final_content"])

        # index.html dropped manifest link -> MUST auto-preserve original manifest <link>
        idx_prop = by_target["index.html"]
        self.assertIn('rel="manifest"', idx_prop["proposed_final_content"])
        self.assertIn("VPK Shop - Upgraded UI", idx_prop["proposed_final_content"])

        # Secret file MUST be blocked from approval
        bad_prop = by_target["js/secret_bad.js"]
        self.assertEqual(bad_prop["risk_level"], "critical")
        with self.assertRaises(PermissionError):
            engine.update_proposal(plan["session_id"], bad_prop["proposal_id"], "approved")

        # Approve index.html & pages/contact.html only; refuse unconfirmed apply
        engine.update_proposal(plan["session_id"], idx_prop["proposal_id"], "approved")
        engine.update_proposal(
            plan["session_id"], by_target["pages/contact.html"]["proposal_id"], "approved"
        )
        with self.assertRaises(PermissionError):
            engine.apply_approved_proposals(plan["session_id"], self.backup_mgr, confirmed=False)

        applied = engine.apply_approved_proposals(
            plan["session_id"], self.backup_mgr, confirmed=True
        )
        self.assertEqual(applied["applied_count"], 2)
        self.assertTrue(applied["backup"]["verified"])
        self.assertTrue((self.old_dir / "pages" / "contact.html").exists())
        # Legacy file untouched and js/app.js untouched because not approved
        self.assertTrue((self.old_dir / "legacy_invoice.html").exists())
        self.assertIn("customBusinessCalculation", (self.old_dir / "js" / "app.js").read_text(encoding="utf-8"))

    # 8. Backup, ZIP integrity, corruption check, restore & full rollback
    def test_08_backup_zip_integrity_and_rollback(self) -> None:
        bkp = self.backup_mgr.create_backup(self.old_dir, label="baseline")
        self.assertTrue(bkp["verified"])
        self.assertTrue(Path(bkp["zip_path"]).is_file())

        # Mutate a file and add an extra file
        (self.old_dir / "index.html").write_text("CORRUPTED", encoding="utf-8")
        (self.old_dir / "extra_temp.txt").write_text("junk", encoding="utf-8")

        # Full rollback must restore exact original content and remove extra_temp.txt
        res = self.backup_mgr.restore_backup(
            bkp["backup_id"], create_safety_snapshot=True, clean_extra_files=True
        )
        self.assertTrue(res["restored"])
        self.assertIsNotNone(res["safety_snapshot"])
        self.assertIn("VPK Shop - Home", (self.old_dir / "index.html").read_text(encoding="utf-8"))
        self.assertFalse((self.old_dir / "extra_temp.txt").exists())

        # Export backup ZIP
        exp_path = self.base / "exported_bkp.zip"
        exp = self.backup_mgr.export_backup_zip(bkp["backup_id"], exp_path)
        self.assertTrue(exp["exported"])
        self.assertTrue(self.backup_mgr.verify_backup(exp_path)["valid"])

    # 9. Branding idempotency, Pillow icon generation, batch replace
    def test_09_branding_idempotency_and_icons(self) -> None:
        icons = generate_brand_icons(
            self.old_dir, self.old_dir / "assets" / "logo.png", backup_manager=self.backup_mgr
        )
        self.assertIn("favicon.ico", icons["generated"])
        self.assertTrue((self.old_dir / "favicon.ico").is_file())

        opts = {
            "primary_color": "#2563eb",
            "accent_color": "#059669",
            "announcement_banner": "Onam Special Offer!",
            "whatsapp_number": "919876543210",
            "phone_number": "+919876543210",
            "visual_pin": "1234",
            "iphone_safe_area": True,
        }
        r1 = apply_branding_overrides(self.old_dir, opts, self.backup_mgr, confirmed=True)
        self.assertEqual(r1["pin_disclaimer"], PIN_SECURITY_DISCLAIMER)
        # Apply a second time to verify idempotency (markers must appear once, not duplicated!)
        apply_branding_overrides(self.old_dir, opts, self.backup_mgr, confirmed=True)
        idx_html = (self.old_dir / "index.html").read_text(encoding="utf-8")
        self.assertEqual(idx_html.count("<!-- VPK-STUDIO-BRANDING-HEAD:START -->"), 1)
        self.assertEqual(idx_html.count("<!-- VPK-STUDIO-BRANDING-BODY:START -->"), 1)

        # Dry-run & confirmed literal batch text replacement
        dry = batch_replace_text(self.old_dir, "VPK Shop", "Malabar Mart", dry_run=True)
        self.assertGreaterEqual(dry["total_occurrences"], 1)
        applied = batch_replace_text(
            self.old_dir, "VPK Shop", "Malabar Mart", self.backup_mgr, dry_run=False, confirmed=True
        )
        self.assertGreaterEqual(applied["total_occurrences"], 1)
        self.assertIn("Malabar Mart", (self.old_dir / "index.html").read_text(encoding="utf-8"))

    # 10. PWA manager & strict Service Worker overwrite protection
    def test_10_pwa_manager_and_sw_protection(self) -> None:
        info = inspect_pwa(self.old_dir)
        self.assertTrue(info["has_manifest"])
        self.assertTrue(info["has_service_worker"])

        diff = preview_service_worker_update(self.old_dir, "v2.0.0", strategy="stale-while-revalidate")
        self.assertTrue(diff["requires_explicit_approval"])
        self.assertIn("old-custom-sw-v1", diff["unified_diff"])

        # Replacing existing sw.js without approve_sw_overwrite=True MUST fail
        with self.assertRaises(PermissionError):
            apply_pwa_configuration(
                self.old_dir,
                {"update_service_worker": True, "cache_version": "v2.0.0"},
                self.backup_mgr,
                approve_sw_overwrite=False,
                confirmed=True,
            )

        # Approved update succeeds & writes .nojekyll and _redirects
        res = apply_pwa_configuration(
            self.old_dir,
            {
                "app_name": "VPK Shop PWA",
                "github_subpath": "/vpk-shop",
                "ensure_nojekyll": True,
                "create_netlify_redirects": True,
                "update_service_worker": True,
                "cache_version": "v2.0.0",
                "caching_strategy": "stale-while-revalidate",
            },
            self.backup_mgr,
            approve_sw_overwrite=True,
            confirmed=True,
        )
        self.assertIn(".nojekyll", res["written_files"])
        self.assertIn("_redirects", res["written_files"])
        self.assertIn("sw.js", res["written_files"])

    # 11. Local HTTP preview server (127.0.0.1 default, LAN permission gate, live GET)
    def test_11_local_server_localhost_and_lan_gate(self) -> None:
        srv = LocalPreviewServer()
        try:
            # LAN mode without explicit permission must raise PermissionError
            with self.assertRaises(PermissionError):
                srv.start(self.old_dir, port=18765, enable_lan=True, lan_permission_granted=False)

            st = srv.start(self.old_dir, port=18765, enable_lan=False)
            self.assertTrue(st["running"])
            self.assertEqual(st["bind_host"], "127.0.0.1")
            with urllib.request.urlopen(st["local_url"], timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                body = resp.read().decode("utf-8")
                self.assertIn("VPK Shop", body)
        finally:
            stopped = srv.stop()
            self.assertFalse(stopped["running"])

    # 12. Project persistence, ZIP export, single-file export, and StudioAPI bridge
    def test_12_profiles_exports_and_studio_api(self) -> None:
        api = StudioAPI(data_dir=str(self.data_dir))
        saved = api.save_project("Test Shop", str(self.old_dir), str(self.new_dir), "/test-shop")
        self.assertTrue(saved["ok"])

        # Simulate restart by instantiating a fresh ProjectManager on same VPK_Studio_Data
        pm2 = ProjectManager(data_dir=str(self.data_dir))
        loaded = pm2.get_project()
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["name"], "Test Shop")

        zip_out = self.base / "release_export.zip"
        exp = export_project_zip(self.old_dir, zip_out)
        self.assertTrue(exp["verified"])
        with zipfile.ZipFile(zip_out, "r") as zf:
            self.assertIsNone(zf.testzip())
            self.assertIn("index.html", zf.namelist())
            self.assertIn("പേജ്/വിവരങ്ങൾ.html", zf.namelist())

        single_out = self.base / "single_index.html"
        s_res = export_single_file(self.old_dir, "index.html", single_out)
        self.assertTrue(s_res["exported"])
        self.assertTrue(single_out.is_file())

        summary = generate_publish_summary(self.old_dir)
        self.assertTrue(summary["publish_ready"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

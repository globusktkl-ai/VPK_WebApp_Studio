"""Sample multi-page web project generators for automated testing."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Tuple

from PIL import Image


def _make_fake_jwt(role: str, iss: str = "supabase") -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    payload = base64.urlsafe_b64encode(json.dumps({"iss": iss, "role": role, "ref": "testproj"}).encode()).decode().rstrip("=")
    sig = base64.urlsafe_b64encode(b"signature_bytes_for_unit_test_123456").decode().rstrip("=")
    return f"{header}.{payload}.{sig}"


def _write_png(path: Path, color: Tuple[int, int, int, int], size: Tuple[int, int] = (64, 64)) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    img = Image.new("RGBA", size, color)
    img.save(path, format="PNG")


def create_rich_old_and_new_projects(base_dir: Path) -> Tuple[Path, Path]:
    """
    Create realistic OLD and NEW sample web applications containing:
    - Multiple nested HTML pages (including Malayalam Unicode filenames)
    - CSS stylesheets with url() and @import
    - JS modules, event listeners, localStorage, fetch(), dynamic navigation
    - JSON data files, raster PNG images, SVG icons
    - PWA manifest.json and sw.js
    - Supabase (legacy anon JWT + modern publishable), Firebase, Google Apps Script configs
    - Broken link + uncertain dynamic reference for dependency testing
    - 55+ total files to verify large-project comparison without low limits
    """
    old_dir = base_dir / "old_webapp"
    new_dir = base_dir / "new_webapp"
    old_dir.mkdir(parents=True, exist_ok=True)
    new_dir.mkdir(parents=True, exist_ok=True)

    anon_jwt = _make_fake_jwt("anon")

    # ---- OLD PROJECT ----
    (old_dir / "index.html").write_text(
        f"""<!DOCTYPE html>
<html lang="ml">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="theme-color" content="#0f172a">
  <title>VPK Shop - Home</title>
  <link rel="manifest" href="manifest.json">
  <link rel="stylesheet" href="css/main.css?v=1">
  <link rel="apple-touch-icon" href="assets/logo.png">
</head>
<body>
  <header id="siteHeader" class="top-nav">
    <img src="assets/logo.png" alt="Logo">
    <nav>
      <a href="pages/about.html#team">About</a>
      <a href="പേജ്/വിവരങ്ങൾ.html?lang=ml">മലയാളം വിവരങ്ങൾ</a>
      <a href="assets/missing-brochure.pdf">Brochure</a>
    </nav>
  </header>
  <form id="orderForm" action="/api/order" method="POST" onsubmit="return validateOrder()">
    <input id="customerName" required>
  </form>
  <script type="module" src="js/app.js"></script>
  <script>
    function validateOrder() {{
      localStorage.setItem('vpk_cart', '1');
      return true;
    }}
    document.getElementById('orderForm').addEventListener('submit', validateOrder);
    if ('serviceWorker' in navigator) {{
      navigator.serviceWorker.register('sw.js');
    }}
  </script>
</body>
</html>
""",
        encoding="utf-8",
    )

    (old_dir / "pages").mkdir(parents=True, exist_ok=True)
    (old_dir / "pages" / "about.html").write_text(
        """<!DOCTYPE html>
<html>
<head><title>About</title><link rel="stylesheet" href="../css/main.css"></head>
<body><h1 id="team">About Us</h1><a href="../index.html">Back</a></body>
</html>
""",
        encoding="utf-8",
    )

    # Malayalam Unicode folder and filename + image
    (old_dir / "പേജ്").mkdir(parents=True, exist_ok=True)
    (old_dir / "പേജ്" / "വിവരങ്ങൾ.html").write_text(
        """<!DOCTYPE html>
<html lang="ml">
<head><meta charset="UTF-8"><title>വിവരങ്ങൾ</title></head>
<body>
  <h1>കേരള സ്റ്റോർ</h1>
  <img src="../ചിത്രങ്ങൾ/ലോഗോ.png" alt="Malayalam Logo">
  <a href="../index.html">ഹോം</a>
</body>
</html>
""",
        encoding="utf-8",
    )
    _write_png(old_dir / "ചിത്രങ്ങൾ" / "ലോഗോ.png", (16, 185, 129, 255), (64, 64))
    _write_png(old_dir / "assets" / "logo.png", (56, 189, 248, 255), (128, 128))
    _write_png(old_dir / "assets" / "unused_banner.png", (200, 100, 50, 255), (32, 32))

    (old_dir / "css").mkdir(parents=True, exist_ok=True)
    (old_dir / "css" / "theme.css").write_text(":root { --brand: #0ea5e9; }\n", encoding="utf-8")
    (old_dir / "css" / "main.css").write_text(
        """@import "theme.css";
body { background-image: url('../assets/logo.png'); font-family: sans-serif; }
""",
        encoding="utf-8",
    )

    (old_dir / "data").mkdir(parents=True, exist_ok=True)
    (old_dir / "data" / "catalog.json").write_text(
        json.dumps({"items": [{"id": 1, "name": "ചായ"}]}, ensure_ascii=False),
        encoding="utf-8",
    )

    (old_dir / "js").mkdir(parents=True, exist_ok=True)
    (old_dir / "js" / "helpers.js").write_text(
        "export function formatINR(n) { return '₹' + n; }\n",
        encoding="utf-8",
    )
    (old_dir / "js" / "app.js").write_text(
        f"""import {{ formatINR }} from './helpers.js';

const SUPABASE_URL = 'https://keralashopdemo.supabase.co';
const SUPABASE_ANON = '{anon_jwt}';
const SUPABASE_PUB = 'sb_publishable_demoKey1234567890abcdef';
const FIREBASE_KEY = 'AIzaSyDemoPublicFirebaseWebKey1234567890';
const GAS_ENDPOINT = 'https://script.google.com/macros/s/AKfycbDemoDeploymentId123/exec';

function customBusinessCalculation(qty) {{
  return formatINR(qty * 99);
}}

async function loadCatalog(pageSlug) {{
  const res = await fetch('data/catalog.json');
  window.location.href = `pages/${{pageSlug}}.html`;
  return res.json();
}}

window.addEventListener('DOMContentLoaded', () => {{
  console.log(customBusinessCalculation(2));
}});
""",
        encoding="utf-8",
    )

    (old_dir / "manifest.json").write_text(
        json.dumps(
            {
                "name": "VPK Kerala Shop",
                "short_name": "VPKShop",
                "start_url": "./index.html",
                "display": "standalone",
                "icons": [{"src": "assets/logo.png", "sizes": "128x128", "type": "image/png"}],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    (old_dir / "sw.js").write_text(
        """const CACHE_NAME = 'old-custom-sw-v1';
self.addEventListener('install', (e) => { self.skipWaiting(); });
self.addEventListener('fetch', (e) => { e.respondWith(fetch(e.request)); });
""",
        encoding="utf-8",
    )

    # Create a legacy-only file that does NOT exist in NEW project (must remain preserved!)
    (old_dir / "legacy_invoice.html").write_text(
        "<!DOCTYPE html><html><head><title>Legacy Invoice</title></head><body>Invoice</body></html>",
        encoding="utf-8",
    )

    # Create a file that will be renamed in NEW project (same content hash)
    (old_dir / "notes_old.txt").write_text("Unique release notes content 2026-VPK\n", encoding="utf-8")

    # Add 45 extra catalog JSON files in OLD & NEW so total files > 55 (tests 50+ file support)
    (old_dir / "data" / "products").mkdir(parents=True, exist_ok=True)
    (new_dir / "data" / "products").mkdir(parents=True, exist_ok=True)
    for i in range(1, 46):
        payload = json.dumps({"sku": f"SKU-{i:03d}", "price": i * 10})
        (old_dir / "data" / "products" / f"p{i:03d}.json").write_text(payload, encoding="utf-8")
        (new_dir / "data" / "products" / f"p{i:03d}.json").write_text(payload, encoding="utf-8")

    # ---- NEW PROJECT (AI-Generated Replacement) ----
    # 1. Modified index.html that accidentally dropped manifest <link> (low-risk PWA preservation test)
    (new_dir / "index.html").write_text(
        """<!DOCTYPE html>
<html lang="ml">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>VPK Shop - Upgraded UI</title>
  <link rel="stylesheet" href="css/main.css?v=2">
</head>
<body>
  <header id="siteHeader" class="top-nav modern">
    <img src="assets/logo.png" alt="Logo">
    <nav>
      <a href="pages/about.html#team">About</a>
      <a href="പേജ്/വിവരങ്ങൾ.html?lang=ml">മലയാളം വിവരങ്ങൾ</a>
    </nav>
  </header>
  <form id="orderForm" action="/api/order" method="POST" onsubmit="return validateOrder()">
    <input id="customerName" required>
  </form>
  <script type="module" src="js/app.js"></script>
  <script>
    function validateOrder() {
      localStorage.setItem('vpk_cart', '1');
      return true;
    }
    document.getElementById('orderForm').addEventListener('submit', validateOrder);
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.register('sw.js');
    }
  </script>
</body>
</html>
""",
        encoding="utf-8",
    )

    # 2. Modified js/app.js where AI accidentally dropped customBusinessCalculation & backend config!
    (new_dir / "js").mkdir(parents=True, exist_ok=True)
    (new_dir / "js" / "app.js").write_text(
        """import { formatINR } from './helpers.js';
async function loadCatalog(pageSlug) {
  const res = await fetch('data/catalog.json');
  return res.json();
}
""",
        encoding="utf-8",
    )
    (new_dir / "js" / "helpers.js").write_text(
        "export function formatINR(n) { return '₹' + Number(n).toFixed(2); }\n",
        encoding="utf-8",
    )

    # 3. Binary image modified with new dimensions
    _write_png(new_dir / "assets" / "logo.png", (16, 185, 129, 255), (256, 256))

    # 4. Renamed file (identical hash to notes_old.txt)
    (new_dir / "notes_renamed.txt").write_text("Unique release notes content 2026-VPK\n", encoding="utf-8")

    # 5. Purely new page
    (new_dir / "pages").mkdir(parents=True, exist_ok=True)
    (new_dir / "pages" / "contact.html").write_text(
        "<!DOCTYPE html><html><head><title>Contact</title></head><body>Contact Us</body></html>",
        encoding="utf-8",
    )

    # 6. Manual remap candidate
    (new_dir / "pages" / "about_redesign.html").write_text(
        "<!DOCTYPE html><html><head><title>About V2</title></head><body><h1 id='team'>New About</h1></body></html>",
        encoding="utf-8",
    )

    return old_dir, new_dir

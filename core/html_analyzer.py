"""Read-only HTML analysis engine using BeautifulSoup (with stdlib fallback).

IMPORTANT: Analysis ONLY. Never re-serialize HTML documents via parser output to
preserve exact original formatting, comments, attributes, and script syntax.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple

try:
    from bs4 import BeautifulSoup  # type: ignore

    HAS_BS4 = True
except ImportError:
    HAS_BS4 = False


EVENT_ATTR_RE = re.compile(r"^on[a-z]+$", re.IGNORECASE)
JS_FUNC_RE = re.compile(
    r"(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(|"
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>",
    re.MULTILINE,
)
JS_LISTENER_RE = re.compile(
    r"""([A-Za-z0-9_$.()\[\]'"]+)\.addEventListener\s*\(\s*['"]([a-zA-Z0-9_:-]+)['"]""",
    re.MULTILINE,
)
JS_STORAGE_RE = re.compile(
    r"""(localStorage|sessionStorage)\.(getItem|setItem|removeItem|clear)\s*\(\s*(['"][^'"]+['"])?""",
    re.MULTILINE,
)
JS_FETCH_RE = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|delete|patch))\s*\(\s*([`'"]{1}[^`'"]+[`'"]{1})""",
    re.MULTILINE,
)
SW_REGISTER_RE = re.compile(
    r"""navigator\.serviceWorker\.register\s*\(\s*['"]([^'"]+)['"]""",
    re.MULTILINE,
)
CSS_URL_RE = re.compile(r"""url\(\s*['"]?([^'"\)]+)['"]?\s*\)""", re.IGNORECASE)
CSS_IMPORT_RE = re.compile(
    r"""@import\s+(?:url\()?\s*['"]([^'"]+)['"]\s*\)?""", re.IGNORECASE
)


class _StdlibDOMCollector(HTMLParser):
    """Lightweight read-only fallback collector when BeautifulSoup4 is unavailable."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: List[Tuple[str, Dict[str, str], str]] = []
        self._capture_tag: Optional[str] = None
        self._capture_attrs: Dict[str, str] = {}
        self._capture_buf: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v if v is not None else "") for k, v in attrs}
        if t in ("title", "script", "style"):
            self._capture_tag = t
            self._capture_attrs = attr_map
            self._capture_buf = []
        else:
            self.tags.append((t, attr_map, ""))

    def handle_data(self, data: str) -> None:
        if self._capture_tag is not None:
            self._capture_buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self._capture_tag == t:
            self.tags.append((t, self._capture_attrs, "".join(self._capture_buf)))
            self._capture_tag = None
            self._capture_attrs = {}
            self._capture_buf = []


def extract_js_signals(js_text: str) -> Dict[str, Any]:
    """Inspect JS code without modifying it for functions, listeners, storage, APIs, and SW."""
    functions: List[str] = []
    for m in JS_FUNC_RE.finditer(js_text):
        fn = m.group(1) or m.group(2)
        if fn and fn not in functions:
            functions.append(fn)

    listeners = [
        {"target": m.group(1).strip(), "event": m.group(2)}
        for m in JS_LISTENER_RE.finditer(js_text)
    ]

    storage_ops = [
        {
            "type": m.group(1),
            "method": m.group(2),
            "key": (m.group(3) or "").strip("'\"`"),
        }
        for m in JS_STORAGE_RE.finditer(js_text)
    ]

    api_calls = [m.group(1).strip("'\"`") for m in JS_FETCH_RE.finditer(js_text)]
    sw_registrations = [m.group(1) for m in SW_REGISTER_RE.finditer(js_text)]

    return {
        "functions": functions,
        "event_listeners": listeners,
        "storage_usage": storage_ops,
        "api_calls": api_calls,
        "service_worker_registrations": sw_registrations,
    }


def extract_css_signals(css_text: str) -> Dict[str, Any]:
    """Extract referenced URLs, @imports, CSS custom properties, and top-level selectors."""
    urls = [m.group(1).strip() for m in CSS_URL_RE.finditer(css_text)]
    imports = [m.group(1).strip() for m in CSS_IMPORT_RE.finditer(css_text)]
    variables = sorted(set(re.findall(r"--[a-zA-Z0-9_-]+", css_text)))
    # Strip comments before collecting rough selector inventory
    stripped = re.sub(r"/\*.*?\*/", "", css_text, flags=re.DOTALL)
    selectors = []
    for m in re.finditer(r"([^{}@;]+)\{", stripped):
        sel = " ".join(m.group(1).split())
        if sel and sel not in selectors:
            selectors.append(sel)
    return {
        "urls": urls,
        "imports": imports,
        "css_variables": variables,
        "selectors": selectors[:500],
    }


def analyze_html(html_text: str, rel_path: str = "") -> Dict[str, Any]:
    """
    Analyze an HTML document strictly in read-only mode.
    Returns structured metadata for dependency checking, comparison, and smart merge.
    """
    title = ""
    meta_tags: List[Dict[str, str]] = []
    scripts: List[Dict[str, Any]] = []
    stylesheets: List[str] = []
    inline_styles: List[str] = []
    links: List[Dict[str, str]] = []
    images: List[Dict[str, str]] = []
    forms: List[Dict[str, Any]] = []
    ids: List[str] = []
    classes: set[str] = set()
    inline_event_handlers: List[Dict[str, str]] = []
    pwa_refs: Dict[str, Any] = {
        "manifest": None,
        "apple_touch_icons": [],
        "favicons": [],
        "theme_color": None,
        "viewport": None,
        "service_worker_registrations": [],
    }
    external_dependencies: List[str] = []
    inline_js_chunks: List[str] = []

    def _record_external(url: str) -> None:
        if url.startswith(("http://", "https://", "//")):
            if url not in external_dependencies:
                external_dependencies.append(url)

    def _process_tag(tag_name: str, attrs: Dict[str, str], text: str = "") -> None:
        nonlocal title
        el_id = attrs.get("id", "").strip()
        if el_id and el_id not in ids:
            ids.append(el_id)

        cls_raw = attrs.get("class", "").strip()
        if cls_raw:
            for c in cls_raw.split():
                classes.add(c)

        for k, v in attrs.items():
            if EVENT_ATTR_RE.match(k):
                inline_event_handlers.append(
                    {"tag": tag_name, "id": el_id, "event": k.lower(), "handler": v}
                )

        if tag_name == "title" and not title:
            title = text.strip()
        elif tag_name == "meta":
            meta_tags.append(dict(attrs))
            name_attr = attrs.get("name", "").lower()
            if name_attr == "theme-color":
                pwa_refs["theme_color"] = attrs.get("content", "")
            elif name_attr == "viewport":
                pwa_refs["viewport"] = attrs.get("content", "")
        elif tag_name == "link":
            rel = attrs.get("rel", "").lower()
            href = attrs.get("href", "").strip()
            if href:
                _record_external(href)
                if "stylesheet" in rel:
                    stylesheets.append(href)
                elif "manifest" in rel:
                    pwa_refs["manifest"] = href
                elif "apple-touch-icon" in rel:
                    pwa_refs["apple_touch_icons"].append(href)
                elif "icon" in rel:
                    pwa_refs["favicons"].append(href)
                links.append({"tag": "link", "rel": rel, "href": href})
        elif tag_name == "a":
            href = attrs.get("href", "").strip()
            if href:
                _record_external(href)
                links.append({"tag": "a", "href": href, "id": el_id})
        elif tag_name == "script":
            src = attrs.get("src", "").strip()
            stype = attrs.get("type", "").strip()
            if src:
                _record_external(src)
                scripts.append({"src": src, "type": stype, "inline": False})
            else:
                scripts.append(
                    {
                        "src": None,
                        "type": stype,
                        "inline": True,
                        "length": len(text),
                    }
                )
                if text.strip():
                    inline_js_chunks.append(text)
        elif tag_name == "style":
            if text.strip():
                inline_styles.append(text)
        elif tag_name in ("img", "source", "video", "audio", "iframe"):
            src = attrs.get("src", "").strip()
            srcset = attrs.get("srcset", "").strip()
            poster = attrs.get("poster", "").strip()
            if src:
                _record_external(src)
                images.append({"tag": tag_name, "src": src, "alt": attrs.get("alt", "")})
            if poster:
                _record_external(poster)
                images.append({"tag": tag_name, "src": poster, "alt": "poster"})
            if srcset:
                for part in srcset.split(","):
                    candidate = part.strip().split(" ")[0].strip()
                    if candidate:
                        _record_external(candidate)
                        images.append({"tag": tag_name, "src": candidate, "alt": "srcset"})
        elif tag_name == "form":
            forms.append(
                {
                    "id": el_id,
                    "name": attrs.get("name", ""),
                    "action": attrs.get("action", ""),
                    "method": attrs.get("method", "GET").upper(),
                    "novalidate": "novalidate" in attrs,
                    "onsubmit": attrs.get("onsubmit", ""),
                }
            )

    parser_used = "beautifulsoup4" if HAS_BS4 else "html.parser"

    if HAS_BS4:
        soup = BeautifulSoup(html_text, "html.parser")
        for el in soup.find_all(True):
            raw_attrs: Dict[str, str] = {}
            for k, v in el.attrs.items():
                if isinstance(v, list):
                    raw_attrs[k.lower()] = " ".join(str(x) for x in v)
                else:
                    raw_attrs[k.lower()] = str(v)
            text = el.string if el.name in ("title", "script", "style") and el.string else ""
            if el.name in ("title", "script", "style") and not text:
                text = el.get_text()
            _process_tag(el.name.lower(), raw_attrs, text)
    else:
        collector = _StdlibDOMCollector()
        collector.feed(html_text)
        for tname, attrs, text in collector.tags:
            _process_tag(tname, attrs, text)

    combined_inline_js = "\n".join(inline_js_chunks)
    js_signals = extract_js_signals(combined_inline_js)
    pwa_refs["service_worker_registrations"] = js_signals["service_worker_registrations"]

    inline_css_signals = extract_css_signals("\n".join(inline_styles))

    return {
        "rel_path": rel_path,
        "parser_used": parser_used,
        "title": title,
        "meta_count": len(meta_tags),
        "scripts": scripts,
        "stylesheets": stylesheets,
        "inline_style_count": len(inline_styles),
        "inline_css_urls": inline_css_signals["urls"],
        "links": links,
        "images": images,
        "forms": forms,
        "ids": ids,
        "classes": sorted(classes),
        "inline_event_handlers": inline_event_handlers,
        "inline_js_signals": js_signals,
        "pwa": pwa_refs,
        "external_dependencies": external_dependencies,
        "has_doctype": "<!doctype" in html_text[:200].lower(),
        "has_viewport_meta": bool(pwa_refs["viewport"]),
    }

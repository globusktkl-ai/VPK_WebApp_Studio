"""Built-in local HTTP testing server with 127.0.0.1 default, explicit LAN gating, and QR generation."""

from __future__ import annotations

import base64
import functools
import io
import socket
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional

try:
    import qrcode  # type: ignore

    HAS_QRCODE = True
except ImportError:
    HAS_QRCODE = False

LAN_SECURITY_WARNING = (
    "WARNING: Enabling LAN mode binds the preview server to your local network interface "
    "(0.0.0.0). Any device connected to the same Wi-Fi/LAN will be able to access this "
    "project folder until you stop the server."
)

VIEWPORT_SIMULATION_NOTE = (
    "Note: iPhone and Android preview frames resize the desktop WebView viewport for layout "
    "checks only. They are NOT a real iOS Safari or Android Chrome device test."
)


def is_port_available(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, port))
            return True
        except OSError:
            return False


def find_available_port(start_port: int = 8765, host: str = "127.0.0.1", tries: int = 50) -> int:
    for p in range(start_port, start_port + tries):
        if is_port_available(p, host):
            return p
    raise RuntimeError(f"No available port found in range {start_port}-{start_port + tries - 1}.")


def detect_lan_ip() -> str:
    """Detect the local LAN IPv4 address without sending external traffic."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip:
            return ip
    except OSError:
        pass
    return "127.0.0.1"


def generate_qr_data_uri(url: str) -> Optional[str]:
    """Generate a base64 PNG QR code data URI when `qrcode` + Pillow are installed."""
    if not HAS_QRCODE:
        return None
    qr = qrcode.QRCode(version=None, box_size=8, border=2)
    qr.add_data(url)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/png;base64,{b64}"


class _QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def end_headers(self) -> None:
        # Disable aggressive browser caching during local preview testing
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        super().end_headers()


class LocalPreviewServer:
    """Thread-safe local HTTP preview server defaulting strictly to 127.0.0.1."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._directory: Optional[Path] = None
        self._host: str = "127.0.0.1"
        self._port: Optional[int] = None
        self._lan_enabled: bool = False
        self._lan_url: Optional[str] = None
        self._qr_data_uri: Optional[str] = None

    def start(
        self,
        project_path: str | Path,
        port: int = 8765,
        enable_lan: bool = False,
        lan_permission_granted: bool = False,
    ) -> Dict[str, Any]:
        root = Path(project_path).expanduser().resolve()
        if not root.is_dir():
            raise FileNotFoundError(f"Preview directory not found: {project_path}")

        if enable_lan and not lan_permission_granted:
            raise PermissionError(
                f"LAN mode requires explicit user permission. {LAN_SECURITY_WARNING}"
            )

        with self._lock:
            if self._server is not None:
                self._stop_unlocked()

            bind_host = "0.0.0.0" if enable_lan else "127.0.0.1"
            chosen_port = port if is_port_available(port, bind_host) else find_available_port(port, bind_host)

            handler_cls = functools.partial(_QuietHandler, directory=str(root))
            ThreadingHTTPServer.allow_reuse_address = True
            httpd = ThreadingHTTPServer((bind_host, chosen_port), handler_cls)

            thread = threading.Thread(
                target=httpd.serve_forever,
                kwargs={"poll_interval": 0.25},
                daemon=True,
                name="VPKLocalPreviewServer",
            )
            thread.start()

            self._server = httpd
            self._thread = thread
            self._directory = root
            self._host = bind_host
            self._port = chosen_port
            self._lan_enabled = enable_lan

            if enable_lan:
                lan_ip = detect_lan_ip()
                self._lan_url = f"http://{lan_ip}:{chosen_port}/"
                self._qr_data_uri = generate_qr_data_uri(self._lan_url)
            else:
                self._lan_url = None
                self._qr_data_uri = None

            return self._status_unlocked()

    def _stop_unlocked(self) -> None:
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            finally:
                self._server = None
                self._thread = None
                self._port = None
                self._lan_enabled = False
                self._lan_url = None
                self._qr_data_uri = None

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            self._stop_unlocked()
            return self._status_unlocked()

    def _status_unlocked(self) -> Dict[str, Any]:
        running = self._server is not None and self._port is not None
        local_url = f"http://127.0.0.1:{self._port}/" if running else None
        return {
            "running": running,
            "directory": str(self._directory) if self._directory else None,
            "bind_host": self._host if running else None,
            "port": self._port,
            "local_url": local_url,
            "lan_enabled": self._lan_enabled,
            "lan_url": self._lan_url,
            "qr_data_uri": self._qr_data_uri,
            "qr_library_available": HAS_QRCODE,
            "lan_warning": LAN_SECURITY_WARNING,
            "simulation_disclaimer": VIEWPORT_SIMULATION_NOTE,
        }

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return self._status_unlocked()

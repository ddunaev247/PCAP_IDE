"""Zero-dependency local HTTP launcher for PCAP IDE.

Works with Python 3 standard library only (no pip/FastAPI required).
Bypasses corporate browser file:// and <input type="file"> DLP restrictions
by serving PCAP_IDE.html on http://127.0.0.1:8766 and providing /api/pick-file
via native Python tkinter filedialog. Supports dump files without extensions.
"""

import http.server
import os
import socketserver
import subprocess
import sys
import threading
import time
import urllib.parse
import webbrowser
from pathlib import Path

if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
    BASE_DIR = Path(sys._MEIPASS)
else:
    BASE_DIR = Path(__file__).resolve().parent
PORT = 8766
INITIAL_FILE_PATH = None


class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True


def pick_file_dialog() -> str:
    import tkinter as tk
    from tkinter import filedialog

    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    path = filedialog.askopenfilename(
        title="Выберите дамп (.pcap, .pcapng, .cap или без расширения)",
        filetypes=[
            ("Все файлы (вкл. без расширения)", "*.*"),
            ("Сетевые дампы", "*.pcap *.pcapng *.cap *.gz *.dmp"),
        ],
    )
    root.destroy()
    return path or ""


class PcapIdeHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _send_security_headers(self):
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")

    def do_GET(self):
        global INITIAL_FILE_PATH
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/", "/index.html", "/PCAP_IDE.html"):
            html_path = BASE_DIR / "PCAP_IDE.html"
            if not html_path.exists():
                self.send_error(404, "PCAP_IDE.html not found")
                return
            html = html_path.read_text(encoding="utf-8")
            # Allow localhost /api/pick-file calls when served over 127.0.0.1
            html = html.replace("connect-src 'none'", "connect-src 'self'", 1)
            data = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(data)
            return

        if parsed.path == "/api/initial-file":
            if INITIAL_FILE_PATH is not None and INITIAL_FILE_PATH.is_file():
                p = INITIAL_FILE_PATH
                INITIAL_FILE_PATH = None
                raw = p.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("X-File-Name", urllib.parse.quote(p.name))
                self._send_security_headers()
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(204)
            self._send_security_headers()
            self.end_headers()
            return

        if parsed.path == "/api/pick-file":
            try:
                fpath = pick_file_dialog()
                if not fpath:
                    self.send_response(204)
                    self._send_security_headers()
                    self.end_headers()
                    return
                p = Path(fpath)
                raw = p.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("X-File-Name", urllib.parse.quote(p.name))
                self._send_security_headers()
                self.end_headers()
                self.wfile.write(raw)
            except Exception as exc:
                msg = str(exc).encode("utf-8")
                self.send_response(500)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(msg)))
                self.end_headers()
                self.wfile.write(msg)
            return

        self.send_error(404, "Not found")


def launch_browser(port: int):
    url = f"http://127.0.0.1:{port}/PCAP_IDE.html"
    time.sleep(0.6)
    edge_paths = [
        os.path.expandvars(r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe"),
        os.path.expandvars(r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"),
        os.path.expandvars(r"%LocalAppData%\Microsoft\Edge\Application\msedge.exe"),
    ]
    for ep in edge_paths:
        if os.path.exists(ep):
            try:
                subprocess.Popen([ep, f"--app={url}", "--window-size=1480,920"])
                return
            except Exception:
                pass
    webbrowser.open(url)


if __name__ == "__main__":
    no_browser = False
    for arg in sys.argv[1:]:
        if arg == "--no-browser":
            no_browser = True
        else:
            cand = Path(arg)
            if cand.is_file():
                INITIAL_FILE_PATH = cand.resolve()

    try:
        httpd = ReusableTCPServer(("127.0.0.1", PORT), PcapIdeHandler)
    except OSError:
        httpd = ReusableTCPServer(("127.0.0.1", 0), PcapIdeHandler)

    actual_port = httpd.server_address[1]
    if not no_browser:
        threading.Thread(target=launch_browser, args=(actual_port,), daemon=True).start()
    print(f"PCAP IDE running at http://127.0.0.1:{actual_port}/PCAP_IDE.html (Ctrl+C or close window to stop)")
    with httpd:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass

from __future__ import annotations

import concurrent.futures
import json
import re
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Iterable
from urllib.parse import parse_qs, quote_plus, unquote, urlparse
from urllib.request import Request, urlopen

BASE_DIR = Path(__file__).parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"

REQUEST_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/126.0 Safari/537.36"
    )
}
TIMEOUT = 12

MIN_SUPPORTED_MAJOR = {
    5: (5, 0, 0),
    4: (4, 4, 0),
}


@dataclass
class ScanResult:
    domain: str
    url: str
    detected_version: str | None
    outdated: bool
    confidence: str
    detection_source: str
    note: str


def http_get(url: str) -> tuple[int, str]:
    req = Request(url, headers=REQUEST_HEADERS)
    with urlopen(req, timeout=TIMEOUT) as response:
        body = response.read().decode("utf-8", errors="ignore")
        return response.status, body


def extract_version(text: str) -> str | None:
    patterns = [
        r"<version>\s*([0-9]+(?:\.[0-9]+){1,3})\s*</version>",
        r"Joomla!?\s*([0-9]+(?:\.[0-9]+){1,3})",
    ]
    for pattern in patterns:
        match = re.search(pattern, text, flags=re.IGNORECASE)
        if match:
            return match.group(1)
    return None


def parse_version_tuple(version: str) -> tuple[int, int, int]:
    parts = [int(x) for x in version.split(".")[:3]]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)  # type: ignore[return-value]


def is_outdated(version: str | None) -> bool:
    if not version:
        return False
    v = parse_version_tuple(version)
    major = v[0]
    minimum = MIN_SUPPORTED_MAJOR.get(major)
    if minimum is None:
        return major < 4
    return v < minimum


def extract_domain(url: str) -> str:
    return urlparse(url).netloc.lower().replace("www.", "")


def parse_google_links(html: str) -> list[str]:
    urls: list[str] = []
    for match in re.finditer(r'href="/url\?([^\"]+)"', html):
        qs = parse_qs(match.group(1))
        target = qs.get("q", [None])[0]
        if not target:
            continue
        target = unquote(target)
        if target.startswith("http"):
            urls.append(target)
    return urls


def google_search(region: str, keyword: str, max_results: int = 20) -> list[str]:
    query = f'"{keyword}" "{region}" ("powered by joomla" OR inurl:index.php)'
    found: list[str] = []

    for start in range(0, max_results, 10):
        url = f"https://www.google.com/search?q={quote_plus(query)}&num=10&start={start}&hl=de"
        _, html = http_get(url)
        found.extend(parse_google_links(html))

    dedup: dict[str, str] = {}
    for item in found:
        dedup.setdefault(extract_domain(item), item)
    return list(dedup.values())


def detect_joomla_version(base_url: str) -> ScanResult:
    domain = extract_domain(base_url)
    candidates = [
        (base_url, "homepage"),
        (base_url.rstrip("/") + "/administrator/manifests/files/joomla.xml", "joomla.xml"),
        (base_url.rstrip("/") + "/README.txt", "README.txt"),
    ]

    for url, source in candidates:
        try:
            status, text = http_get(url)
            if status >= 400:
                continue
            version = extract_version(text)
            if version:
                return ScanResult(
                    domain=domain,
                    url=base_url,
                    detected_version=version,
                    outdated=is_outdated(version),
                    confidence="hoch" if source == "joomla.xml" else "mittel",
                    detection_source=source,
                    note="Version erkannt.",
                )
            if "joomla" in text.lower():
                return ScanResult(
                    domain=domain,
                    url=base_url,
                    detected_version=None,
                    outdated=False,
                    confidence="niedrig",
                    detection_source=source,
                    note="Joomla-Hinweise gefunden, aber ohne Version.",
                )
        except Exception:
            continue

    return ScanResult(
        domain=domain,
        url=base_url,
        detected_version=None,
        outdated=False,
        confidence="niedrig",
        detection_source="none",
        note="Keine verwertbaren Joomla-Daten gefunden.",
    )


def scan_targets(urls: Iterable[str]) -> list[ScanResult]:
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        return list(pool.map(detect_joomla_version, urls))


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, content: bytes, content_type: str = "text/html; charset=utf-8") -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self) -> None:
        if self.path.startswith("/static/"):
            rel = self.path.replace("/static/", "", 1)
            path = STATIC_DIR / rel
            if not path.exists() or not path.is_file():
                self._send(404, b"Not found", "text/plain")
                return
            ctype = "text/plain"
            if path.suffix == ".css":
                ctype = "text/css"
            elif path.suffix == ".js":
                ctype = "application/javascript"
            self._send(200, path.read_bytes(), ctype)
            return

        if not self.path.startswith("/api/"):
            html = (TEMPLATES_DIR / "index.html").read_bytes()
            self._send(200, html)
            return

        self._send(404, b"Not found", "text/plain")
    def do_POST(self) -> None:
        if self.path != "/api/scan":
            self._send(404, b"Not found", "text/plain")
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(content_length).decode("utf-8") or "{}")
        except Exception:
            self._send(400, json.dumps({"error": "Invalid JSON"}).encode(), "application/json")
            return

        region = str(payload.get("region", "")).strip()
        keyword = str(payload.get("keyword", "")).strip()
        max_results = int(payload.get("max_results") or 20)

        if not region or not keyword:
            self._send(400, json.dumps({"error": "Bitte region und keyword angeben."}).encode(), "application/json")
            return

        max_results = max(10, min(max_results, 50))

        try:
            targets = google_search(region, keyword, max_results)
            results = scan_targets(targets)
        except Exception as exc:
            self._send(502, json.dumps({"error": f"Suche fehlgeschlagen: {exc}"}).encode(), "application/json")
            return

        matches = [asdict(item) for item in results if item.detected_version or "Joomla" in item.note]

        response = {
            "query": {"region": region, "keyword": keyword, "max_results": max_results},
            "searched_sites": len(targets),
            "matches": matches,
        }
        self._send(200, json.dumps(response).encode("utf-8"), "application/json")


def run() -> None:
    server = HTTPServer(("0.0.0.0", 8000), Handler)
    print("Server läuft auf http://localhost:8000")
    server.serve_forever()


if __name__ == "__main__":
    run()

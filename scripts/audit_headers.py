#!/usr/bin/env python3
"""Zero-dependency Python 3 HTTP AppSec regression auditor for VAPT Hardening Kit.

Verifies remediation of:
  - M3: Missing security headers (X-Frame-Options, CSP frame-ancestors, X-Content-Type-Options)
  - M2: Publicly exposed /.git/HEAD metadata
  - M1: Browsable directory listings ("Index of /")
  - V2 / V4 / V1: Unauthenticated POST access to sensitive /model/* endpoints (must return 401 or 403)

Includes `--self-test` mode that launches two ephemeral loopback (127.0.0.1:0) mock HTTP
servers (one intentionally vulnerable, one hardened), runs the full audit suite against both,
asserts exact FAIL/PASS detection for every check, and shuts down cleanly.
"""

from __future__ import annotations

import argparse
import http.client
import json
import re
import ssl
import sys
import threading
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterable
from urllib.parse import urlparse

DEFAULT_DIRS: tuple[str, ...] = (
    "/assets/",
    "/data/",
    "/vendor/",
)

DEFAULT_MODEL_ENDPOINTS: tuple[str, ...] = (
    "/model/item/updateItemDetails.php",
    "/model/customer/customerReportsSearchTableCreator.php",
    "/model/login/resetPassword.php",
)

GIT_HEAD_PATTERN = re.compile(r"(ref:\s*refs/|[0-9a-f]{40}\b)", re.IGNORECASE)
DIR_INDEX_PATTERN = re.compile(r"(index\s+of\s*/|parent\s+directory)", re.IGNORECASE)
CSP_FRAME_ANCESTORS_PATTERN = re.compile(r"(?:^|;)\s*frame-ancestors\s+([^;]+)", re.IGNORECASE)


@dataclass(frozen=True)
class CheckResult:
    check_id: str
    finding: str
    target: str
    passed: bool
    status_code: int | None
    detail: str


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: str


def _normalize_join(base_path: str, sub_path: str) -> str:
    clean_base = base_path.rstrip("/")
    clean_sub = sub_path if sub_path.startswith("/") else f"/{sub_path}"
    return f"{clean_base}{clean_sub}" or "/"


def _http_request(
    base_url: str,
    method: str,
    path: str,
    *,
    timeout: float = 5.0,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    insecure_tls: bool = False,
) -> HttpResponse:
    parsed = urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Unsupported or invalid target URL: {base_url}")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    req_path = _normalize_join(parsed.path, path)
    req_headers = {"User-Agent": "vapt-hardening-auditor/1.0"}
    if headers:
        req_headers.update(headers)

    conn: http.client.HTTPConnection
    if parsed.scheme == "https":
        context = ssl._create_unverified_context() if insecure_tls else ssl.create_default_context()
        conn = http.client.HTTPSConnection(parsed.hostname, port, timeout=timeout, context=context)
    else:
        conn = http.client.HTTPConnection(parsed.hostname, port, timeout=timeout)

    try:
        conn.request(method, req_path, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw_body = resp.read(65536)
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return HttpResponse(
            status=resp.status,
            headers=resp_headers,
            body=raw_body.decode("utf-8", errors="replace"),
        )
    finally:
        conn.close()


def check_security_headers(
    base_url: str,
    *,
    timeout: float = 5.0,
    insecure_tls: bool = False,
) -> list[CheckResult]:
    results: list[CheckResult] = []
    try:
        resp = _http_request(base_url, "GET", "/", timeout=timeout, insecure_tls=insecure_tls)
    except Exception as exc:  # noqa: BLE001
        for check_id, label in (
            ("M3-XFO", "X-Frame-Options"),
            ("M3-CSP", "Content-Security-Policy frame-ancestors"),
            ("M3-NOSNIFF", "X-Content-Type-Options"),
        ):
            results.append(
                CheckResult(
                    check_id=check_id,
                    finding="M3",
                    target="/",
                    passed=False,
                    status_code=None,
                    detail=f"Request failed while checking {label}: {exc}",
                )
            )
        return results

    # 1. X-Frame-Options
    xfo = resp.headers.get("x-frame-options", "").strip()
    xfo_ok = xfo.upper() in ("DENY", "SAMEORIGIN")
    results.append(
        CheckResult(
            check_id="M3-XFO",
            finding="M3",
            target="/",
            passed=xfo_ok,
            status_code=resp.status,
            detail=f"X-Frame-Options={xfo!r}" if xfo else "Missing X-Frame-Options header",
        )
    )

    # 2. Content-Security-Policy frame-ancestors
    csp = resp.headers.get("content-security-policy", "").strip()
    match = CSP_FRAME_ANCESTORS_PATTERN.search(csp) if csp else None
    if match:
        directive_val = match.group(1).strip()
        tokens = [t.lower() for t in directive_val.split()]
        csp_ok = bool(tokens) and "*" not in tokens and any(
            t in ("'none'", "'self'") or t.startswith("https://") for t in tokens
        )
        csp_detail = f"CSP frame-ancestors {directive_val!r}"
    else:
        csp_ok = False
        csp_detail = "Missing Content-Security-Policy frame-ancestors directive"
    results.append(
        CheckResult(
            check_id="M3-CSP",
            finding="M3",
            target="/",
            passed=csp_ok,
            status_code=resp.status,
            detail=csp_detail,
        )
    )

    # 3. X-Content-Type-Options: nosniff
    nosniff = resp.headers.get("x-content-type-options", "").strip()
    nosniff_ok = nosniff.lower() == "nosniff"
    results.append(
        CheckResult(
            check_id="M3-NOSNIFF",
            finding="M3",
            target="/",
            passed=nosniff_ok,
            status_code=resp.status,
            detail=f"X-Content-Type-Options={nosniff!r}" if nosniff else "Missing X-Content-Type-Options header",
        )
    )

    return results


def check_git_exposure(
    base_url: str,
    *,
    timeout: float = 5.0,
    insecure_tls: bool = False,
) -> CheckResult:
    target = "/.git/HEAD"
    try:
        resp = _http_request(base_url, "GET", target, timeout=timeout, insecure_tls=insecure_tls)
    except Exception as exc:  # noqa: BLE001
        return CheckResult(
            check_id="M2-GIT",
            finding="M2",
            target=target,
            passed=False,
            status_code=None,
            detail=f"Request failed: {exc}",
        )

    leaked = bool(GIT_HEAD_PATTERN.search(resp.body))
    passed = resp.status in (403, 404) and not leaked
    detail = (
        f"Blocked with HTTP {resp.status}"
        if passed
        else f"Exposed /.git/HEAD (HTTP {resp.status}, git_signature_detected={leaked})"
    )
    return CheckResult(
        check_id="M2-GIT",
        finding="M2",
        target=target,
        passed=passed,
        status_code=resp.status,
        detail=detail,
    )


def check_directory_listings(
    base_url: str,
    directories: Iterable[str] = DEFAULT_DIRS,
    *,
    timeout: float = 5.0,
    insecure_tls: bool = False,
) -> list[CheckResult]:
    results: list[CheckResult] = []
    for path in directories:
        clean_path = path if path.startswith("/") else f"/{path}"
        check_id = f"M1-DIR:{clean_path}"
        try:
            resp = _http_request(base_url, "GET", clean_path, timeout=timeout, insecure_tls=insecure_tls)
        except Exception as exc:  # noqa: BLE001
            results.append(
                CheckResult(
                    check_id=check_id,
                    finding="M1",
                    target=clean_path,
                    passed=False,
                    status_code=None,
                    detail=f"Request failed: {exc}",
                )
            )
            continue

        is_listing = resp.status == 200 and bool(DIR_INDEX_PATTERN.search(resp.body))
        passed = not is_listing and resp.status in (200, 403, 404)
        if is_listing:
            detail = f"Browsable directory listing exposed (HTTP {resp.status}, matched 'Index of /')"
        elif resp.status in (403, 404):
            detail = f"Directory access blocked (HTTP {resp.status})"
        else:
            detail = f"No directory index listing detected (HTTP {resp.status})"

        results.append(
            CheckResult(
                check_id=check_id,
                finding="M1",
                target=clean_path,
                passed=passed,
                status_code=resp.status,
                detail=detail,
            )
        )
    return results


def check_unauthenticated_model_posts(
    base_url: str,
    endpoints: Iterable[str] = DEFAULT_MODEL_ENDPOINTS,
    *,
    timeout: float = 5.0,
    insecure_tls: bool = False,
) -> list[CheckResult]:
    results: list[CheckResult] = []
    probe_body = b"audit_probe=1"
    probe_headers = {"Content-Type": "application/x-www-form-urlencoded"}

    for endpoint in endpoints:
        clean_ep = endpoint if endpoint.startswith("/") else f"/{endpoint}"
        check_id = f"V2-POST:{clean_ep}"
        try:
            resp = _http_request(
                base_url,
                "POST",
                clean_ep,
                timeout=timeout,
                body=probe_body,
                headers=probe_headers,
                insecure_tls=insecure_tls,
            )
        except Exception as exc:  # noqa: BLE001
            results.append(
                CheckResult(
                    check_id=check_id,
                    finding="V2",
                    target=clean_ep,
                    passed=False,
                    status_code=None,
                    detail=f"Request failed: {exc}",
                )
            )
            continue

        passed = resp.status in (401, 403)
        detail = (
            f"Unauthenticated POST rejected (HTTP {resp.status})"
            if passed
            else f"Expected HTTP 401/403 for unauthenticated POST, got HTTP {resp.status}"
        )
        results.append(
            CheckResult(
                check_id=check_id,
                finding="V2",
                target=clean_ep,
                passed=passed,
                status_code=resp.status,
                detail=detail,
            )
        )
    return results


def run_audit(
    base_url: str,
    *,
    directories: Iterable[str] = DEFAULT_DIRS,
    model_endpoints: Iterable[str] = DEFAULT_MODEL_ENDPOINTS,
    timeout: float = 5.0,
    insecure_tls: bool = False,
) -> list[CheckResult]:
    results: list[CheckResult] = []
    results.extend(check_security_headers(base_url, timeout=timeout, insecure_tls=insecure_tls))
    results.append(check_git_exposure(base_url, timeout=timeout, insecure_tls=insecure_tls))
    results.extend(
        check_directory_listings(base_url, directories, timeout=timeout, insecure_tls=insecure_tls)
    )
    results.extend(
        check_unauthenticated_model_posts(
            base_url, model_endpoints, timeout=timeout, insecure_tls=insecure_tls
        )
    )
    return results


def _print_report(target_label: str, results: list[CheckResult], as_json: bool = False) -> None:
    all_passed = all(r.passed for r in results)
    if as_json:
        payload = {
            "target": target_label,
            "passed": all_passed,
            "passed_count": sum(1 for r in results if r.passed),
            "total_count": len(results),
            "checks": [asdict(r) for r in results],
        }
        print(json.dumps(payload, indent=2))
        return

    print(f"=== AppSec Regression Audit: {target_label} ===")
    for r in results:
        tag = "PASS" if r.passed else "FAIL"
        code = str(r.status_code) if r.status_code is not None else "ERR"
        print(f"  [{tag}] {r.check_id:<48} (HTTP {code:>3}) {r.detail}")
    summary = "PASS" if all_passed else "FAIL"
    print(
        f"Result: {summary} ({sum(1 for r in results if r.passed)}/{len(results)} checks passed)\n"
    )


# ------------------------------------------------------------------------------
# Self-Test Harness: Dual Ephemeral Loopback Mock Servers (Vulnerable vs Hardened)
# ------------------------------------------------------------------------------


class _VulnerableMockHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/.git/HEAD":
            body = b"ref: refs/heads/main\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path in DEFAULT_DIRS:
            body = (
                f"<html><head><title>Index of {self.path}</title></head>"
                f"<body><h1>Index of {self.path}</h1>"
                f"<a href='../'>Parent Directory</a></body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        body = b"<html><body>Legacy Inventory App (Unprotected)</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        content_len = int(self.headers.get("Content-Length", "0"))
        if content_len > 0:
            self.rfile.read(content_len)
        body = b'{"status":"ok","warning":"unauthenticated mutation succeeded"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _HardenedMockHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send_security_headers(self) -> None:
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/.git/HEAD" or self.path in DEFAULT_DIRS:
            body = b"Forbidden"
            self.send_response(403)
            self._send_security_headers()
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        body = b"<html><body>Hardened Inventory App</body></html>"
        self.send_response(200)
        self._send_security_headers()
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        content_len = int(self.headers.get("Content-Length", "0"))
        if content_len > 0:
            self.rfile.read(content_len)

        # Exercise both 401 and 403 rejection codes across protected /model/ endpoints.
        status_code = 403 if self.path.endswith("resetPassword.php") else 401
        body = json.dumps(
            {"status": "error", "code": status_code, "message": "Authentication required."}
        ).encode("utf-8")
        self.send_response(status_code)
        self._send_security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def run_self_test(as_json: bool = False) -> int:
    vuln_server = ThreadingHTTPServer(("127.0.0.1", 0), _VulnerableMockHandler)
    hard_server = ThreadingHTTPServer(("127.0.0.1", 0), _HardenedMockHandler)

    vuln_port = vuln_server.server_address[1]
    hard_port = hard_server.server_address[1]

    vuln_thread = threading.Thread(target=vuln_server.serve_forever, daemon=True)
    hard_thread = threading.Thread(target=hard_server.serve_forever, daemon=True)

    try:
        vuln_thread.start()
        hard_thread.start()

        vuln_url = f"http://127.0.0.1:{vuln_port}"
        hard_url = f"http://127.0.0.1:{hard_port}"

        vuln_results = run_audit(vuln_url, timeout=3.0)
        hard_results = run_audit(hard_url, timeout=3.0)

        if not as_json:
            _print_report(f"SELF-TEST VULNERABLE MOCK ({vuln_url})", vuln_results)
            _print_report(f"SELF-TEST HARDENED MOCK ({hard_url})", hard_results)

        errors: list[str] = []
        expected_check_ids = [
            "M3-XFO",
            "M3-CSP",
            "M3-NOSNIFF",
            "M2-GIT",
            *(f"M1-DIR:{d}" for d in DEFAULT_DIRS),
            *(f"V2-POST:{ep}" for ep in DEFAULT_MODEL_ENDPOINTS),
        ]

        vuln_map = {r.check_id: r for r in vuln_results}
        hard_map = {r.check_id: r for r in hard_results}

        for cid in expected_check_ids:
            if cid not in vuln_map:
                errors.append(f"Vulnerable audit missing expected check {cid}")
            elif vuln_map[cid].passed:
                errors.append(f"Vulnerable mock unexpectedly PASSED {cid}: {vuln_map[cid].detail}")

            if cid not in hard_map:
                errors.append(f"Hardened audit missing expected check {cid}")
            elif not hard_map[cid].passed:
                errors.append(f"Hardened mock unexpectedly FAILED {cid}: {hard_map[cid].detail}")

        if as_json:
            print(
                json.dumps(
                    {
                        "self_test_passed": not errors,
                        "expected_checks": len(expected_check_ids),
                        "vulnerable_failed_count": sum(1 for r in vuln_results if not r.passed),
                        "hardened_passed_count": sum(1 for r in hard_results if r.passed),
                        "assertion_errors": errors,
                    },
                    indent=2,
                )
            )
        elif errors:
            print("[SELF-TEST FAIL] Assertion failures:")
            for err in errors:
                print(f"  - {err}")
        else:
            print(
                f"[SELF-TEST PASS] All {len(expected_check_ids)} checks detected FAIL on "
                f"vulnerable mock and PASS on hardened mock."
            )

        return 0 if not errors else 1
    finally:
        vuln_server.shutdown()
        vuln_server.server_close()
        hard_server.shutdown()
        hard_server.server_close()
        vuln_thread.join(timeout=2.0)
        hard_thread.join(timeout=2.0)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="HTTP AppSec regression auditor for VAPT Hardening Kit (M1-M3, V2)."
    )
    parser.add_argument(
        "target_url",
        nargs="?",
        help="Base target URL to audit (e.g. http://127.0.0.1:8080/inventory)",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Spin up ephemeral vulnerable + hardened loopback servers and verify detection accuracy.",
    )
    parser.add_argument(
        "--dirs",
        nargs="+",
        default=list(DEFAULT_DIRS),
        help="Directory paths to probe for M1 directory listings.",
    )
    parser.add_argument(
        "--model-endpoints",
        nargs="+",
        default=list(DEFAULT_MODEL_ENDPOINTS),
        help="Sensitive /model/ endpoints to probe with unauthenticated POST (V2).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Per-request HTTP socket timeout in seconds (default: 5.0).",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Skip TLS certificate verification for isolated self-signed lab targets.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON audit report.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.self_test:
        return run_self_test(as_json=args.json)

    if not args.target_url:
        print("[ERROR] Provide a target_url or pass --self-test.", file=sys.stderr)
        return 2

    results = run_audit(
        args.target_url,
        directories=args.dirs,
        model_endpoints=args.model_endpoints,
        timeout=args.timeout,
        insecure_tls=args.insecure,
    )
    _print_report(args.target_url, results, as_json=args.json)
    return 0 if all(r.passed for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())

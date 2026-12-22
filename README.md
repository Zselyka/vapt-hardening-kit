# VAPT Hardening Kit — PHP / Apache Reference Remediation Pack


<!-- gkh-badges -->
[![CI](https://github.com/Zselyka/vapt-hardening-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/Zselyka/vapt-hardening-kit/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/Zselyka/vapt-hardening-kit?style=flat-square&color=1F4E79)](https://github.com/Zselyka/vapt-hardening-kit/releases) [![License: MIT](https://img.shields.io/badge/License-MIT-374151.svg?style=flat-square)](./LICENSE) ![PHP](https://img.shields.io/badge/PHP-8.1%2B%20%7C%20Apache%202.4-4F5D95?style=flat-square) [![Writeup](https://img.shields.io/badge/Case%20Study-khgan.com-1F4E79?style=flat-square)](https://khgan.com/writing/vapt-web-app-security-audit/)

> **Companion Technical Case Study**: [Grey-Box Web VAPT & Hardening Writeup](https://khgan.com/writing/vapt-web-app-security-audit/) · **Security Policy**: [`SECURITY.md`](./SECURITY.md)

This reference remediation kit converts every confirmed vulnerability (**V1–V8** plus automated infrastructure findings **M1–M3**) from a grey-box/white-box VAPT assessment of a legacy PHP/MySQL Inventory Management System into concrete, zero-dependency PHP 8.1+, Apache 2.4, and Python 3 regression controls.

> **Scope Note**: Designed as a drop-in hardening blueprint for legacy LAMP applications verified inside an isolated RFC 1918 laboratory network. All secrets, hostnames, and database credentials are parameterized via environment variables—zero hardcoded credentials exist in this kit.

---

## Vulnerability-to-Patch Traceability Matrix (7 Components → V1–V8 & M1–M3)

| Finding ID | Vulnerability | OWASP Top 10:2025 | CVSS v3.1 | Remediation File(s) | Primary Control Implemented |
| :--- | :--- | :--- | :-: | :--- | :--- |
| **V1** | Unauthenticated password reset (arbitrary account takeover) | A07 Authentication Failures | **9.8** | `secure_password.php`, `auth_guard.php`, `rate_limiter.php`, `audit_logger.php` | Cryptographic 256-bit single-use reset tokens (SHA-256 hashed at rest, 15-min TTL, `SELECT ... FOR UPDATE`), sliding-window reset throttling (`Retry-After`), and hash-chained `auth.password_reset` logs |
| **V2** | Missing authentication on all backend `/model/*` endpoints | A01 Broken Access Control | **9.1** | `auth_guard.php`, `scripts/audit_headers.py` | Deny-by-default `AuthGuard::requireAuth()` enforcing valid session, RBAC role allowlist, HTTP verb check, and synchronizer CSRF token; verified via automated unauthenticated `POST` probes |
| **V3** | Unauthenticated price & stock parameter tampering | A01 Broken Access Control / A06 Insecure Design | **8.2** | `auth_guard.php`, `audit_logger.php` | `AuthGuard::validateInventoryMutation()` enforcing pricing-role separation, positive unit-price bounds, single-request delta limits, non-negative stock, and tamper-evident `inventory.price_mutated` logging |
| **V4** | Sensitive business/customer data exposure via unauthenticated report endpoints | A01 Broken Access Control / A04 Cryptographic Failures | **7.5** | `auth_guard.php`, `scripts/audit_headers.py` | Mandatory session + role enforcement on every `*ReportsSearchTableCreator.php` endpoint returning HTTP `401`/`403` JSON on unauthenticated calls |
| **V5** | Weak unsalted MD5 password storage (`~5.7M H/s` single-thread crack) | A04 Cryptographic Failures | **7.5** | `secure_password.php`, `rate_limiter.php`, `audit_logger.php` | Argon2id (`64 MiB`, `t=3`, `p=1`) with bcrypt fallback + `verifyAndMigrate()` transparent upgrade on next valid login, paired with brute-force sliding-window throttling & `auth.login_failed` logging |
| **V6** | Unauthenticated user self-registration & registration abuse | A07 Authentication Failures | **6.5** | `auth_guard.php`, `rate_limiter.php` | Restricts `register.php` to `AuthGuard::requireAuth(['admin'], ['POST'])` plus SQLite WAL sliding-window per-IP/per-identifier registration throttling |
| **V7** | Insecure file upload (accepts PHP code disguised as `.jpg`) | A02 Security Misconfiguration | **6.3** | `secure_upload.php`, `apache_hardening.conf`, `audit_logger.php` | `finfo` magic-byte MIME allowlist + `getimagesize()` dimension/type checks + GD re-encoding + CSPRNG filenames outside `DOCUMENT_ROOT` + `php_flag engine off` + `upload.rejected` forensic logging |
| **V8** | Hardcoded DB credentials, verbose errors, and exposed `.git` repository | A02 Security Misconfiguration | **5.3** | `apache_hardening.conf`, `auth_guard.php` | Root-owned `0600` Apache `SetEnv` secrets include outside `DocumentRoot`, `display_errors Off`, non-verbose JSON denials, blocked `.git`/dotfiles/internal `/inc/` |
| **M1** | Browsable web directories (`Index of /`) | A02 Security Misconfiguration | **5.3** | `apache_hardening.conf`, `secure_upload.php`, `scripts/audit_headers.py` | `Options -Indexes` + out-of-webroot uploads + automated directory-listing regression probe |
| **M2** | Publicly readable `/.git/HEAD` repository metadata | A02 Security Misconfiguration | **5.3** | `apache_hardening.conf`, `scripts/audit_headers.py` | `<DirectoryMatch "/\.(git\|svn\|hg)"> Require all denied` + automated `/.git/HEAD` exposure check |
| **M3** | Missing anti-clickjacking & MIME-sniffing headers | A02 Security Misconfiguration | **4.3** | `apache_hardening.conf`, `scripts/audit_headers.py` | `X-Frame-Options: DENY`, CSP `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff` + automated header auditor |

---

## Kit Contents (7 Components)

```text
vapt-hardening-kit/
├── auth_guard.php           # 1. Centralized session hardening, RBAC, CSRF & inventory bounds guard (V2, V3, V4, V6, V8)
├── secure_password.php      # 2. Argon2id/bcrypt hashing, legacy MD5 migration, single-use reset tokens (V1, V5)
├── secure_upload.php        # 3. Magic-byte + getimagesize() + GD re-encoding + out-of-webroot asset storage (V7, M1)
├── rate_limiter.php         # 4. SQLite WAL SlidingWindowRateLimiter with atomic transactions & Retry-After (V1, V5, V6)
├── audit_logger.php         # 5. TamperEvidentAuditLogger with SHA-256 hash-chained JSONL & verifyChain() (V1, V3, V5, V7)
├── apache_hardening.conf    # 6. Apache 2.4 VirtualHost hardening (.git block, -Indexes, headers, PHP lockout) (V7, V8, M1–M3)
├── scripts/
│   └── audit_headers.py     # 7. Zero-dependency Python 3 HTTP AppSec regression auditor + --self-test (V2, M1–M3)
└── README.md
```

---

## Database Schema Extension (Required for V1)

Create the `password_reset_tokens` table so reset tokens are hashed at rest, single-use, and time-bounded:

```sql
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id     INT NOT NULL,
    token_hash  CHAR(64) NOT NULL,
    expires_at  DATETIME NOT NULL,
    used_at     DATETIME NULL DEFAULT NULL,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_token_hash (token_hash),
    INDEX idx_user_active (user_id, used_at, expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
```

---

## Endpoint Integration Blueprints (Before → After)

### 1. Throttled Login & Password Reset with Tamper-Evident Audit Logging (`rate_limiter.php` + `audit_logger.php`)

```php
<?php
declare(strict_types=1);

require_once __DIR__ . '/../../security/auth_guard.php';
require_once __DIR__ . '/../../security/rate_limiter.php';
require_once __DIR__ . '/../../security/audit_logger.php';
require_once __DIR__ . '/../../security/secure_password.php';

use VaptHardening\Security\AuthGuard;
use VaptHardening\Security\SecurePassword;
use VaptHardening\Security\SlidingWindowRateLimiter;
use VaptHardening\Security\TamperEvidentAuditLogger;

$audit = new TamperEvidentAuditLogger('/var/log/inventory/security-audit.jsonl');
$limiter = SlidingWindowRateLimiter::fromSqliteFile('/var/lib/inventory-state/rate_limits.sqlite');

$clientIp = (string) ($_SERVER['REMOTE_ADDR'] ?? 'unknown');
$username = trim((string) ($_POST['loginUsername'] ?? ''));

// Enforces per-IP (20/5m) and per-identifier (5/5m) budgets; emits HTTP 429 + Retry-After on abuse
$limiter->enforce('login', $clientIp, $username, $audit);

// ... fetch user row and verify via SecurePassword::verifyAndMigrate(...) ...
if (!$authenticated) {
    $audit->logLoginFailed($username, $clientIp);
    AuthGuard::deny(401, 'Invalid username or password.');
}

// Clear per-identifier brute-force budget on successful authentication
$limiter->resetBucket('login', 'identifier', $username);
```

### 2. Verifying Forensic Log Chain Integrity (`TamperEvidentAuditLogger::verifyChain`)

```php
<?php
declare(strict_types=1);

require_once __DIR__ . '/audit_logger.php';

use VaptHardening\Security\TamperEvidentAuditLogger;

$report = TamperEvidentAuditLogger::verifyChain('/var/log/inventory/security-audit.jsonl');
if (!$report['valid']) {
    error_log(sprintf(
        '[ALERT] Audit log tampering detected at line %s: %s',
        (string) ($report['broken_at_line'] ?? 'N/A'),
        (string) ($report['error'] ?? 'unknown')
    ));
    exit(1);
}
```

### 3. Protecting Backend Endpoints & Blocking Price Tampering (`model/item/updateItemDetails.php`)

```php
<?php
declare(strict_types=1);

require_once __DIR__ . '/../../security/auth_guard.php';
require_once __DIR__ . '/../../security/audit_logger.php';
require_once __DIR__ . '/../../inc/config/db.php';

use VaptHardening\Security\AuthGuard;
use VaptHardening\Security\TamperEvidentAuditLogger;

$audit = new TamperEvidentAuditLogger('/var/log/inventory/security-audit.jsonl');

// 1. Deny-by-default session, RBAC, verb, and CSRF enforcement (fixes V2 & V4)
$actor = AuthGuard::requireAuth(
    allowedRoles: ['admin', 'inventory_manager', 'pricing_manager'],
    allowedMethods: ['POST'],
    requireCsrf: true
);

// 2. Fetch current catalog record via prepared statement (preserving SQLi resistance)
$itemNumber = trim((string) ($_POST['itemNumber'] ?? ''));
$stmt = $conn->prepare('SELECT unitPrice, stock FROM item WHERE itemNumber = :itemNumber LIMIT 1');
$stmt->execute([':itemNumber' => $itemNumber]);
$current = $stmt->fetch(PDO::FETCH_ASSOC);

if (!is_array($current)) {
    AuthGuard::deny(404, 'Item not found.');
}

// 3. Enforce price authorization and stock bounds (fixes V3)
$validated = AuthGuard::validateInventoryMutation(
    actor: $actor,
    currentUnitPrice: (float) $current['unitPrice'],
    currentStock: (int) $current['stock'],
    submittedPrice: $_POST['itemDetailsUnitPrice'] ?? null,
    submittedQuantityDelta: $_POST['itemDetailsQuantity'] ?? 0,
    submittedDiscount: $_POST['itemDetailsDiscount'] ?? 0
);

// 4. Commit parameterized update and append hash-chained audit record
$update = $conn->prepare(
    'UPDATE item
        SET unitPrice = :unitPrice, stock = :stock, discount = :discount
      WHERE itemNumber = :itemNumber'
);
$update->execute([
    ':unitPrice'  => $validated['unit_price'],
    ':stock'      => $validated['new_stock'],
    ':discount'   => $validated['discount'],
    ':itemNumber' => $itemNumber,
]);

$audit->logInventoryPriceMutated(
    actor: $actor['username'],
    itemNumber: $itemNumber,
    oldPrice: (float) $current['unitPrice'],
    newPrice: $validated['unit_price']
);
```

### 4. Environment-Driven PDO Database Loader (`inc/config/db.php` — Fixes V8)

Replace hardcoded credentials inside `inc/config/constants.php` with Apache `SetEnv` / environment variables loaded at runtime:

```php
<?php
declare(strict_types=1);

$dbHost = getenv('INVENTORY_DB_HOST') ?: '127.0.0.1';
$dbName = getenv('INVENTORY_DB_NAME') ?: 'shop_inventory';
$dbUser = getenv('INVENTORY_DB_USER');
$dbPass = getenv('INVENTORY_DB_PASS');

if (!is_string($dbUser) || !is_string($dbPass) || $dbUser === '') {
    error_log('[FATAL] Database credentials missing from environment.');
    http_response_code(500);
    exit('Service temporarily unavailable.');
}

$dsn = sprintf('mysql:host=%s;dbname=%s;charset=utf8mb4', $dbHost, $dbName);
$conn = new PDO($dsn, $dbUser, $dbPass, [
    PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    PDO::ATTR_EMULATE_PREPARES   => false,
]);
```

---

## Automated AppSec Regression Verification (`scripts/audit_headers.py`)

Run the zero-dependency self-test harness locally (spins up ephemeral vulnerable + hardened loopback mock servers on `127.0.0.1:0`, validates every M1–M3 and V2 detector, and shuts down cleanly):

```bash
python3 scripts/audit_headers.py --self-test
```

Run the full regression audit against a live staging or isolated lab deployment (returns exit code `0` on full pass, `1` if any regression is found):

```bash
python3 scripts/audit_headers.py "http://<LAB_TARGET>/inventory"
python3 scripts/audit_headers.py "http://<LAB_TARGET>/inventory" --json
```

### Manual `curl` Spot-Checks (V1 & V7)

```bash
# 1. Confirm V1 fix — unauthenticated password reset must return HTTP 401/403 (and 429 on flood)
curl -i -s -X POST "http://<LAB_TARGET>/inventory/model/login/resetPassword.php" \
  --data "resetPasswordUsername=guest&resetPasswordPassword1=TestReset#2026!&resetPasswordPassword2=TestReset#2026!"

# 2. Confirm V7 fix — disguised PHP file must be rejected by finfo + getimagesize()
printf '<?php echo "probe"; ?>' > /tmp/fake_image.jpg
curl -i -s -X POST "http://<LAB_TARGET>/inventory/model/image/updateImage.php" \
  -H "Cookie: INV_SID=<VALID_SESSION>" -H "X-CSRF-Token: <VALID_TOKEN>" \
  -F "itemImageItemNumber=1" -F "itemImageFile=@/tmp/fake_image.jpg"
```

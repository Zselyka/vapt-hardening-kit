<?php

declare(strict_types=1);

namespace VaptHardening\Security;

/**
 * Centralized authentication, RBAC, CSRF, and business-logic guard for legacy LAMP endpoints.
 *
 * Mitigates:
 *  - V2 (OWASP A01, CVSS 9.1): Missing authentication on /model/* backend endpoints
 *  - V3 (OWASP A01/A06, CVSS 8.2): Unauthenticated price & stock parameter tampering
 *  - V4 (OWASP A01/A04, CVSS 7.5): Sensitive data exposure via unauthenticated report endpoints
 *  - V6 (OWASP A07, CVSS 6.5): Unauthenticated self-registration
 *  - V8 (OWASP A02, CVSS 5.3): Verbose server error disclosure
 */
final class AuthGuard
{
    private const SESSION_IDLE_TTL = 1800;      // 30 minutes idle timeout
    private const SESSION_ABSOLUTE_TTL = 28800; // 8 hours absolute session lifetime
    private const SESSION_ROTATE_INTERVAL = 900; // Rotate session ID every 15 minutes
    private const CSRF_SESSION_KEY = '_csrf_token';

    /**
     * Bootstraps a hardened PHP session with strict cookie flags and timeout enforcement.
     */
    public static function startSecureSession(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            return;
        }

        $isHttps = self::isHttpsRequest();
        $requireHttps = filter_var(
            getenv('APP_REQUIRE_HTTPS') ?: 'false',
            FILTER_VALIDATE_BOOLEAN
        );

        if ($requireHttps && !$isHttps) {
            self::deny(403, 'TLS is required for authenticated requests.');
        }

        ini_set('session.use_strict_mode', '1');
        ini_set('session.use_only_cookies', '1');
        ini_set('session.use_trans_sid', '0');
        ini_set('session.cookie_httponly', '1');
        ini_set('session.cookie_samesite', 'Strict');

        session_name($isHttps ? '__Host-INV_SID' : 'INV_SID');

        session_set_cookie_params([
            'lifetime' => 0,
            'path'     => '/',
            'domain'   => '',
            'secure'   => $isHttps,
            'httponly' => true,
            'samesite' => 'Strict',
        ]);

        session_start();
        self::enforceSessionFreshness();
    }

    /**
     * Establishes an authenticated session after credential verification, defeating session fixation.
     */
    public static function establishAuthenticatedSession(
        int $userId,
        string $username,
        string $role
    ): void {
        self::startSecureSession();
        session_regenerate_id(true);

        $now = time();
        $_SESSION['authenticated'] = true;
        $_SESSION['user_id']       = $userId;
        $_SESSION['username']      = $username;
        $_SESSION['role']          = $role;
        $_SESSION['created_at']    = $now;
        $_SESSION['last_seen_at']  = $now;
        $_SESSION['rotated_at']    = $now;
        $_SESSION[self::CSRF_SESSION_KEY] = bin2hex(random_bytes(32));
    }

    /**
     * Destroys the active session and clears the session cookie cleanly.
     */
    public static function destroySession(): void
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            return;
        }

        $_SESSION = [];
        $params = session_get_cookie_params();
        setcookie(
            session_name(),
            '',
            [
                'expires'  => time() - 42000,
                'path'     => $params['path'],
                'domain'   => $params['domain'],
                'secure'   => (bool) $params['secure'],
                'httponly' => (bool) $params['httponly'],
                'samesite' => $params['samesite'] ?: 'Strict',
            ]
        );
        session_destroy();
    }

    /**
     * Deny-by-default endpoint gate. Call as the first executable statement in every /model/*.php file.
     *
     * @param list<string> $allowedRoles   Empty array permits any authenticated role; non-empty enforces RBAC.
     * @param list<string> $allowedMethods Restricts HTTP verbs (e.g. ['POST']). Empty skips verb check.
     * @param bool         $requireCsrf    Validates synchronizer CSRF token on state-changing HTTP methods.
     *
     * @return array{user_id: int, username: string, role: string}
     */
    public static function requireAuth(
        array $allowedRoles = [],
        array $allowedMethods = ['POST'],
        bool $requireCsrf = true
    ): array {
        self::startSecureSession();

        $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
        if ($allowedMethods !== [] && !in_array($method, $allowedMethods, true)) {
            header('Allow: ' . implode(', ', $allowedMethods));
            self::deny(405, 'Method not allowed.');
        }

        $isAuthenticated = ($_SESSION['authenticated'] ?? false) === true;
        $userId          = $_SESSION['user_id'] ?? null;
        $username        = $_SESSION['username'] ?? null;
        $role            = $_SESSION['role'] ?? null;

        if (!$isAuthenticated || !is_int($userId) || !is_string($username) || !is_string($role)) {
            self::deny(401, 'Authentication required.');
        }

        if ($allowedRoles !== [] && !in_array($role, $allowedRoles, true)) {
            self::auditSecurityEvent('authz_denied', [
                'user_id'        => $userId,
                'role'           => $role,
                'required_roles' => $allowedRoles,
                'endpoint'       => (string) ($_SERVER['SCRIPT_NAME'] ?? 'unknown'),
            ]);
            self::deny(403, 'Insufficient privileges for this operation.');
        }

        $isStateChanging = in_array($method, ['POST', 'PUT', 'PATCH', 'DELETE'], true);
        if ($requireCsrf && $isStateChanging) {
            self::verifyCsrfToken();
        }

        return [
            'user_id'  => $userId,
            'username' => $username,
            'role'     => $role,
        ];
    }

    /**
     * Returns the current session's CSRF token (creating one if absent) for HTML forms or JSON bootstrapping.
     */
    public static function getCsrfToken(): string
    {
        self::startSecureSession();
        if (empty($_SESSION[self::CSRF_SESSION_KEY]) || !is_string($_SESSION[self::CSRF_SESSION_KEY])) {
            $_SESSION[self::CSRF_SESSION_KEY] = bin2hex(random_bytes(32));
        }
        return $_SESSION[self::CSRF_SESSION_KEY];
    }

    /**
     * Validates the submitted CSRF token via constant-time comparison.
     * Accepts either X-CSRF-Token header or csrf_token form field.
     */
    public static function verifyCsrfToken(): void
    {
        $expected = $_SESSION[self::CSRF_SESSION_KEY] ?? '';
        $submitted = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? ($_POST['csrf_token'] ?? '');

        if (
            !is_string($expected)
            || $expected === ''
            || !is_string($submitted)
            || !hash_equals($expected, $submitted)
        ) {
            self::auditSecurityEvent('csrf_mismatch', [
                'user_id'  => $_SESSION['user_id'] ?? null,
                'endpoint' => (string) ($_SERVER['SCRIPT_NAME'] ?? 'unknown'),
            ]);
            self::deny(403, 'Invalid or missing CSRF token.');
        }
    }

    /**
     * Server-side business-logic validation for item price and stock updates (Mitigates V3).
     *
     * Prevents:
     *  - Negative quantity underflow depleting stock below zero
     *  - Arbitrary penny-pricing fraud ($0.01 overrides) by unauthorized roles
     *  - Unbounded stock inflation (e.g. +99999 in a single request)
     *
     * @param array{user_id: int, username: string, role: string} $actor
     * @return array{unit_price: float, new_stock: int, discount: float}
     */
    public static function validateInventoryMutation(
        array $actor,
        float $currentUnitPrice,
        int $currentStock,
        mixed $submittedPrice,
        mixed $submittedQuantityDelta,
        mixed $submittedDiscount = 0.0
    ): array {
        if (!is_numeric($submittedPrice) || !is_numeric($submittedDiscount)) {
            self::deny(422, 'Price and discount must be numeric.');
        }

        if (filter_var($submittedQuantityDelta, FILTER_VALIDATE_INT) === false) {
            self::deny(422, 'Quantity adjustment must be an integer.');
        }

        $unitPrice = round((float) $submittedPrice, 2);
        $discount  = round((float) $submittedDiscount, 2);
        $delta     = (int) $submittedQuantityDelta;

        if ($unitPrice < 0.01 || $unitPrice > 1_000_000.00) {
            self::deny(422, 'Unit price is outside permitted bounds (0.01 - 1000000.00).');
        }

        if ($discount < 0.0 || $discount > 50.0) {
            self::deny(422, 'Discount percentage must be between 0% and 50%.');
        }

        // Only privileged pricing roles may alter unit price beyond existing catalog value.
        if (abs($unitPrice - $currentUnitPrice) > 0.001 && !in_array($actor['role'], ['admin', 'pricing_manager'], true)) {
            self::auditSecurityEvent('unauthorized_price_override', [
                'user_id'         => $actor['user_id'],
                'role'            => $actor['role'],
                'current_price'   => $currentUnitPrice,
                'attempted_price' => $unitPrice,
            ]);
            self::deny(403, 'Price modification requires admin or pricing_manager privileges.');
        }

        // Bound single-request stock adjustments and forbid negative resulting inventory.
        if ($delta < -1000 || $delta > 10000) {
            self::deny(422, 'Single-request stock delta exceeds operational guardrail (-1000 to +10000).');
        }

        $newStock = $currentStock + $delta;
        if ($newStock < 0) {
            self::deny(422, 'Stock adjustment rejected: resulting inventory cannot be negative.');
        }

        return [
            'unit_price' => $unitPrice,
            'new_stock'  => $newStock,
            'discount'   => $discount,
        ];
    }

    /**
     * Emits a clean, non-verbose JSON error response and terminates execution (Mitigates V8).
     */
    public static function deny(int $statusCode, string $publicMessage): never
    {
        http_response_code($statusCode);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store, no-cache, must-revalidate');
        header('X-Content-Type-Options: nosniff');

        echo json_encode(
            [
                'status'  => 'error',
                'code'    => $statusCode,
                'message' => $publicMessage,
            ],
            JSON_UNESCAPED_SLASHES
        );
        exit;
    }

    /**
     * Writes structured security telemetry to the server error log without exposing internals to clients.
     *
     * @param array<string, mixed> $context
     */
    public static function auditSecurityEvent(string $event, array $context = []): void
    {
        $record = [
            'ts'      => gmdate('c'),
            'event'   => $event,
            'ip'      => (string) ($_SERVER['REMOTE_ADDR'] ?? 'unknown'),
            'context' => $context,
        ];
        error_log('[SECURITY_AUDIT] ' . json_encode($record, JSON_UNESCAPED_SLASHES));
    }

    private static function enforceSessionFreshness(): void
    {
        if (($_SESSION['authenticated'] ?? false) !== true) {
            return;
        }

        $now        = time();
        $createdAt  = (int) ($_SESSION['created_at'] ?? 0);
        $lastSeenAt = (int) ($_SESSION['last_seen_at'] ?? 0);
        $rotatedAt  = (int) ($_SESSION['rotated_at'] ?? 0);

        if (($now - $createdAt) > self::SESSION_ABSOLUTE_TTL || ($now - $lastSeenAt) > self::SESSION_IDLE_TTL) {
            self::destroySession();
            self::deny(401, 'Session expired. Please authenticate again.');
        }

        $_SESSION['last_seen_at'] = $now;

        if (($now - $rotatedAt) > self::SESSION_ROTATE_INTERVAL) {
            session_regenerate_id(true);
            $_SESSION['rotated_at'] = $now;
        }
    }

    private static function isHttpsRequest(): bool
    {
        if (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off') {
            return true;
        }
        return (int) ($_SERVER['SERVER_PORT'] ?? 80) === 443;
    }
}

<?php

declare(strict_types=1);

namespace VaptHardening\Security;

use InvalidArgumentException;
use PDO;
use RuntimeException;
use Throwable;

require_once __DIR__ . '/auth_guard.php';

/**
 * SQLite/PDO-backed sliding-window rate limiter with WAL concurrency and atomic transactions.
 *
 * Mitigates:
 *  - Brute-force authentication attacks against login.php
 *  - V1 (OWASP A07, CVSS 9.8): Password reset token flooding / enumeration abuse
 *  - V6 (OWASP A07, CVSS 6.5): Automated account registration abuse
 *
 * Concurrency & Storage Guarantees:
 *  - Enables SQLite WAL mode + busy_timeout so concurrent Apache/PHP-FPM workers serialize cleanly
 *  - Executes expired-event pruning, count check, and insertion inside a single BEGIN IMMEDIATE transaction
 *  - Stores only SHA-256 bucket digests rather than raw usernames or IP addresses
 *  - Computes exact RFC 9110 Retry-After seconds from the oldest active event in the sliding window
 */
final class SlidingWindowRateLimiter
{
    /**
     * Default per-action rate budgets for IP and account-identifier scopes.
     *
     * @var array<string, array{
     *     ip: array{max_attempts: int, window_seconds: int},
     *     identifier: array{max_attempts: int, window_seconds: int}
     * }>
     */
    private const DEFAULT_POLICIES = [
        'login' => [
            'ip'         => ['max_attempts' => 20, 'window_seconds' => 300],
            'identifier' => ['max_attempts' => 5,  'window_seconds' => 300],
        ],
        'password_reset' => [
            'ip'         => ['max_attempts' => 10, 'window_seconds' => 900],
            'identifier' => ['max_attempts' => 3,  'window_seconds' => 900],
        ],
        'register' => [
            'ip'         => ['max_attempts' => 5,  'window_seconds' => 3600],
            'identifier' => ['max_attempts' => 3,  'window_seconds' => 3600],
        ],
    ];

    private PDO $pdo;

    /**
     * @var array<string, array{
     *     ip: array{max_attempts: int, window_seconds: int},
     *     identifier: array{max_attempts: int, window_seconds: int}
     * }>
     */
    private array $policies;

    /**
     * @param array<string, array{
     *     ip: array{max_attempts: int, window_seconds: int},
     *     identifier: array{max_attempts: int, window_seconds: int}
     * }> $policies Optional policy overrides or custom actions.
     */
    public function __construct(PDO $pdo, array $policies = [])
    {
        $this->pdo = $pdo;
        $this->pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $this->pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);

        $this->policies = self::DEFAULT_POLICIES;
        foreach ($policies as $action => $config) {
            if (
                !is_string($action)
                || $action === ''
                || !isset($config['ip']['max_attempts'], $config['ip']['window_seconds'])
                || !isset($config['identifier']['max_attempts'], $config['identifier']['window_seconds'])
            ) {
                throw new InvalidArgumentException('Invalid rate-limit policy definition.');
            }
            $this->setPolicy(
                $action,
                (int) $config['ip']['max_attempts'],
                (int) $config['ip']['window_seconds'],
                (int) $config['identifier']['max_attempts'],
                (int) $config['identifier']['window_seconds']
            );
        }

        $this->initializeStorage();
    }

    /**
     * Opens or initializes a file-backed SQLite database (outside DocumentRoot) in WAL mode.
     *
     * @param array<string, array{
     *     ip: array{max_attempts: int, window_seconds: int},
     *     identifier: array{max_attempts: int, window_seconds: int}
     * }> $policies
     */
    public static function fromSqliteFile(string $sqlitePath, array $policies = []): self
    {
        $isMemory = ($sqlitePath === ':memory:');
        $existedBefore = !$isMemory && file_exists($sqlitePath);

        if (!$isMemory) {
            $dir = dirname($sqlitePath);
            if (!is_dir($dir) || !is_writable($dir)) {
                throw new RuntimeException('Rate-limiter SQLite directory does not exist or is not writable.');
            }
        }

        $pdo = new PDO(
            'sqlite:' . $sqlitePath,
            null,
            null,
            [
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            ]
        );

        if (!$isMemory && !$existedBefore && is_file($sqlitePath)) {
            @chmod($sqlitePath, 0640);
        }

        return new self($pdo, $policies);
    }

    /**
     * Registers or updates per-IP and per-identifier budgets for a named endpoint action.
     */
    public function setPolicy(
        string $action,
        int $ipMaxAttempts,
        int $ipWindowSeconds,
        int $identifierMaxAttempts,
        int $identifierWindowSeconds
    ): void {
        if ($action === '') {
            throw new InvalidArgumentException('Rate-limit action name cannot be empty.');
        }
        if (
            $ipMaxAttempts < 1
            || $ipWindowSeconds < 1
            || $identifierMaxAttempts < 1
            || $identifierWindowSeconds < 1
        ) {
            throw new InvalidArgumentException('Rate-limit attempts and window seconds must be >= 1.');
        }

        $this->policies[$action] = [
            'ip' => [
                'max_attempts'   => $ipMaxAttempts,
                'window_seconds' => $ipWindowSeconds,
            ],
            'identifier' => [
                'max_attempts'   => $identifierMaxAttempts,
                'window_seconds' => $identifierWindowSeconds,
            ],
        ];
    }

    /**
     * Atomically prunes expired entries, evaluates both IP and identifier budgets, and records
     * the request timestamp if allowed.
     *
     * @return array{
     *     allowed: bool,
     *     remaining: int,
     *     retry_after: int,
     *     limit: int,
     *     reset_at: int,
     *     violated: ?string
     * }
     */
    public function checkAndConsume(
        string $action,
        string $clientIp,
        ?string $identifier = null,
        ?int $now = null
    ): array {
        if (!isset($this->policies[$action])) {
            throw new InvalidArgumentException(sprintf('Unknown rate-limit action "%s".', $action));
        }

        $policy = $this->policies[$action];
        $timestamp = $now ?? time();

        $normalizedIp = strtolower(trim($clientIp));
        if ($normalizedIp === '') {
            $normalizedIp = 'unknown';
        }

        $buckets = [
            [
                'scope'          => 'ip',
                'key'            => self::bucketKey($action, 'ip', $normalizedIp),
                'max_attempts'   => $policy['ip']['max_attempts'],
                'window_seconds' => $policy['ip']['window_seconds'],
            ],
        ];

        $normalizedIdentifier = $identifier !== null ? strtolower(trim($identifier)) : '';
        if ($normalizedIdentifier !== '') {
            $buckets[] = [
                'scope'          => 'identifier',
                'key'            => self::bucketKey($action, 'identifier', $normalizedIdentifier),
                'max_attempts'   => $policy['identifier']['max_attempts'],
                'window_seconds' => $policy['identifier']['window_seconds'],
            ];
        }

        $inTransaction = false;
        try {
            $this->pdo->exec('BEGIN IMMEDIATE');
            $inTransaction = true;

            $pruneStmt = $this->pdo->prepare(
                'DELETE FROM rate_limit_events
                  WHERE bucket_key = :bucket_key
                    AND occurred_at <= :cutoff'
            );
            $statsStmt = $this->pdo->prepare(
                'SELECT COUNT(*) AS cnt, MIN(occurred_at) AS oldest_at
                   FROM rate_limit_events
                  WHERE bucket_key = :bucket_key
                    AND occurred_at > :cutoff'
            );
            $insertStmt = $this->pdo->prepare(
                'INSERT INTO rate_limit_events (bucket_key, occurred_at)
                 VALUES (:bucket_key, :occurred_at)'
            );

            $blocked = false;
            $maxRetryAfter = 0;
            $violatedScope = null;
            $violatedLimit = 0;

            $tightestRemaining = PHP_INT_MAX;
            $tightestLimit = PHP_INT_MAX;
            $earliestResetAt = PHP_INT_MAX;

            foreach ($buckets as $bucket) {
                $cutoff = $timestamp - $bucket['window_seconds'];

                $pruneStmt->execute([
                    ':bucket_key' => $bucket['key'],
                    ':cutoff'     => $cutoff,
                ]);

                $statsStmt->execute([
                    ':bucket_key' => $bucket['key'],
                    ':cutoff'     => $cutoff,
                ]);
                $row = $statsStmt->fetch(PDO::FETCH_ASSOC);

                $currentCount = is_array($row) ? (int) ($row['cnt'] ?? 0) : 0;
                $oldestAt = (is_array($row) && $row['oldest_at'] !== null)
                    ? (int) $row['oldest_at']
                    : $timestamp;

                if ($currentCount >= $bucket['max_attempts']) {
                    $retryAfter = max(1, ($oldestAt + $bucket['window_seconds']) - $timestamp);
                    if (!$blocked || $retryAfter > $maxRetryAfter) {
                        $blocked = true;
                        $maxRetryAfter = $retryAfter;
                        $violatedScope = $bucket['scope'];
                        $violatedLimit = $bucket['max_attempts'];
                    }
                    continue;
                }

                $remainingAfterConsume = $bucket['max_attempts'] - ($currentCount + 1);
                $bucketResetAt = ($currentCount === 0 ? $timestamp : $oldestAt) + $bucket['window_seconds'];

                if ($remainingAfterConsume < $tightestRemaining) {
                    $tightestRemaining = $remainingAfterConsume;
                    $tightestLimit = $bucket['max_attempts'];
                    $earliestResetAt = $bucketResetAt;
                }
            }

            if ($blocked) {
                $this->pdo->exec('COMMIT');
                $inTransaction = false;

                return [
                    'allowed'     => false,
                    'remaining'   => 0,
                    'retry_after' => $maxRetryAfter,
                    'limit'       => $violatedLimit,
                    'reset_at'    => $timestamp + $maxRetryAfter,
                    'violated'    => $violatedScope,
                ];
            }

            foreach ($buckets as $bucket) {
                $insertStmt->execute([
                    ':bucket_key'  => $bucket['key'],
                    ':occurred_at' => $timestamp,
                ]);
            }

            $this->pdo->exec('COMMIT');
            $inTransaction = false;

            return [
                'allowed'     => true,
                'remaining'   => max(0, $tightestRemaining),
                'retry_after' => 0,
                'limit'       => $tightestLimit,
                'reset_at'    => $earliestResetAt,
                'violated'    => null,
            ];
        } catch (Throwable $e) {
            if ($inTransaction) {
                try {
                    $this->pdo->exec('ROLLBACK');
                } catch (Throwable) {
                    // Preserve original exception when rollback also fails.
                }
            }
            throw $e;
        }
    }

    /**
     * Enforces the rate limit for an HTTP request, emitting standard rate-limit headers
     * and terminating with HTTP 429 + Retry-After when the sliding window is exhausted.
     *
     * @return array{
     *     allowed: bool,
     *     remaining: int,
     *     retry_after: int,
     *     limit: int,
     *     reset_at: int,
     *     violated: ?string
     * }
     */
    public function enforce(
        string $action,
        string $clientIp,
        ?string $identifier = null,
        ?TamperEvidentAuditLogger $auditLogger = null
    ): array {
        $result = $this->checkAndConsume($action, $clientIp, $identifier);

        header('X-RateLimit-Limit: ' . $result['limit']);
        header('X-RateLimit-Remaining: ' . $result['remaining']);
        header('X-RateLimit-Reset: ' . $result['reset_at']);

        if (!$result['allowed']) {
            header('Retry-After: ' . $result['retry_after']);

            $context = [
                'action'      => $action,
                'violated'    => $result['violated'],
                'retry_after' => $result['retry_after'],
                'limit'       => $result['limit'],
                'endpoint'    => (string) ($_SERVER['SCRIPT_NAME'] ?? 'unknown'),
            ];

            if ($auditLogger !== null) {
                $auditLogger->log(
                    TamperEvidentAuditLogger::EVENT_RATE_LIMITED,
                    $context,
                    $identifier,
                    $clientIp
                );
            } else {
                AuthGuard::auditSecurityEvent('auth.rate_limited', $context);
            }

            AuthGuard::deny(429, 'Too many requests. Please wait before retrying.');
        }

        return $result;
    }

    /**
     * Clears a specific bucket (e.g. reset per-identifier counter after successful login).
     */
    public function resetBucket(string $action, string $scope, string $value): void
    {
        if ($scope !== 'ip' && $scope !== 'identifier') {
            throw new InvalidArgumentException('Scope must be "ip" or "identifier".');
        }

        $key = self::bucketKey($action, $scope, strtolower(trim($value)));
        $stmt = $this->pdo->prepare('DELETE FROM rate_limit_events WHERE bucket_key = :bucket_key');
        $stmt->execute([':bucket_key' => $key]);
    }

    /**
     * Deletes globally expired rows older than the largest configured window for periodic housekeeping.
     */
    public function purgeExpired(?int $maxWindowSeconds = null, ?int $now = null): int
    {
        $window = $maxWindowSeconds ?? $this->largestConfiguredWindow();
        if ($window < 1) {
            throw new InvalidArgumentException('Purge window must be >= 1 second.');
        }

        $cutoff = ($now ?? time()) - $window;
        $stmt = $this->pdo->prepare('DELETE FROM rate_limit_events WHERE occurred_at <= :cutoff');
        $stmt->execute([':cutoff' => $cutoff]);
        return $stmt->rowCount();
    }

    /**
     * Computes a non-reversible bucket key so raw usernames and client IPs are not stored in SQLite.
     */
    public static function bucketKey(string $action, string $scope, string $normalizedValue): string
    {
        return sprintf('%s:%s:%s', $action, $scope, hash('sha256', $normalizedValue));
    }

    private function largestConfiguredWindow(): int
    {
        $max = 60;
        foreach ($this->policies as $policy) {
            $max = max($max, $policy['ip']['window_seconds'], $policy['identifier']['window_seconds']);
        }
        return $max;
    }

    private function initializeStorage(): void
    {
        $this->pdo->exec('PRAGMA journal_mode = WAL');
        $this->pdo->exec('PRAGMA synchronous = NORMAL');
        $this->pdo->exec('PRAGMA busy_timeout = 5000');
        $this->pdo->exec('PRAGMA temp_store = MEMORY');

        $this->pdo->exec(
            'CREATE TABLE IF NOT EXISTS rate_limit_events (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                bucket_key  TEXT    NOT NULL,
                occurred_at INTEGER NOT NULL
            )'
        );

        $this->pdo->exec(
            'CREATE INDEX IF NOT EXISTS idx_rate_limit_bucket_time
                ON rate_limit_events (bucket_key, occurred_at)'
        );
    }
}

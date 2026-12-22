<?php

declare(strict_types=1);

namespace VaptHardening\Security;

use InvalidArgumentException;
use JsonException;
use RuntimeException;

/**
 * Append-only, tamper-evident JSONL security audit logger backed by a SHA-256 hash chain.
 *
 * Mitigates & Supports Forensics For:
 *  - V1 (OWASP A07, CVSS 9.8): Password reset issuance, consumption, and failed reset attempts
 *  - V2 / V4 (OWASP A01): Unauthorized access & RBAC denial telemetry
 *  - V3 (OWASP A01/A06, CVSS 8.2): Inventory price & stock mutation accountability
 *  - V7 (OWASP A02, CVSS 6.3): Rejected malicious file upload attempts
 *
 * Integrity Model:
 *  - Each JSONL record embeds `seq`, `ts`, `event`, `actor`, `ip`, `context`, `prev_hash`, and `entry_hash`
 *  - `entry_hash = SHA-256(canonical_json(record without entry_hash))`
 *  - Entry #1 links to GENESIS_HASH (64 zero hex chars); Entry #N links to Entry #(N-1)'s `entry_hash`
 *  - Deleting, reordering, inserting, or editing a single byte breaks `verifyChain()` at the exact line
 */
final class TamperEvidentAuditLogger
{
    public const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

    public const EVENT_LOGIN_FAILED    = 'auth.login_failed';
    public const EVENT_LOGIN_SUCCEEDED = 'auth.login_succeeded';
    public const EVENT_PASSWORD_RESET  = 'auth.password_reset';
    public const EVENT_RATE_LIMITED    = 'auth.rate_limited';
    public const EVENT_AUTHZ_DENIED    = 'authz.denied';
    public const EVENT_PRICE_MUTATED   = 'inventory.price_mutated';
    public const EVENT_STOCK_MUTATED   = 'inventory.stock_mutated';
    public const EVENT_UPLOAD_REJECTED = 'upload.rejected';

    private const JSON_FLAGS = JSON_UNESCAPED_SLASHES
        | JSON_UNESCAPED_UNICODE
        | JSON_PRESERVE_ZERO_FRACTION
        | JSON_THROW_ON_ERROR;

    private const REDACT_KEY_PATTERN = '/(pass(word|wd)?|secret|token|api[_-]?key|authorization|cookie|private[_-]?key)/i';

    private string $logPath;

    public function __construct(string $logPath)
    {
        if (trim($logPath) === '') {
            throw new InvalidArgumentException('Audit log path cannot be empty.');
        }

        $dir = dirname($logPath);
        if (!is_dir($dir) || !is_writable($dir)) {
            throw new RuntimeException('Audit log directory does not exist or is not writable.');
        }

        $this->logPath = $logPath;
    }

    /**
     * Appends a hash-chained security event atomically under an exclusive file lock.
     *
     * @param array<string, mixed> $context
     *
     * @return array{
     *     seq: int,
     *     ts: string,
     *     event: string,
     *     actor: ?string,
     *     ip: string,
     *     context: array<string, mixed>,
     *     prev_hash: string,
     *     entry_hash: string
     * }
     */
    public function log(
        string $event,
        array $context = [],
        ?string $actor = null,
        ?string $clientIp = null
    ): array {
        $normalizedEvent = trim($event);
        if ($normalizedEvent === '') {
            throw new InvalidArgumentException('Audit event name cannot be empty.');
        }

        $existedBefore = file_exists($this->logPath);
        $handle = @fopen($this->logPath, 'c+b');
        if ($handle === false) {
            throw new RuntimeException('Unable to open audit log for writing.');
        }

        if (!$existedBefore) {
            @chmod($this->logPath, 0640);
        }

        try {
            if (!flock($handle, LOCK_EX)) {
                throw new RuntimeException('Unable to acquire exclusive lock on audit log.');
            }

            $lastLine = self::readLastNonEmptyLine($handle);
            $nextSeq = 1;
            $prevHash = self::GENESIS_HASH;

            if ($lastLine !== null) {
                try {
                    $lastRecord = json_decode($lastLine, true, 512, JSON_THROW_ON_ERROR);
                } catch (JsonException $e) {
                    throw new RuntimeException('Existing audit log tail is corrupted (invalid JSON).', 0, $e);
                }

                if (
                    !is_array($lastRecord)
                    || !isset($lastRecord['seq'], $lastRecord['entry_hash'])
                    || !is_int($lastRecord['seq'])
                    || !is_string($lastRecord['entry_hash'])
                    || preg_match('/^[a-f0-9]{64}$/', $lastRecord['entry_hash']) !== 1
                ) {
                    throw new RuntimeException('Existing audit log tail is missing valid chain metadata.');
                }

                $nextSeq = $lastRecord['seq'] + 1;
                $prevHash = $lastRecord['entry_hash'];
            }

            $resolvedIp = $clientIp !== null && trim($clientIp) !== ''
                ? trim($clientIp)
                : (string) ($_SERVER['REMOTE_ADDR'] ?? 'unknown');

            $resolvedActor = $actor !== null && trim($actor) !== '' ? trim($actor) : null;
            $sanitizedContext = self::sanitizeContext($context);

            $recordWithoutHash = [
                'seq'       => $nextSeq,
                'ts'        => gmdate('Y-m-d\TH:i:s\Z'),
                'event'     => $normalizedEvent,
                'actor'     => $resolvedActor,
                'ip'        => $resolvedIp,
                'context'   => $sanitizedContext,
                'prev_hash' => $prevHash,
            ];

            $entryHash = self::computeEntryHash($recordWithoutHash);
            $fullRecord = $recordWithoutHash;
            $fullRecord['entry_hash'] = $entryHash;

            $encodedLine = json_encode($fullRecord, self::JSON_FLAGS) . "\n";

            if (fseek($handle, 0, SEEK_END) !== 0) {
                throw new RuntimeException('Failed to seek to EOF before appending audit record.');
            }

            $written = fwrite($handle, $encodedLine);
            if ($written === false || $written !== strlen($encodedLine)) {
                throw new RuntimeException('Short write while appending tamper-evident audit record.');
            }

            fflush($handle);
            return $fullRecord;
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }

    /**
     * Convenience helpers for high-priority VAPT forensic events.
     *
     * @param array<string, mixed> $extra
     * @return array<string, mixed>
     */
    public function logLoginFailed(string $username, ?string $clientIp = null, array $extra = []): array
    {
        return $this->log(
            self::EVENT_LOGIN_FAILED,
            array_merge(['reason' => 'invalid_credentials'], $extra),
            $username,
            $clientIp
        );
    }

    /**
     * @param array<string, mixed> $extra
     * @return array<string, mixed>
     */
    public function logPasswordReset(string $username, string $stage, ?string $clientIp = null, array $extra = []): array
    {
        return $this->log(
            self::EVENT_PASSWORD_RESET,
            array_merge(['stage' => $stage], $extra),
            $username,
            $clientIp
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function logInventoryPriceMutated(
        string $actor,
        string $itemNumber,
        float $oldPrice,
        float $newPrice,
        ?string $clientIp = null
    ): array {
        return $this->log(
            self::EVENT_PRICE_MUTATED,
            [
                'item_number' => $itemNumber,
                'old_price'   => round($oldPrice, 2),
                'new_price'   => round($newPrice, 2),
            ],
            $actor,
            $clientIp
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function logUploadRejected(
        ?string $actor,
        string $reason,
        ?string $detectedMime = null,
        ?string $clientIp = null
    ): array {
        return $this->log(
            self::EVENT_UPLOAD_REJECTED,
            [
                'reason'        => $reason,
                'detected_mime' => $detectedMime,
            ],
            $actor,
            $clientIp
        );
    }

    /**
     * Streams a JSONL audit log from line 1 to EOF and verifies sequence continuity,
     * `prev_hash` linkage, and exact SHA-256 `entry_hash` integrity on every record.
     *
     * @return array{
     *     valid: bool,
     *     entries: int,
     *     last_hash: string,
     *     broken_at_line: ?int,
     *     error: ?string
     * }
     */
    public static function verifyChain(string $logPath): array
    {
        if (!is_file($logPath) || !is_readable($logPath)) {
            return [
                'valid'          => false,
                'entries'        => 0,
                'last_hash'      => self::GENESIS_HASH,
                'broken_at_line' => null,
                'error'          => 'Audit log file does not exist or is unreadable.',
            ];
        }

        $handle = @fopen($logPath, 'rb');
        if ($handle === false) {
            return [
                'valid'          => false,
                'entries'        => 0,
                'last_hash'      => self::GENESIS_HASH,
                'broken_at_line' => null,
                'error'          => 'Failed to open audit log for verification.',
            ];
        }

        $expectedSeq = 1;
        $expectedPrevHash = self::GENESIS_HASH;
        $entries = 0;
        $lineNumber = 0;

        try {
            flock($handle, LOCK_SH);

            while (($rawLine = fgets($handle)) !== false) {
                ++$lineNumber;
                $line = trim($rawLine);
                if ($line === '') {
                    return [
                        'valid'          => false,
                        'entries'        => $entries,
                        'last_hash'      => $expectedPrevHash,
                        'broken_at_line' => $lineNumber,
                        'error'          => 'Unexpected blank line inside hash-chained audit log.',
                    ];
                }

                try {
                    $record = json_decode($line, true, 512, JSON_THROW_ON_ERROR);
                } catch (JsonException) {
                    return [
                        'valid'          => false,
                        'entries'        => $entries,
                        'last_hash'      => $expectedPrevHash,
                        'broken_at_line' => $lineNumber,
                        'error'          => 'Malformed JSON entry.',
                    ];
                }

                if (!is_array($record) || !self::hasValidStructure($record)) {
                    return [
                        'valid'          => false,
                        'entries'        => $entries,
                        'last_hash'      => $expectedPrevHash,
                        'broken_at_line' => $lineNumber,
                        'error'          => 'Missing or invalid required audit fields.',
                    ];
                }

                if ($record['seq'] !== $expectedSeq) {
                    return [
                        'valid'          => false,
                        'entries'        => $entries,
                        'last_hash'      => $expectedPrevHash,
                        'broken_at_line' => $lineNumber,
                        'error'          => sprintf(
                            'Sequence mismatch: expected %d, found %d.',
                            $expectedSeq,
                            $record['seq']
                        ),
                    ];
                }

                if (!hash_equals($expectedPrevHash, $record['prev_hash'])) {
                    return [
                        'valid'          => false,
                        'entries'        => $entries,
                        'last_hash'      => $expectedPrevHash,
                        'broken_at_line' => $lineNumber,
                        'error'          => 'Hash chain discontinuity: prev_hash does not match preceding entry_hash.',
                    ];
                }

                $computedHash = self::computeEntryHash($record);
                if (!hash_equals($computedHash, $record['entry_hash'])) {
                    return [
                        'valid'          => false,
                        'entries'        => $entries,
                        'last_hash'      => $expectedPrevHash,
                        'broken_at_line' => $lineNumber,
                        'error'          => 'Entry integrity failure: recomputed SHA-256 hash does not match entry_hash.',
                    ];
                }

                $expectedPrevHash = $record['entry_hash'];
                ++$expectedSeq;
                ++$entries;
            }

            return [
                'valid'          => true,
                'entries'        => $entries,
                'last_hash'      => $expectedPrevHash,
                'broken_at_line' => null,
                'error'          => null,
            ];
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }

    /**
     * Computes deterministic SHA-256 digest over canonicalized JSON payload (excluding `entry_hash`).
     *
     * @param array<string, mixed> $record
     */
    public static function computeEntryHash(array $record): string
    {
        unset($record['entry_hash']);
        $canonical = self::canonicalizeValue($record);
        $json = json_encode($canonical, self::JSON_FLAGS);
        return hash('sha256', $json);
    }

    /**
     * @param array<string, mixed> $record
     */
    private static function hasValidStructure(array $record): bool
    {
        if (
            !isset($record['seq'], $record['ts'], $record['event'], $record['ip'], $record['prev_hash'], $record['entry_hash'])
            || !array_key_exists('actor', $record)
            || !array_key_exists('context', $record)
        ) {
            return false;
        }

        return is_int($record['seq'])
            && is_string($record['ts'])
            && is_string($record['event'])
            && ($record['actor'] === null || is_string($record['actor']))
            && is_string($record['ip'])
            && is_array($record['context'])
            && is_string($record['prev_hash'])
            && is_string($record['entry_hash'])
            && preg_match('/^[a-f0-9]{64}$/', $record['prev_hash']) === 1
            && preg_match('/^[a-f0-9]{64}$/', $record['entry_hash']) === 1;
    }

    /**
     * Recursively redacts sensitive keys so credentials or tokens never land in forensic logs.
     *
     * @param array<mixed> $data
     * @return array<mixed>
     */
    private static function sanitizeContext(array $data): array
    {
        $clean = [];
        foreach ($data as $key => $value) {
            if (is_string($key) && preg_match(self::REDACT_KEY_PATTERN, $key) === 1) {
                $clean[$key] = '[REDACTED]';
                continue;
            }
            if (is_array($value)) {
                $clean[$key] = self::sanitizeContext($value);
            } else {
                $clean[$key] = $value;
            }
        }
        return $clean;
    }

    /**
     * Recursively sorts associative array keys while preserving indexed list order.
     */
    private static function canonicalizeValue(mixed $value): mixed
    {
        if (!is_array($value)) {
            return $value;
        }

        if (array_is_list($value)) {
            return array_map([self::class, 'canonicalizeValue'], $value);
        }

        ksort($value, SORT_STRING);
        $sorted = [];
        foreach ($value as $k => $v) {
            $sorted[$k] = self::canonicalizeValue($v);
        }
        return $sorted;
    }

    /**
     * Reads the final non-empty line in O(1) tail seek time without loading the full log into RAM.
     *
     * @param resource $handle
     */
    private static function readLastNonEmptyLine($handle): ?string
    {
        if (fseek($handle, 0, SEEK_END) !== 0) {
            throw new RuntimeException('Failed to seek to end of audit log.');
        }

        $fileSize = ftell($handle);
        if ($fileSize === false || $fileSize === 0) {
            return null;
        }

        $chunkSize = 4096;
        $pos = $fileSize;
        $buffer = '';

        while ($pos > 0) {
            $readLen = min($chunkSize, $pos);
            $pos -= $readLen;
            if (fseek($handle, $pos, SEEK_SET) !== 0) {
                throw new RuntimeException('Failed to seek within audit log.');
            }
            $chunk = fread($handle, $readLen);
            if ($chunk === false) {
                throw new RuntimeException('Failed to read from audit log.');
            }
            $buffer = $chunk . $buffer;

            $trimmed = rtrim($buffer, "\r\n");
            if ($trimmed === '') {
                continue;
            }

            $lastNewline = strrpos($trimmed, "\n");
            if ($lastNewline !== false) {
                return substr($trimmed, $lastNewline + 1);
            }
        }

        $trimmed = rtrim($buffer, "\r\n");
        return $trimmed === '' ? null : $trimmed;
    }
}

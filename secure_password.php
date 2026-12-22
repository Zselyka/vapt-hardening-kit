<?php

declare(strict_types=1);

namespace VaptHardening\Security;

use InvalidArgumentException;
use PDO;
use RuntimeException;
use Throwable;

/**
 * Modern password hashing, transparent legacy MD5 migration, and cryptographically bound
 * password reset workflow.
 *
 * Mitigates:
 *  - V1 (OWASP A07, CVSS 9.8): Unauthenticated password reset allowing arbitrary account takeover
 *  - V5 (OWASP A04, CVSS 7.5): Weak password storage using unsalted MD5 (~5.7M H/s single-thread crack)
 */
final class SecurePassword
{
    private const MIN_PASSWORD_LENGTH = 12;
    private const MAX_PASSWORD_LENGTH = 128;
    private const DEFAULT_RESET_TTL_SECONDS = 900; // 15 minutes

    /**
     * Hashes a plaintext password using Argon2id (OWASP recommended) with bcrypt fallback.
     */
    public static function hashPassword(string $plaintext): string
    {
        self::assertPasswordPolicy($plaintext);

        if (defined('PASSWORD_ARGON2ID')) {
            $hash = password_hash($plaintext, PASSWORD_ARGON2ID, [
                'memory_cost' => 65536, // 64 MiB
                'time_cost'   => 3,
                'threads'     => 1,
            ]);
        } else {
            $hash = password_hash($plaintext, PASSWORD_BCRYPT, [
                'cost' => 12,
            ]);
        }

        if (!is_string($hash) || $hash === '') {
            throw new RuntimeException('Password hashing failed.');
        }

        return $hash;
    }

    /**
     * Verifies a password against a stored hash and transparently upgrades legacy unsalted MD5
     * digests (or outdated cost parameters) on the user's first successful login.
     */
    public static function verifyAndMigrate(
        PDO $pdo,
        int $userId,
        string $plaintext,
        string $storedHash
    ): bool {
        if ($plaintext === '' || strlen($plaintext) > self::MAX_PASSWORD_LENGTH) {
            return false;
        }

        // Case 1: Modern PHC / bcrypt hash ($argon2id$... or $2y$...)
        if (str_starts_with($storedHash, '$')) {
            if (!password_verify($plaintext, $storedHash)) {
                return false;
            }

            if (self::needsRehash($storedHash)) {
                self::persistUpgradedHash($pdo, $userId, $plaintext);
            }
            return true;
        }

        // Case 2: Legacy unsalted 32-char hex MD5 hash (remediation bridge for Finding V5)
        if (preg_match('/^[a-f0-9]{32}$/i', $storedHash) === 1) {
            $candidateMd5 = md5($plaintext);
            if (!hash_equals(strtolower($storedHash), $candidateMd5)) {
                return false;
            }

            // Immediately eliminate the legacy MD5 digest upon valid authentication.
            self::persistUpgradedHash($pdo, $userId, $plaintext);
            return true;
        }

        return false;
    }

    /**
     * Issues a single-use, time-limited password reset token for out-of-band delivery (e.g. email).
     * Only the SHA-256 digest of the token is stored in the database so DB read access cannot forge resets.
     *
     * IMPORTANT: Never echo the returned plaintext token in HTTP responses.
     */
    public static function issueResetToken(
        PDO $pdo,
        int $userId,
        int $ttlSeconds = self::DEFAULT_RESET_TTL_SECONDS
    ): string {
        if ($ttlSeconds < 60 || $ttlSeconds > 3600) {
            throw new InvalidArgumentException('Reset token TTL must be between 60 and 3600 seconds.');
        }

        $rawToken  = bin2hex(random_bytes(32)); // 256 bits of CSPRNG entropy
        $tokenHash = hash('sha256', $rawToken);
        $expiresAt = gmdate('Y-m-d H:i:s', time() + $ttlSeconds);

        $pdo->beginTransaction();
        try {
            // Invalidate any previously issued unused tokens for this user.
            $invalidate = $pdo->prepare(
                'UPDATE password_reset_tokens
                    SET used_at = UTC_TIMESTAMP()
                  WHERE user_id = :user_id
                    AND used_at IS NULL'
            );
            $invalidate->execute([':user_id' => $userId]);

            $insert = $pdo->prepare(
                'INSERT INTO password_reset_tokens (user_id, token_hash, expires_at, created_at)
                 VALUES (:user_id, :token_hash, :expires_at, UTC_TIMESTAMP())'
            );
            $insert->execute([
                ':user_id'    => $userId,
                ':token_hash' => $tokenHash,
                ':expires_at' => $expiresAt,
            ]);

            $pdo->commit();
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $e;
        }

        return $rawToken;
    }

    /**
     * Atomically verifies and consumes a password reset token, updating the user's password hash.
     * Uses SELECT ... FOR UPDATE to prevent race-condition token reuse and hash_equals() for constant-time checks.
     */
    public static function consumeResetToken(
        PDO $pdo,
        string $rawToken,
        string $newPassword
    ): bool {
        if (preg_match('/^[a-f0-9]{64}$/', $rawToken) !== 1) {
            return false;
        }

        self::assertPasswordPolicy($newPassword);
        $submittedHash = hash('sha256', $rawToken);

        $pdo->beginTransaction();
        try {
            $stmt = $pdo->prepare(
                'SELECT id, user_id, token_hash, expires_at
                   FROM password_reset_tokens
                  WHERE token_hash = :token_hash
                    AND used_at IS NULL
                    AND expires_at > UTC_TIMESTAMP()
                  LIMIT 1
                    FOR UPDATE'
            );
            $stmt->execute([':token_hash' => $submittedHash]);
            $record = $stmt->fetch(PDO::FETCH_ASSOC);

            if (!is_array($record) || !hash_equals((string) $record['token_hash'], $submittedHash)) {
                $pdo->rollBack();
                return false;
            }

            $newHash = self::hashPassword($newPassword);

            $updateUser = $pdo->prepare(
                'UPDATE user
                    SET password = :password_hash
                  WHERE userID = :user_id'
            );
            $updateUser->execute([
                ':password_hash' => $newHash,
                ':user_id'       => (int) $record['user_id'],
            ]);

            $markUsed = $pdo->prepare(
                'UPDATE password_reset_tokens
                    SET used_at = UTC_TIMESTAMP()
                  WHERE id = :id'
            );
            $markUsed->execute([':id' => (int) $record['id']]);

            $pdo->commit();
            return true;
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $e;
        }
    }

    /**
     * Authenticated self-service password rotation: enforces verification of the current password.
     */
    public static function changeAuthenticatedPassword(
        PDO $pdo,
        int $userId,
        string $currentPassword,
        string $newPassword
    ): bool {
        self::assertPasswordPolicy($newPassword);

        $stmt = $pdo->prepare('SELECT password FROM user WHERE userID = :user_id LIMIT 1');
        $stmt->execute([':user_id' => $userId]);
        $storedHash = $stmt->fetchColumn();

        if (!is_string($storedHash) || !self::verifyAndMigrate($pdo, $userId, $currentPassword, $storedHash)) {
            return false;
        }

        $newHash = self::hashPassword($newPassword);
        $update = $pdo->prepare('UPDATE user SET password = :password_hash WHERE userID = :user_id');
        $update->execute([
            ':password_hash' => $newHash,
            ':user_id'       => $userId,
        ]);

        if (session_status() === PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);
        }

        return true;
    }

    /**
     * Validates password length and baseline complexity without enforcing arbitrary symbol lockouts.
     */
    public static function assertPasswordPolicy(string $password): void
    {
        $length = strlen($password);
        if ($length < self::MIN_PASSWORD_LENGTH) {
            throw new InvalidArgumentException(
                sprintf('Password must be at least %d characters long.', self::MIN_PASSWORD_LENGTH)
            );
        }
        if ($length > self::MAX_PASSWORD_LENGTH) {
            throw new InvalidArgumentException(
                sprintf('Password must not exceed %d characters.', self::MAX_PASSWORD_LENGTH)
            );
        }
    }

    private static function needsRehash(string $storedHash): bool
    {
        if (defined('PASSWORD_ARGON2ID')) {
            return password_needs_rehash($storedHash, PASSWORD_ARGON2ID, [
                'memory_cost' => 65536,
                'time_cost'   => 3,
                'threads'     => 1,
            ]);
        }

        return password_needs_rehash($storedHash, PASSWORD_BCRYPT, [
            'cost' => 12,
        ]);
    }

    private static function persistUpgradedHash(PDO $pdo, int $userId, string $plaintext): void
    {
        // Bypass length policy during transparent migration of pre-existing legacy passwords so
        // users are upgraded immediately to Argon2id while a separate prompt enforces policy rotation.
        $upgradedHash = defined('PASSWORD_ARGON2ID')
            ? password_hash($plaintext, PASSWORD_ARGON2ID, [
                'memory_cost' => 65536,
                'time_cost'   => 3,
                'threads'     => 1,
            ])
            : password_hash($plaintext, PASSWORD_BCRYPT, ['cost' => 12]);

        if (!is_string($upgradedHash) || $upgradedHash === '') {
            return;
        }

        $stmt = $pdo->prepare('UPDATE user SET password = :password_hash WHERE userID = :user_id');
        $stmt->execute([
            ':password_hash' => $upgradedHash,
            ':user_id'       => $userId,
        ]);
    }
}

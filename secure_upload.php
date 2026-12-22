<?php

declare(strict_types=1);

namespace VaptHardening\Security;

use finfo;
use InvalidArgumentException;
use RuntimeException;

require_once __DIR__ . '/auth_guard.php';

/**
 * Multi-layered secure image upload & retrieval handler.
 *
 * Mitigates:
 *  - V7 (OWASP A02, CVSS 6.3): Insecure file upload accepting PHP code masquerading as .jpg
 *  - Nessus M1: Eliminates reliance on web-browsable /data/item_images/ directories
 *
 * Defense-in-depth layers:
 *  1. Strict PHP upload status & is_uploaded_file() verification
 *  2. Byte-size ceiling (default 2 MiB)
 *  3. Magic-byte MIME inspection via ext-fileinfo (never trusts $_FILES['type'] or extension)
 *  4. Structural raster verification & pixel-dimension bounds via getimagesize()
 *  5. Optional GD re-encoding to strip embedded metadata / polyglot PHP comments
 *  6. CSPRNG randomized filename with canonical extension derived from verified MIME type
 *  7. Mandatory storage outside Apache DOCUMENT_ROOT with strict realpath() containment
 */
final class SecureUpload
{
    private const DEFAULT_MAX_BYTES = 2_097_152; // 2 MiB
    private const MAX_IMAGE_WIDTH   = 4096;
    private const MAX_IMAGE_HEIGHT  = 4096;

    /** @var array<string, array{ext: string, imagetype: int}> */
    private const ALLOWED_MIME_MAP = [
        'image/jpeg' => ['ext' => 'jpg',  'imagetype' => IMAGETYPE_JPEG],
        'image/png'  => ['ext' => 'png',  'imagetype' => IMAGETYPE_PNG],
        'image/gif'  => ['ext' => 'gif',  'imagetype' => IMAGETYPE_GIF],
        'image/webp' => ['ext' => 'webp', 'imagetype' => IMAGETYPE_WEBP],
    ];

    /**
     * Validates and stores an uploaded item image outside the web root.
     * Caller MUST invoke AuthGuard::requireAuth() before calling this method.
     *
     * @param array<string, mixed> $file        Entry from $_FILES['itemImageFile']
     * @param string               $storageRoot Absolute directory path OUTSIDE $_SERVER['DOCUMENT_ROOT']
     *
     * @return array{stored_name: string, mime: string, bytes: int, width: int, height: int}
     */
    public static function storeImage(
        array $file,
        string $storageRoot,
        int $maxBytes = self::DEFAULT_MAX_BYTES
    ): array {
        self::assertSafeStorageRoot($storageRoot);

        $error = $file['error'] ?? UPLOAD_ERR_NO_FILE;
        if (!is_int($error) || $error !== UPLOAD_ERR_OK) {
            throw new InvalidArgumentException('File upload failed or no file was submitted.');
        }

        $tmpPath = $file['tmp_name'] ?? '';
        if (!is_string($tmpPath) || $tmpPath === '' || !is_uploaded_file($tmpPath)) {
            throw new InvalidArgumentException('Invalid upload source.');
        }

        $fileSize = filesize($tmpPath);
        if ($fileSize === false || $fileSize <= 0 || $fileSize > $maxBytes) {
            throw new InvalidArgumentException(
                sprintf('File size must be between 1 byte and %d bytes.', $maxBytes)
            );
        }

        // Layer 1: Magic-byte MIME verification using finfo (ignores client filename & Content-Type header)
        $finfo = new finfo(FILEINFO_MIME_TYPE);
        $detectedMime = $finfo->file($tmpPath);
        if (!is_string($detectedMime) || !isset(self::ALLOWED_MIME_MAP[$detectedMime])) {
            throw new InvalidArgumentException('Unsupported or unrecognized image MIME type.');
        }

        $expectedSpec = self::ALLOWED_MIME_MAP[$detectedMime];

        // Layer 2: Structural image verification & decompression-bomb dimension guard via getimagesize()
        // A PHP payload renamed to shell.jpg (e.g. embedded PHP script tags) fails immediately here.
        $imageInfo = @getimagesize($tmpPath);
        if ($imageInfo === false) {
            throw new InvalidArgumentException('Uploaded file failed structural image validation.');
        }

        [$width, $height, $detectedImageType] = $imageInfo;
        if ($detectedImageType !== $expectedSpec['imagetype']) {
            throw new InvalidArgumentException('MIME type and image header signature mismatch.');
        }

        if ($width < 1 || $height < 1 || $width > self::MAX_IMAGE_WIDTH || $height > self::MAX_IMAGE_HEIGHT) {
            throw new InvalidArgumentException('Image dimensions exceed permitted bounds.');
        }

        // Layer 3: Non-guessable randomized filename using canonical extension (eliminates traversal & double extensions)
        $storedName = bin2hex(random_bytes(16)) . '.' . $expectedSpec['ext'];
        $realRoot   = realpath($storageRoot);
        if ($realRoot === false) {
            throw new RuntimeException('Storage root could not be resolved.');
        }

        $destinationPath = $realRoot . DIRECTORY_SEPARATOR . $storedName;

        // Layer 4: Re-encode through GD when available to strip EXIF and embedded PHP polyglot payloads
        $written = self::reencodeImageIfGdAvailable($tmpPath, $destinationPath, $detectedMime);
        if (!$written) {
            if (!move_uploaded_file($tmpPath, $destinationPath)) {
                throw new RuntimeException('Failed to persist validated image.');
            }
        }

        chmod($destinationPath, 0640);
        $finalSize = filesize($destinationPath);

        return [
            'stored_name' => $storedName,
            'mime'        => $detectedMime,
            'bytes'       => is_int($finalSize) ? $finalSize : $fileSize,
            'width'       => $width,
            'height'      => $height,
        ];
    }

    /**
     * Safely streams a stored image from outside the web root after strict filename and containment checks.
     * Prevents directory traversal and inline HTML/JS/PHP interpretation by the browser.
     */
    public static function streamImage(string $storageRoot, string $storedName): never
    {
        if (preg_match('/^[a-f0-9]{32}\.(jpg|png|gif|webp)$/', $storedName) !== 1) {
            AuthGuard::deny(400, 'Invalid asset identifier.');
        }

        $realRoot = realpath($storageRoot);
        if ($realRoot === false) {
            AuthGuard::deny(500, 'Asset storage unavailable.');
        }

        $targetPath = realpath($realRoot . DIRECTORY_SEPARATOR . $storedName);
        if (
            $targetPath === false
            || !str_starts_with($targetPath, $realRoot . DIRECTORY_SEPARATOR)
            || !is_file($targetPath)
        ) {
            AuthGuard::deny(404, 'Requested image not found.');
        }

        $finfo = new finfo(FILEINFO_MIME_TYPE);
        $mime  = $finfo->file($targetPath);
        if (!is_string($mime) || !isset(self::ALLOWED_MIME_MAP[$mime])) {
            AuthGuard::deny(403, 'Asset failed integrity verification.');
        }

        header('Content-Type: ' . $mime);
        header('Content-Length: ' . (string) filesize($targetPath));
        header('Content-Disposition: inline; filename="' . $storedName . '"');
        header('X-Content-Type-Options: nosniff');
        header("Content-Security-Policy: default-src 'none'; sandbox");
        header('Cache-Control: private, max-age=86400');

        readfile($targetPath);
        exit;
    }

    /**
     * Guarantees the upload directory exists, is writable, and is strictly OUTSIDE Apache DOCUMENT_ROOT.
     */
    private static function assertSafeStorageRoot(string $storageRoot): void
    {
        if (!is_dir($storageRoot) || !is_writable($storageRoot)) {
            throw new RuntimeException('Upload storage directory does not exist or is not writable.');
        }

        $realStorage = realpath($storageRoot);
        $docRootRaw  = (string) ($_SERVER['DOCUMENT_ROOT'] ?? '');
        $realDocRoot = $docRootRaw !== '' ? realpath($docRootRaw) : false;

        if ($realStorage === false) {
            throw new RuntimeException('Unable to canonicalize upload storage directory.');
        }

        if ($realDocRoot !== false) {
            $docPrefix = rtrim($realDocRoot, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
            if ($realStorage === $realDocRoot || str_starts_with($realStorage . DIRECTORY_SEPARATOR, $docPrefix)) {
                throw new RuntimeException(
                    'Misconfiguration: upload storageRoot must reside outside Apache DOCUMENT_ROOT.'
                );
            }
        }
    }

    /**
     * Re-renders raster pixels through ext-gd to strip trailing PHP tags or malformed comment chunks.
     */
    private static function reencodeImageIfGdAvailable(
        string $tmpPath,
        string $destinationPath,
        string $mime
    ): bool {
        if (!extension_loaded('gd')) {
            return false;
        }

        $image = match ($mime) {
            'image/jpeg' => @imagecreatefromjpeg($tmpPath),
            'image/png'  => @imagecreatefrompng($tmpPath),
            'image/gif'  => @imagecreatefromgif($tmpPath),
            'image/webp' => function_exists('imagecreatefromwebp') ? @imagecreatefromwebp($tmpPath) : false,
            default      => false,
        };

        if ($image === false) {
            throw new InvalidArgumentException('Image decoding failed; payload may be corrupted or malicious.');
        }

        $ok = match ($mime) {
            'image/jpeg' => imagejpeg($image, $destinationPath, 90),
            'image/png'  => imagepng($image, $destinationPath, 6),
            'image/gif'  => imagegif($image, $destinationPath),
            'image/webp' => function_exists('imagewebp') ? imagewebp($image, $destinationPath, 88) : false,
            default      => false,
        };

        imagedestroy($image);
        return $ok;
    }
}

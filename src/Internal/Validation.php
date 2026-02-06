<?php

declare(strict_types=1);

namespace Wardstone\Internal;

use Wardstone\Errors\AuthenticationError;
use Wardstone\Errors\BadRequestError;
use Wardstone\Errors\WardstoneError;

final class Validation
{
    public const DEFAULT_BASE_URL = 'https://wardstone.ai';
    public const DEFAULT_TIMEOUT = 30;
    public const MAX_TIMEOUT = 300;
    public const DEFAULT_MAX_RETRIES = 2;
    public const MAX_MAX_RETRIES = 10;
    public const MAX_RETRY_DELAY = 15.0;
    public const MAX_TOTAL_RETRY_TIME = 60.0; // Total retry budget in seconds
    public const MAX_RESPONSE_BYTES = 1_048_576;   // 1 MB
    public const MAX_ERROR_BODY_BYTES = 65_536;     // 64 KB
    public const MAX_TEXT_LENGTH = 8_000_000;
    public const MAX_ERROR_MESSAGE_LENGTH = 1000;
    public const MIN_API_KEY_LENGTH = 8;
    public const MAX_API_KEY_LENGTH = 4096;

    public const VALID_SCAN_STRATEGIES = ['early-exit', 'full-scan', 'smart-sample'];
    public const LOCALHOST_HOSTS = ['localhost', '127.0.0.1', '::1', '[::1]'];

    // All control characters including \t \n \r (prevents log injection via server-controlled messages)
    // Strips ASCII control chars + Unicode bidi overrides + zero-width chars to prevent log injection/spoofing
    private const CONTROL_CHARS_PATTERN = '/[\x00-\x1F\x7F]|\x{200B}|\x{200C}|\x{200D}|\x{200E}|\x{200F}|\x{202A}|\x{202B}|\x{202C}|\x{202D}|\x{202E}|\x{2066}|\x{2067}|\x{2068}|\x{2069}|\x{FEFF}/u';

    public static function resolveApiKey(#[\SensitiveParameter] ?string $apiKey): string
    {
        // Precedence: explicit parameter > $_ENV superglobal > getenv() (covers thread-safe and per-dir configs)
        $envValue = $_ENV['WARDSTONE_API_KEY'] ?? null;
        if ($envValue === null) {
            $getenvResult = getenv('WARDSTONE_API_KEY');
            $envValue = $getenvResult !== false ? $getenvResult : null;
        }
        $raw = $apiKey ?? $envValue;

        if ($raw === null || trim($raw) === '') {
            throw new AuthenticationError(
                'API key is required. Pass it via the apiKey parameter or set the WARDSTONE_API_KEY environment variable.'
            );
        }

        $key = trim($raw);

        // Reject keys containing any ASCII control characters (defense-in-depth against header injection)
        if (preg_match('/[\x00-\x1F\x7F]/', $key)) {
            throw new AuthenticationError(
                'API key contains invalid characters. Check that you are using a valid Wardstone API key.'
            );
        }

        if (strlen($key) < self::MIN_API_KEY_LENGTH) {
            throw new AuthenticationError(
                'API key is too short (minimum ' . self::MIN_API_KEY_LENGTH . ' characters). '
                . 'Check that you are using a valid Wardstone API key.'
            );
        }

        if (strlen($key) > self::MAX_API_KEY_LENGTH) {
            throw new AuthenticationError(
                'API key is too long (maximum ' . self::MAX_API_KEY_LENGTH . ' characters). '
                . 'Check that you are using a valid Wardstone API key.'
            );
        }

        return $key;
    }

    public static function validateBaseUrl(string $url): string
    {
        $trimmed = rtrim($url, '/');
        $parts = parse_url($trimmed);

        if ($parts === false || !isset($parts['scheme'])) {
            throw new WardstoneError('Invalid base_url format.');
        }

        $scheme = $parts['scheme'];

        if (!in_array($scheme, ['https', 'http'], true)) {
            throw new WardstoneError(
                "Invalid base_url scheme \"{$scheme}\". Only https and http are supported."
            );
        }

        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new WardstoneError('base_url must not contain credentials (user:pass@host).');
        }

        if (isset($parts['query'])) {
            throw new WardstoneError('base_url must not contain a query string.');
        }

        if (isset($parts['fragment'])) {
            throw new WardstoneError('base_url must not contain a fragment.');
        }

        $host = $parts['host'] ?? '';

        if ($host === '') {
            throw new WardstoneError('Invalid base_url: hostname is required.');
        }

        if ($scheme === 'http') {
            if (!self::isLocalhostHost($host)) {
                throw new WardstoneError(
                    'Insecure base_url: HTTP is only allowed for localhost. Use HTTPS for remote hosts.'
                );
            }
        }

        return $trimmed;
    }

    /**
     * Check if a URL targets a localhost address.
     * Used to determine transport-layer protocol restrictions (HTTP allowed only for localhost).
     */
    public static function isLocalhostUrl(string $url): bool
    {
        $parts = parse_url($url);
        $host = $parts['host'] ?? '';
        return $host !== '' && self::isLocalhostHost($host);
    }

    /**
     * Check if the given host resolves to a localhost/loopback address.
     * Covers common bypass representations (0.0.0.0, 127.x.x.x range, IPv6 loopback).
     */
    private static function isLocalhostHost(string $host): bool
    {
        // Strip IPv6 brackets
        $cleanHost = trim($host, '[]');

        // Direct match against known localhost hosts
        if (in_array($cleanHost, self::LOCALHOST_HOSTS, true)) {
            return true;
        }

        // Check the entire 127.0.0.0/8 loopback range
        $ip = filter_var($cleanHost, FILTER_VALIDATE_IP);
        if ($ip !== false) {
            // IPv4 loopback: 127.0.0.0/8
            if (str_starts_with($ip, '127.')) {
                return true;
            }
            // IPv6 loopback
            if ($ip === '::1') {
                return true;
            }
            // IPv4-mapped IPv6 loopback (::ffff:127.x.x.x)
            if (str_starts_with(strtolower($ip), '::ffff:127.')) {
                return true;
            }
        }

        return false;
    }

    public static function validateText(string $text): void
    {
        if ($text === '') {
            throw new BadRequestError('text must be a non-empty string.', code: 'invalid_input');
        }

        // Byte length check: MAX_TEXT_LENGTH is defined in bytes to match HTTP payload limits
        if (strlen($text) > self::MAX_TEXT_LENGTH) {
            throw new BadRequestError(
                'text exceeds maximum length of ' . self::MAX_TEXT_LENGTH . ' characters.',
                code: 'text_too_long',
                maxLength: self::MAX_TEXT_LENGTH,
            );
        }
    }

    public static function validateScanStrategy(?string $strategy): void
    {
        if ($strategy === null) {
            return;
        }

        if (!in_array($strategy, self::VALID_SCAN_STRATEGIES, true)) {
            throw new BadRequestError(
                'Invalid scan_strategy. Must be one of: ' . implode(', ', self::VALID_SCAN_STRATEGIES) . '.',
                code: 'invalid_input',
            );
        }
    }

    public static function validateTimeout(int $timeout): void
    {
        if ($timeout <= 0 || $timeout > self::MAX_TIMEOUT) {
            throw new WardstoneError(
                'timeout must be between 1 and ' . self::MAX_TIMEOUT . ' seconds.'
            );
        }
    }

    public static function validateMaxRetries(int $maxRetries): void
    {
        if ($maxRetries < 0 || $maxRetries > self::MAX_MAX_RETRIES) {
            throw new WardstoneError(
                'max_retries must be an integer between 0 and ' . self::MAX_MAX_RETRIES . '.'
            );
        }
    }

    public static function sanitizeMessage(string $msg): string
    {
        $truncated = strlen($msg) > self::MAX_ERROR_MESSAGE_LENGTH
            ? substr($msg, 0, self::MAX_ERROR_MESSAGE_LENGTH) . '...'
            : $msg;

        return preg_replace(self::CONTROL_CHARS_PATTERN, '', $truncated) ?? $truncated;
    }
}

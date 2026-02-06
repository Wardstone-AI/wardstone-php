<?php

declare(strict_types=1);

namespace Wardstone\Internal;

use Wardstone\Errors\ConnectionError;
use Wardstone\Errors\TimeoutError;
use Wardstone\Errors\WardstoneError;

final class HttpClient
{
    /**
     * Send a POST request via cURL.
     *
     * The API key is accepted separately (not as part of a headers array) so that
     * it does not appear in stack trace arguments if an exception is thrown.
     * All WardstoneError subclasses also redact trace arguments via getTrace() override.
     *
     * @param bool $isLocalhost Whether the target URL is a localhost address (allows HTTP protocol)
     * @return array{status: int, headers: array<string, string>, body: string}
     */
    public static function post(
        string $url,
        string $body,
        #[\SensitiveParameter] string $apiKey,
        string $userAgent,
        int $timeout,
        int $maxBytes,
        bool $isLocalhost = false,
    ): array {
        // Validate URL does not contain CRLF or null bytes (defense-in-depth)
        if (preg_match('/[\r\n\x00]/', $url)) {
            throw new WardstoneError('URL contains invalid characters.');
        }

        // Validate User-Agent does not contain CRLF (header injection defense)
        if (preg_match('/[\r\n\x00]/', $userAgent)) {
            throw new WardstoneError('User-Agent contains invalid characters.');
        }

        $ch = curl_init();

        try {
            $headerLines = [
                'Authorization: Bearer ' . $apiKey,
                'Content-Type: application/json',
                'User-Agent: ' . $userAgent,
                'Expect: ', // Suppress cURL's automatic 100-continue for POST requests
            ];

            // Use a write callback to enforce response size limit during transfer
            // rather than after the full response is buffered in memory.
            // The 65KB overhead accounts for HTTP headers included via CURLOPT_HEADER mode;
            // typical response headers are 500-2000 bytes, so 65KB is generous but safe.
            $responseData = '';
            $writeFn = static function ($ch, string $data) use (&$responseData, $maxBytes): int {
                $responseData .= $data;
                if (strlen($responseData) > $maxBytes + 65_536) {
                    return 0; // abort transfer
                }
                return strlen($data);
            };

            $curlOpts = [
                CURLOPT_URL => $url,
                CURLOPT_POST => true,
                CURLOPT_POSTFIELDS => $body,
                CURLOPT_HTTPHEADER => $headerLines,
                CURLOPT_RETURNTRANSFER => false,
                CURLOPT_WRITEFUNCTION => $writeFn,
                CURLOPT_TIMEOUT => $timeout,
                CURLOPT_CONNECTTIMEOUT => max(5, min($timeout, 10)),
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_SSL_VERIFYHOST => 2,
                CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_2,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_MAXREDIRS => 0,
                CURLOPT_HEADER => true,
                CURLOPT_VERBOSE => false,
            ];

            // CURLOPT_PROTOCOLS was deprecated in PHP 8.3 in favor of CURLOPT_PROTOCOLS_STR
            if (\PHP_VERSION_ID >= 80300) {
                $curlOpts[CURLOPT_PROTOCOLS_STR] = $isLocalhost ? 'https,http' : 'https';
                $curlOpts[CURLOPT_REDIR_PROTOCOLS_STR] = 'https';
            } else {
                $protocols = $isLocalhost
                    ? CURLPROTO_HTTPS | CURLPROTO_HTTP
                    : CURLPROTO_HTTPS;
                $curlOpts[CURLOPT_PROTOCOLS] = $protocols;
                $curlOpts[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTPS;
            }

            curl_setopt_array($ch, $curlOpts);

            $result = curl_exec($ch);

            if ($result === false) {
                $errno = curl_errno($ch);
                $error = curl_error($ch);

                if ($errno === CURLE_OPERATION_TIMEDOUT || $errno === CURLE_OPERATION_TIMEOUTED) {
                    throw new TimeoutError("Request timed out after {$timeout}s");
                }

                // Write callback abort returns CURLE_WRITE_ERROR
                if ($errno === CURLE_WRITE_ERROR && strlen($responseData) > $maxBytes) {
                    throw new WardstoneError(
                        'Response body too large (>' . $maxBytes . ' bytes). Maximum: ' . $maxBytes . ' bytes.'
                    );
                }

                throw new ConnectionError(self::sanitizeConnectionError($error));
            }

            $statusCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $headerSize = (int) curl_getinfo($ch, CURLINFO_HEADER_SIZE);

            $rawHeaders = substr($responseData, 0, $headerSize);
            $responseBody = substr($responseData, $headerSize);

            // Enforce response size limit (post-download check for bodies within streaming threshold)
            if (strlen($responseBody) > $maxBytes) {
                if ($statusCode >= 200 && $statusCode < 300) {
                    throw new WardstoneError(
                        'Response body too large (' . strlen($responseBody) . ' bytes). Maximum: ' . $maxBytes . ' bytes.'
                    );
                }
                $responseBody = substr($responseBody, 0, $maxBytes);
            }

            $parsedHeaders = self::parseHeaders($rawHeaders);

            return [
                'status' => $statusCode,
                'headers' => $parsedHeaders,
                'body' => $responseBody,
            ];
        } finally {
            // Clear the Authorization header from the cURL handle's internal state
            $headerLines = [];
            curl_reset($ch);
            // curl_close() is a no-op since PHP 8.0 (CurlHandle is GC'd) and
            // deprecated in PHP 8.5
            if (\PHP_VERSION_ID < 80500) {
                curl_close($ch);
            }
        }
    }

    /**
     * Sanitize cURL error messages to avoid leaking internal details
     * (hostnames, IP addresses, file paths, certificate info).
     */
    private static function sanitizeConnectionError(string $error): string
    {
        if ($error === '') {
            return 'Connection failed';
        }

        $lower = strtolower($error);

        if (str_contains($lower, 'resolve') || str_contains($lower, 'dns')) {
            return 'DNS resolution failed';
        }
        if (str_contains($lower, 'refused')) {
            return 'Connection refused';
        }
        if (str_contains($lower, 'reset')) {
            return 'Connection reset';
        }
        if (str_contains($lower, 'ssl') || str_contains($lower, 'tls') || str_contains($lower, 'certificate')) {
            return 'SSL/TLS connection failed';
        }
        if (str_contains($lower, 'redirect')) {
            return 'Request was redirected. Automatic redirects are disabled for security.';
        }
        if (str_contains($lower, 'timeout') || str_contains($lower, 'timed out')) {
            return 'Connection timed out';
        }

        return 'Connection failed';
    }

    /**
     * Parse HTTP response headers. Header names are normalized to lowercase
     * for consistent access (HTTP/2 mandates lowercase headers).
     * Uses first occurrence for duplicate headers.
     *
     * @return array<string, string>
     */
    private static function parseHeaders(string $rawHeaders): array
    {
        $headers = [];
        // Handle both standard \r\n and bare \n from non-standard proxies
        $lines = preg_split('/\r?\n/', $rawHeaders);

        foreach ($lines as $line) {
            $pos = strpos($line, ':');
            if ($pos !== false) {
                $name = strtolower(trim(substr($line, 0, $pos)));
                $value = trim(substr($line, $pos + 1));
                // Use first occurrence for security-relevant headers
                if (!isset($headers[$name])) {
                    $headers[$name] = $value;
                }
            }
        }

        return $headers;
    }
}

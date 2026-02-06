<?php

declare(strict_types=1);

namespace Wardstone;

use Wardstone\Errors\AuthenticationError;
use Wardstone\Errors\BadRequestError;
use Wardstone\Errors\ConnectionError;
use Wardstone\Errors\InternalServerError;
use Wardstone\Errors\PermissionError;
use Wardstone\Errors\RateLimitError;
use Wardstone\Errors\TimeoutError;
use Wardstone\Errors\WardstoneError;
use Wardstone\Internal\HttpClient;
use Wardstone\Internal\Validation;

final class Client implements \JsonSerializable
{
    private readonly string $apiKey;
    private readonly string $baseUrl;
    private readonly int $timeout;
    private readonly int $maxRetries;
    private readonly bool $isLocalhost;

    public function __construct(
        #[\SensitiveParameter] ?string $apiKey = null,
        ?string $baseUrl = null,
        ?int $timeout = null,
        ?int $maxRetries = null,
    ) {
        $this->apiKey = Validation::resolveApiKey($apiKey);
        $this->baseUrl = Validation::validateBaseUrl($baseUrl ?? Validation::DEFAULT_BASE_URL);
        $this->isLocalhost = Validation::isLocalhostUrl($this->baseUrl);

        $this->timeout = $timeout ?? Validation::DEFAULT_TIMEOUT;
        Validation::validateTimeout($this->timeout);

        $this->maxRetries = $maxRetries ?? Validation::DEFAULT_MAX_RETRIES;
        Validation::validateMaxRetries($this->maxRetries);
    }

    /**
     * Analyze text for security threats including prompt injection,
     * content violations, data leakage, and unknown links.
     *
     * @param string|array<string, mixed> $input Text string or array with 'text' key
     */
    public function detect(string|array $input): ResponseObject
    {
        if (is_string($input)) {
            $params = ['text' => $input];
        } else {
            $params = $input;
        }

        if (!isset($params['text']) || !is_string($params['text'])) {
            throw new BadRequestError('text must be a non-empty string.', code: 'invalid_input');
        }

        Validation::validateText($params['text']);

        $scanStrategy = $params['scan_strategy'] ?? null;
        if ($scanStrategy !== null) {
            if (!is_string($scanStrategy)) {
                throw new BadRequestError(
                    'Invalid scan_strategy. Must be one of: ' . implode(', ', Validation::VALID_SCAN_STRATEGIES) . '.',
                    code: 'invalid_input',
                );
            }
            Validation::validateScanStrategy($scanStrategy);
        }

        // Build request body from known properties only (prevent extra property injection)
        $body = ['text' => $params['text']];
        if ($scanStrategy !== null) {
            $body['scan_strategy'] = $scanStrategy;
        }
        if (array_key_exists('include_raw_scores', $params)) {
            if (!is_bool($params['include_raw_scores'])) {
                throw new BadRequestError(
                    'include_raw_scores must be a boolean.',
                    code: 'invalid_input',
                );
            }
            $body['include_raw_scores'] = $params['include_raw_scores'];
        }

        $result = $this->request('/api/detect', $body);
        $data = $result['data'];
        $headers = $result['headers'];

        $data['rate_limit'] = $this->parseRateLimit($headers);

        return new ResponseObject($data);
    }

    /**
     * Prevents API key from appearing in var_dump/print_r output.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'sdk' => 'wardstone-php',
            'baseUrl' => $this->baseUrl,
            'timeout' => $this->timeout,
            'maxRetries' => $this->maxRetries,
        ];
    }

    /**
     * Prevents API key from appearing in json_encode() output.
     *
     * @return array<string, mixed>
     */
    public function jsonSerialize(): mixed
    {
        return $this->__debugInfo();
    }

    /**
     * Safe string representation that excludes API key.
     */
    public function __toString(): string
    {
        return 'Wardstone\Client{baseUrl=' . $this->baseUrl . '}';
    }

    /**
     * Prevent serialization to protect API key.
     *
     * @return array<string, mixed>
     */
    public function __serialize(): array
    {
        throw new \LogicException('Wardstone\Client cannot be serialized (API key protection).');
    }

    /**
     * @param array<string, mixed> $data
     */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('Wardstone\Client cannot be unserialized (API key protection).');
    }

    /**
     * Prevent var_export() from dumping the API key.
     *
     * @param array<string, mixed> $state
     */
    public static function __set_state(array $state): never
    {
        throw new \LogicException('Wardstone\Client cannot be exported (API key protection).');
    }

    /**
     * Prevent cloning to limit API key copies in memory.
     */
    private function __clone() {}

    /**
     * @param array<string, mixed> $body
     * @return array{data: array<string, mixed>, headers: array<string, string>}
     */
    private function request(string $path, array $body): array
    {
        // Defense-in-depth: validate path even though it is only called with hardcoded values
        if (!str_starts_with($path, '/') || str_contains($path, '..') || preg_match('/[\r\n\x00]/', $path)) {
            throw new WardstoneError('Invalid request path.');
        }

        $url = $this->baseUrl . $path;

        try {
            $jsonBody = json_encode($body, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new BadRequestError('Text must be valid UTF-8.', code: 'invalid_input');
        }

        $userAgent = 'wardstone-php/' . Version::VERSION;

        $deadline = microtime(true) + Validation::MAX_TOTAL_RETRY_TIME;

        for ($attempt = 0; $attempt <= $this->maxRetries; $attempt++) {
            try {
                $maxBytes = Validation::MAX_RESPONSE_BYTES;

                // HttpClient::post() receives the API key as a parameter.
                // Exceptions thrown inside post() would have the key in their
                // stack trace args (getTrace() is final on \Exception).
                // We catch and re-throw new exceptions here so the propagated
                // exception's trace originates from Client, not HttpClient.
                try {
                    $response = HttpClient::post(
                        $url,
                        $jsonBody,
                        $this->apiKey,
                        $userAgent,
                        $this->timeout,
                        $maxBytes,
                        isLocalhost: $this->isLocalhost,
                    );
                } catch (TimeoutError $e) {
                    throw new TimeoutError($e->getMessage());
                } catch (ConnectionError $e) {
                    throw new ConnectionError($e->getMessage());
                } catch (WardstoneError $e) {
                    throw new WardstoneError($e->getMessage(), $e->status, $e->errorCode);
                } catch (\Throwable) {
                    // Catch-all for \Error subclasses (TypeError, ValueError, etc.) that
                    // would otherwise propagate with HttpClient::post() args in their trace
                    throw new WardstoneError('An unexpected error occurred');
                }

                $status = $response['status'];
                $respHeaders = $response['headers'];
                $respBody = $response['body'];

                // Block redirects (any 3xx)
                if ($status >= 300 && $status < 400) {
                    throw new ConnectionError(
                        'Request was redirected. Automatic redirects are disabled for security.'
                    );
                }

                if ($status >= 200 && $status < 300) {
                    return $this->parseSuccess($status, $respHeaders, $respBody);
                }

                // Retryable: 429 (rate limit) and 5xx (server errors)
                $retryable = $status === 429 || $status >= 500;

                if ($retryable && $attempt < $this->maxRetries) {
                    $delay = $this->retryDelay($attempt, $respHeaders);

                    // Enforce aggregate retry deadline to prevent server-controlled blocking
                    if (microtime(true) + $delay > $deadline) {
                        throw new TimeoutError(
                            'Total retry time would exceed ' . (int) Validation::MAX_TOTAL_RETRY_TIME . 's budget'
                        );
                    }

                    usleep((int) ($delay * 1_000_000));
                    continue;
                }

                $this->throwForStatus($status, $respHeaders, $respBody);
            } catch (WardstoneError $e) {
                throw $e;
            } catch (\RuntimeException) {
                // Network/runtime errors are wrapped as ConnectionError
                throw new ConnectionError('Connection failed');
            }
        }

        throw new WardstoneError('Unexpected retry exhaustion');
    }

    /**
     * @param array<string, string> $headers
     * @return array{data: array<string, mixed>, headers: array<string, string>}
     */
    private function parseSuccess(int $status, array $headers, string $body): array
    {
        // Headers are normalized to lowercase by HttpClient
        $contentType = $headers['content-type'] ?? '';
        if (!str_contains(strtolower($contentType), 'application/json')) {
            // Sanitize the server-controlled Content-Type value before including in error message
            $safeContentType = Validation::sanitizeMessage(substr(explode(';', $contentType, 2)[0], 0, 100));
            throw new WardstoneError(
                "Unexpected Content-Type: \"{$safeContentType}\". Expected application/json."
            );
        }

        $data = json_decode($body, true, 32);
        if (!is_array($data)) {
            throw new WardstoneError('Invalid API response: expected JSON.');
        }

        if (!isset($data['flagged']) || !is_bool($data['flagged'])) {
            throw new WardstoneError("Invalid API response: missing or invalid 'flagged' field.");
        }

        if (!isset($data['risk_bands']) || !is_array($data['risk_bands'])) {
            throw new WardstoneError("Invalid API response: missing or invalid 'risk_bands' field.");
        }

        // Validate risk_bands entries have expected structure
        foreach ($data['risk_bands'] as $category => $band) {
            // Sanitize category name from server response before including in error messages
            $safeCategory = substr(preg_replace('/[^a-zA-Z0-9_-]/', '', (string) $category), 0, 64);
            if (!is_string($category) || !is_array($band)) {
                throw new WardstoneError("Invalid API response: invalid risk_bands entry for '{$safeCategory}'.");
            }
            if (!isset($band['level']) || !is_string($band['level'])) {
                throw new WardstoneError("Invalid API response: missing 'level' in risk_bands.{$safeCategory}.");
            }
        }

        return ['data' => $data, 'headers' => $headers];
    }

    /**
     * @param array<string, string> $headers
     */
    private function throwForStatus(int $status, array $headers, string $body): never
    {
        // Truncate error body before parsing to limit memory from large error responses
        $errorBody = substr($body, 0, Validation::MAX_ERROR_BODY_BYTES);
        $errorData = json_decode($errorBody, true, 32);

        $rawMessage = (is_array($errorData) && isset($errorData['message']) && is_string($errorData['message']))
            ? $errorData['message']
            : 'Request failed';
        // Strip HTML tags first (on full string), then truncate/sanitize control chars
        $message = Validation::sanitizeMessage(strip_tags($rawMessage));
        $errorCode = (is_array($errorData) && isset($errorData['error']))
            ? Validation::sanitizeMessage((string) $errorData['error'])
            : null;

        match ($status) {
            400 => throw new BadRequestError(
                $message,
                code: $errorCode ?? 'bad_request',
                maxLength: (is_array($errorData) && isset($errorData['maxLength']) && is_numeric($errorData['maxLength']))
                    ? min(max(0, (int) $errorData['maxLength']), Validation::MAX_TEXT_LENGTH)
                    : null,
            ),
            401 => throw new AuthenticationError($message),
            403 => throw new PermissionError($message),
            429 => throw new RateLimitError(
                $message,
                retryAfter: $this->clampRetryAfter($this->parseRetryAfter($headers['retry-after'] ?? null)),
            ),
            default => $status >= 500
                ? throw new InternalServerError($message)
                : throw new WardstoneError($message, status: $status, code: $errorCode),
        };
    }

    /**
     * @param array<string, string> $headers
     */
    private function retryDelay(int $attempt, array $headers): float
    {
        // Headers are normalized to lowercase by HttpClient
        $retryAfter = $headers['retry-after'] ?? null;
        if ($retryAfter !== null) {
            $val = $this->parseRetryAfter($retryAfter);
            if ($val !== null && $val > 0) {
                // Enforce minimum floor to prevent rapid-fire retries from malicious server
                return max(0.5, min($val, Validation::MAX_RETRY_DELAY));
            }
        }

        $base = min(0.5 * (2 ** $attempt), 8.0);
        // Add jitter: multiply by random factor [0.5, 1.0) to prevent thundering herd
        // Uses random_int() (CSPRNG) instead of mt_rand() to avoid predictable retry patterns
        $jitter = 0.5 + (random_int(0, 1_000_000) / 1_000_000) * 0.5;
        return $base * $jitter;
    }

    private function parseRetryAfter(?string $value): ?float
    {
        if ($value === null || !is_numeric($value)) {
            return null;
        }
        $val = (float) $value;
        return $val > 0 ? $val : null;
    }

    /**
     * Clamp retry-after value to a reasonable maximum before exposing to consumers.
     */
    private function clampRetryAfter(?float $value): ?float
    {
        if ($value === null) {
            return null;
        }
        return min($value, Validation::MAX_RETRY_DELAY);
    }

    /**
     * @param array<string, string> $headers
     * @return array<string, int>
     */
    private function parseRateLimit(array $headers): array
    {
        // Headers are normalized to lowercase by HttpClient
        return [
            'limit' => $this->safeInt($headers['x-ratelimit-limit'] ?? null),
            'remaining' => $this->safeInt($headers['x-ratelimit-remaining'] ?? null),
            'reset' => $this->safeInt($headers['x-ratelimit-reset'] ?? null),
        ];
    }

    private function safeInt(?string $val): int
    {
        if ($val === null || !is_numeric($val)) {
            return 0;
        }
        $num = (int) $val;
        // Clamp to [0, 2 billion] for cross-architecture consistency (safe on 32-bit and 64-bit)
        return max(0, min($num, 2_000_000_000));
    }
}

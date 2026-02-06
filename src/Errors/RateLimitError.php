<?php

declare(strict_types=1);

namespace Wardstone\Errors;

final class RateLimitError extends WardstoneError
{
    public readonly ?float $retryAfter;

    public function __construct(string $message = 'Rate limit exceeded', ?float $retryAfter = null)
    {
        parent::__construct($message, status: 429, code: 'rate_limit_error');
        $this->retryAfter = $retryAfter;
    }
}

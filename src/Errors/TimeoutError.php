<?php

declare(strict_types=1);

namespace Wardstone\Errors;

final class TimeoutError extends WardstoneError
{
    public function __construct(string $message = 'Request timed out')
    {
        parent::__construct($message, status: null, code: 'timeout_error');
    }
}

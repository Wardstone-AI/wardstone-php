<?php

declare(strict_types=1);

namespace Wardstone\Errors;

final class AuthenticationError extends WardstoneError
{
    public function __construct(string $message = 'Invalid or missing API key')
    {
        parent::__construct($message, status: 401, code: 'authentication_error');
    }
}

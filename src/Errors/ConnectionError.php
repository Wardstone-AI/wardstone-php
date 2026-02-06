<?php

declare(strict_types=1);

namespace Wardstone\Errors;

final class ConnectionError extends WardstoneError
{
    public function __construct(string $message = 'Connection failed')
    {
        parent::__construct($message, status: null, code: 'connection_error');
    }
}

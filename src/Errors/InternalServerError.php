<?php

declare(strict_types=1);

namespace Wardstone\Errors;

final class InternalServerError extends WardstoneError
{
    public function __construct(string $message = 'Internal server error')
    {
        parent::__construct($message, status: 500, code: 'internal_server_error');
    }
}

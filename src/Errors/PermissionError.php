<?php

declare(strict_types=1);

namespace Wardstone\Errors;

final class PermissionError extends WardstoneError
{
    public function __construct(string $message = 'Permission denied')
    {
        parent::__construct($message, status: 403, code: 'permission_error');
    }
}

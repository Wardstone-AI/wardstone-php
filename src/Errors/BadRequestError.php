<?php

declare(strict_types=1);

namespace Wardstone\Errors;

final class BadRequestError extends WardstoneError
{
    public readonly ?int $maxLength;

    public function __construct(
        string $message = 'Bad request',
        ?string $code = 'bad_request',
        ?int $maxLength = null,
    ) {
        parent::__construct($message, status: 400, code: $code);
        $this->maxLength = $maxLength;
    }
}

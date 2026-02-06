<?php

declare(strict_types=1);

namespace Wardstone\Errors;

/**
 * @internal Not intended for external subclassing. Use the concrete final subclasses instead.
 */
class WardstoneError extends \Exception
{
    public readonly ?int $status;
    public readonly ?string $errorCode;

    public function __construct(
        string $message = 'An error occurred',
        ?int $status = null,
        ?string $code = null,
    ) {
        // Prevent external subclassing: only known error classes are allowed
        $allowed = [
            WardstoneError::class,
            AuthenticationError::class,
            BadRequestError::class,
            ConnectionError::class,
            InternalServerError::class,
            PermissionError::class,
            RateLimitError::class,
            TimeoutError::class,
        ];
        if (!in_array(static::class, $allowed, true)) {
            throw new \LogicException(
                'WardstoneError cannot be extended outside the Wardstone SDK.'
            );
        }

        parent::__construct($message);
        $this->status = $status;
        $this->errorCode = $code;
    }

    /**
     * Returns the stack trace with all function arguments redacted.
     * Use this instead of getTrace() when logging or displaying errors
     * to prevent API keys or sensitive data from leaking.
     *
     * @return list<array<string, mixed>>
     */
    final public function getSafeTrace(): array
    {
        return array_map(static function (array $frame): array {
            $frame['args'] = [];
            return $frame;
        }, parent::getTrace());
    }

    /**
     * Returns a string representation of the stack trace with arguments redacted.
     * Use this instead of getTraceAsString() when logging or displaying errors.
     */
    final public function getSafeTraceAsString(): string
    {
        $trace = $this->getSafeTrace();
        $lines = [];
        foreach ($trace as $i => $frame) {
            $file = $frame['file'] ?? '[internal function]';
            $line = $frame['line'] ?? 0;
            $class = $frame['class'] ?? '';
            $type = $frame['type'] ?? '';
            $function = $frame['function'] ?? '';
            $lines[] = "#{$i} {$file}({$line}): {$class}{$type}{$function}()";
        }
        $lines[] = '#' . count($trace) . ' {main}';
        return implode("\n", $lines);
    }

    /**
     * Override __toString() to use safe trace (arguments redacted).
     * PHP's default Exception::__toString() includes the full trace with arguments,
     * which could expose API keys. This override ensures that casting to string
     * or implicit string conversion (e.g., in error handlers) is safe.
     */
    final public function __toString(): string
    {
        $class = static::class;
        $message = $this->getMessage();
        $file = $this->getFile();
        $line = $this->getLine();
        $safeTrace = $this->getSafeTraceAsString();

        return "{$class}: {$message} in {$file}:{$line}\nStack trace:\n{$safeTrace}";
    }
}

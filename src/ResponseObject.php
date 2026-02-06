<?php

declare(strict_types=1);

namespace Wardstone;

/**
 * Immutable object providing dot-notation (property) access to API response data.
 *
 * Throws \InvalidArgumentException on unknown keys instead of returning null,
 * preventing silent typo bugs.
 */
final class ResponseObject
{
    /** @var array<string, mixed> */
    private readonly array $data;

    private const MAX_NESTING_DEPTH = 32;

    /**
     * @param array<string, mixed> $data
     */
    public function __construct(array $data, int $depth = 0)
    {
        if ($depth > self::MAX_NESTING_DEPTH) {
            throw new \OverflowException(
                'Response nesting exceeds maximum depth of ' . self::MAX_NESTING_DEPTH . '.'
            );
        }

        $converted = [];
        foreach ($data as $key => $value) {
            $converted[(string) $key] = self::wrap($value, $depth + 1);
        }
        $this->data = $converted;
    }

    public function __get(string $name): mixed
    {
        if (!array_key_exists($name, $this->data)) {
            $safeName = substr(preg_replace('/[^a-zA-Z0-9_.-]/', '', $name), 0, 64);
            throw new \InvalidArgumentException(
                "Unknown property \"{$safeName}\" on Wardstone\\ResponseObject."
            );
        }

        return $this->data[$name];
    }

    public function __isset(string $name): bool
    {
        return array_key_exists($name, $this->data);
    }

    /**
     * Enforce immutability: prevent property assignment.
     */
    public function __set(string $name, mixed $value): void
    {
        throw new \LogicException('Wardstone\ResponseObject is immutable.');
    }

    /**
     * Enforce immutability: prevent property deletion.
     */
    public function __unset(string $name): void
    {
        throw new \LogicException('Wardstone\ResponseObject is immutable.');
    }

    /**
     * Convert back to a plain associative array (recursively unwraps nested ResponseObjects).
     *
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $result = [];
        foreach ($this->data as $key => $value) {
            $result[$key] = self::unwrap($value);
        }
        return $result;
    }

    public function __toString(): string
    {
        return json_encode($this->toArray(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: '{}';
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return $this->toArray();
    }

    /**
     * Prevent serialization to avoid object injection risks.
     *
     * @return array<string, mixed>
     */
    public function __serialize(): array
    {
        throw new \LogicException('Wardstone\ResponseObject cannot be serialized. Use toArray() instead.');
    }

    /**
     * @param array<string, mixed> $data
     */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('Wardstone\ResponseObject cannot be unserialized. Use the constructor instead.');
    }

    private static function wrap(mixed $value, int $depth = 0): mixed
    {
        if (is_array($value)) {
            // Associative array: convert to ResponseObject
            if (self::isAssoc($value)) {
                return new self($value, $depth);
            }
            // Sequential array: wrap each element
            return array_map(fn(mixed $v): mixed => self::wrap($v, $depth + 1), $value);
        }
        return $value;
    }

    private static function unwrap(mixed $value): mixed
    {
        if ($value instanceof self) {
            return $value->toArray();
        }
        if (is_array($value)) {
            return array_map(fn(mixed $v): mixed => self::unwrap($v), $value);
        }
        return $value;
    }

    private static function isAssoc(array $arr): bool
    {
        if ($arr === []) {
            return false;
        }
        return array_keys($arr) !== range(0, count($arr) - 1);
    }
}

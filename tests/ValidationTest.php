<?php

declare(strict_types=1);

namespace Wardstone\Tests;

use PHPUnit\Framework\TestCase;
use Wardstone\Errors\WardstoneError;
use Wardstone\Internal\Validation;

final class ValidationTest extends TestCase
{
    // -----------------------------------------------------------------------
    // sanitizeMessage
    // -----------------------------------------------------------------------

    public function testSanitizeMessagePassesNormalText(): void
    {
        $this->assertSame('Hello world', Validation::sanitizeMessage('Hello world'));
    }

    public function testSanitizeMessageStripsControlCharacters(): void
    {
        $input = "Hello\x00\x01\x02\x03\x04\x05\x06\x07\x08World";
        $this->assertSame('HelloWorld', Validation::sanitizeMessage($input));
    }

    public function testSanitizeMessageStripsTabNewlineReturn(): void
    {
        // All control characters including \t \n \r are stripped to prevent log injection
        $input = "Hello\t\n\rWorld";
        $this->assertSame('HelloWorld', Validation::sanitizeMessage($input));
    }

    public function testSanitizeMessageStripsUnicodeBidiOverrides(): void
    {
        // Unicode bidi overrides and zero-width chars should be stripped to prevent log spoofing
        $input = "Hello\u{202A}\u{202E}\u{200B}\u{FEFF}World";
        $this->assertSame('HelloWorld', Validation::sanitizeMessage($input));
    }

    public function testSanitizeMessageTruncatesLongMessages(): void
    {
        $input = str_repeat('a', 1500);
        $result = Validation::sanitizeMessage($input);
        $this->assertSame(1003, strlen($result)); // 1000 + '...'
        $this->assertStringEndsWith('...', $result);
    }

    public function testSanitizeMessageExactLengthNotTruncated(): void
    {
        $input = str_repeat('a', 1000);
        $result = Validation::sanitizeMessage($input);
        $this->assertSame(1000, strlen($result));
        $this->assertStringEndsNotWith('...', $result);
    }

    // -----------------------------------------------------------------------
    // validateBaseUrl - localhost bypass prevention
    // -----------------------------------------------------------------------

    public function testRejectsHttpForNonLocalhostIp(): void
    {
        $this->expectException(WardstoneError::class);
        Validation::validateBaseUrl('http://192.168.1.1');
    }

    public function testAllowsHttpForLocalhostVariants(): void
    {
        // All these should be accepted as localhost
        $this->assertSame('http://localhost:3000', Validation::validateBaseUrl('http://localhost:3000'));
        $this->assertSame('http://127.0.0.1:3000', Validation::validateBaseUrl('http://127.0.0.1:3000'));
    }

    public function testRejectsHttpFor0000(): void
    {
        // 0.0.0.0 is ambiguous (RFC 5735 "unspecified address"), not treated as localhost
        $this->expectException(WardstoneError::class);
        Validation::validateBaseUrl('http://0.0.0.0:3000');
    }

    public function testRejectsHttpFor127002(): void
    {
        // 127.0.0.2 is in the 127.0.0.0/8 range and should be allowed
        $result = Validation::validateBaseUrl('http://127.0.0.2:3000');
        $this->assertSame('http://127.0.0.2:3000', $result);
    }

    // -----------------------------------------------------------------------
    // isLocalhostUrl
    // -----------------------------------------------------------------------

    public function testIsLocalhostUrlForLocalhost(): void
    {
        $this->assertTrue(Validation::isLocalhostUrl('http://localhost:3000'));
    }

    public function testIsLocalhostUrlFor127001(): void
    {
        $this->assertTrue(Validation::isLocalhostUrl('http://127.0.0.1:3000'));
    }

    public function testIsLocalhostUrlForRemote(): void
    {
        $this->assertFalse(Validation::isLocalhostUrl('https://wardstone.ai'));
    }

    public function testIsLocalhostUrlFor0000(): void
    {
        $this->assertFalse(Validation::isLocalhostUrl('http://0.0.0.0:8080'));
    }

    public function testIsLocalhostUrlRejectsIpv6Unspecified(): void
    {
        // [::] is the IPv6 unspecified address, not localhost
        $this->assertFalse(Validation::isLocalhostUrl('http://[::]:8080'));
    }

    public function testIsLocalhostUrlAcceptsIpv6Loopback(): void
    {
        $this->assertTrue(Validation::isLocalhostUrl('http://[::1]:8080'));
    }

    // -----------------------------------------------------------------------
    // validateTimeout - upper bound
    // -----------------------------------------------------------------------

    public function testValidateTimeoutAcceptsValidValue(): void
    {
        // Should not throw
        Validation::validateTimeout(30);
        Validation::validateTimeout(300);
        $this->assertTrue(true);
    }

    public function testValidateTimeoutRejectsExcessive(): void
    {
        $this->expectException(WardstoneError::class);
        $this->expectExceptionMessage('timeout');
        Validation::validateTimeout(301);
    }

    // -----------------------------------------------------------------------
    // validateBaseUrl - trailing slash stripped
    // -----------------------------------------------------------------------

    public function testBaseUrlTrailingSlashStripped(): void
    {
        $this->assertSame('https://wardstone.ai', Validation::validateBaseUrl('https://wardstone.ai/'));
    }

    public function testBaseUrlPreservesPath(): void
    {
        $this->assertSame('https://wardstone.ai/v2', Validation::validateBaseUrl('https://wardstone.ai/v2'));
    }

    public function testBaseUrlWithCrlfIsRejected(): void
    {
        // CRLF in URL should be rejected by parse_url (returns false)
        $this->expectException(WardstoneError::class);
        Validation::validateBaseUrl("https://evil.com\r\nX-Injected: true");
    }

    // -----------------------------------------------------------------------
    // Error classes are final
    // -----------------------------------------------------------------------

    public function testErrorSubclassesAreFinal(): void
    {
        $classes = [
            \Wardstone\Errors\AuthenticationError::class,
            \Wardstone\Errors\BadRequestError::class,
            \Wardstone\Errors\PermissionError::class,
            \Wardstone\Errors\RateLimitError::class,
            \Wardstone\Errors\InternalServerError::class,
            \Wardstone\Errors\ConnectionError::class,
            \Wardstone\Errors\TimeoutError::class,
        ];

        foreach ($classes as $class) {
            $reflection = new \ReflectionClass($class);
            $this->assertTrue($reflection->isFinal(), "{$class} should be final");
        }
    }

    // -----------------------------------------------------------------------
    // resolveApiKey env precedence
    // -----------------------------------------------------------------------

    public function testResolveApiKeyRejectsCRLF(): void
    {
        $this->expectException(\Wardstone\Errors\AuthenticationError::class);
        $this->expectExceptionMessage('invalid characters');
        Validation::resolveApiKey("wst_test\r\nX-Injected: true");
    }

    public function testResolveApiKeyRejectsNullByte(): void
    {
        $this->expectException(\Wardstone\Errors\AuthenticationError::class);
        $this->expectExceptionMessage('invalid characters');
        Validation::resolveApiKey("wst_test_key\x00injected");
    }

    public function testResolveApiKeyRejectsTooLongKey(): void
    {
        $this->expectException(\Wardstone\Errors\AuthenticationError::class);
        $this->expectExceptionMessage('too long');
        Validation::resolveApiKey(str_repeat('a', 4097));
    }

    public function testResolveApiKeyAcceptsMaxLengthKey(): void
    {
        $key = str_repeat('a', 4096);
        $this->assertSame($key, Validation::resolveApiKey($key));
    }

    public function testResolveApiKeyPrefersExplicitParam(): void
    {
        putenv('WARDSTONE_API_KEY=wst_env_key_12345678');
        try {
            $key = Validation::resolveApiKey('wst_explicit_key_12345678');
            $this->assertSame('wst_explicit_key_12345678', $key);
        } finally {
            putenv('WARDSTONE_API_KEY');
        }
    }
}

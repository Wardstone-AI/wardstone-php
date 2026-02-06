<?php

declare(strict_types=1);

namespace Wardstone\Tests;

use PHPUnit\Framework\TestCase;
use Wardstone\Client;
use Wardstone\Errors\AuthenticationError;
use Wardstone\Errors\BadRequestError;
use Wardstone\Errors\WardstoneError;

final class ClientTest extends TestCase
{
    // -----------------------------------------------------------------------
    // Constructor validation
    // -----------------------------------------------------------------------

    public function testConstructorRequiresApiKey(): void
    {
        $prev = getenv('WARDSTONE_API_KEY');
        putenv('WARDSTONE_API_KEY');
        unset($_ENV['WARDSTONE_API_KEY']);

        try {
            $this->expectException(AuthenticationError::class);
            $this->expectExceptionMessage('API key is required');
            new Client();
        } finally {
            if ($prev !== false) {
                putenv("WARDSTONE_API_KEY={$prev}");
            }
        }
    }

    public function testConstructorRejectsEmptyApiKey(): void
    {
        $this->expectException(AuthenticationError::class);
        $this->expectExceptionMessage('API key is required');
        new Client(apiKey: '');
    }

    public function testConstructorRejectsWhitespaceApiKey(): void
    {
        $this->expectException(AuthenticationError::class);
        $this->expectExceptionMessage('API key is required');
        new Client(apiKey: '   ');
    }

    public function testConstructorRejectsShortApiKey(): void
    {
        $this->expectException(AuthenticationError::class);
        $this->expectExceptionMessage('too short');
        new Client(apiKey: 'short');
    }

    public function testConstructorTrimsApiKey(): void
    {
        $client = new Client(apiKey: '  wst_test_key_12345678  ', baseUrl: 'https://wardstone.ai');
        $this->assertInstanceOf(Client::class, $client);
    }

    public function testConstructorReadsEnvVar(): void
    {
        putenv('WARDSTONE_API_KEY=wst_env_key_12345678');
        try {
            $client = new Client();
            $this->assertInstanceOf(Client::class, $client);
        } finally {
            putenv('WARDSTONE_API_KEY');
        }
    }

    public function testConstructorRejectsInvalidBaseUrl(): void
    {
        $this->expectException(WardstoneError::class);
        $this->expectExceptionMessage('Invalid base_url');
        new Client(apiKey: 'wst_test_key_12345678', baseUrl: 'not-a-url');
    }

    public function testConstructorRejectsFtpBaseUrl(): void
    {
        $this->expectException(WardstoneError::class);
        $this->expectExceptionMessage('scheme');
        new Client(apiKey: 'wst_test_key_12345678', baseUrl: 'ftp://example.com');
    }

    public function testConstructorRejectsCrlfInApiKey(): void
    {
        $this->expectException(AuthenticationError::class);
        $this->expectExceptionMessage('invalid characters');
        new Client(apiKey: "wst_test_key_12345678\r\nX-Injected: true");
    }

    public function testConstructorRejectsNullByteInApiKey(): void
    {
        $this->expectException(AuthenticationError::class);
        $this->expectExceptionMessage('invalid characters');
        new Client(apiKey: "wst_test_key_12345678\x00injected");
    }

    public function testConstructorRejectsTooLongApiKey(): void
    {
        $this->expectException(AuthenticationError::class);
        $this->expectExceptionMessage('too long');
        new Client(apiKey: str_repeat('a', 4097));
    }

    public function testConstructorRejectsHttpForNonLocalhost(): void
    {
        $this->expectException(WardstoneError::class);
        $this->expectExceptionMessage('HTTP is only allowed for localhost');
        new Client(apiKey: 'wst_test_key_12345678', baseUrl: 'http://example.com');
    }

    public function testConstructorAllowsHttpForLocalhost(): void
    {
        $client = new Client(apiKey: 'wst_test_key_12345678', baseUrl: 'http://localhost:3000');
        $this->assertInstanceOf(Client::class, $client);
    }

    public function testConstructorAllowsHttpFor127001(): void
    {
        $client = new Client(apiKey: 'wst_test_key_12345678', baseUrl: 'http://127.0.0.1:3000');
        $this->assertInstanceOf(Client::class, $client);
    }

    public function testConstructorRejectsCredentialsInUrl(): void
    {
        $this->expectException(WardstoneError::class);
        $this->expectExceptionMessage('credentials');
        new Client(apiKey: 'wst_test_key_12345678', baseUrl: 'https://user:pass@example.com');
    }

    public function testConstructorRejectsQueryStringInUrl(): void
    {
        $this->expectException(WardstoneError::class);
        $this->expectExceptionMessage('query string');
        new Client(apiKey: 'wst_test_key_12345678', baseUrl: 'https://example.com?foo=bar');
    }

    public function testConstructorRejectsFragmentInUrl(): void
    {
        $this->expectException(WardstoneError::class);
        $this->expectExceptionMessage('fragment');
        new Client(apiKey: 'wst_test_key_12345678', baseUrl: 'https://example.com#frag');
    }

    public function testConstructorRejectsZeroTimeout(): void
    {
        $this->expectException(WardstoneError::class);
        $this->expectExceptionMessage('timeout');
        new Client(apiKey: 'wst_test_key_12345678', timeout: 0);
    }

    public function testConstructorRejectsNegativeTimeout(): void
    {
        $this->expectException(WardstoneError::class);
        $this->expectExceptionMessage('timeout');
        new Client(apiKey: 'wst_test_key_12345678', timeout: -1);
    }

    public function testConstructorRejectsExcessiveTimeout(): void
    {
        $this->expectException(WardstoneError::class);
        $this->expectExceptionMessage('timeout');
        new Client(apiKey: 'wst_test_key_12345678', timeout: 999);
    }

    public function testConstructorRejectsNegativeMaxRetries(): void
    {
        $this->expectException(WardstoneError::class);
        $this->expectExceptionMessage('max_retries');
        new Client(apiKey: 'wst_test_key_12345678', maxRetries: -1);
    }

    public function testConstructorRejectsExcessiveMaxRetries(): void
    {
        $this->expectException(WardstoneError::class);
        $this->expectExceptionMessage('max_retries');
        new Client(apiKey: 'wst_test_key_12345678', maxRetries: 11);
    }

    // -----------------------------------------------------------------------
    // Input validation (detect method)
    // -----------------------------------------------------------------------

    public function testDetectRejectsEmptyText(): void
    {
        $client = new Client(apiKey: 'wst_test_key_12345678');
        $this->expectException(BadRequestError::class);
        $this->expectExceptionMessage('non-empty string');
        $client->detect('');
    }

    public function testDetectRejectsEmptyTextInArray(): void
    {
        $client = new Client(apiKey: 'wst_test_key_12345678');
        $this->expectException(BadRequestError::class);
        $this->expectExceptionMessage('non-empty string');
        $client->detect(['text' => '']);
    }

    public function testDetectRejectsMissingTextKey(): void
    {
        $client = new Client(apiKey: 'wst_test_key_12345678');
        $this->expectException(BadRequestError::class);
        $this->expectExceptionMessage('non-empty string');
        $client->detect(['not_text' => 'hello']);
    }

    public function testDetectRejectsTooLongText(): void
    {
        $client = new Client(apiKey: 'wst_test_key_12345678');
        $this->expectException(BadRequestError::class);
        $this->expectExceptionMessage('exceeds maximum length');
        $client->detect(str_repeat('a', 8_000_001));
    }

    public function testDetectTooLongTextHasMaxLength(): void
    {
        $client = new Client(apiKey: 'wst_test_key_12345678');
        try {
            $client->detect(str_repeat('a', 8_000_001));
            $this->fail('Expected BadRequestError');
        } catch (BadRequestError $e) {
            $this->assertSame(8_000_000, $e->maxLength);
        }
    }

    public function testDetectRejectsInvalidScanStrategy(): void
    {
        $client = new Client(apiKey: 'wst_test_key_12345678');
        $this->expectException(BadRequestError::class);
        $this->expectExceptionMessage('scan_strategy');
        $client->detect(['text' => 'hello', 'scan_strategy' => 'invalid']);
    }

    public function testDetectRejectsNonBoolIncludeRawScores(): void
    {
        $client = new Client(apiKey: 'wst_test_key_12345678');
        $this->expectException(BadRequestError::class);
        $this->expectExceptionMessage('include_raw_scores must be a boolean');
        $client->detect(['text' => 'hello', 'include_raw_scores' => 'yes']);
    }

    public function testDetectAcceptsBoolIncludeRawScores(): void
    {
        $client = new Client(apiKey: 'wst_test_key_12345678');
        try {
            $client->detect(['text' => 'Hello world', 'include_raw_scores' => true]);
        } catch (BadRequestError $e) {
            $this->fail('Boolean include_raw_scores should be accepted: ' . $e->getMessage());
        } catch (\Throwable) {
            // Expected: connection error because no server
            $this->assertTrue(true);
        }
    }

    // -----------------------------------------------------------------------
    // Security: __debugInfo excludes API key
    // -----------------------------------------------------------------------

    public function testDebugInfoExcludesApiKey(): void
    {
        $client = new Client(apiKey: 'wst_secret_key_12345678');
        $info = $client->__debugInfo();

        $this->assertArrayHasKey('sdk', $info);
        $this->assertSame('wardstone-php', $info['sdk']);
        $this->assertArrayHasKey('baseUrl', $info);
        $this->assertArrayHasKey('timeout', $info);
        $this->assertArrayHasKey('maxRetries', $info);

        $serialized = json_encode($info);
        $this->assertStringNotContainsString('wst_secret_key_12345678', $serialized);
    }

    // -----------------------------------------------------------------------
    // Security: JsonSerializable excludes API key
    // -----------------------------------------------------------------------

    public function testJsonSerializeExcludesApiKey(): void
    {
        $client = new Client(apiKey: 'wst_secret_key_12345678');
        $json = json_encode($client);

        $this->assertStringNotContainsString('wst_secret_key_12345678', $json);
        $this->assertStringContainsString('wardstone-php', $json);
    }

    // -----------------------------------------------------------------------
    // Security: __toString excludes API key
    // -----------------------------------------------------------------------

    public function testToStringExcludesApiKey(): void
    {
        $client = new Client(apiKey: 'wst_secret_key_12345678');
        $str = (string) $client;

        $this->assertStringNotContainsString('wst_secret_key_12345678', $str);
        $this->assertStringContainsString('Wardstone\Client', $str);
    }

    // -----------------------------------------------------------------------
    // Security: serialize() blocked
    // -----------------------------------------------------------------------

    public function testSerializeThrowsLogicException(): void
    {
        $client = new Client(apiKey: 'wst_secret_key_12345678');
        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('cannot be serialized');
        serialize($client);
    }

    // -----------------------------------------------------------------------
    // Security: clone blocked
    // -----------------------------------------------------------------------

    public function testCloneIsPrivate(): void
    {
        $client = new Client(apiKey: 'wst_secret_key_12345678');
        $reflection = new \ReflectionMethod($client, '__clone');
        $this->assertTrue($reflection->isPrivate());
    }

    // -----------------------------------------------------------------------
    // Security: Client class is final
    // -----------------------------------------------------------------------

    public function testClientClassIsFinal(): void
    {
        $reflection = new \ReflectionClass(Client::class);
        $this->assertTrue($reflection->isFinal());
    }

    // -----------------------------------------------------------------------
    // Security: exception traces redact arguments
    // -----------------------------------------------------------------------

    public function testSafeTraceRedactsArguments(): void
    {
        try {
            new Client(apiKey: 'short');
        } catch (\Wardstone\Errors\WardstoneError $e) {
            $safeTrace = $e->getSafeTrace();
            foreach ($safeTrace as $frame) {
                $this->assertEmpty($frame['args'], 'Safe trace frame should have empty args');
            }
            // Also check safe trace string doesn't contain the API key
            $this->assertStringNotContainsString('short', $e->getSafeTraceAsString());
            return;
        }
        $this->fail('Expected WardstoneError');
    }

    // -----------------------------------------------------------------------
    // Security: #[\SensitiveParameter] on API key parameters
    // -----------------------------------------------------------------------

    public function testConstructorApiKeyHasSensitiveParameterAttribute(): void
    {
        $method = new \ReflectionMethod(Client::class, '__construct');
        $params = $method->getParameters();
        $apiKeyParam = $params[0]; // first param is $apiKey
        $this->assertSame('apiKey', $apiKeyParam->getName());

        $attrs = $apiKeyParam->getAttributes(\SensitiveParameter::class);
        $this->assertNotEmpty($attrs, 'apiKey parameter should have #[\SensitiveParameter] attribute');
    }

    public function testHttpClientPostApiKeyHasSensitiveParameterAttribute(): void
    {
        $method = new \ReflectionMethod(\Wardstone\Internal\HttpClient::class, 'post');
        $params = $method->getParameters();
        // $apiKey is the 3rd param (url, body, apiKey)
        $apiKeyParam = $params[2];
        $this->assertSame('apiKey', $apiKeyParam->getName());

        $attrs = $apiKeyParam->getAttributes(\SensitiveParameter::class);
        $this->assertNotEmpty($attrs, 'apiKey parameter should have #[\SensitiveParameter] attribute');
    }

    public function testResolveApiKeyHasSensitiveParameterAttribute(): void
    {
        $method = new \ReflectionMethod(\Wardstone\Internal\Validation::class, 'resolveApiKey');
        $params = $method->getParameters();
        $apiKeyParam = $params[0];
        $this->assertSame('apiKey', $apiKeyParam->getName());

        $attrs = $apiKeyParam->getAttributes(\SensitiveParameter::class);
        $this->assertNotEmpty($attrs, 'apiKey parameter should have #[\SensitiveParameter] attribute');
    }

    // -----------------------------------------------------------------------
    // Security: WardstoneError __toString() uses safe trace
    // -----------------------------------------------------------------------

    public function testWardstoneErrorToStringUsesSafeTrace(): void
    {
        try {
            new Client(apiKey: 'short');
        } catch (\Wardstone\Errors\WardstoneError $e) {
            $str = (string) $e;
            $this->assertStringContainsString('WardstoneError', $str);
            // Verify args are not present in the string representation
            $this->assertStringNotContainsString("'short'", $str);
            return;
        }
        $this->fail('Expected WardstoneError');
    }

    // -----------------------------------------------------------------------
    // String and array input support
    // -----------------------------------------------------------------------

    public function testDetectAcceptsStringInput(): void
    {
        $client = new Client(apiKey: 'wst_test_key_12345678');
        try {
            $client->detect('Hello world');
        } catch (BadRequestError $e) {
            $this->fail('String input should be accepted: ' . $e->getMessage());
        } catch (\Throwable) {
            // Expected: connection error because no server
            $this->assertTrue(true);
        }
    }

    public function testDetectAcceptsArrayInput(): void
    {
        $client = new Client(apiKey: 'wst_test_key_12345678');
        try {
            $client->detect(['text' => 'Hello world']);
        } catch (BadRequestError $e) {
            $this->fail('Array input should be accepted: ' . $e->getMessage());
        } catch (\Throwable) {
            // Expected: connection error because no server
            $this->assertTrue(true);
        }
    }
}

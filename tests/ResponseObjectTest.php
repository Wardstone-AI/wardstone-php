<?php

declare(strict_types=1);

namespace Wardstone\Tests;

use PHPUnit\Framework\TestCase;
use Wardstone\ResponseObject;

final class ResponseObjectTest extends TestCase
{
    public function testPropertyAccess(): void
    {
        $obj = new ResponseObject(['name' => 'test', 'value' => 42]);
        $this->assertSame('test', $obj->name);
        $this->assertSame(42, $obj->value);
    }

    public function testNestedAccess(): void
    {
        $obj = new ResponseObject([
            'risk_bands' => [
                'prompt_attack' => ['level' => 'Severe Risk'],
            ],
        ]);
        $this->assertSame('Severe Risk', $obj->risk_bands->prompt_attack->level);
    }

    public function testUnknownKeyThrows(): void
    {
        $obj = new ResponseObject(['name' => 'test']);
        $this->expectException(\InvalidArgumentException::class);
        $obj->nonexistent;
    }

    public function testToArrayRoundtrip(): void
    {
        $data = ['a' => 1, 'b' => ['c' => 2], 'd' => [1, 2, 3]];
        $obj = new ResponseObject($data);
        $this->assertSame($data, $obj->toArray());
    }

    public function testToString(): void
    {
        $data = ['name' => 'test', 'value' => 42];
        $obj = new ResponseObject($data);
        $parsed = json_decode((string) $obj, true);
        $this->assertSame($data, $parsed);
    }

    public function testIsset(): void
    {
        $obj = new ResponseObject(['name' => 'test']);
        $this->assertTrue(isset($obj->name));
        $this->assertFalse(isset($obj->nonexistent));
    }

    public function testNullValue(): void
    {
        $obj = new ResponseObject(['key' => null]);
        $this->assertNull($obj->key);
        $this->assertTrue(isset($obj->key));
    }

    public function testBooleanValues(): void
    {
        $obj = new ResponseObject(['flagged' => true, 'safe' => false]);
        $this->assertTrue($obj->flagged);
        $this->assertFalse($obj->safe);
    }

    public function testArrayOfObjects(): void
    {
        $obj = new ResponseObject([
            'items' => [
                ['name' => 'first'],
                ['name' => 'second'],
            ],
        ]);
        $this->assertSame('first', $obj->items[0]->name);
        $this->assertSame('second', $obj->items[1]->name);
    }

    public function testArrayOfPrimitives(): void
    {
        $obj = new ResponseObject(['tags' => ['a', 'b', 'c']]);
        $this->assertSame(['a', 'b', 'c'], $obj->tags);
    }

    public function testDebugInfoSimple(): void
    {
        $data = ['key' => 'val'];
        $obj = new ResponseObject($data);
        $this->assertSame($data, $obj->__debugInfo());
    }

    public function testDebugInfoNested(): void
    {
        $data = ['a' => ['b' => ['c' => 1]]];
        $obj = new ResponseObject($data);
        $this->assertSame($data, $obj->__debugInfo());
    }

    public function testEmptyArrayRemainsArray(): void
    {
        $obj = new ResponseObject(['items' => []]);
        $this->assertSame([], $obj->items);
    }

    // -----------------------------------------------------------------------
    // Depth limit
    // -----------------------------------------------------------------------

    public function testExcessiveNestingThrowsOverflow(): void
    {
        // Build deeply nested array exceeding MAX_NESTING_DEPTH (32)
        $data = ['val' => 'leaf'];
        for ($i = 0; $i < 40; $i++) {
            $data = ['nested' => $data];
        }
        $this->expectException(\OverflowException::class);
        $this->expectExceptionMessage('maximum depth');
        new ResponseObject($data);
    }

    public function testReasonableNestingWorks(): void
    {
        // 10 levels deep should work fine
        $data = ['val' => 'leaf'];
        for ($i = 0; $i < 10; $i++) {
            $data = ['nested' => $data];
        }
        $obj = new ResponseObject($data);
        $this->assertSame('leaf', $obj->nested->nested->nested->nested->nested->nested->nested->nested->nested->nested->val);
    }

    // -----------------------------------------------------------------------
    // Immutability enforcement
    // -----------------------------------------------------------------------

    public function testSetThrowsLogicException(): void
    {
        $obj = new ResponseObject(['name' => 'test']);
        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('immutable');
        $obj->name = 'changed';
    }

    public function testUnsetThrowsLogicException(): void
    {
        $obj = new ResponseObject(['name' => 'test']);
        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('immutable');
        unset($obj->name);
    }

    // -----------------------------------------------------------------------
    // Serialization blocked
    // -----------------------------------------------------------------------

    public function testSerializeThrowsLogicException(): void
    {
        $obj = new ResponseObject(['key' => 'val']);
        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('cannot be serialized');
        serialize($obj);
    }
}

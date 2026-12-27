<?php

declare(strict_types=1);

namespace App\Tests\Unit\Command;

use App\Command\NativeOperatorTerminal;
use PHPUnit\Framework\TestCase;

final class NativeOperatorTerminalTest extends TestCase
{
    public function testRequiresCliAndBothInputAndOutputTerminals(): void
    {
        $hasTtyStreams = PHP_SAPI === 'cli'
            && function_exists('stream_isatty')
            && stream_isatty(STDIN)
            && stream_isatty(STDOUT);

        self::assertSame($hasTtyStreams, (new NativeOperatorTerminal())->isAttached());
    }
}

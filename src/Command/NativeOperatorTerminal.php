<?php

declare(strict_types=1);

namespace App\Command;

final readonly class NativeOperatorTerminal implements OperatorTerminalInterface
{
    public function isAttached(): bool
    {
        return PHP_SAPI === 'cli'
            && function_exists('stream_isatty')
            && stream_isatty(STDIN)
            && stream_isatty(STDOUT);
    }
}

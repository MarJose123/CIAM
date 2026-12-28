<?php

declare(strict_types=1);

namespace App\Command;

interface OperatorTerminalInterface
{
    public function isAttached(): bool;
}

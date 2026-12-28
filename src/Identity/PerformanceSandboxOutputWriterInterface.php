<?php

declare(strict_types=1);

namespace App\Identity;

interface PerformanceSandboxOutputWriterInterface
{
    /** @param resource $handle */
    public function write($handle, string $contents): void;
}

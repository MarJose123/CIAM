<?php

declare(strict_types=1);

namespace App\Identity;

final class NativePerformanceSandboxOutputWriter implements PerformanceSandboxOutputWriterInterface
{
    /** @param resource $handle */
    public function write($handle, string $contents): void
    {
        while ($contents !== '') {
            $written = fwrite($handle, $contents);
            if (!is_int($written) || $written < 1) {
                throw new \RuntimeException('Performance sandbox output files could not be written.');
            }

            $contents = substr($contents, $written);
        }

        if (!fflush($handle)) {
            throw new \RuntimeException('Performance sandbox output files could not be written.');
        }
    }
}

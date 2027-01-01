<?php

declare(strict_types=1);

namespace App\Tests\Support;

final class PhpErrorLogCapture
{
    /**
     * @template TResult
     *
     * @param callable(): TResult $callback
     *
     * @return array{result: TResult, errorLog: string}
     */
    public static function capture(callable $callback): array
    {
        $path = tempnam(sys_get_temp_dir(), 'ciam-phpunit-error-log-');
        if ($path === false) {
            throw new \RuntimeException('Unable to create a temporary PHP error log.');
        }

        $previousErrorLog = ini_get('error_log');
        if ($previousErrorLog === false || ini_set('error_log', $path) === false) {
            unlink($path);

            throw new \RuntimeException('Unable to configure the temporary PHP error log.');
        }

        try {
            $result = $callback();
            $errorLog = file_get_contents($path);
            if ($errorLog === false) {
                throw new \RuntimeException('Unable to read the temporary PHP error log.');
            }

            return ['result' => $result, 'errorLog' => $errorLog];
        } finally {
            ini_set('error_log', $previousErrorLog);
            unlink($path);
        }
    }
}

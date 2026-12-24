<?php

declare(strict_types=1);

$commandLineFiles = glob('/proc/[0-9]*/cmdline');

if ($commandLineFiles === false) {
    exit(1);
}

foreach ($commandLineFiles as $commandLineFile) {
    $commandLine = @file_get_contents($commandLineFile);

    if (is_string($commandLine) && str_contains($commandLine, 'messenger:consume')) {
        exit(0);
    }
}

exit(1);

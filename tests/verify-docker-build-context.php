<?php

declare(strict_types=1);

use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\Process\Process;

require dirname(__DIR__).'/vendor/autoload.php';

$root = dirname(__DIR__);
$filesystem = new Filesystem();
$temporaryDirectory = sys_get_temp_dir().'/ciam-docker-build-context-'.bin2hex(random_bytes(16));
$filesystem->mkdir($temporaryDirectory);

/** @var array<string, array{dockerfile: string, ignore: string}> $targets */
$targets = [
    'production' => [
        'dockerfile' => 'docker/prod/Dockerfile',
        'ignore' => 'docker/prod/Dockerfile.dockerignore',
    ],
    'development-app' => [
        'dockerfile' => 'docker/dev/Dockerfile',
        'ignore' => 'docker/dev/Dockerfile.dockerignore',
    ],
    'browser-app' => [
        'dockerfile' => 'docker/test/browser/Dockerfile.browser-app',
        'ignore' => 'docker/test/browser/Dockerfile.browser-app.dockerignore',
    ],
    'performance-app' => [
        'dockerfile' => 'docker/test/performance/Dockerfile',
        'ignore' => 'docker/test/performance/Dockerfile.dockerignore',
    ],
];

try {
    foreach ($targets as $name => $target) {
        $context = $temporaryDirectory.'/'.$name;
        $dockerfile = $target['dockerfile'];
        $ignore = $target['ignore'];
        $ignoreContents = file_get_contents($root.'/'.$ignore);

        if (false === $ignoreContents) {
            throw new RuntimeException('Unable to read a Docker build ignore file.');
        }

        $controlPath = 'docker/s6-overlay/messenger-worker-healthcheck.php';
        writeContextFile($filesystem, $context.'/'.$ignore, $ignoreContents);
        writeContextFile($filesystem, $context.'/'.$controlPath, 'synthetic control file');
        writeContextFile($filesystem, $context.'/'.$dockerfile, "FROM scratch\nCOPY {$controlPath} /context-control\n");

        $controlBuild = runDockerBuild($context, $context.'/'.$dockerfile, $temporaryDirectory.'/'.$name.'-control-output');

        if (0 !== $controlBuild->getExitCode()) {
            throw new RuntimeException('Docker context verification could not build its synthetic control context.');
        }

        foreach ([
            'docker/prod/keys/extensionless-sentinel',
            'docker/prod/secrets/extensionless-sentinel',
            'docker/prod/oauth-signing-private.pem',
        ] as $sentinelPath) {
            writeContextFile($filesystem, $context.'/'.$sentinelPath, 'synthetic-only-secret-sentinel-'.bin2hex(random_bytes(16)));
            writeContextFile($filesystem, $context.'/'.$dockerfile, "FROM scratch\nCOPY {$sentinelPath} /sentinel\n");

            $sentinelBuild = runDockerBuild(
                $context,
                $context.'/'.$dockerfile,
                $temporaryDirectory.'/'.$name.'-sentinel-output',
            );

            if (0 === $sentinelBuild->getExitCode()) {
                throw new RuntimeException(sprintf('The %s Docker build context included a protected sentinel path.', $name));
            }

            if (!str_contains(strtolower($sentinelBuild->getOutput().$sentinelBuild->getErrorOutput()), 'not found')) {
                throw new RuntimeException('Docker context verification failed before confirming an ignored sentinel.');
            }
        }
    }
} finally {
    $filesystem->remove($temporaryDirectory);
}

fwrite(STDOUT, "Verified production, development, browser-app, and performance-app Docker build contexts exclude synthetic keys, secrets, and PEM files.\n");

function writeContextFile(Filesystem $filesystem, string $path, string $contents): void
{
    $filesystem->mkdir(dirname($path));

    if (false === file_put_contents($path, $contents)) {
        throw new RuntimeException('Unable to write a synthetic Docker build context file.');
    }
}

function runDockerBuild(string $context, string $dockerfile, string $output): Process
{
    $process = new Process([
        'docker',
        'build',
        '--no-cache',
        '--progress=plain',
        '--file',
        $dockerfile,
        '--output',
        'type=local,dest='.$output,
        $context,
    ]);
    $process->setTimeout(120);
    $process->run();

    return $process;
}

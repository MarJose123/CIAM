<?php

declare(strict_types=1);

namespace App\Tests\Unit\Identity;

use App\Identity\NativePerformanceSandboxOutputWriter;
use App\Identity\PerformanceSandboxProvisioningGuard;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class PerformanceSandboxProvisioningGuardTest extends TestCase
{
    private string $temporaryRoot;
    private string $projectDirectory;
    private string $demoDirectory;
    private PerformanceSandboxProvisioningGuard $guard;

    protected function setUp(): void
    {
        $this->temporaryRoot = sys_get_temp_dir().'/ciam-performance-'.bin2hex(random_bytes(8));
        $this->projectDirectory = $this->temporaryRoot.'/application';
        $this->demoDirectory = $this->temporaryRoot.'/ciam-demo';
        mkdir($this->projectDirectory, 0700, true);
        mkdir($this->demoDirectory, 0700, true);
        file_put_contents($this->demoDirectory.'/.gitignore', ".env\n.env.performance\n");
        $this->guard = new PerformanceSandboxProvisioningGuard($this->projectDirectory, new NativePerformanceSandboxOutputWriter());
    }

    protected function tearDown(): void
    {
        $outsideFile = $this->temporaryRoot.'/existing-secret';
        if (file_exists($outsideFile)) {
            unlink($outsideFile);
        }

        foreach (['.env', '.env.performance', '.gitignore'] as $file) {
            $path = $this->demoDirectory.'/'.$file;
            if (file_exists($path) || is_link($path)) {
                unlink($path);
            }
        }

        if (is_link($this->demoDirectory)) {
            unlink($this->demoDirectory);
        } elseif (is_dir($this->demoDirectory)) {
            rmdir($this->demoDirectory);
        }

        if (is_dir($this->projectDirectory)) {
            rmdir($this->projectDirectory);
        }
        if (is_dir($this->temporaryRoot)) {
            rmdir($this->temporaryRoot);
        }
    }

    public function testCanonicalSiblingPathDoesNotDoubleRootSeparator(): void
    {
        self::assertSame('/ciam-demo', PerformanceSandboxProvisioningGuard::canonicalSiblingPath('/workspace', 'ciam-demo'));
    }

    public function testReservesAndWritesOnlyTheIgnoredFilesWithOwnerOnlyPermissions(): void
    {
        $reservation = $this->guard->reserve(...$this->safeArguments());

        try {
            self::assertFileExists($reservation['demo_path']);
            self::assertFileExists($reservation['performance_path']);
            $this->guard->write($reservation, "DEMO_SECRET=one\n", "LOAD_SECRET=two\n");
        } catch (\Throwable $exception) {
            $this->guard->discard($reservation);

            throw $exception;
        }

        self::assertSame("DEMO_SECRET=one\n", file_get_contents($reservation['demo_path']));
        self::assertSame("LOAD_SECRET=two\n", file_get_contents($reservation['performance_path']));
        $demoPermissions = fileperms($reservation['demo_path']);
        $performancePermissions = fileperms($reservation['performance_path']);
        self::assertIsInt($demoPermissions);
        self::assertIsInt($performancePermissions);
        self::assertSame(0600, $demoPermissions & 0777);
        self::assertSame(0600, $performancePermissions & 0777);
    }

    #[DataProvider('unsafeArguments')]
    public function testRejectsUnsafeRuntimeTargetsBeforeCreatingOutputFiles(
        string $environment,
        string $sandboxFlag,
        string $defaultUri,
        string $identityPublicBaseUrl,
        string $databaseUrl,
    ): void {
        try {
            $this->guard->reserve($environment, $sandboxFlag, $defaultUri, $identityPublicBaseUrl, $databaseUrl);
            self::fail('Unsafe performance sandbox settings were accepted.');
        } catch (\InvalidArgumentException) {
            self::assertFileDoesNotExist($this->demoDirectory.'/.env');
            self::assertFileDoesNotExist($this->demoDirectory.'/.env.performance');
        }
    }

    /** @return iterable<string, array{string, string, string, string, string}> */
    public static function unsafeArguments(): iterable
    {
        yield 'dev environment' => ['dev', '1', 'https://idp.test:9443', 'https://idp.test:9443', 'postgresql://app:local@database:5432/identity'];
        yield 'test environment' => ['test', '1', 'https://idp.test:9443', 'https://idp.test:9443', 'postgresql://app:local@database:5432/identity'];
        yield 'sandbox opt-in missing' => ['performance', '', 'https://idp.test:9443', 'https://idp.test:9443', 'postgresql://app:local@database:5432/identity'];
        yield 'issuer mismatch' => ['performance', '1', 'http://localhost:8080', 'http://localhost:8080', 'postgresql://app:local@database:5432/identity'];
        yield 'canonical issuer mismatch' => ['performance', '1', 'https://idp.test:9443', 'https://other.test', 'postgresql://app:local@database:5432/identity'];
        yield 'database host mismatch' => ['performance', '1', 'https://idp.test:9443', 'https://idp.test:9443', 'postgresql://app:local@127.0.0.1:5432/identity'];
        yield 'database name mismatch' => ['performance', '1', 'https://idp.test:9443', 'https://idp.test:9443', 'postgresql://app:local@database:5432/developer'];
    }

    #[DataProvider('existingOutputNames')]
    public function testRefusesExistingOutputsWithoutOverwritingThem(string $name): void
    {
        $path = $this->demoDirectory.'/'.$name;
        file_put_contents($path, 'do-not-overwrite');

        try {
            $this->guard->reserve(...$this->safeArguments());
            self::fail('An existing output file was accepted.');
        } catch (\InvalidArgumentException) {
            self::assertSame('do-not-overwrite', file_get_contents($path));
            $otherPath = $this->demoDirectory.($name === '.env' ? '/.env.performance' : '/.env');
            self::assertFileDoesNotExist($otherPath);
        }
    }

    /** @return iterable<string, array{string}> */
    public static function existingOutputNames(): iterable
    {
        yield 'demo credentials' => ['.env'];
        yield 'load credentials' => ['.env.performance'];
    }

    public function testRejectsSymlinkedOutputPath(): void
    {
        $outsideFile = $this->temporaryRoot.'/existing-secret';
        file_put_contents($outsideFile, 'preserve');
        symlink($outsideFile, $this->demoDirectory.'/.env');

        try {
            $this->guard->reserve(...$this->safeArguments());
            self::fail('A symlinked output path was accepted.');
        } catch (\InvalidArgumentException) {
            self::assertSame('preserve', file_get_contents($outsideFile));
            self::assertFileDoesNotExist($this->demoDirectory.'/.env.performance');
        }
    }

    public function testRejectsOutputPathsThatAreNotIgnored(): void
    {
        file_put_contents($this->demoDirectory.'/.gitignore', "node_modules/\n");

        try {
            $this->guard->reserve(...$this->safeArguments());
            self::fail('Credential outputs without ignore rules were accepted.');
        } catch (\InvalidArgumentException) {
            self::assertFileDoesNotExist($this->demoDirectory.'/.env');
            self::assertFileDoesNotExist($this->demoDirectory.'/.env.performance');
        }
    }

    /** @return array{string, string, string, string, string} */
    private function safeArguments(): array
    {
        return [
            'performance',
            '1',
            'https://idp.test:9443',
            'https://idp.test:9443',
            'postgresql://app:local@database:5432/identity?serverVersion=16&charset=utf8',
        ];
    }
}

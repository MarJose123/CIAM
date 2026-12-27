<?php

declare(strict_types=1);

namespace App\Tests\Unit\Clock;

use App\Tests\Support\Clock\TestAwareClock;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;

final class TestAwareClockTest extends TestCase
{
    private string $stateFile;

    protected function setUp(): void
    {
        $this->stateFile = sys_get_temp_dir().DIRECTORY_SEPARATOR.'test-aware-clock-'.bin2hex(random_bytes(16));
    }

    protected function tearDown(): void
    {
        if (is_file($this->stateFile)) {
            unlink($this->stateFile);
        }
    }

    public function testNowDelegatesToTheMockClockWhenNoStateFileIsConfigured(): void
    {
        $mockClock = new MockClock('2026-12-22 12:00:00 UTC');
        $clock = new TestAwareClock($mockClock);

        self::assertSame($mockClock->now()->getTimestamp(), $clock->now()->getTimestamp());

        $mockClock->modify('+1 minute');

        self::assertSame($mockClock->now()->getTimestamp(), $clock->now()->getTimestamp());
    }

    public function testResumeUsesWallTimeWhenNoStateFileIsConfigured(): void
    {
        $mockClock = new MockClock('2000-01-01 00:00:00 UTC');
        $clock = new TestAwareClock($mockClock);
        $anotherClock = new TestAwareClock($mockClock);

        $resumed = $clock->resume()->getTimestamp();

        self::assertGreaterThanOrEqual(time() - 1, $resumed);
        self::assertLessThanOrEqual(time() + 1, $resumed);
        self::assertSame($resumed, $anotherClock->now()->getTimestamp());
    }

    public function testFreezeAdvanceAndResumePersistAcrossClockInstances(): void
    {
        $firstRequestClock = $this->sharedClock();
        $firstRequestClock->now();
        $frozen = $firstRequestClock->freeze()->getTimestamp();

        $advanceRequestClock = $this->sharedClock();
        self::assertSame($frozen, $advanceRequestClock->now()->getTimestamp());
        self::assertSame($frozen + 5, $advanceRequestClock->advance(5)->getTimestamp());

        $resumeRequestClock = $this->sharedClock();
        self::assertSame($frozen + 5, $resumeRequestClock->now()->getTimestamp());
        $resumed = $resumeRequestClock->resume()->getTimestamp();

        self::assertGreaterThanOrEqual(time() - 1, $resumed);
        self::assertLessThanOrEqual(time() + 1, $resumed);
        self::assertGreaterThanOrEqual(time() - 1, $this->sharedClock()->now()->getTimestamp());
        self::assertLessThanOrEqual(time() + 1, $this->sharedClock()->now()->getTimestamp());
    }

    public function testAdvanceRequiresFreeze(): void
    {
        $this->expectException(\LogicException::class);

        $this->sharedClock()->advance(1);
    }

    #[DataProvider('invalidAdvanceSeconds')]
    public function testAdvanceRejectsValuesOutsideTheBound(int $seconds): void
    {
        $clock = $this->sharedClock();
        $clock->freeze();

        $this->expectException(\InvalidArgumentException::class);

        $clock->advance($seconds);
    }

    /** @return array<string, array{int}> */
    public static function invalidAdvanceSeconds(): array
    {
        return [
            'below minimum' => [0],
            'above maximum' => [601],
        ];
    }

    public function testCorruptStateIsRejected(): void
    {
        file_put_contents($this->stateFile, "frozen:partial\n");

        $this->expectException(\RuntimeException::class);

        $this->sharedClock()->now();
    }

    private function sharedClock(): TestAwareClock
    {
        return new TestAwareClock(new MockClock('2000-01-01 00:00:00 UTC'), $this->stateFile);
    }
}

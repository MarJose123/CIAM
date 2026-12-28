<?php

declare(strict_types=1);

namespace App\Tests\Support\Clock;

use Psr\Clock\ClockInterface;
use Symfony\Component\Clock\DatePoint;
use Symfony\Component\Clock\MockClock;

final class TestAwareClock implements ClockInterface
{
    private readonly ?string $stateFile;
    private bool $fallbackFrozen = false;

    public function __construct(
        private MockClock $fallbackClock,
        string $stateFile = '',
    ) {
        $this->stateFile = $stateFile === '' ? null : $stateFile;
    }

    public function now(): DatePoint
    {
        if ($this->stateFile === null) {
            return $this->fallbackClock->now();
        }

        return $this->withLockedState(function ($handle): DatePoint {
            $state = $this->readState($handle);

            return $this->at($this->stateTimestamp($state));
        });
    }

    public function freeze(): DatePoint
    {
        if ($this->stateFile === null) {
            $this->fallbackFrozen = true;

            return $this->fallbackClock->now();
        }

        return $this->withLockedState(function ($handle): DatePoint {
            $timestamp = time();
            $this->writeState($handle, sprintf("frozen:%d:0\n", $timestamp));

            return $this->at($timestamp);
        });
    }

    public function advance(int $seconds): DatePoint
    {
        if ($seconds < 1 || $seconds > 600) {
            throw new \InvalidArgumentException('Clock advances must be between 1 and 600 seconds.');
        }

        if ($this->stateFile === null) {
            if (!$this->fallbackFrozen) {
                throw new \LogicException('The test clock must be frozen before it can be advanced.');
            }

            $this->fallbackClock->sleep($seconds);

            return $this->fallbackClock->now();
        }

        return $this->withLockedState(function ($handle) use ($seconds): DatePoint {
            $state = $this->readState($handle);
            if (!$state['frozen']) {
                throw new \LogicException('The test clock must be frozen before it can be advanced.');
            }

            $maximumOffset = PHP_INT_MAX - $state['epoch'];
            if ($state['offset'] > $maximumOffset - $seconds) {
                throw new \OverflowException('The test clock advance exceeds the supported timestamp range.');
            }

            $state['offset'] += $seconds;
            $this->writeState($handle, sprintf("frozen:%d:%d\n", $state['epoch'], $state['offset']));

            return $this->at($state['epoch'] + $state['offset']);
        });
    }

    public function resume(): DatePoint
    {
        if ($this->stateFile === null) {
            $this->fallbackFrozen = false;
            $now = new \DateTimeImmutable('now', $this->fallbackClock->now()->getTimezone());
            $this->fallbackClock->modify($now->format('Y-m-d H:i:s.uP'));

            return $this->fallbackClock->now();
        }

        return $this->withLockedState(function ($handle): DatePoint {
            $this->writeState($handle, "wall\n");

            return $this->at(time());
        });
    }

    /**
     * @param callable(resource): DatePoint $operation
     */
    private function withLockedState(callable $operation): DatePoint
    {
        $path = $this->stateFile;
        if ($path === null) {
            throw new \LogicException('A shared clock state file is not configured.');
        }

        $handle = @fopen($path, 'x+b');
        $created = is_resource($handle);
        if (!$created) {
            $handle = @fopen($path, 'r+b');
        }
        if (!is_resource($handle)) {
            throw new \RuntimeException('Unable to open the test clock state file.');
        }

        try {
            if (!flock($handle, LOCK_EX)) {
                throw new \RuntimeException('Unable to lock the test clock state file.');
            }

            try {
                if (!@chmod($path, 0600)) {
                    throw new \RuntimeException('Unable to secure the test clock state file.');
                }

                if ($created) {
                    $this->writeState($handle, "wall\n");
                }

                return $operation($handle);
            } finally {
                flock($handle, LOCK_UN);
            }
        } finally {
            fclose($handle);
        }
    }

    /**
     * @param resource $handle
     *
     * @return array{frozen: bool, epoch: int, offset: int}
     */
    private function readState($handle): array
    {
        $stat = fstat($handle);
        if ($stat === false || $stat['size'] > 64 || !rewind($handle)) {
            throw new \RuntimeException('The test clock state file is invalid.');
        }

        $contents = stream_get_contents($handle);
        if ($contents === false) {
            throw new \RuntimeException('Unable to read the test clock state file.');
        }

        if ($contents === "wall\n") {
            return ['frozen' => false, 'epoch' => 0, 'offset' => 0];
        }

        if (preg_match('/\Afrozen:([1-9][0-9]{0,18}):(0|[1-9][0-9]{0,18})\n\z/', $contents, $matches) !== 1) {
            throw new \RuntimeException('The test clock state file is invalid.');
        }

        $epoch = filter_var($matches[1], FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        $offset = filter_var($matches[2], FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]);
        if (!is_int($epoch) || !is_int($offset) || $offset > PHP_INT_MAX - $epoch) {
            throw new \RuntimeException('The test clock state file is invalid.');
        }

        return ['frozen' => true, 'epoch' => $epoch, 'offset' => $offset];
    }

    /** @param resource $handle */
    private function writeState($handle, string $contents): void
    {
        if (!ftruncate($handle, 0) || !rewind($handle)) {
            throw new \RuntimeException('Unable to write the test clock state file.');
        }

        $written = fwrite($handle, $contents);
        if ($written !== strlen($contents) || !fflush($handle)) {
            throw new \RuntimeException('Unable to write the test clock state file.');
        }
    }

    /** @param array{frozen: bool, epoch: int, offset: int} $state */
    private function stateTimestamp(array $state): int
    {
        return $state['frozen'] ? $state['epoch'] + $state['offset'] : time();
    }

    private function at(int $timestamp): DatePoint
    {
        return DatePoint::createFromTimestamp($timestamp);
    }
}

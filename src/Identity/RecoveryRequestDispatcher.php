<?php

declare(strict_types=1);

namespace App\Identity;

use App\Message\RequestPasswordRecovery;
use Psr\Clock\ClockInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\Messenger\MessageBusInterface;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

final readonly class RecoveryRequestDispatcher
{
    public function __construct(
        private MessageBusInterface $messageBus,
        private SecretCipher $cipher,
        private ClockInterface $clock,
        #[Autowire('%kernel.secret%')]
        private string $limiterSecret,
        #[Autowire(service: 'limiter.identity_recovery')]
        private RateLimiterFactoryInterface $ipLimiter,
        #[Autowire(service: 'limiter.identity_recovery_recipient')]
        private RateLimiterFactoryInterface $recipientLimiter,
    ) {
    }

    public function consumeIpLimit(string $clientIp): bool
    {
        return $this->ipLimiter->create($clientIp)->consume()->isAccepted();
    }

    public function dispatch(string $email): bool
    {
        $email = strtolower(trim($email));
        $recipientKey = hash_hmac('sha256', $email, $this->limiterSecret);

        if (!$this->recipientLimiter->create($recipientKey)->consume()->isAccepted()) {
            return false;
        }

        $this->messageBus->dispatch(new RequestPasswordRecovery($this->cipher->encrypt($email), $this->clock->now()));

        return true;
    }
}

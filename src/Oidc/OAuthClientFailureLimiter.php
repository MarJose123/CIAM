<?php

declare(strict_types=1);

namespace App\Oidc;

use Symfony\Component\DependencyInjection\Attribute\Target;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

/**
 * Counts failed client authentications per client, source IP, and endpoint.
 */
final readonly class OAuthClientFailureLimiter
{
    public function __construct(
        #[Target('oauth_client_failure')]
        private RateLimiterFactoryInterface $limiterFactory,
    ) {
    }

    /**
     * @return int|null seconds until retry when the client is blocked, null otherwise
     */
    public function blockedRetryAfter(string $clientId, string $sourceIp, string $endpoint): ?int
    {
        $rateLimit = $this->limiterFactory->create($this->bucketId($clientId, $sourceIp, $endpoint))->consume(0);
        if ($rateLimit->getRemainingTokens() >= 1) {
            return null;
        }

        return max(1, $rateLimit->getRetryAfter()->getTimestamp() - time());
    }

    public function recordFailure(string $clientId, string $sourceIp, string $endpoint): void
    {
        $this->limiterFactory->create($this->bucketId($clientId, $sourceIp, $endpoint))->consume(1);
    }

    private function bucketId(string $clientId, string $sourceIp, string $endpoint): string
    {
        return hash('sha256', $clientId."\0".$sourceIp."\0".$endpoint);
    }
}

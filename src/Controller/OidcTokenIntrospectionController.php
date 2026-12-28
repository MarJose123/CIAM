<?php

declare(strict_types=1);

namespace App\Controller;

use App\Entity\ResourceServerCredential;
use App\Oidc\CiamScopeRegistry;
use App\Oidc\IntrospectionConcurrencyGateInterface;
use App\Oidc\OidcAccessTokenStateValidator;
use App\Oidc\OidcAccessTokenVerifier;
use App\Repository\ResourceServerCredentialLookupInterface;
use Doctrine\DBAL\Exception\DriverException;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\Cache\Exception\CacheException;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\DependencyInjection\Attribute\Target;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\PasswordHasher\PasswordHasherInterface;
use Symfony\Component\RateLimiter\RateLimit;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;

final class OidcTokenIntrospectionController extends AbstractController
{
    private const MAX_BODY_BYTES = 16384;
    private const MAX_TOKEN_BYTES = 8192;

    private ?string $dummyHash = null;

    public function __construct(
        private readonly ResourceServerCredentialLookupInterface $credentials,
        private readonly EntityManagerInterface $entityManager,
        #[Autowire(service: 'resource_server_credential.password_hasher')]
        private readonly PasswordHasherInterface $passwordHasher,
        private readonly OidcAccessTokenVerifier $verifier,
        private readonly OidcAccessTokenStateValidator $stateValidator,
        private readonly CiamScopeRegistry $scopeRegistry,
        private readonly ClockInterface $clock,
        private readonly IntrospectionConcurrencyGateInterface $concurrencyGate,
        #[Target('oidc_introspection_ip')]
        private readonly RateLimiterFactoryInterface $ipLimiter,
        #[Target('oidc_introspection_resource')]
        private readonly RateLimiterFactoryInterface $resourceLimiter,
        #[Autowire('%env(default:optional_empty:CIAM_PERFORMANCE_SANDBOX)%')]
        private readonly string $performanceSandboxFlag = '',
    ) {
    }

    #[Route('/introspect', name: 'oidc_introspect', methods: ['POST'])]
    public function __invoke(Request $request): JsonResponse
    {
        $requestStartedAt = hrtime(true);
        $timings = [];
        $phaseStartedAt = hrtime(true);
        $contentLength = $request->headers->get('Content-Length');
        if ($contentLength !== null && (preg_match('/\A[0-9]+\z/D', $contentLength) !== 1 || (int) $contentLength > self::MAX_BODY_BYTES)) {
            return $this->error('invalid_request', JsonResponse::HTTP_REQUEST_ENTITY_TOO_LARGE);
        }

        $body = $request->getContent();
        if (strlen($body) > self::MAX_BODY_BYTES) {
            return $this->error('invalid_request', JsonResponse::HTTP_REQUEST_ENTITY_TOO_LARGE);
        }

        $clientIpKey = hash('sha256', $request->getClientIp() ?? 'unknown');
        $ipRemainingTokens = null;
        try {
            $ipRateLimit = $this->ipLimiter->create($clientIpKey)->consume();
            $ipRemainingTokens = $ipRateLimit->getRemainingTokens();
            if (!$this->accepted($ipRateLimit)) {
                return $this->error('rate_limited', JsonResponse::HTTP_TOO_MANY_REQUESTS);
            }
            $lease = $this->concurrencyGate->acquire();
        } catch (CacheException|\RedisException) {
            return $this->error('temporarily_unavailable', JsonResponse::HTTP_SERVICE_UNAVAILABLE);
        }

        if ($lease === null) {
            return $this->error('temporarily_unavailable', JsonResponse::HTTP_SERVICE_UNAVAILABLE);
        }
        $timings['rate_gate'] = (hrtime(true) - $phaseStartedAt) / 1e6;

        try {
            try {
                $phaseStartedAt = hrtime(true);
                try {
                    $credential = $this->authenticateResourceServer($request);
                } catch (DriverException) {
                    return $this->error('temporarily_unavailable', JsonResponse::HTTP_SERVICE_UNAVAILABLE);
                }
                $timings['resource_auth'] = (hrtime(true) - $phaseStartedAt) / 1e6;
                if ($credential === null) {
                    return $this->unauthorized();
                }

                $phaseStartedAt = hrtime(true);
                try {
                    if (!$this->accepted($this->resourceLimiter->create(hash('sha256', $credential->getIdentifier()))->consume())) {
                        return $this->error('rate_limited', JsonResponse::HTTP_TOO_MANY_REQUESTS);
                    }
                } catch (CacheException|\RedisException) {
                    return $this->error('temporarily_unavailable', JsonResponse::HTTP_SERVICE_UNAVAILABLE);
                }
                $timings['resource_limiter'] = (hrtime(true) - $phaseStartedAt) / 1e6;

                $phaseStartedAt = hrtime(true);
                try {
                    if (!$this->isResourceApplicationActive($credential)) {
                        return $this->inactive();
                    }
                } catch (DriverException) {
                    return $this->error('temporarily_unavailable', JsonResponse::HTTP_SERVICE_UNAVAILABLE);
                }

                if (!$this->isFormRequest($request)) {
                    return $this->error('invalid_request', JsonResponse::HTTP_BAD_REQUEST);
                }
                $parameters = $request->request->all();
                if (array_keys($parameters) !== ['token'] || !is_string($parameters['token'])) {
                    return $this->error('invalid_request', JsonResponse::HTTP_BAD_REQUEST);
                }
                $timings['resource_policy_and_parse'] = (hrtime(true) - $phaseStartedAt) / 1e6;

                $rawToken = $parameters['token'];
                if ($rawToken === '' || strlen($rawToken) > self::MAX_TOKEN_BYTES) {
                    return $this->inactive();
                }

                $phaseStartedAt = hrtime(true);
                try {
                    $jwt = $this->verifier->verify($rawToken);
                    $activeToken = $jwt === null ? null : $this->stateValidator->validate($jwt);
                } catch (DriverException) {
                    return $this->error('temporarily_unavailable', JsonResponse::HTTP_SERVICE_UNAVAILABLE);
                }
                $timings['token_validation'] = (hrtime(true) - $phaseStartedAt) / 1e6;
                if ($activeToken === null) {
                    return $this->inactive();
                }

                $phaseStartedAt = hrtime(true);
                $scopes = $this->scopeRegistry->scopesForResource(
                    $credential->getApplication()->getAppKey(),
                    $activeToken->scopes,
                );

                $responsePayload = [
                    'active' => true,
                    'iss' => $activeToken->issuer,
                    'aud' => $activeToken->audience,
                    'client_id' => $activeToken->clientId,
                    'scope' => implode(' ', $scopes),
                    'iat' => $activeToken->issuedAt,
                    'nbf' => $activeToken->notBefore,
                    'exp' => $activeToken->expiresAt,
                    'jti' => $activeToken->identifier,
                ];
                if ($activeToken->subject !== null) {
                    $responsePayload['sub'] = $activeToken->subject;
                }
                $timings['response_build'] = (hrtime(true) - $phaseStartedAt) / 1e6;

                $response = new JsonResponse($responsePayload, JsonResponse::HTTP_OK, $this->noStoreHeaders($timings));
                if ($this->performanceSandboxFlag === '1') {
                    $response->headers->set('X-CIAM-Performance-IP-Remaining', (string) $ipRemainingTokens);
                }

                return $response;
            } finally {
                $phaseStartedAt = hrtime(true);
                $this->concurrencyGate->release($lease);
                if ($this->performanceSandboxFlag === '1' && isset($response)) {
                    $timings['gate_release'] = (hrtime(true) - $phaseStartedAt) / 1e6;
                    $timings['controller_total'] = (hrtime(true) - $requestStartedAt) / 1e6;
                    $response->headers->set('Server-Timing', $this->timingHeader($timings));
                }
            }
        } catch (CacheException|\RedisException) {
            return $this->error('temporarily_unavailable', JsonResponse::HTTP_SERVICE_UNAVAILABLE);
        }
    }

    private function authenticateResourceServer(Request $request): ?ResourceServerCredential
    {
        $authorization = $request->headers->get('Authorization') ?? '';
        if (
            strlen($authorization) > 2048
            || preg_match('/\ABasic ([A-Za-z0-9+\/=]+)\z/i', $authorization, $matches) !== 1
        ) {
            return null;
        }

        $decoded = base64_decode($matches[1], true);
        if (!is_string($decoded) || strlen($decoded) > 320 || !str_contains($decoded, ':')) {
            return null;
        }

        [$identifier, $secret] = explode(':', $decoded, 2);
        if (
            preg_match('/\Arsc_[A-Za-z0-9_-]{16,60}\z/D', $identifier) !== 1
            || $secret === ''
            || strlen($secret) > 256
        ) {
            return null;
        }

        $credential = $this->credentials->findByIdentifier($identifier);
        if (!$credential instanceof ResourceServerCredential) {
            $this->dummyHash ??= $this->passwordHasher->hash('resource-server-dummy-secret');
            $this->passwordHasher->verify($this->dummyHash, $secret);

            return null;
        }
        $this->entityManager->refresh($credential);

        if (!$this->passwordHasher->verify($credential->getSecretHash(), $secret)) {
            return null;
        }

        $application = $credential->getApplication();
        $this->entityManager->refresh($application);
        if (!$credential->isActiveAt($this->clock->now())) {
            return null;
        }

        return $credential;
    }

    private function isResourceApplicationActive(ResourceServerCredential $credential): bool
    {
        $application = $credential->getApplication();

        return $application->isEnabled()
            && $application->getCatalogVersion() === $this->scopeRegistry->version()
            && $this->scopeRegistry->resourceAudience($application->getAppKey()) !== null;
    }

    private function isFormRequest(Request $request): bool
    {
        $contentType = $request->headers->get('Content-Type') ?? '';

        return preg_match('/\Aapplication\/x-www-form-urlencoded(?:\s*;\s*charset=[A-Za-z0-9_-]+)?\z/i', $contentType) === 1;
    }

    private function accepted(RateLimit $rateLimit): bool
    {
        return $rateLimit->isAccepted();
    }

    private function inactive(): JsonResponse
    {
        return new JsonResponse(['active' => false], JsonResponse::HTTP_OK, $this->noStoreHeaders());
    }

    private function unauthorized(): JsonResponse
    {
        return new JsonResponse(
            ['error' => 'invalid_client'],
            JsonResponse::HTTP_UNAUTHORIZED,
            $this->noStoreHeaders() + ['WWW-Authenticate' => 'Basic'],
        );
    }

    private function error(string $error, int $status): JsonResponse
    {
        return new JsonResponse(['error' => $error], $status, $this->noStoreHeaders());
    }

    /**
     * @param array<string, float> $timings
     *
     * @return array<string, string>
     */
    private function noStoreHeaders(array $timings = []): array
    {
        $headers = ['Cache-Control' => 'no-store', 'Pragma' => 'no-cache'];
        if ($this->performanceSandboxFlag === '1' && $timings !== []) {
            $headers['Server-Timing'] = $this->timingHeader($timings);
        }

        return $headers;
    }

    /** @param array<string, float> $timings */
    private function timingHeader(array $timings): string
    {
        return implode(', ', array_map(
            static fn (string $name, float $duration): string => sprintf('%s;dur=%.2f', $name, $duration),
            array_keys($timings),
            array_values($timings),
        ));
    }
}

<?php

declare(strict_types=1);

namespace App\Tests\Support\Controller;

use App\Tests\Support\Clock\TestAwareClock;
use Psr\Clock\ClockInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Symfony\Component\Security\Http\Attribute\IsGranted;

final readonly class TestClockFixtureController
{
    private const CSRF_TOKEN_ID = 'browser_test_clock';

    public function __construct(
        private ClockInterface $clock,
        private CsrfTokenManagerInterface $csrfTokens,
    ) {
    }

    #[Route('/_test/clock', name: 'test_clock_fixture', methods: ['GET'], env: 'test')]
    #[IsGranted('ROLE_ADMIN')]
    public function token(): JsonResponse
    {
        return $this->jsonResponse([
            'csrf_token' => $this->csrfTokens->getToken(self::CSRF_TOKEN_ID)->getValue(),
            'timestamp' => $this->clock->now()->format(DATE_ATOM),
        ]);
    }

    #[Route('/_test/clock', name: 'test_clock_fixture_action', methods: ['POST'], env: 'test')]
    #[IsGranted('ROLE_ADMIN')]
    public function action(Request $request): JsonResponse
    {
        if (!$this->isSameOrigin($request)) {
            return $this->jsonResponse(['error' => 'invalid_request'], Response::HTTP_FORBIDDEN);
        }

        $payload = $request->getPayload()->all();
        $csrfToken = $payload['_csrf_token'] ?? null;
        if (
            !is_string($csrfToken)
            || strlen($csrfToken) > 256
            || !$this->csrfTokens->isTokenValid(new CsrfToken(self::CSRF_TOKEN_ID, $csrfToken))
        ) {
            return $this->jsonResponse(['error' => 'invalid_request'], Response::HTTP_FORBIDDEN);
        }

        $action = $payload['action'] ?? null;
        if (!is_string($action) || !in_array($action, ['freeze', 'advance', 'resume'], true)) {
            return $this->jsonResponse(['error' => 'invalid_action'], Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        if (!$this->clock instanceof TestAwareClock) {
            return $this->jsonResponse(['error' => 'clock_unavailable'], Response::HTTP_SERVICE_UNAVAILABLE);
        }

        if ($action === 'advance') {
            $seconds = $payload['seconds'] ?? null;
            if (is_int($seconds)) {
                $advanceSeconds = $seconds;
            } elseif (is_string($seconds) && preg_match('/\A[0-9]{1,3}\z/', $seconds) === 1) {
                $advanceSeconds = (int) $seconds;
            } else {
                return $this->jsonResponse(['error' => 'invalid_seconds'], Response::HTTP_UNPROCESSABLE_ENTITY);
            }

            if ($advanceSeconds < 1 || $advanceSeconds > 600) {
                return $this->jsonResponse(['error' => 'invalid_seconds'], Response::HTTP_UNPROCESSABLE_ENTITY);
            }

            try {
                $now = $this->clock->advance($advanceSeconds);
            } catch (\LogicException) {
                return $this->jsonResponse(['error' => 'clock_not_frozen'], Response::HTTP_CONFLICT);
            }
        } elseif ($action === 'freeze') {
            $now = $this->clock->freeze();
        } else {
            $now = $this->clock->resume();
        }

        return $this->jsonResponse([
            'timestamp' => $now->format(DATE_ATOM),
        ]);
    }

    private function isSameOrigin(Request $request): bool
    {
        if ($request->headers->get('Origin') !== $request->getSchemeAndHttpHost()) {
            return false;
        }

        $fetchSite = $request->headers->get('Sec-Fetch-Site');

        return $fetchSite === null || $fetchSite === 'same-origin';
    }

    /** @param array<string, string> $payload */
    private function jsonResponse(array $payload, int $status = Response::HTTP_OK): JsonResponse
    {
        return new JsonResponse($payload, $status, ['Cache-Control' => 'no-store, private']);
    }
}

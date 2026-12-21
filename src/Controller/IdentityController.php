<?php

declare(strict_types=1);

namespace App\Controller;

use App\Identity\AccountLifecycleService;
use App\Identity\AccountRecoveryService;
use App\Identity\LegalConsentAcknowledgement;
use App\Identity\LegalPolicyConfiguration;
use App\Identity\RecoveryRequestDispatcher;
use OpenApi\Attributes as OA;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;

#[Route('/api/identity', name: 'identity_')]
final class IdentityController extends AbstractController
{
    private const MAX_REQUEST_BODY_BYTES = 16384;

    public function __construct(
        private readonly AccountLifecycleService $lifecycle,
        private readonly AccountRecoveryService $recovery,
        private readonly RecoveryRequestDispatcher $recoveryRequests,
        private readonly LegalPolicyConfiguration $legalPolicies,
        #[Autowire(service: 'limiter.identity_signup')]
        private readonly RateLimiterFactoryInterface $signupLimiter,
        #[Autowire(service: 'limiter.identity_verification')]
        private readonly RateLimiterFactoryInterface $verificationLimiter,
        #[Autowire(service: 'limiter.identity_recovery')]
        private readonly RateLimiterFactoryInterface $recoveryLimiter,
    ) {
    }

    #[OA\Post(
        path: '/api/identity/signup',
        operationId: 'signupIdentityAccount',
        tags: ['Identity'],
        summary: 'Create a local account with configured policy consent',
        description: 'Creates a pending registration and queues verification instructions only when valid owner-approved Terms and Privacy policies are configured and the request acknowledges their exact current identifiers and versions. Missing policy configuration or mismatched acknowledgement fails closed without creating an account. The response remains non-enumerating and does not disclose whether the email is already registered. Passwords must be 12–1024 bytes. Rate limited to 5 requests per minute per source IP.',
        security: [],
        requestBody: new OA\RequestBody(
            required: true,
            content: new OA\JsonContent(ref: '#/components/schemas/SignupRequest'),
        ),
        responses: [
            new OA\Response(response: '202', description: 'Non-enumerating response; no account is created when policies are unavailable.', content: new OA\JsonContent(ref: '#/components/schemas/IdentityMessage')),
            new OA\Response(response: '400', ref: '#/components/responses/InvalidRequest'),
            new OA\Response(response: '413', ref: '#/components/responses/RequestTooLarge'),
            new OA\Response(response: '415', ref: '#/components/responses/UnsupportedMediaType'),
            new OA\Response(response: '429', ref: '#/components/responses/RateLimited'),
        ],
    )]
    #[Route('/signup', name: 'signup', methods: ['POST'])]
    public function signup(Request $request): JsonResponse
    {
        if (!$this->hasJsonContentType($request)) {
            return $this->unsupportedMediaType();
        }
        if ($this->isRateLimited($this->signupLimiter, $request)) {
            return $this->rateLimitResponse();
        }

        $payload = $this->payload($request);
        if ($payload instanceof JsonResponse) {
            return $payload;
        }
        if ($payload === null) {
            return $this->invalidRequest();
        }
        $email = $payload['email'] ?? null;
        $password = $payload['password'] ?? null;
        $givenName = $payload['given_name'] ?? null;
        $familyName = $payload['family_name'] ?? null;
        $legalPoliciesAvailable = $this->legalPolicies->isAvailable();
        $acknowledgement = $legalPoliciesAvailable
            ? $this->legalConsentAcknowledgement($payload)
            : null;

        if (!is_string($email)
            || !$this->isValidEmail($email)
            || !is_string($password)
            || !$this->isValidPassword($password)
            || !is_string($givenName)
            || !$this->isValidPersonName($givenName)
            || !is_string($familyName)
            || !$this->isValidPersonName($familyName)
            || ($legalPoliciesAvailable && ($acknowledgement === null || !$this->legalPolicies->matches($acknowledgement)))
        ) {
            return $this->invalidRequest();
        }

        $acknowledgement ??= new LegalConsentAcknowledgement(false, '', '', false, '', '');
        $this->lifecycle->register($email, $password, $givenName, $familyName, $acknowledgement);

        return new JsonResponse(
            ['message' => 'If the account can be registered, instructions will be sent.'],
            Response::HTTP_ACCEPTED,
        );
    }

    #[OA\Post(
        path: '/api/identity/verify-email',
        operationId: 'verifyIdentityEmail',
        tags: ['Identity'],
        summary: 'Complete email verification',
        description: 'Submits a one-time 64-character lowercase hexadecimal token. A syntactically valid token receives the same response whether it is current, expired, unknown, or already used. Rate limited to 10 requests per minute per source IP.',
        security: [],
        requestBody: new OA\RequestBody(
            required: true,
            content: new OA\JsonContent(ref: '#/components/schemas/VerifyEmailRequest'),
        ),
        responses: [
            new OA\Response(response: '200', description: 'Verification was processed without disclosing token validity.', content: new OA\JsonContent(ref: '#/components/schemas/IdentityMessage')),
            new OA\Response(response: '400', ref: '#/components/responses/InvalidRequest'),
            new OA\Response(response: '413', ref: '#/components/responses/RequestTooLarge'),
            new OA\Response(response: '415', ref: '#/components/responses/UnsupportedMediaType'),
            new OA\Response(response: '429', ref: '#/components/responses/RateLimited'),
            new OA\Response(response: '503', description: 'Invitation acceptance is unavailable until approved Terms and Privacy policies are configured.', content: new OA\JsonContent(ref: '#/components/schemas/IdentityMessage')),
        ],
    )]
    #[Route('/verify-email', name: 'verify_email', methods: ['POST'])]
    public function verifyEmail(Request $request): JsonResponse
    {
        if (!$this->hasJsonContentType($request)) {
            return $this->unsupportedMediaType();
        }
        if ($this->isRateLimited($this->verificationLimiter, $request)) {
            return $this->rateLimitResponse();
        }

        $payload = $this->payload($request);
        if ($payload instanceof JsonResponse) {
            return $payload;
        }
        if ($payload === null) {
            return $this->invalidRequest();
        }
        $token = $payload['token'] ?? null;

        if (!is_string($token) || !$this->isTokenFormat($token)) {
            return $this->invalidRequest();
        }

        $this->lifecycle->verifyEmail($token);

        return new JsonResponse(['message' => 'If the token is valid, the account state has been updated.']);
    }

    #[OA\Post(
        path: '/api/identity/invitations/accept',
        operationId: 'acceptIdentityInvitation',
        tags: ['Identity'],
        summary: 'Accept an administrator invitation',
        description: 'Accepts a one-time invitation token, sets the invited account password, and saves given/family names. Requires explicit acknowledgement of the configured Terms and Privacy policy identifiers and versions. Invitation acceptance is unavailable until approved policy content and versions are configured. The response does not disclose whether the token is current, expired, or already used. Shares the verification limit of 10 requests per minute per source IP.',
        security: [],
        requestBody: new OA\RequestBody(
            required: true,
            content: new OA\JsonContent(ref: '#/components/schemas/AcceptInvitationRequest'),
        ),
        responses: [
            new OA\Response(response: '200', description: 'Invitation acceptance was processed without disclosing token validity.', content: new OA\JsonContent(ref: '#/components/schemas/IdentityMessage')),
            new OA\Response(response: '400', ref: '#/components/responses/InvalidRequest'),
            new OA\Response(response: '413', ref: '#/components/responses/RequestTooLarge'),
            new OA\Response(response: '415', ref: '#/components/responses/UnsupportedMediaType'),
            new OA\Response(response: '429', ref: '#/components/responses/RateLimited'),
            new OA\Response(response: '503', description: 'Invitation acceptance is unavailable until approved Terms and Privacy policies are configured.', content: new OA\JsonContent(ref: '#/components/schemas/IdentityMessage')),
        ],
    )]
    #[Route('/invitations/accept', name: 'accept_invitation', methods: ['POST'])]
    public function acceptInvitation(Request $request): JsonResponse
    {
        if (!$this->hasJsonContentType($request)) {
            return $this->unsupportedMediaType();
        }
        if (!$this->legalPolicies->isAvailable()) {
            return $this->legalPoliciesUnavailable();
        }
        if ($this->isRateLimited($this->verificationLimiter, $request)) {
            return $this->rateLimitResponse();
        }

        $payload = $this->payload($request);
        if ($payload instanceof JsonResponse) {
            return $payload;
        }
        if ($payload === null) {
            return $this->invalidRequest();
        }
        $token = $payload['token'] ?? null;
        $password = $payload['password'] ?? null;
        $givenName = $payload['given_name'] ?? null;
        $familyName = $payload['family_name'] ?? null;
        $acknowledgement = $this->legalConsentAcknowledgement($payload);

        if (!is_string($token)
            || !$this->isTokenFormat($token)
            || !is_string($password)
            || !$this->isValidPassword($password)
            || !is_string($givenName)
            || !$this->isValidPersonName($givenName)
            || !is_string($familyName)
            || !$this->isValidPersonName($familyName)
            || $acknowledgement === null
            || !$this->legalPolicies->matches($acknowledgement)
        ) {
            return $this->invalidRequest();
        }

        $this->lifecycle->acceptInvitation($token, $password, $givenName, $familyName, $acknowledgement);

        return new JsonResponse(['message' => 'If the invitation is valid, the account is ready.']);
    }

    #[OA\Post(
        path: '/api/identity/recovery',
        operationId: 'requestPasswordRecovery',
        tags: ['Identity'],
        summary: 'Request account recovery',
        description: 'Queues a time-limited recovery email only for eligible accounts. The accepted response is identical for existing and unknown addresses. Rate limited to 5 requests per hour per source IP and 5 per hour per normalized recipient; either limit returns 429.',
        security: [],
        requestBody: new OA\RequestBody(
            required: true,
            content: new OA\JsonContent(ref: '#/components/schemas/EmailRequest'),
        ),
        responses: [
            new OA\Response(response: '202', description: 'Request accepted with a non-enumerating response.', content: new OA\JsonContent(ref: '#/components/schemas/IdentityMessage')),
            new OA\Response(response: '400', ref: '#/components/responses/InvalidRequest'),
            new OA\Response(response: '413', ref: '#/components/responses/RequestTooLarge'),
            new OA\Response(response: '415', ref: '#/components/responses/UnsupportedMediaType'),
            new OA\Response(response: '429', ref: '#/components/responses/RateLimited'),
        ],
    )]
    #[Route('/recovery', name: 'recovery_request', methods: ['POST'])]
    public function requestRecovery(Request $request): JsonResponse
    {
        if (!$this->hasJsonContentType($request)) {
            return $this->unsupportedMediaType();
        }
        if (!$this->recoveryRequests->consumeIpLimit($request->getClientIp() ?? 'unknown')) {
            return $this->rateLimitResponse();
        }

        $payload = $this->payload($request);
        if ($payload instanceof JsonResponse) {
            return $payload;
        }
        $email = $payload['email'] ?? null;

        if (!is_string($email) || !$this->isValidEmail($email)) {
            return $this->invalidRequest();
        }

        if (!$this->recoveryRequests->dispatch($email)) {
            return $this->rateLimitResponse();
        }

        return new JsonResponse(
            ['message' => 'If an eligible account exists, recovery instructions will be sent.'],
            Response::HTTP_ACCEPTED,
        );
    }

    #[OA\Post(
        path: '/api/identity/recovery/reset',
        operationId: 'resetPasswordRecovery',
        tags: ['Identity'],
        summary: 'Set a new password using a recovery token',
        description: 'Consumes a single-use 64-character lowercase hexadecimal recovery token. Passwords must be 12–1024 bytes. A syntactically valid token receives the same message whether it is current, expired, unknown, or already used. Rate limited to 5 requests per hour per source IP.',
        security: [],
        requestBody: new OA\RequestBody(
            required: true,
            content: new OA\JsonContent(ref: '#/components/schemas/ResetPasswordRequest'),
        ),
        responses: [
            new OA\Response(response: '200', description: 'Recovery was processed without disclosing token validity.', content: new OA\JsonContent(ref: '#/components/schemas/IdentityMessage')),
            new OA\Response(response: '400', ref: '#/components/responses/InvalidRequest'),
            new OA\Response(response: '413', ref: '#/components/responses/RequestTooLarge'),
            new OA\Response(response: '415', ref: '#/components/responses/UnsupportedMediaType'),
            new OA\Response(response: '429', ref: '#/components/responses/RateLimited'),
        ],
    )]
    #[Route('/recovery/reset', name: 'recovery_reset', methods: ['POST'])]
    public function resetRecovery(Request $request): JsonResponse
    {
        if (!$this->hasJsonContentType($request)) {
            return $this->unsupportedMediaType();
        }
        if ($this->isRateLimited($this->recoveryLimiter, $request)) {
            return $this->rateLimitResponse();
        }

        $payload = $this->payload($request);
        if ($payload instanceof JsonResponse) {
            return $payload;
        }
        $token = $payload['token'] ?? null;
        $password = $payload['password'] ?? null;

        if (!is_string($token) || !$this->isTokenFormat($token) || !is_string($password) || !$this->isValidPassword($password)) {
            return $this->invalidRequest();
        }

        $this->recovery->reset($token, $password);

        return new JsonResponse(['message' => 'If the token is valid, the recovery request has been processed.']);
    }

    private function hasJsonContentType(Request $request): bool
    {
        $contentType = $request->headers->get('Content-Type');

        return $contentType !== null
            && preg_match('~\Aapplication/json(?:[ \t]*;[ \t]*charset[ \t]*=[ \t]*(?:"[A-Za-z0-9._-]+"|[A-Za-z0-9._-]+))?[ \t]*\z~i', $contentType) === 1;
    }

    /** @return array<string, mixed>|JsonResponse|null */
    private function payload(Request $request): array|JsonResponse|null
    {
        $contentLength = $request->headers->get('Content-Length');
        if ($contentLength !== null && ctype_digit($contentLength) && (int) $contentLength > self::MAX_REQUEST_BODY_BYTES) {
            return $this->payloadTooLarge();
        }

        $stream = $request->getContent(true);
        if (!is_resource($stream)) {
            return null;
        }

        $content = stream_get_contents($stream, self::MAX_REQUEST_BODY_BYTES + 1);
        if ($content === false) {
            return null;
        }
        if (strlen($content) > self::MAX_REQUEST_BODY_BYTES) {
            return $this->payloadTooLarge();
        }

        try {
            $payload = json_decode($content, flags: JSON_THROW_ON_ERROR);

            return $payload instanceof \stdClass ? get_object_vars($payload) : null;
        } catch (\JsonException) {
            return null;
        }
    }

    private function isRateLimited(RateLimiterFactoryInterface $limiter, Request $request): bool
    {
        return !$limiter->create($request->getClientIp() ?? 'unknown')->consume()->isAccepted();
    }


    private function isValidEmail(string $email): bool
    {
        return strlen($email) <= 254 && filter_var(trim($email), FILTER_VALIDATE_EMAIL) !== false;
    }

    private function isValidPassword(string $password): bool
    {
        return strlen($password) >= 12 && strlen($password) <= 1024;
    }

    private function isValidPersonName(string $name): bool
    {
        $name = trim($name);

        return $name !== ''
            && mb_strlen($name) <= 120
            && preg_match('/[\x00-\x1f\x7f]/u', $name) === 0;
    }

    /** @param array<string, mixed> $payload */
    private function legalConsentAcknowledgement(array $payload): ?LegalConsentAcknowledgement
    {
        $termsAccepted = $payload['terms_accepted'] ?? null;
        $termsIdentifier = $payload['terms_policy_identifier'] ?? null;
        $termsVersion = $payload['terms_policy_version'] ?? null;
        $privacyAccepted = $payload['privacy_accepted'] ?? null;
        $privacyIdentifier = $payload['privacy_policy_identifier'] ?? null;
        $privacyVersion = $payload['privacy_policy_version'] ?? null;

        if (!is_bool($termsAccepted)
            || !is_string($termsIdentifier)
            || !is_string($termsVersion)
            || !is_bool($privacyAccepted)
            || !is_string($privacyIdentifier)
            || !is_string($privacyVersion)
        ) {
            return null;
        }

        return new LegalConsentAcknowledgement(
            $termsAccepted,
            $termsIdentifier,
            $termsVersion,
            $privacyAccepted,
            $privacyIdentifier,
            $privacyVersion,
        );
    }

    private function isTokenFormat(string $token): bool
    {
        return preg_match('/\A[a-f0-9]{64}\z/D', $token) === 1;
    }

    private function invalidRequest(): JsonResponse
    {
        return new JsonResponse(['message' => 'Invalid request.'], Response::HTTP_BAD_REQUEST);
    }

    private function payloadTooLarge(): JsonResponse
    {
        return new JsonResponse(['message' => 'Request body too large.'], Response::HTTP_REQUEST_ENTITY_TOO_LARGE);
    }

    private function unsupportedMediaType(): JsonResponse
    {
        return new JsonResponse(['message' => 'Unsupported media type.'], Response::HTTP_UNSUPPORTED_MEDIA_TYPE);
    }

    private function rateLimitResponse(): JsonResponse
    {
        return new JsonResponse(['message' => 'Please try again later.'], Response::HTTP_TOO_MANY_REQUESTS);
    }

    private function legalPoliciesUnavailable(): JsonResponse
    {
        return new JsonResponse(
            ['message' => 'Registration is unavailable because approved legal policies are not configured.'],
            Response::HTTP_SERVICE_UNAVAILABLE,
        );
    }
}
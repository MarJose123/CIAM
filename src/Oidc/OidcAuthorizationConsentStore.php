<?php

declare(strict_types=1);

namespace App\Oidc;

use App\Entity\LocalAccount;
use App\Entity\RegisteredOidcClient;
use App\Repository\RegisteredOidcClientRepository;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Component\HttpFoundation\Request;

final class OidcAuthorizationConsentStore
{
    public const ORIGINAL_SCOPE_REQUEST_ATTRIBUTE = '_oidc_authorization.original_scope';

    private const PENDING_KEY = 'oidc.pending_authorizations';
    private const DECISIONS_KEY = 'oidc.authorization_decisions';
    private const TTL = 600;

    public function __construct(
        private readonly OidcConsentGrantService $grants,
        private readonly OidcConsentGenerationStore $consentGenerations,
        private readonly RegisteredOidcClientRepository $clients,
        private readonly EntityManagerInterface $entityManager,
    ) {
    }

    /**
     * @param list<string> $scopes
     */
    public function create(Request $request, LocalAccount $account, RegisteredOidcClient $client, array $scopes): string
    {
        $parameters = $this->parameters($request);
        $fingerprint = $this->fingerprint($parameters, $account->getSubjectId());
        $redirectParameters = $parameters;
        if ($request->attributes->has(self::ORIGINAL_SCOPE_REQUEST_ATTRIBUTE)) {
            $originalScope = $request->attributes->get(self::ORIGINAL_SCOPE_REQUEST_ATTRIBUTE);
            if (is_string($originalScope)) {
                $redirectParameters['scope'] = $originalScope;
            } else {
                unset($redirectParameters['scope']);
            }
        }
        $ticket = bin2hex(random_bytes(32));
        $pending = $this->pendingEntries($request);
        $now = time();
        $accountId = $account->getId();
        if ($accountId === null) {
            throw new \LogicException('An OIDC authorization requires a persisted account.');
        }

        foreach ($pending as $existingTicket => $authorization) {
            if ($authorization->createdAt + self::TTL < $now) {
                unset($pending[$existingTicket]);
            }
        }

        if (count($pending) >= 10) {
            $pending = array_slice($pending, -9, null, true);
        }

        $pending[$ticket] = new PendingOidcAuthorization(
            $ticket,
            $fingerprint,
            $client->getConsentConfigurationFingerprint(),
            $account->getSubjectId(),
            $client->getName(),
            $scopes,
            $redirectParameters,
            $now,
            $this->consentGenerations->currentGeneration($accountId, $client->getClientId()),
            $client->getIdentifier(),
        );
        $request->getSession()->set(self::PENDING_KEY, $pending);

        return $ticket;
    }

    /** @param list<string> $scopes */
    public function hasGrantedScopes(LocalAccount $account, RegisteredOidcClient $client, array $scopes): bool
    {
        return $this->grants->hasGrantedScopes($account, $client, $scopes);
    }

    public function findPending(Request $request, string $ticket, LocalAccount $account): ?PendingOidcAuthorization
    {
        if (preg_match('/\A[a-f0-9]{64}\z/', $ticket) !== 1) {
            return null;
        }

        $pending = $this->pendingEntries($request);
        $authorization = $pending[$ticket] ?? null;
        if (
            !$authorization instanceof PendingOidcAuthorization
            || $authorization->createdAt + self::TTL < time()
            || !hash_equals($authorization->subjectId, $account->getSubjectId())
            || !$this->isPropertyInitialized($authorization, 'clientConfigurationFingerprint')
            || $authorization->clientConfigurationFingerprint === ''
            || !$this->isPropertyInitialized($authorization, 'consentGeneration')
            || $authorization->consentGeneration < 0
            || !is_string($authorization->clientId)
        ) {
            $this->removePending($request, $ticket);

            return null;
        }

        $accountId = $account->getId();
        if (
            $accountId === null
            || $authorization->consentGeneration !== $this->consentGenerations->currentGeneration($accountId, $authorization->clientId)
        ) {
            $this->removePending($request, $ticket);

            return null;
        }

        $currentConfigurationFingerprint = $this->currentClientConfigurationFingerprint(
            $authorization->clientId,
            $authorization->scopes,
            $authorization->parameters,
        );
        if (
            $currentConfigurationFingerprint === null
            || !hash_equals($authorization->clientConfigurationFingerprint, $currentConfigurationFingerprint)
        ) {
            $this->removePending($request, $ticket);

            return null;
        }

        return $authorization;
    }

    public function complete(
        Request $request,
        PendingOidcAuthorization $authorization,
        LocalAccount $account,
        bool $approved,
    ): bool {
        $current = $this->findPending($request, $authorization->ticket, $account);
        if (
            $current === null
            || !hash_equals($current->fingerprint, $authorization->fingerprint)
            || !$this->isPropertyInitialized($authorization, 'consentGeneration')
            || $authorization->consentGeneration !== $current->consentGeneration
        ) {
            return false;
        }

        $clientId = $current->clientId;
        $redirectUri = $current->parameters['redirect_uri'] ?? null;
        if (!is_string($clientId) || !is_string($redirectUri)) {
            $this->removePending($request, $current->ticket);

            return false;
        }

        $decisionGeneration = $current->consentGeneration;
        if ($approved) {
            $decisionGeneration = $this->grants->grantScopes(
                $account,
                $clientId,
                $current->scopes,
                $current->clientConfigurationFingerprint,
                $current->consentGeneration,
            );
            if ($decisionGeneration === null) {
                $this->removePending($request, $current->ticket);

                return false;
            }
        }

        $pending = $this->pendingEntries($request);
        unset($pending[$current->ticket]);
        $request->getSession()->set(self::PENDING_KEY, $pending);

        $decisions = $this->decisionEntries($request);
        foreach ($decisions as $fingerprint => $decision) {
            if ($decision->expiresAt < time()) {
                unset($decisions[$fingerprint]);
            }
        }
        if (count($decisions) >= 20) {
            $decisions = array_slice($decisions, -19, null, true);
        }
        $decisions[$authorization->fingerprint] = new OidcAuthorizationDecision(
            $account->getSubjectId(),
            $approved,
            time() + self::TTL,
            $current->clientConfigurationFingerprint,
            $clientId,
            $current->scopes,
            $redirectUri,
            $decisionGeneration,
        );
        $request->getSession()->set(self::DECISIONS_KEY, $decisions);

        return true;
    }

    public function consumeDecision(Request $request, LocalAccount $account): ?bool
    {
        $parameters = $this->parameters($request);
        $fingerprint = $this->fingerprint($parameters, $account->getSubjectId());
        $decisions = $this->decisionEntries($request);
        $decision = $decisions[$fingerprint] ?? null;
        unset($decisions[$fingerprint]);
        $request->getSession()->set(self::DECISIONS_KEY, $decisions);

        if (
            !$decision instanceof OidcAuthorizationDecision
            || $decision->expiresAt < time()
            || !hash_equals($decision->subjectId, $account->getSubjectId())
            || !$this->isPropertyInitialized($decision, 'clientConfigurationFingerprint')
            || !$this->isPropertyInitialized($decision, 'clientId')
            || !$this->isPropertyInitialized($decision, 'scopes')
            || !$this->isPropertyInitialized($decision, 'redirectUri')
            || !$this->isPropertyInitialized($decision, 'consentGeneration')
            || $decision->clientConfigurationFingerprint === ''
            || $decision->consentGeneration < 0
            || ($parameters['client_id'] ?? null) !== $decision->clientId
            || ($parameters['redirect_uri'] ?? null) !== $decision->redirectUri
        ) {
            return null;
        }

        $accountId = $account->getId();
        if (
            $accountId === null
            || $decision->consentGeneration !== $this->consentGenerations->currentGeneration($accountId, $decision->clientId)
        ) {
            return null;
        }

        $currentConfigurationFingerprint = $this->currentClientConfigurationFingerprint(
            $decision->clientId,
            $decision->scopes,
            $parameters,
        );
        if (
            $currentConfigurationFingerprint === null
            || !hash_equals($decision->clientConfigurationFingerprint, $currentConfigurationFingerprint)
        ) {
            return null;
        }

        return $decision->approved;
    }

    /** @return array<string, PendingOidcAuthorization> */
    private function pendingEntries(Request $request): array
    {
        $stored = $request->getSession()->get(self::PENDING_KEY, []);
        $pending = [];
        if (!is_array($stored)) {
            return $pending;
        }

        foreach ($stored as $ticket => $authorization) {
            if (
                is_string($ticket)
                && $authorization instanceof PendingOidcAuthorization
                && isset($authorization->clientId)
            ) {
                $pending[$ticket] = $authorization;
            }
        }

        return $pending;
    }

    /** @return array<string, OidcAuthorizationDecision> */
    private function decisionEntries(Request $request): array
    {
        $stored = $request->getSession()->get(self::DECISIONS_KEY, []);
        $decisions = [];
        if (!is_array($stored)) {
            return $decisions;
        }

        foreach ($stored as $fingerprint => $decision) {
            if (is_string($fingerprint) && $decision instanceof OidcAuthorizationDecision) {
                $decisions[$fingerprint] = $decision;
            }
        }

        return $decisions;
    }

    /**
     * @param list<string>          $scopes
     * @param array<string, string> $parameters
     */
    private function currentClientConfigurationFingerprint(string $clientId, array $scopes, array $parameters): ?string
    {
        if (($parameters['client_id'] ?? null) !== $clientId) {
            return null;
        }

        $redirectUri = $parameters['redirect_uri'] ?? null;
        if (!is_string($redirectUri)) {
            return null;
        }

        $client = $this->clients->findByClientId($clientId);
        if ($client === null) {
            return null;
        }

        $this->entityManager->refresh($client);
        if (
            !$client->isActive()
            || !in_array('authorization_code', array_map(strval(...), $client->getGrants()), true)
            || !in_array($redirectUri, array_map(strval(...), $client->getRedirectUris()), true)
        ) {
            return null;
        }

        $allowedScopes = array_map(strval(...), $client->getScopes());
        foreach ($scopes as $scope) {
            if (!in_array($scope, $allowedScopes, true)) {
                return null;
            }
        }

        return $client->getConsentConfigurationFingerprint();
    }

    private function removePending(Request $request, string $ticket): void
    {
        $pending = $this->pendingEntries($request);
        unset($pending[$ticket]);
        $request->getSession()->set(self::PENDING_KEY, $pending);
    }

    private function isPropertyInitialized(object $object, string $property): bool
    {
        return (new \ReflectionProperty($object, $property))->isInitialized($object);
    }

    /** @return array<string, string> */
    private function parameters(Request $request): array
    {
        $parameters = [];
        foreach ($request->query->all() as $key => $value) {
            if (is_string($key) && is_string($value)) {
                $parameters[$key] = $value;
            }
        }
        ksort($parameters, SORT_STRING);

        return $parameters;
    }

    /** @param array<string, string> $parameters */
    private function fingerprint(array $parameters, string $subjectId): string
    {
        return hash('sha256', json_encode(
            ['subject' => $subjectId, 'parameters' => $parameters],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES,
        ));
    }
}

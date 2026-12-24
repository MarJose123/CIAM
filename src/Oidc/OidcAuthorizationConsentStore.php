<?php

declare(strict_types=1);

namespace App\Oidc;

use App\Entity\LocalAccount;
use App\Entity\RegisteredOidcClient;
use Symfony\Component\HttpFoundation\Request;

final class OidcAuthorizationConsentStore
{
    public const ORIGINAL_SCOPE_REQUEST_ATTRIBUTE = '_oidc_authorization.original_scope';

    private const PENDING_KEY = 'oidc.pending_authorizations';
    private const DECISIONS_KEY = 'oidc.authorization_decisions';
    private const TTL = 600;

    public function __construct(private readonly OidcConsentGrantService $grants)
    {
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
            $account->getSubjectId(),
            $client->getName(),
            $scopes,
            $redirectParameters,
            $now,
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
        ) {
            unset($pending[$ticket]);
            $request->getSession()->set(self::PENDING_KEY, $pending);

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
        if ($current === null || !hash_equals($current->fingerprint, $authorization->fingerprint)) {
            return false;
        }

        if ($approved) {
            if (!is_string($current->clientId) || !$this->grants->grantScopes($account, $current->clientId, $current->scopes)) {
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
        );
        $request->getSession()->set(self::DECISIONS_KEY, $decisions);

        return true;
    }

    public function consumeDecision(Request $request, LocalAccount $account): ?bool
    {
        $fingerprint = $this->fingerprint($this->parameters($request), $account->getSubjectId());
        $decisions = $this->decisionEntries($request);
        $decision = $decisions[$fingerprint] ?? null;
        unset($decisions[$fingerprint]);
        $request->getSession()->set(self::DECISIONS_KEY, $decisions);

        if (
            !$decision instanceof OidcAuthorizationDecision
            || $decision->expiresAt < time()
            || !hash_equals($decision->subjectId, $account->getSubjectId())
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

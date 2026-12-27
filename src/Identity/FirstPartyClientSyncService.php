<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\RegisteredOidcClient;
use App\Entity\RegisteredOidcClientPurpose;
use App\Entity\RegisteredOidcClientType;
use App\Oidc\OidcConsentGenerationStore;
use App\Repository\OidcConsentGrantRepository;
use App\Repository\RegisteredOidcClientRepository;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use League\Bundle\OAuth2ServerBundle\ValueObject\Grant;
use League\Bundle\OAuth2ServerBundle\ValueObject\RedirectUri;
use League\Bundle\OAuth2ServerBundle\ValueObject\Scope;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\PasswordHasher\PasswordHasherInterface;

final readonly class FirstPartyClientSyncService
{
    private const IDENTITY_SCOPES = ['openid', 'profile', 'email'];

    public function __construct(
        private EntityManagerInterface $entityManager,
        private RegisteredOidcClientRepository $clients,
        private OidcConsentGrantRepository $consents,
        private OidcConsentGenerationStore $consentGenerations,
        private OidcRedirectUriValidator $redirectUriValidator,
        private OidcClientTokenRevoker $tokenRevoker,
        private IdentityAuditLogger $audit,
        #[Autowire(service: 'league.oauth2_server.password_hasher')]
        private PasswordHasherInterface $passwordHasher,
    ) {
    }

    /**
     * @param array<string, array{
     *     name: string,
     *     client_type: string,
     *     grant_types: list<string>,
     *     scopes: list<string>,
     *     require_pkce: bool,
     *     token_endpoint_auth_method: string,
     *     redirect_uris: list<string>
     * }> $configuredClients
     *
     * @return list<array{client_id: string, created: bool, secret: ?string}>
     */
    public function synchronize(
        array $configuredClients,
        bool $production,
        bool $interactive,
    ): array {
        $prepared = [];
        foreach ($configuredClients as $clientId => $configuration) {
            $type = RegisteredOidcClientType::tryFrom($configuration['client_type']);
            if (preg_match('/\A[a-z][a-z0-9_]{0,63}\z/', $clientId) !== 1
                || trim($configuration['name']) === ''
                || strlen($configuration['name']) > 128
                || $type === null
                || $configuration['grant_types'] !== ['authorization_code']
                || $configuration['scopes'] === []
                || count(array_unique($configuration['scopes'])) !== count($configuration['scopes'])
                || array_diff($configuration['scopes'], self::IDENTITY_SCOPES) !== []
                || !in_array('openid', $configuration['scopes'], true)
                || !$configuration['require_pkce']
                || $configuration['token_endpoint_auth_method'] !== ($type->isConfidential() ? 'client_secret_basic' : 'none')
            ) {
                throw new \InvalidArgumentException('First-party client registration configuration is invalid.');
            }

            $redirectUris = $this->redirectUriValidator->fromList($configuration['redirect_uris'], $production);
            $prepared[$clientId] = ['configuration' => $configuration, 'redirect_uris' => $redirectUris, 'type' => $type];
        }

        return $this->entityManager->wrapInTransaction(function () use ($prepared, $interactive): array {
            $results = [];
            foreach ($prepared as $clientId => $registration) {
                $configuration = $registration['configuration'];
                $type = $registration['type'];
                $redirectUris = $registration['redirect_uris'];
                $client = $this->clients->findByClientId($clientId);
                if ($client !== null) {
                    $this->entityManager->lock($client, LockMode::PESSIMISTIC_WRITE);
                    if ($client->getClientPurpose() !== RegisteredOidcClientPurpose::FirstPartyWeb
                        || $client->getClientType() !== $type
                    ) {
                        throw new \InvalidArgumentException('An existing client conflicts with the first-party registration.');
                    }
                }

                $created = $client === null;
                $secret = null;

                if ($client === null) {
                    if ($type->isConfidential() && !$interactive) {
                        throw new \InvalidArgumentException('Initial confidential client provisioning requires an interactive operator terminal.');
                    }

                    $secret = $type->isConfidential() ? bin2hex(random_bytes(32)) : null;
                    $client = new RegisteredOidcClient(
                        $configuration['name'],
                        $clientId,
                        $secret === null ? null : $this->passwordHasher->hash($secret),
                    );
                    $this->entityManager->persist($client);
                }

                $changed = $client->getName() !== $configuration['name']
                    || $this->redirectValues($client) !== $redirectUris
                    || $this->scopeValues($client) !== $configuration['scopes']
                    || $this->grantValues($client) !== $configuration['grant_types']
                    || $client->getTokenEndpointAuthMethod() !== $configuration['token_endpoint_auth_method']
                    || !$client->isPkceRequired()
                    || $client->isPlainTextPkceAllowed()
                    || !$client->isActive();

                $client->setName($configuration['name']);
                $client->setPurpose(RegisteredOidcClientPurpose::FirstPartyWeb, null);
                $client->setClientType($type);
                $client->setGrants(...array_map(static fn (string $grant): Grant => new Grant($grant), $configuration['grant_types']));
                $client->setScopes(...array_map(static function (string $scope): Scope {
                    if ($scope === '') {
                        throw new \InvalidArgumentException('First-party client scopes must not be empty.');
                    }

                    return new Scope($scope);
                }, $configuration['scopes']));
                $client->setRedirectUris(...array_map(static fn (string $uri): RedirectUri => new RedirectUri($uri), $redirectUris));
                $client->setPkceRequired(true);
                $client->setActive(true);

                $this->entityManager->flush();
                if ($changed && !$created) {
                    $this->tokenRevoker->revokeForClient($clientId);
                    $this->removeConsents($client);
                }

                $results[] = ['client_id' => $clientId, 'created' => $created, 'secret' => $secret];
            }

            return $results;
        });
    }

    /** @return list<string> */
    private function redirectValues(RegisteredOidcClient $client): array
    {
        return array_map(strval(...), $client->getRedirectUris());
    }

    /** @return list<string> */
    private function scopeValues(RegisteredOidcClient $client): array
    {
        return array_map(strval(...), $client->getScopes());
    }

    /** @return list<string> */
    private function grantValues(RegisteredOidcClient $client): array
    {
        return array_map(strval(...), $client->getGrants());
    }

    private function removeConsents(RegisteredOidcClient $client): void
    {
        foreach ($this->consents->findForClient($client) as $consent) {
            $accountId = $consent->getAccount()->getId();
            if ($accountId === null) {
                throw new \LogicException('A persisted account is required to remove OIDC consent.');
            }

            $this->consentGenerations->increment($accountId, $client->getClientId());
            $this->entityManager->remove($consent);
            $this->audit->record('account.oidc_consent_revoked', $consent->getAccount());
        }
    }
}

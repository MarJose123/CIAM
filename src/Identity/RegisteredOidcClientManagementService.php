<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\LocalAccount;
use App\Entity\Organization;
use App\Entity\RegisteredOidcClient;
use App\Entity\RegisteredOidcClientPurpose;
use App\Entity\RegisteredOidcClientType;
use App\Oidc\OidcConsentGenerationStore;
use App\Repository\OidcConsentGrantRepository;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use League\Bundle\OAuth2ServerBundle\ValueObject\Grant;
use League\Bundle\OAuth2ServerBundle\ValueObject\RedirectUri;
use League\Bundle\OAuth2ServerBundle\ValueObject\Scope;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\PasswordHasher\PasswordHasherInterface;

final readonly class RegisteredOidcClientManagementService
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private OidcConsentGrantRepository $consents,
        private OidcConsentGenerationStore $consentGenerations,
        private RegisteredOidcClientRegistrationPolicy $policy,
        private OidcClientTokenRevoker $tokenRevoker,
        private IdentityAuditLogger $audit,
        #[Autowire(service: 'league.oauth2_server.password_hasher')]
        private PasswordHasherInterface $passwordHasher,
    ) {
    }

    /** @return array{client: RegisteredOidcClient, secret: ?string} */
    public function create(
        Organization $organization,
        LocalAccount $owner,
        RegisteredOidcClientFormData $data,
    ): array {
        $configuration = $this->policy->validate($data);
        $clientId = 'c_'.bin2hex(random_bytes(16));
        $secret = $configuration['client_type']->isConfidential() ? bin2hex(random_bytes(32)) : null;
        $client = new RegisteredOidcClient(
            trim($data->name),
            $clientId,
            $secret === null ? null : $this->passwordHasher->hash($secret),
        );
        $client->setPurpose(RegisteredOidcClientPurpose::ConsumerApi, $organization);
        $client->setClientType($configuration['client_type']);
        $client->setGrants(...array_map(static fn (string $grant): Grant => new Grant($grant), $configuration['grants']));
        $client->setScopes(...array_map(static fn (string $scope): Scope => new Scope($scope), $configuration['scopes']));
        $client->setRedirectUris(...array_map(static fn (string $uri): RedirectUri => new RedirectUri($uri), $configuration['redirect_uris']));
        $client->setPkceRequired($configuration['grant_type'] === 'authorization_code');
        $client->setActive(true);

        $this->entityManager->wrapInTransaction(function () use ($client, $organization, $owner, $configuration): void {
            $this->entityManager->persist($client);
            $this->entityManager->flush();
            $this->audit->recordOrganizationClientEvent('organization.oidc_client_created', $organization, $owner, $client->getClientId());
            foreach ($configuration['scopes'] as $_scope) {
                $this->audit->recordOrganizationClientEvent('organization.oidc_client_scope_granted', $organization, $owner, $client->getClientId());
            }
        });

        return ['client' => $client, 'secret' => $secret];
    }

    public function update(
        RegisteredOidcClient $client,
        Organization $organization,
        LocalAccount $owner,
        RegisteredOidcClientFormData $data,
    ): void {
        $data->clientType = $client->getClientType()->value;
        $configuration = $this->policy->validate($data);
        if ($configuration['client_type'] !== $client->getClientType()) {
            throw new \InvalidArgumentException('Client type cannot be changed after registration.');
        }

        $oldScopes = $this->scopeValues($client);
        $oldGrants = $this->grantValues($client);
        $oldRedirectUris = $this->redirectValues($client);
        $newScopes = $configuration['scopes'];
        $newGrants = $configuration['grants'];
        $newRedirectUris = $configuration['redirect_uris'];
        $pkceRequired = $configuration['grant_type'] === 'authorization_code';
        $permissionChanged = $this->setsDiffer($oldScopes, $newScopes) || $this->setsDiffer($oldGrants, $newGrants);
        $changed = $permissionChanged
            || trim($data->name) !== $client->getName()
            || $this->setsDiffer($oldRedirectUris, $newRedirectUris)
            || $client->isPkceRequired() !== $pkceRequired
            || $client->isPlainTextPkceAllowed();
        if (!$changed) {
            return;
        }

        $this->entityManager->wrapInTransaction(function () use (
            $client,
            $organization,
            $owner,
            $data,
            $configuration,
            $permissionChanged,
            $oldScopes,
            $newScopes,
        ): void {
            $this->entityManager->lock($client, LockMode::PESSIMISTIC_WRITE);
            $client->setName(trim($data->name));
            $client->setGrants(...array_map(static fn (string $grant): Grant => new Grant($grant), $configuration['grants']));
            $client->setScopes(...array_map(static fn (string $scope): Scope => new Scope($scope), $configuration['scopes']));
            $client->setRedirectUris(...array_map(static fn (string $uri): RedirectUri => new RedirectUri($uri), $configuration['redirect_uris']));
            $client->setPkceRequired($configuration['grant_type'] === 'authorization_code');
            $this->entityManager->flush();

            $revokedTokens = $this->tokenRevoker->revokeForClient($client->getClientId());
            $this->removeConsents($client, $organization, $owner);
            if ($permissionChanged) {
                foreach (array_diff($newScopes, $oldScopes) as $_scope) {
                    $this->audit->recordOrganizationClientEvent('organization.oidc_client_scope_granted', $organization, $owner, $client->getClientId());
                }
                foreach (array_diff($oldScopes, $newScopes) as $_scope) {
                    $this->audit->recordOrganizationClientEvent('organization.oidc_client_scope_revoked', $organization, $owner, $client->getClientId());
                }
            }
            $this->audit->recordOrganizationClientEvent('organization.oidc_client_updated', $organization, $owner, $client->getClientId());
            if ($revokedTokens > 0) {
                $this->audit->recordOrganizationClientEvent('organization.oidc_client_tokens_revoked', $organization, $owner, $client->getClientId());
            }
        });
    }

    public function deactivate(RegisteredOidcClient $client, Organization $organization, LocalAccount $owner): bool
    {
        return $this->entityManager->wrapInTransaction(function () use ($client, $organization, $owner): bool {
            $this->entityManager->lock($client, LockMode::PESSIMISTIC_WRITE);
            if (!$client->isActive()) {
                return false;
            }

            $client->setActive(false);
            $this->entityManager->flush();
            $revokedTokens = $this->tokenRevoker->revokeForClient($client->getClientId());
            $this->removeConsents($client, $organization, $owner);
            $this->audit->recordOrganizationClientEvent('organization.oidc_client_deactivated', $organization, $owner, $client->getClientId());
            if ($revokedTokens > 0) {
                $this->audit->recordOrganizationClientEvent('organization.oidc_client_tokens_revoked', $organization, $owner, $client->getClientId());
            }

            return true;
        });
    }

    public function rotateSecret(RegisteredOidcClient $client, Organization $organization, LocalAccount $owner): string
    {
        if ($client->getClientType() !== RegisteredOidcClientType::Confidential || !$client->isActive()) {
            throw new \InvalidArgumentException('Only active confidential clients can rotate a secret.');
        }

        $secret = bin2hex(random_bytes(32));
        $this->entityManager->wrapInTransaction(function () use ($client, $organization, $owner, $secret): void {
            $this->entityManager->lock($client, LockMode::PESSIMISTIC_WRITE);
            if (!$client->isActive() || $client->getClientType() !== RegisteredOidcClientType::Confidential) {
                throw new \InvalidArgumentException('Only active confidential clients can rotate a secret.');
            }

            $client->setSecret($this->passwordHasher->hash($secret));
            $this->entityManager->flush();
            $revokedTokens = $this->tokenRevoker->revokeForClient($client->getClientId());
            $this->audit->recordOrganizationClientEvent('organization.oidc_client_secret_rotated', $organization, $owner, $client->getClientId());
            if ($revokedTokens > 0) {
                $this->audit->recordOrganizationClientEvent('organization.oidc_client_tokens_revoked', $organization, $owner, $client->getClientId());
            }
        });

        return $secret;
    }

    private function removeConsents(RegisteredOidcClient $client, Organization $organization, LocalAccount $owner): void
    {
        foreach ($this->consents->findForClient($client) as $consent) {
            $accountId = $consent->getAccount()->getId();
            if ($accountId === null) {
                throw new \LogicException('A persisted account is required to remove OIDC consent.');
            }

            $this->consentGenerations->increment($accountId, $client->getClientId());
            $this->entityManager->remove($consent);
            $this->audit->record('account.oidc_consent_revoked', $consent->getAccount());
            $this->audit->recordOrganizationClientEvent(
                'organization.oidc_client_consent_revoked',
                $organization,
                $owner,
                $client->getClientId(),
            );
        }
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

    /** @return list<string> */
    private function redirectValues(RegisteredOidcClient $client): array
    {
        return array_map(strval(...), $client->getRedirectUris());
    }

    /**
     * @param list<string> $left
     * @param list<string> $right
     */
    private function setsDiffer(array $left, array $right): bool
    {
        sort($left, SORT_STRING);
        sort($right, SORT_STRING);

        return $left !== $right;
    }
}

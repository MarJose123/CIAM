<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\AccountWebAuthnChallenge;
use App\Entity\AccountWebAuthnCredential;
use App\Entity\LocalAccount;
use App\Repository\AccountWebAuthnChallengeRepository;
use App\Repository\AccountWebAuthnCredentialRepository;
use Doctrine\ORM\EntityManagerInterface;
use ParagonIE\ConstantTime\Base64UrlSafe;
use Psr\Clock\ClockInterface;
use Symfony\Component\Serializer\Exception\ExceptionInterface as SerializerException;
use Symfony\Component\Serializer\SerializerInterface;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CredentialRecord;
use Webauthn\Denormalizer\WebauthnSerializerFactory;
use Webauthn\Exception\WebauthnException;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;

final readonly class WebAuthnService implements WebAuthnAuthentication
{
    private SerializerInterface $serializer;

    private AuthenticatorAttestationResponseValidator $attestationValidator;

    private AuthenticatorAssertionResponseValidator $assertionValidator;

    public function __construct(
        private AccountWebAuthnChallengeRepository $challenges,
        private AccountWebAuthnCredentialRepository $credentials,
        private EntityManagerInterface $entityManager,
        private ClockInterface $clock,
        private string $relyingPartyId,
        private string $origin,
    ) {
        $ceremonySteps = new CeremonyStepManagerFactory();
        $ceremonySteps->setAllowedOrigins($this->isConfigured() ? [$this->origin] : []);
        $this->attestationValidator = AuthenticatorAttestationResponseValidator::create($ceremonySteps->creationCeremony());
        $this->assertionValidator = AuthenticatorAssertionResponseValidator::create($ceremonySteps->requestCeremony());
        $this->serializer = (new WebauthnSerializerFactory(new AttestationStatementSupportManager()))->create();
    }

    public function isConfigured(): bool
    {
        $origin = parse_url($this->origin);
        if (
            $this->relyingPartyId === ''
            || !is_array($origin)
            || !is_string($origin['scheme'] ?? null)
            || !is_string($origin['host'] ?? null)
            || isset($origin['user'])
            || isset($origin['pass'])
            || isset($origin['query'])
            || isset($origin['fragment'])
            || isset($origin['path'])
        ) {
            return false;
        }

        $originHost = strtolower($origin['host']);
        $relyingPartyId = strtolower($this->relyingPartyId);
        $hostMatchesRelyingParty = $originHost === $relyingPartyId
            || str_ends_with($originHost, '.'.$relyingPartyId);
        $secureOrigin = strtolower($origin['scheme']) === 'https';
        $localDevelopmentOrigin = strtolower($origin['scheme']) === 'http'
            && in_array($originHost, ['localhost', '127.0.0.1', '::1'], true);

        return $hostMatchesRelyingParty && ($secureOrigin || $localDevelopmentOrigin);
    }

    public function hasCredentials(LocalAccount $account): bool
    {
        return $this->credentials->findForAccount($account) !== [];
    }

    /** @return list<AccountWebAuthnCredential> */
    public function credentialsFor(LocalAccount $account): array
    {
        return $this->credentials->findForAccount($account);
    }

    /** @return array<string, mixed> */
    public function registrationOptions(LocalAccount $account): array
    {
        if (!$this->isConfigured() || !$account->isActive() || count($this->credentialsFor($account)) >= 10) {
            throw new \InvalidArgumentException('WebAuthn enrollment is not available.');
        }

        $challenge = random_bytes(32);
        $user = PublicKeyCredentialUserEntity::create(
            $account->getEmail(),
            $account->getSubjectId(),
            $account->getDisplayName() ?? $account->getEmail(),
        );
        $excludedCredentials = array_map(
            static fn (CredentialRecord $record): PublicKeyCredentialDescriptor => $record->getPublicKeyCredentialDescriptor(),
            array_map(
                fn (AccountWebAuthnCredential $credential): CredentialRecord => $this->credentialRecord($credential->getCredentialRecord()),
                $this->credentialsFor($account),
            ),
        );
        $options = PublicKeyCredentialCreationOptions::create(
            PublicKeyCredentialRpEntity::create('Centralized Identity', $this->relyingPartyId),
            $user,
            $challenge,
            [
                PublicKeyCredentialParameters::createPk(-7),
                PublicKeyCredentialParameters::createPk(-257),
            ],
            AuthenticatorSelectionCriteria::create(userVerification: AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED),
            PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            $excludedCredentials,
            60000,
        );

        return $this->saveChallenge($account, 'register', $challenge, $options);
    }

    public function finishRegistration(LocalAccount $account, string $credentialJson, string $label): bool
    {
        if (!$this->isConfigured() || !$account->isActive() || count($this->credentialsFor($account)) >= 10) {
            return false;
        }

        try {
            $credential = $this->publicKeyCredential($credentialJson);
            if (!$credential instanceof PublicKeyCredential || !$credential->response instanceof AuthenticatorAttestationResponse) {
                return false;
            }

            $challenge = $this->challenges->consume(
                $account,
                'register',
                hash('sha256', $credential->response->clientDataJSON->challenge),
                $this->clock->now(),
            );
            if ($challenge === null) {
                return false;
            }

            $options = $this->serializer->deserialize(
                $challenge->getOptionsJson(),
                PublicKeyCredentialCreationOptions::class,
                'json',
            );
            if (!$options instanceof PublicKeyCredentialCreationOptions) {
                return false;
            }

            $record = $this->attestationValidator->check($credential->response, $options, $this->relyingPartyId);
            if ($record->userHandle !== $account->getSubjectId()) {
                return false;
            }

            $credentialId = Base64UrlSafe::encodeUnpadded($record->publicKeyCredentialId);
            if ($this->credentials->findByCredentialId($credentialId) !== null) {
                return false;
            }

            $label = trim($label);
            if ($label === '' || mb_strlen($label) > 80 || preg_match('/[\x00-\x1f\x7f]/u', $label) === 1) {
                return false;
            }

            $this->entityManager->persist(new AccountWebAuthnCredential(
                $account,
                $credentialId,
                $label,
                $this->serializer->serialize($record, 'json'),
                $record->counter,
                $this->clock->now(),
            ));
            $this->entityManager->flush();

            return true;
        } catch (WebauthnException|SerializerException|\JsonException|\InvalidArgumentException|\RangeException) {
            return false;
        }
    }

    /** @return array<string, mixed> */
    public function authenticationOptions(LocalAccount $account): array
    {
        if (!$this->isConfigured() || !$account->isActive()) {
            throw new \InvalidArgumentException('WebAuthn authentication is not available.');
        }

        $records = array_map(
            fn (AccountWebAuthnCredential $credential): CredentialRecord => $this->credentialRecord($credential->getCredentialRecord()),
            $this->credentialsFor($account),
        );
        if ($records === []) {
            throw new \InvalidArgumentException('WebAuthn authentication is not available.');
        }

        $challenge = random_bytes(32);
        $options = PublicKeyCredentialRequestOptions::create(
            $challenge,
            $this->relyingPartyId,
            array_map(
                static fn (CredentialRecord $record): PublicKeyCredentialDescriptor => $record->getPublicKeyCredentialDescriptor(),
                $records,
            ),
            PublicKeyCredentialRequestOptions::USER_VERIFICATION_REQUIREMENT_REQUIRED,
            60000,
        );

        return $this->saveChallenge($account, 'authenticate', $challenge, $options);
    }

    public function verifyAssertion(LocalAccount $account, string $credentialJson): bool
    {
        if (!$this->isConfigured() || !$account->isActive()) {
            return false;
        }

        try {
            $credential = $this->publicKeyCredential($credentialJson);
            if (!$credential instanceof PublicKeyCredential || !$credential->response instanceof AuthenticatorAssertionResponse) {
                return false;
            }

            $challenge = $this->challenges->consume(
                $account,
                'authenticate',
                hash('sha256', $credential->response->clientDataJSON->challenge),
                $this->clock->now(),
            );
            if ($challenge === null) {
                return false;
            }

            $credentialId = Base64UrlSafe::encodeUnpadded($credential->rawId);
            $storedCredential = $this->credentials->findForAccountByCredentialId($account, $credentialId);
            if ($storedCredential === null) {
                return false;
            }

            $options = $this->serializer->deserialize(
                $challenge->getOptionsJson(),
                PublicKeyCredentialRequestOptions::class,
                'json',
            );
            if (!$options instanceof PublicKeyCredentialRequestOptions) {
                return false;
            }

            $record = $this->credentialRecord($storedCredential->getCredentialRecord());
            if ($record->userHandle !== $account->getSubjectId()) {
                return false;
            }

            $expectedCounter = $record->counter;
            $record = $this->assertionValidator->check(
                $record,
                $credential->response,
                $options,
                $this->relyingPartyId,
                $account->getSubjectId(),
            );

            return $this->credentials->persistAssertion(
                $storedCredential,
                $account,
                $expectedCounter,
                $record->counter,
                $this->serializer->serialize($record, 'json'),
                $this->clock->now(),
            );
        } catch (WebauthnException|SerializerException|\JsonException|\InvalidArgumentException|\RangeException) {
            return false;
        }
    }

    public function removeCredential(LocalAccount $account, int $credentialId): bool
    {
        $credential = $this->credentials->findOwnedById($account, $credentialId);
        if ($credential === null) {
            return false;
        }

        $this->entityManager->remove($credential);
        $this->entityManager->flush();

        return true;
    }

    /** @return array<string, mixed> */
    private function saveChallenge(LocalAccount $account, string $purpose, string $challenge, object $options): array
    {
        $now = $this->clock->now();
        $optionsJson = $this->serializer->serialize($options, 'json');
        $payload = json_decode($optionsJson, true, flags: JSON_THROW_ON_ERROR);
        if (!is_array($payload)) {
            throw new \JsonException('Invalid WebAuthn options.');
        }

        $this->challenges->removeStaleForAccount($account, $purpose, $now);
        $this->entityManager->persist(new AccountWebAuthnChallenge(
            $account,
            $purpose,
            hash('sha256', $challenge),
            $optionsJson,
            $now->add(new \DateInterval('PT5M')),
        ));
        $this->entityManager->flush();

        return $payload;
    }

    private function publicKeyCredential(string $credentialJson): ?PublicKeyCredential
    {
        if ($credentialJson === '' || strlen($credentialJson) > 32768) {
            return null;
        }

        try {
            $credential = $this->serializer->deserialize($credentialJson, PublicKeyCredential::class, 'json');
        } catch (\RuntimeException|\TypeError) {
            return null;
        }

        return $credential instanceof PublicKeyCredential ? $credential : null;
    }

    private function credentialRecord(string $serializedRecord): CredentialRecord
    {
        $record = $this->serializer->deserialize($serializedRecord, CredentialRecord::class, 'json');
        if (!$record instanceof CredentialRecord) {
            throw new \InvalidArgumentException('Invalid stored WebAuthn credential.');
        }

        return $record;
    }
}

<?php

declare(strict_types=1);

namespace App\Entity;

use App\Identity\AccountState;
use App\Repository\LocalAccountRepository;
use DateTimeImmutable;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use InvalidArgumentException;
use Symfony\Bridge\Doctrine\Validator\Constraints\UniqueEntity;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\Security\Core\User\EquatableInterface;
use Symfony\Component\Security\Core\User\PasswordAuthenticatedUserInterface;
use Symfony\Component\Security\Core\User\UserInterface;

#[ORM\Entity(repositoryClass: LocalAccountRepository::class)]
#[ORM\Table(name: 'local_accounts')]
#[ORM\UniqueConstraint(name: 'uniq_local_accounts_email', columns: ['email'])]
#[ORM\UniqueConstraint(name: 'uniq_local_accounts_subject_id', columns: ['subject_id'])]
#[UniqueEntity('email')]
class LocalAccount implements UserInterface, PasswordAuthenticatedUserInterface, EquatableInterface
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column]
    private ?int $id = null;

    /** @var non-empty-string */
    #[ORM\Column(length: 254)]
    private string $email;

    #[ORM\Column(name: 'display_name', length: 120, nullable: true)]
    private ?string $displayName = null;

    #[ORM\Column(name: 'given_name', length: 120, nullable: true)]
    private ?string $givenName = null;

    #[ORM\Column(name: 'family_name', length: 120, nullable: true)]
    private ?string $familyName = null;

    /** @var non-empty-string */
    #[ORM\Column(name: 'subject_id', length: 64, options: ['default' => ''])]
    private string $subjectId;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $createdAt;

    #[ORM\Column(name: 'workflow_state', length: 32, options: ['default' => 'disabled'])]
    private string $workflowState = 'new';

    #[ORM\Column(name: 'password_hash', length: 255, nullable: true)]
    private ?string $passwordHash = null;

    /** @var list<string> */
    #[ORM\Column(type: Types::JSON, options: ['default' => '[]'])]
    private array $roles = [];

    #[ORM\Column(name: 'totp_secret', type: Types::TEXT, nullable: true)]
    private ?string $totpSecret = null;

    #[ORM\Column(name: 'totp_enabled', options: ['default' => false])]
    private bool $totpEnabled = false;

    #[ORM\Column(name: 'last_totp_time_step', type: Types::BIGINT, nullable: true)]
    private ?int $lastTotpTimeStep = null;

    #[ORM\Column(name: 'security_version', options: ['default' => 0])]
    private int $securityVersion = 0;

    public function __construct(string $email)
    {
        $this->email = self::normalizeEmail($email);
        $this->subjectId = bin2hex(random_bytes(32));
        $this->createdAt = new DateTimeImmutable();
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    /** @return non-empty-string */
    public function getEmail(): string
    {
        return $this->email;
    }

    public function getDisplayName(): ?string
    {
        return $this->displayName ?? ($this->givenName !== null && $this->familyName !== null
            ? $this->givenName.' '.$this->familyName
            : null);
    }

    public function getGivenName(): ?string
    {
        return $this->givenName;
    }

    public function getFamilyName(): ?string
    {
        return $this->familyName;
    }

    public function setRegistrationNames(string $givenName, string $familyName): void
    {
        if ($this->isActive()) {
            throw new AccessDeniedException('Only pending accounts may set registration names.');
        }

        if ($this->givenName !== null || $this->familyName !== null) {
            throw new InvalidArgumentException('Registration names may only be set once.');
        }

        $normalizedGivenName = self::normalizePersonName($givenName);
        $normalizedFamilyName = self::normalizePersonName($familyName);

        $this->givenName = $normalizedGivenName;
        $this->familyName = $normalizedFamilyName;
    }

    /** @return non-empty-string */
    public static function normalizePersonName(string $name): string
    {
        $name = trim($name);

        if ($name === '') {
            throw new InvalidArgumentException('Name must not be blank.');
        }

        if (mb_strlen($name) > 120 || preg_match('/[\x00-\x1f\x7f]/u', $name) !== 0) {
            throw new InvalidArgumentException('Name must be at most 120 characters and contain no control characters.');
        }

        return $name;
    }

    public function setDisplayName(string $displayName): void
    {
        if (!$this->isActive()) {
            throw new AccessDeniedException('Only active accounts may update profile data.');
        }

        $this->displayName = self::normalizeDisplayName($displayName);
    }

    /** @return non-empty-string */
    public static function normalizeDisplayName(string $displayName): string
    {
        $displayName = trim($displayName);

        if ($displayName === '') {
            throw new InvalidArgumentException('Display name must not be blank.');
        }

        if (mb_strlen($displayName) > 120) {
            throw new InvalidArgumentException('Display name must not exceed 120 characters.');
        }

        return $displayName;
    }

    /** @return non-empty-string */
    public function getSubjectId(): string
    {
        return $this->subjectId;
    }

    public function getCreatedAt(): DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function getWorkflowState(): string
    {
        return $this->workflowState;
    }

    public function setWorkflowState(string $workflowState): void
    {
        $this->workflowState = AccountState::from($workflowState)->value;
    }

    public function getState(): AccountState
    {
        return AccountState::from($this->workflowState);
    }

    public function setEmail(string $email): void
    {
        $this->email = self::normalizeEmail($email);
    }

    public function getPassword(): ?string
    {
        return $this->passwordHash;
    }

    public function setPasswordHash(?string $passwordHash): void
    {
        $this->passwordHash = $passwordHash;
    }

    public function getSecurityVersion(): int
    {
        return $this->securityVersion;
    }

    public function incrementSecurityVersion(): void
    {
        ++$this->securityVersion;
    }

    /** @return list<string> */
    public function getRoles(): array
    {
        return array_values(array_unique([...$this->roles, 'ROLE_USER']));
    }

    /** @param list<string> $roles */
    public function setRoles(array $roles): void
    {
        $this->roles = array_values(array_unique($roles));
    }

    /** @return non-empty-string */
    public function getUserIdentifier(): string
    {
        return $this->email;
    }

    public function eraseCredentials(): void
    {
    }

    public function isEqualTo(UserInterface $user): bool
    {
        return $user instanceof self
            && $this->id !== null
            && $this->id === $user->getId()
            && $this->securityVersion === $user->getSecurityVersion();
    }

    /**
     * @return array{
     *     id: int|null,
     *     email: non-empty-string,
     *     displayName: string|null,
     *     subjectId: non-empty-string,
     *     createdAt: DateTimeImmutable,
     *     workflowState: string,
     *     passwordHash: null,
     *     roles: list<string>,
     *     totpEnabled: bool,
     *     lastTotpTimeStep: int|null,
     *     securityVersion: int
     * }
     */
    public function __serialize(): array
    {
        return [
            'id' => $this->id,
            'email' => $this->email,
            'displayName' => $this->displayName,
            'subjectId' => $this->subjectId,
            'createdAt' => $this->createdAt,
            'workflowState' => $this->workflowState,
            'passwordHash' => null,
            'roles' => $this->roles,
            'totpEnabled' => $this->totpEnabled,
            'lastTotpTimeStep' => $this->lastTotpTimeStep,
            'securityVersion' => $this->securityVersion,
        ];
    }

    /**
     * @param array{
     *     id: int|null,
     *     email: non-empty-string,
     *     displayName?: string|null,
     *     subjectId?: non-empty-string,
     *     createdAt: DateTimeImmutable,
     *     workflowState: string,
     *     passwordHash: null,
     *     roles: list<string>,
     *     totpEnabled: bool,
     *     lastTotpTimeStep: int|null,
     *     securityVersion?: int
     * } $data
     */
    public function __unserialize(array $data): void
    {
        $this->id = $data['id'];
        $this->email = $data['email'];
        $this->displayName = $data['displayName'] ?? null;
        $this->subjectId = $data['subjectId'] ?? bin2hex(random_bytes(32));
        $this->createdAt = $data['createdAt'];
        $this->workflowState = $data['workflowState'];
        $this->passwordHash = null;
        $this->roles = $data['roles'];
        $this->totpSecret = null;
        $this->totpEnabled = $data['totpEnabled'];
        $this->lastTotpTimeStep = $data['lastTotpTimeStep'];
        $this->securityVersion = $data['securityVersion'] ?? 0;
    }

    public function getTotpSecret(): ?string
    {
        return $this->totpSecret;
    }

    public function setTotpSecret(?string $totpSecret): void
    {
        $this->totpSecret = $totpSecret;
    }

    public function isTotpEnabled(): bool
    {
        return $this->totpEnabled;
    }

    public function setTotpEnabled(bool $totpEnabled): void
    {
        $this->totpEnabled = $totpEnabled;
    }

    public function getLastTotpTimeStep(): ?int
    {
        return $this->lastTotpTimeStep;
    }

    public function setLastTotpTimeStep(?int $lastTotpTimeStep): void
    {
        $this->lastTotpTimeStep = $lastTotpTimeStep;
    }

    public function isActive(): bool
    {
        return $this->getState() === AccountState::Active;
    }

    /** @return non-empty-string */
    private static function normalizeEmail(string $email): string
    {
        $email = strtolower(trim($email));

        if ($email === '') {
            throw new InvalidArgumentException('Account email must not be empty.');
        }

        return $email;
    }
}

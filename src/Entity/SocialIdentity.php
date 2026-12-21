<?php

declare(strict_types=1);

namespace App\Entity;

use App\Identity\SocialProvider;
use App\Repository\SocialIdentityRepository;
use DateTimeImmutable;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use InvalidArgumentException;

#[ORM\Entity(repositoryClass: SocialIdentityRepository::class)]
#[ORM\Table(name: 'social_identities')]
#[ORM\UniqueConstraint(name: 'uniq_social_identity_provider_subject', columns: ['provider', 'subject'])]
#[ORM\Index(name: 'idx_social_identity_account_id', columns: ['account_id'])]
final class SocialIdentity
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column]
    // @phpstan-ignore property.unusedType (Doctrine assigns the generated ID when persisting or hydrating.)
    private ?int $id = null;

    #[ORM\Column(length: 32)]
    private string $provider;

    #[ORM\Column(length: 255)]
    private string $subject;

    #[ORM\ManyToOne(targetEntity: LocalAccount::class)]
    #[ORM\JoinColumn(name: 'account_id', nullable: false, onDelete: 'CASCADE')]
    private LocalAccount $account;

    #[ORM\Column(name: 'created_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $createdAt;

    public function __construct(SocialProvider $provider, string $subject, LocalAccount $account)
    {
        if ($subject === '' || strlen($subject) > 255 || preg_match('/[\x00-\x1f\x7f]/', $subject) === 1) {
            throw new InvalidArgumentException('A social identity requires a valid provider subject.');
        }

        $this->provider = $provider->value;
        $this->subject = $subject;
        $this->account = $account;
        $this->createdAt = new DateTimeImmutable();
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getProvider(): SocialProvider
    {
        return SocialProvider::from($this->provider);
    }

    public function getSubject(): string
    {
        return $this->subject;
    }

    public function getAccount(): LocalAccount
    {
        return $this->account;
    }

    public function getCreatedAt(): DateTimeImmutable
    {
        return $this->createdAt;
    }
}
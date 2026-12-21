<?php

declare(strict_types=1);

namespace App\Entity;

use App\Repository\RegisteredOidcClientRepository;
use DateTimeImmutable;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use League\Bundle\OAuth2ServerBundle\Model\AbstractClient;

#[ORM\Entity(repositoryClass: RegisteredOidcClientRepository::class)]
#[ORM\Table(name: 'registered_oidc_clients')]
class RegisteredOidcClient extends AbstractClient
{
    /** @var non-empty-string */
    #[ORM\Id]
    #[ORM\Column(length: 255)]
    protected string $identifier;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $createdAt;

    /** @param non-empty-string $identifier */
    public function __construct(string $name, string $identifier, ?string $secret)
    {
        parent::__construct($name, $identifier, $secret);
        $this->createdAt = new DateTimeImmutable();
    }

    public function getClientId(): string
    {
        return $this->getIdentifier();
    }

    public function getCreatedAt(): DateTimeImmutable
    {
        return $this->createdAt;
    }
}
<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\ResourceApplication;
use App\Entity\ResourceServerCredential;
use App\Repository\ResourceServerCredentialRepository;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\PasswordHasher\PasswordHasherInterface;

final readonly class ResourceServerCredentialRotationService
{
    private const LIFETIME_DAYS = 90;

    public function __construct(
        private EntityManagerInterface $entityManager,
        private ResourceServerCredentialRepository $credentials,
        private ClockInterface $clock,
        #[Autowire(service: 'resource_server_credential.password_hasher')]
        private PasswordHasherInterface $passwordHasher,
    ) {
    }

    /** @return array{credential: ResourceServerCredential, secret: string} */
    public function rotate(ResourceApplication $application): array
    {
        $now = $this->clock->now();
        $secret = bin2hex(random_bytes(32));
        $identifier = 'rsc_'.bin2hex(random_bytes(16));
        $credential = new ResourceServerCredential(
            $application,
            $identifier,
            $this->passwordHasher->hash($secret),
            $now,
            $now->modify(sprintf('+%d days', self::LIFETIME_DAYS)),
        );

        $this->entityManager->wrapInTransaction(function () use ($application, $credential, $now): void {
            $this->entityManager->lock($application, LockMode::PESSIMISTIC_WRITE);
            foreach ($this->credentials->findActiveForApplication($application) as $existingCredential) {
                $existingCredential->revoke($now);
            }
            $this->entityManager->flush();
            $this->entityManager->persist($credential);
        });

        return ['credential' => $credential, 'secret' => $secret];
    }
}

<?php

declare(strict_types=1);

namespace App\Tests\Unit\Identity;

use App\Entity\ResourceApplication;
use App\Identity\ResourceServerCredentialRotationService;
use App\Repository\ResourceServerCredentialRepository;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\PasswordHasher\PasswordHasherInterface;

final class ResourceServerCredentialPasswordHasherTest extends KernelTestCase
{
    public function testRandomMachineSecretUsesCostTenBcryptAndVerifiesOnlyForTheMatchingSecret(): void
    {
        static::bootKernel();
        $container = static::getContainer();
        $hasher = $container->get('resource_server_credential.password_hasher');
        $credentials = $container->get(ResourceServerCredentialRepository::class);
        self::assertInstanceOf(PasswordHasherInterface::class, $hasher);
        self::assertInstanceOf(ResourceServerCredentialRepository::class, $credentials);

        $now = new \DateTimeImmutable('2026-01-01T00:00:00+00:00');
        $clock = $this->createStub(ClockInterface::class);
        $clock->method('now')->willReturn($now);

        $entityManager = $this->createStub(EntityManagerInterface::class);
        $entityManager->method('wrapInTransaction')->willReturn(null);

        $service = new ResourceServerCredentialRotationService($entityManager, $credentials, $clock, $hasher);
        $rotation = $service->rotate(new ResourceApplication('resource_api', 1, $now));
        $secret = $rotation['secret'];
        $hash = $rotation['credential']->getSecretHash();
        $hashInfo = password_get_info($hash);

        self::assertSame('bcrypt', $hashInfo['algoName']);
        self::assertSame(10, $hashInfo['options']['cost']);
        self::assertTrue($hasher->verify($hash, $secret));
        self::assertFalse($hasher->verify($hash, bin2hex(random_bytes(32))));
    }
}

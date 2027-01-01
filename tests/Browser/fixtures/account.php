<?php

declare(strict_types=1);

use App\Entity\LocalAccount;
use App\Identity\AccountState;
use App\Kernel;
use App\Repository\OrganizationRepository;
use App\Tests\Support\OrganizationAccountFixture;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Test\TestContainer;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;

$projectRoot = dirname(__DIR__, 3);
require $projectRoot.'/vendor/autoload.php';

$databaseUrl = getenv('DATABASE_URL');
$database = is_string($databaseUrl) ? parse_url($databaseUrl) : false;
if (getenv('APP_ENV') !== 'test' || !is_array($database) || ($database['path'] ?? '') !== '/identity_browser_test') {
    throw new RuntimeException('Browser fixtures require the isolated identity_browser_test database.');
}

$email = getenv('BROWSER_TEST_ADMIN_EMAIL');
$password = getenv('BROWSER_TEST_ADMIN_PASSWORD');
if (!is_string($email) || !str_ends_with($email, '@example.test') || !is_string($password) || $password === '') {
    throw new RuntimeException('Browser fixture credentials must be test-only values.');
}
$roleOnlyEmail = getenv('BROWSER_TEST_ROLE_ONLY_EMAIL');
$roleOnlyPassword = getenv('BROWSER_TEST_ROLE_ONLY_PASSWORD');
$outsideOwnerEmail = getenv('BROWSER_TEST_OUTSIDE_OWNER_EMAIL');
$outsideMemberEmail = getenv('BROWSER_TEST_OUTSIDE_MEMBER_EMAIL');
$outsideOwnerPassword = getenv('BROWSER_TEST_OUTSIDE_OWNER_PASSWORD');
$outsideMemberPassword = getenv('BROWSER_TEST_OUTSIDE_MEMBER_PASSWORD');
if (!is_string($roleOnlyEmail)
    || !str_ends_with($roleOnlyEmail, '@example.test')
    || !is_string($roleOnlyPassword)
    || $roleOnlyPassword === ''
    || !is_string($outsideOwnerEmail)
    || !str_ends_with($outsideOwnerEmail, '@example.test')
    || !is_string($outsideMemberEmail)
    || !str_ends_with($outsideMemberEmail, '@example.test')
    || !is_string($outsideOwnerPassword)
    || $outsideOwnerPassword === ''
    || !is_string($outsideMemberPassword)
    || $outsideMemberPassword === ''
) {
    throw new RuntimeException('Browser role and organization fixture values must be test-only values.');
}
if (count(array_unique([$email, $roleOnlyEmail, $outsideOwnerEmail, $outsideMemberEmail])) !== 4) {
    throw new RuntimeException('Browser fixture account emails must be unique.');
}

$operation = $argv[1] ?? '';
if (!in_array($operation, ['bootstrap', 'create', 'cleanup'], true)) {
    throw new InvalidArgumentException('Expected bootstrap, create, or cleanup.');
}

if ($operation === 'cleanup') {
    fwrite(STDOUT, "Disposable browser database will be removed with its volume.\n");
    exit(0);
}

$kernel = new Kernel('test', true);
$kernel->boot();

try {
    /** @var TestContainer $container */
    $container = $kernel->getContainer()->get('test.service_container');
    $entityManager = $container->get(EntityManagerInterface::class);
    if (!$entityManager instanceof EntityManagerInterface) {
        throw new RuntimeException('The browser fixture entity manager is unavailable.');
    }

    $repository = $entityManager->getRepository(LocalAccount::class);

    if ($operation === 'bootstrap') {
        if ($entityManager->getConnection()->fetchOne('SELECT 1 FROM local_accounts WHERE email = ?', [$email]) !== false) {
            throw new RuntimeException('Refusing to overwrite an existing browser fixture account.');
        }

        $account = new LocalAccount($email);
        $account->setRegistrationNames('Browser', 'Owner');
        $account->setWorkflowState(AccountState::Active->value);
        $account->setDisplayName('Browser Test User');
        $account->setRoles(['ROLE_SUPER_ADMIN']);
        $passwordHasher = $container->get(UserPasswordHasherInterface::class);
        if (!$passwordHasher instanceof UserPasswordHasherInterface) {
            throw new RuntimeException('The browser fixture password hasher is unavailable.');
        }
        $passwordHash = $passwordHasher->hashPassword($account, $password);
        $entityManager->getConnection()->insert(
            'local_accounts',
            [
                'email' => $account->getEmail(),
                'display_name' => $account->getDisplayName(),
                'given_name' => $account->getGivenName(),
                'family_name' => $account->getFamilyName(),
                'subject_id' => $account->getSubjectId(),
                'created_at' => $account->getCreatedAt(),
                'workflow_state' => $account->getWorkflowState(),
                'password_hash' => $passwordHash,
                'roles' => $account->getRoles(),
            ],
            ['created_at' => Types::DATETIME_IMMUTABLE, 'roles' => Types::JSON],
        );
        fwrite(STDOUT, "Seeded disposable ROLE_SUPER_ADMIN before organization migration.\n");
    } else {
        $account = $repository->findOneBy(['email' => $email]);
        if (!$account instanceof LocalAccount) {
            throw new RuntimeException('The browser bootstrap owner was not retained after migration.');
        }

        $organization = $account->getOrganization();
        $organizationRepository = $container->get(OrganizationRepository::class);
        if (!$organizationRepository instanceof OrganizationRepository) {
            throw new RuntimeException('The browser fixture organization repository is unavailable.');
        }
        $ownedOrganization = $organizationRepository->findOwnedBy($account);
        if (!$account->isActive()
            || !in_array('ROLE_SUPER_ADMIN', $account->getRoles(), true)
            || $organization->getId() === null
            || !$organization->isDefault()
            || $ownedOrganization?->getId() !== $organization->getId()
        ) {
            throw new RuntimeException('The browser bootstrap account must remain the active default-organization owner.');
        }
        $account->markPrimaryEmailVerified(new DateTimeImmutable());

        foreach ([$roleOnlyEmail, $outsideOwnerEmail, $outsideMemberEmail] as $fixtureEmail) {
            if ($entityManager->getConnection()->fetchOne('SELECT 1 FROM local_accounts WHERE email = ?', [$fixtureEmail]) !== false) {
                throw new RuntimeException('Refusing to overwrite an existing browser fixture account.');
            }
        }

        $passwordHasher = $container->get(UserPasswordHasherInterface::class);
        if (!$passwordHasher instanceof UserPasswordHasherInterface) {
            throw new RuntimeException('The browser fixture password hasher is unavailable.');
        }

        $roleOnlyAccount = new LocalAccount($roleOnlyEmail);
        $roleOnlyAccount->setRegistrationNames('Browser', 'Role-only Admin');
        $roleOnlyAccount->setWorkflowState(AccountState::Active->value);
        $roleOnlyAccount->setDisplayName('Browser Role-only Admin');
        $roleOnlyAccount->setRoles(['ROLE_ADMIN']);
        $roleOnlyAccount->setPasswordHash($passwordHasher->hashPassword($roleOnlyAccount, $roleOnlyPassword));

        $outsideOwnerFamilyName = 'Outside Owner';
        $outsideOwner = new LocalAccount($outsideOwnerEmail);
        $outsideOwner->setRegistrationNames('Browser', $outsideOwnerFamilyName);
        $outsideOwner->setWorkflowState(AccountState::Active->value);
        $outsideOwner->setDisplayName('Browser Outside Owner');
        $outsideOwner->setRoles(['ROLE_USER']);
        $outsideOwner->markPrimaryEmailVerified(new DateTimeImmutable());
        $outsideOwner->setPasswordHash($passwordHasher->hashPassword($outsideOwner, $outsideOwnerPassword));

        $outsideOrganization = OrganizationAccountFixture::makeOwner(
            $entityManager,
            $outsideOwner,
            $outsideOwnerFamilyName,
        );

        OrganizationAccountFixture::assignToDefault($entityManager, $roleOnlyAccount);
        $outsideMember = new LocalAccount($outsideMemberEmail);
        $outsideMember->setRegistrationNames('Browser', 'Outside Member');
        $outsideMember->setWorkflowState(AccountState::Active->value);
        $outsideMember->setDisplayName('Browser Outside Member');
        $outsideMember->setRoles(['ROLE_USER']);
        $outsideMember->markPrimaryEmailVerified(new DateTimeImmutable());
        $outsideMember->setPasswordHash($passwordHasher->hashPassword($outsideMember, $outsideMemberPassword));
        $outsideMember->assignOrganization($outsideOrganization);

        $entityManager->persist($roleOnlyAccount);
        $entityManager->persist($outsideMember);
        $entityManager->flush();

        fwrite(STDOUT, "Created the disposable default-organization administrator and outside-organization accounts.\n");
    }
} finally {
    $kernel->shutdown();
}

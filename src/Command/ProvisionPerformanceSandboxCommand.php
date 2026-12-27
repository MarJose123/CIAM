<?php

declare(strict_types=1);

namespace App\Command;

use App\Entity\LocalAccount;
use App\Entity\Organization;
use App\Entity\ResourceApplication;
use App\Identity\FirstPartyClientSyncService;
use App\Identity\IdentityAuditLogger;
use App\Identity\PerformanceSandboxProvisioningGuard;
use App\Identity\RegisteredOidcClientFormData;
use App\Identity\RegisteredOidcClientManagementService;
use App\Identity\ResourceApplicationActivationService;
use App\Identity\ResourceApplicationSyncService;
use App\Identity\ResourceServerCredentialRotationService;
use App\Oidc\CiamScopeRegistry;
use App\Repository\ResourceApplicationRepository;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpKernel\KernelInterface;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\Workflow\Registry;

#[AsCommand(
    name: 'app:ciam:provision-performance-sandbox',
    description: 'Provision isolated local CIAM performance-sandbox credentials.',
)]
final class ProvisionPerformanceSandboxCommand extends Command
{
    private const CALLBACK = 'http://localhost:3000/auth/callback';

    /**
     * @param array<string, array{
     *     name: string,
     *     client_type: string,
     *     grant_types: list<string>,
     *     scopes: list<string>,
     *     require_pkce: bool,
     *     token_endpoint_auth_method: string,
     *     redirect_uris: list<string>
     * }> $configuredFirstPartyClients
     * @param array{version: int, applications: array<string, array<string, mixed>>} $catalog
     */
    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly KernelInterface $kernel,
        private readonly Registry $workflows,
        private readonly UserPasswordHasherInterface $passwordHasher,
        private readonly IdentityAuditLogger $audit,
        private readonly RegisteredOidcClientManagementService $clients,
        private readonly FirstPartyClientSyncService $firstPartyClients,
        private readonly ResourceApplicationSyncService $resourceApplications,
        private readonly ResourceApplicationRepository $resourceApplicationRepository,
        private readonly ResourceServerCredentialRotationService $resourceCredentialRotation,
        private readonly ResourceApplicationActivationService $resourceActivation,
        private readonly CiamScopeRegistry $scopeRegistry,
        private readonly PerformanceSandboxProvisioningGuard $guard,
        #[Autowire('%env(default:optional_empty:CIAM_PERFORMANCE_SANDBOX)%')]
        private readonly string $sandboxFlag,
        #[Autowire('%env(resolve:DEFAULT_URI)%')]
        private readonly string $defaultUri,
        #[Autowire('%env(resolve:IDENTITY_PUBLIC_BASE_URL)%')]
        private readonly string $identityPublicBaseUrl,
        #[Autowire('%env(resolve:DATABASE_URL)%')]
        private readonly string $databaseUrl,
        #[Autowire('%app.ciam.first_party_clients%')]
        private readonly array $configuredFirstPartyClients,
        #[Autowire('%app.oidc.scope_registry%')]
        private readonly array $catalog,
    ) {
        parent::__construct();
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        try {
            $firstPartyConfiguration = $this->configuredFirstPartyConfiguration();
            $profiles = $this->resourceProfiles();
            $reservation = $this->guard->reserve(
                $this->kernel->getEnvironment(),
                $this->sandboxFlag,
                $this->defaultUri,
                $this->identityPublicBaseUrl,
                $this->databaseUrl,
            );
        } catch (\InvalidArgumentException $exception) {
            $io->error($exception->getMessage());

            return Command::FAILURE;
        }

        try {
            $suffix = bin2hex(random_bytes(8));
            $accountEmail = 'performance-owner-'.$suffix.'@example.test';
            $accountPassword = bin2hex(random_bytes(32));

            /** @var array{first_party_secret: string, demo_client_id: string, demo_client_secret: string, load_client_id: string, load_client_secret: string, resources: array<string, array{client_id: string, client_secret: string}>} $credentials */
            $credentials = $this->entityManager->wrapInTransaction(function () use (
                $firstPartyConfiguration,
                $profiles,
                $accountEmail,
                $accountPassword,
                $suffix,
                $reservation,
            ): array {
                $credentials = $this->provision(
                    $firstPartyConfiguration,
                    $profiles,
                    $accountEmail,
                    $accountPassword,
                    $suffix,
                );
                $this->guard->write(
                    $reservation,
                    $this->demoEnvironment($credentials, $profiles, $accountEmail, $accountPassword),
                    $this->performanceEnvironment($credentials, $profiles),
                );

                return $credentials;
            });
            $this->guard->complete($reservation);
        } catch (\Throwable $exception) {
            $this->guard->discard($reservation);

            throw $exception;
        }

        $io->success('Local performance sandbox credentials were written with mode 0600; no secrets were displayed.');

        return Command::SUCCESS;
    }

    /** @return array{name: string, client_type: string, grant_types: list<string>, scopes: list<string>, require_pkce: bool, token_endpoint_auth_method: string, redirect_uris: list<string>} */
    private function configuredFirstPartyConfiguration(): array
    {
        $configuration = $this->configuredFirstPartyClients['app_a_web'] ?? null;
        if (count($this->configuredFirstPartyClients) !== 1
            || !is_array($configuration)
            || $configuration['redirect_uris'] !== [self::CALLBACK]
        ) {
            throw new \InvalidArgumentException('The performance first-party client must have only the exact local callback configured.');
        }

        return $configuration;
    }

    /**
     * @return array{
     *     consumer_client_id_env: string,
     *     consumer_client_secret_env: string,
     *     resources: array<string, array{client_id_env: string, client_secret_env: string}>,
     *     demo_scopes: list<string>,
     *     api_scopes: list<string>
     * }
     */
    private function resourceProfiles(): array
    {
        $projectDirectory = realpath($this->kernel->getProjectDir());
        if (!is_string($projectDirectory) || !is_dir($projectDirectory)) {
            throw new \InvalidArgumentException('The sibling demo resource catalog is unsafe or unavailable.');
        }

        $demoDirectory = PerformanceSandboxProvisioningGuard::canonicalSiblingPath($projectDirectory, 'ciam-demo');
        $profilesPath = $demoDirectory.'/config/resources.json';
        if (is_link($profilesPath) || !is_file($profilesPath) || realpath($profilesPath) !== $profilesPath) {
            throw new \InvalidArgumentException('The sibling demo resource catalog is unsafe or unavailable.');
        }

        $contents = @file_get_contents($profilesPath);
        if (!is_string($contents)) {
            throw new \InvalidArgumentException('The sibling demo resource catalog is unsafe or unavailable.');
        }

        try {
            $configuration = json_decode($contents, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new \InvalidArgumentException('The sibling demo resource catalog is invalid.');
        }

        if (!is_array($configuration) || array_is_list($configuration)) {
            throw new \InvalidArgumentException('The sibling demo resource catalog is invalid.');
        }

        $consumer = $configuration['consumer_client'] ?? null;
        $resourceList = $configuration['resources'] ?? null;
        if (!is_array($consumer) || !is_array($resourceList) || !array_is_list($resourceList)) {
            throw new \InvalidArgumentException('The sibling demo resource catalog is invalid.');
        }

        $consumerClientIdEnv = $this->requireEnvironmentName($consumer['client_id_env'] ?? null);
        $consumerClientSecretEnv = $this->requireEnvironmentName($consumer['client_secret_env'] ?? null);
        if ($consumerClientIdEnv !== 'DEMO_CONSUMER_CLIENT_ID'
            || $consumerClientSecretEnv !== 'DEMO_CONSUMER_CLIENT_SECRET'
        ) {
            throw new \InvalidArgumentException('The sibling demo consumer credential names are unsupported.');
        }

        $apiScopes = $this->scopeRegistry->openApiApiScopes();
        $resources = [];
        $demoScopes = [];
        $usedEnvironmentNames = [$consumerClientIdEnv => true, $consumerClientSecretEnv => true];
        foreach ($resourceList as $resource) {
            if (!is_array($resource)
                || !is_string($resource['key'] ?? null)
                || !is_array($resource['scope_ids'] ?? null)
                || !array_is_list($resource['scope_ids'])
            ) {
                throw new \InvalidArgumentException('The sibling demo resource catalog is invalid.');
            }

            $key = $resource['key'];
            $clientIdEnv = $this->requireEnvironmentName($resource['credential_client_id_env'] ?? null);
            $clientSecretEnv = $this->requireEnvironmentName($resource['credential_client_secret_env'] ?? null);
            if (preg_match('/\A[A-Z][A-Z0-9_]*_RESOURCE_CLIENT_ID\z/', $clientIdEnv) !== 1
                || preg_match('/\A[A-Z][A-Z0-9_]*_RESOURCE_CLIENT_SECRET\z/', $clientSecretEnv) !== 1
                || isset($usedEnvironmentNames[$clientIdEnv])
                || isset($usedEnvironmentNames[$clientSecretEnv])
                || isset($resources[$key])
                || !isset($this->catalog['applications'][$key])
            ) {
                throw new \InvalidArgumentException('The sibling demo resources do not match the enabled API catalog.');
            }

            $scopeIds = $resource['scope_ids'];
            foreach ($scopeIds as $scopeId) {
                if (!is_string($scopeId) || !isset($apiScopes[$scopeId])) {
                    throw new \InvalidArgumentException('The sibling demo resource scopes do not match the enabled API catalog.');
                }
                $demoScopes[] = $scopeId;
            }
            if (count(array_unique($scopeIds)) !== count($scopeIds)) {
                throw new \InvalidArgumentException('The sibling demo resource scopes are invalid.');
            }

            $usedEnvironmentNames[$clientIdEnv] = true;
            $usedEnvironmentNames[$clientSecretEnv] = true;
            $resources[$key] = [
                'client_id_env' => $clientIdEnv,
                'client_secret_env' => $clientSecretEnv,
            ];
        }

        if (array_diff(array_keys($this->catalog['applications']), array_keys($resources)) !== []
            || array_diff(array_keys($resources), array_keys($this->catalog['applications'])) !== []
        ) {
            throw new \InvalidArgumentException('The sibling demo resources do not match the enabled API catalog.');
        }

        return [
            'consumer_client_id_env' => $consumerClientIdEnv,
            'consumer_client_secret_env' => $consumerClientSecretEnv,
            'resources' => $resources,
            'demo_scopes' => array_values(array_unique($demoScopes)),
            'api_scopes' => array_keys($apiScopes),
        ];
    }

    private function requireEnvironmentName(mixed $value): string
    {
        if (!is_string($value) || preg_match('/\A[A-Z][A-Z0-9_]*\z/', $value) !== 1) {
            throw new \InvalidArgumentException('The sibling demo credential environment names are invalid.');
        }

        return $value;
    }

    /**
     * @param array{name: string, client_type: string, grant_types: list<string>, scopes: list<string>, require_pkce: bool, token_endpoint_auth_method: string, redirect_uris: list<string>}                                    $firstPartyConfiguration
     * @param array{consumer_client_id_env: string, consumer_client_secret_env: string, resources: array<string, array{client_id_env: string, client_secret_env: string}>, demo_scopes: list<string>, api_scopes: list<string>} $profiles
     *
     * @return array{first_party_secret: string, demo_client_id: string, demo_client_secret: string, load_client_id: string, load_client_secret: string, resources: array<string, array{client_id: string, client_secret: string}>}
     */
    private function provision(
        array $firstPartyConfiguration,
        array $profiles,
        string $accountEmail,
        string $accountPassword,
        string $suffix,
    ): array {
        $owner = new LocalAccount($accountEmail);
        $owner->setRegistrationNames('Performance', 'Owner');
        $owner->markPrimaryEmailVerified(new \DateTimeImmutable());
        $this->workflows->get($owner, 'identity_account')->apply($owner, 'admin_provision');
        $owner->setPasswordHash($this->passwordHasher->hashPassword($owner, $accountPassword));
        $this->entityManager->persist($owner);
        $this->entityManager->flush();

        $organization = new Organization('Performance Sandbox '.$suffix, $owner, true);
        $owner->assignOrganization($organization);
        $this->entityManager->persist($organization);
        $this->entityManager->flush();
        $this->audit->record('account.provisioned', $owner);

        $demoClient = $this->clients->create($organization, $owner, $this->consumerClientData('Performance demo consumer', $profiles['api_scopes']));
        $loadClient = $this->clients->create($organization, $owner, $this->consumerClientData('Performance load consumer', $profiles['api_scopes']));
        if (!is_string($demoClient['secret']) || !is_string($loadClient['secret'])) {
            throw new \RuntimeException('Confidential performance consumer clients did not return credentials.');
        }

        $firstPartyResults = $this->firstPartyClients->synchronize(['app_a_web' => $firstPartyConfiguration], false, true);
        $firstPartySecret = $firstPartyResults[0]['secret'] ?? null;
        if (!is_string($firstPartySecret)) {
            throw new \RuntimeException('The local first-party client did not return its initial credential.');
        }

        $this->resourceApplications->synchronize();
        $resourceCredentials = [];
        foreach (array_keys($profiles['resources']) as $appKey) {
            $application = $this->resourceApplicationRepository->find($appKey);
            if (!$application instanceof ResourceApplication) {
                throw new \RuntimeException('A catalog resource application was not synchronized.');
            }

            $result = $this->resourceCredentialRotation->rotate($application);
            $resourceCredentials[$appKey] = [
                'client_id' => $result['credential']->getIdentifier(),
                'client_secret' => $result['secret'],
            ];
        }

        foreach (array_keys($resourceCredentials) as $appKey) {
            if (!$this->resourceActivation->activate($appKey)) {
                throw new \RuntimeException('A catalog resource application could not be activated.');
            }
        }

        return [
            'first_party_secret' => $firstPartySecret,
            'demo_client_id' => $demoClient['client']->getClientId(),
            'demo_client_secret' => $demoClient['secret'],
            'load_client_id' => $loadClient['client']->getClientId(),
            'load_client_secret' => $loadClient['secret'],
            'resources' => $resourceCredentials,
        ];
    }

    /** @param list<string> $scopes */
    private function consumerClientData(string $name, array $scopes): RegisteredOidcClientFormData
    {
        $data = new RegisteredOidcClientFormData();
        $data->name = $name;
        $data->clientType = 'confidential';
        $data->grantType = 'client_credentials';
        $data->scopes = $scopes;

        return $data;
    }

    /**
     * @param array{first_party_secret: string, demo_client_id: string, demo_client_secret: string, load_client_id: string, load_client_secret: string, resources: array<string, array{client_id: string, client_secret: string}>} $credentials
     * @param array{consumer_client_id_env: string, consumer_client_secret_env: string, resources: array<string, array{client_id_env: string, client_secret_env: string}>, demo_scopes: list<string>, api_scopes: list<string>}    $profiles
     */
    private function demoEnvironment(array $credentials, array $profiles, string $accountEmail, string $accountPassword): string
    {
        $values = [
            'CIAM_ISSUER' => $this->defaultUri,
            'CIAM_ALLOW_INSECURE_HTTP' => 'false',
            'DEMO_APP_BASE_URL' => 'http://localhost:3000',
            'HOST' => '127.0.0.1',
            'PORT' => '3000',
            'SESSION_SECRET' => bin2hex(random_bytes(32)),
            'APP_A_WEB_CLIENT_ID' => 'app_a_web',
            'APP_A_WEB_CLIENT_SECRET' => $credentials['first_party_secret'],
            'APP_A_WEB_REDIRECT_URI' => self::CALLBACK,
            'DEMO_CONSUMER_CLIENT_ID' => $credentials['demo_client_id'],
            'DEMO_CONSUMER_CLIENT_SECRET' => $credentials['demo_client_secret'],
            'DEMO_CONSUMER_SCOPES' => implode(' ', $profiles['demo_scopes']),
            'CIAM_DEMO_ACCOUNT_EMAIL' => $accountEmail,
            'CIAM_DEMO_ACCOUNT_PASSWORD' => $accountPassword,
        ];

        foreach ($profiles['resources'] as $appKey => $environmentNames) {
            $resourceCredential = $credentials['resources'][$appKey] ?? null;
            if (!is_array($resourceCredential)) {
                throw new \LogicException('A catalog resource credential is missing.');
            }
            $values[$environmentNames['client_id_env']] = $resourceCredential['client_id'];
            $values[$environmentNames['client_secret_env']] = $resourceCredential['client_secret'];
        }

        return $this->encodeEnvironment($values);
    }

    /**
     * @param array{first_party_secret: string, demo_client_id: string, demo_client_secret: string, load_client_id: string, load_client_secret: string, resources: array<string, array{client_id: string, client_secret: string}>} $credentials
     * @param array{consumer_client_id_env: string, consumer_client_secret_env: string, resources: array<string, array{client_id_env: string, client_secret_env: string}>, demo_scopes: list<string>, api_scopes: list<string>}    $profiles
     */
    private function performanceEnvironment(array $credentials, array $profiles): string
    {
        $values = [
            $profiles['consumer_client_id_env'] => $credentials['load_client_id'],
            $profiles['consumer_client_secret_env'] => $credentials['load_client_secret'],
        ];

        foreach ($profiles['resources'] as $appKey => $environmentNames) {
            $resourceCredential = $credentials['resources'][$appKey] ?? null;
            if (!is_array($resourceCredential)) {
                throw new \LogicException('A catalog resource credential is missing.');
            }
            $values[$environmentNames['client_id_env']] = $resourceCredential['client_id'];
            $values[$environmentNames['client_secret_env']] = $resourceCredential['client_secret'];
        }

        return $this->encodeEnvironment($values);
    }

    /** @param array<string, string> $values */
    private function encodeEnvironment(array $values): string
    {
        $lines = [];
        foreach ($values as $name => $value) {
            $lines[] = $name.'='.$value;
        }

        return implode("\n", $lines)."\n";
    }
}

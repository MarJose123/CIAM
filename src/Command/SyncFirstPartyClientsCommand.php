<?php

declare(strict_types=1);

namespace App\Command;

use App\Identity\FirstPartyClientSyncService;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpKernel\KernelInterface;

#[AsCommand(
    name: 'app:ciam:sync-first-party-clients',
    description: 'Synchronize operator-managed first-party OIDC clients from configuration.',
)]
final class SyncFirstPartyClientsCommand extends Command
{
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
     */
    public function __construct(
        private readonly FirstPartyClientSyncService $synchronizer,
        private readonly KernelInterface $kernel,
        #[Autowire('%app.ciam.first_party_clients%')]
        private readonly array $configuredClients,
        private readonly OperatorTerminalInterface $operatorTerminal,
    ) {
        parent::__construct();
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        if (!$input->isInteractive() || !$this->operatorTerminal->isAttached()) {
            $io->error('First-party client synchronization requires an attached trusted operator terminal.');

            return Command::FAILURE;
        }

        try {
            if ($this->configuredClients === []) {
                throw new \InvalidArgumentException('First-party client configuration is invalid.');
            }

            $results = $this->synchronizer->synchronize(
                $this->configuredClients,
                $this->kernel->getEnvironment() === 'prod',
                $input->isInteractive(),
            );
        } catch (\InvalidArgumentException $exception) {
            $io->error($exception->getMessage());

            return Command::FAILURE;
        }

        foreach ($results as $result) {
            $io->text(sprintf('%s: %s.', $result['client_id'], $result['created'] ? 'provisioned' : 'synchronized'));
            if ($result['secret'] !== null) {
                $io->writeln('Client secret — shown once: '.$result['secret']);
            }
        }

        return Command::SUCCESS;
    }
}

<?php

declare(strict_types=1);

namespace App\Command;

use App\Identity\ResourceApplicationSyncService;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

#[AsCommand(
    name: 'app:ciam:sync-resource-applications',
    description: 'Synchronize resource applications from the configured API scope catalog.',
)]
final class SyncResourceApplicationsCommand extends Command
{
    public function __construct(private readonly ResourceApplicationSyncService $synchronizer)
    {
        parent::__construct();
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $result = $this->synchronizer->synchronize();
        (new SymfonyStyle($input, $output))->success(sprintf(
            'Catalog v%d synchronized: %d resources added inactive, %d catalog versions updated, %d removed resources disabled.',
            $result['version'],
            $result['created'],
            $result['version_updated'],
            $result['disabled'],
        ));

        return Command::SUCCESS;
    }
}

<?php

declare(strict_types=1);

namespace App\Command;

use App\Identity\OrganizationRetentionService;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

#[AsCommand(
    name: 'app:organization:retention:sweep',
    description: 'Delete expired organization audit events and detached legal-consent evidence in bounded batches.',
)]
final class SweepOrganizationRetentionCommand extends Command
{
    public function __construct(private readonly OrganizationRetentionService $retention)
    {
        parent::__construct();
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $summary = $this->retention->sweepExpired();
        $io = new SymfonyStyle($input, $output);
        $io->table(['Retention item', 'Deleted'], [
            ['Organization audit events', $summary['audit_events_deleted']],
            ['Detached legal-consent evidence', $summary['consent_evidence_deleted']],
            ['Consent retention configured', $summary['consent_retention_configured'] ? 'yes' : 'no'],
        ]);

        return Command::SUCCESS;
    }
}

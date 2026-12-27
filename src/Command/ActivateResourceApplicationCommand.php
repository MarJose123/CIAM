<?php

declare(strict_types=1);

namespace App\Command;

use App\Identity\ResourceApplicationActivationService;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

#[AsCommand(
    name: 'app:ciam:activate-resource-application',
    description: 'Activate a synchronized API resource application.',
)]
final class ActivateResourceApplicationCommand extends Command
{
    public function __construct(
        private readonly ResourceApplicationActivationService $activation,
        private readonly OperatorTerminalInterface $operatorTerminal,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addArgument('appKey', InputArgument::REQUIRED, 'Immutable API resource key');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $appKey = $input->getArgument('appKey');
        if (!is_string($appKey)
            || preg_match('/\A[a-z][a-z0-9_]{0,63}\z/', $appKey) !== 1
        ) {
            $io->error('Provide a valid resource application key.');

            return Command::FAILURE;
        }

        if (!$input->isInteractive() || !$this->operatorTerminal->isAttached()) {
            $io->error('Resource application activation requires an attached trusted operator terminal.');

            return Command::FAILURE;
        }

        if (!$this->activation->activate($appKey)) {
            $io->error('The resource application is unknown, unsynchronized, stale, or lacks an active, non-expired credential.');

            return Command::FAILURE;
        }

        $io->success('Resource application is active.');

        return Command::SUCCESS;
    }
}

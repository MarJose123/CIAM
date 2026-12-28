<?php

declare(strict_types=1);

namespace App\Command;

use App\Identity\ResourceServerCredentialRotationService;
use App\Repository\ResourceApplicationRepository;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

#[AsCommand(
    name: 'app:ciam:rotate-resource-server-credential',
    description: 'Rotate the one-time resource-server credential for an API resource.',
)]
final class RotateResourceServerCredentialCommand extends Command
{
    public function __construct(
        private readonly ResourceApplicationRepository $applications,
        private readonly ResourceServerCredentialRotationService $rotation,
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
            $io->error('Credential rotation requires an attached trusted operator terminal.');

            return Command::FAILURE;
        }

        $application = $this->applications->find($appKey);
        if ($application === null) {
            $io->error('The resource application is not registered.');

            return Command::FAILURE;
        }

        $result = $this->rotation->rotate($application);
        $io->definitionList(
            ['Credential identifier' => $result['credential']->getIdentifier()],
            ['Expires at' => $result['credential']->getExpiresAt()?->format(DATE_ATOM) ?? 'No expiry'],
        );
        $io->writeln('Credential secret — shown once: '.$result['secret']);

        return Command::SUCCESS;
    }
}

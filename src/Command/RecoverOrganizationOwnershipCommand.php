<?php

declare(strict_types=1);

namespace App\Command;

use App\Identity\OrganizationOwnershipService;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Question\Question;
use Symfony\Component\Console\Style\SymfonyStyle;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;

#[AsCommand(
    name: 'app:organization:ownership:recover',
    description: 'Recover organization ownership from a trusted interactive shell.',
)]
final class RecoverOrganizationOwnershipCommand extends Command
{
    public function __construct(private readonly OrganizationOwnershipService $ownership)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addArgument('organization_id', InputArgument::REQUIRED, 'Organization identifier');
        $this->addArgument('target_account_id', InputArgument::REQUIRED, 'Active member account identifier');
        $this->addArgument('operator_reference', InputArgument::REQUIRED, 'Incident or approved-operator reference');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $io->note('Trusted operator access is required. Recovery cannot be performed through the web application.');

        $organizationId = filter_var($input->getArgument('organization_id'), FILTER_VALIDATE_INT);
        $targetAccountId = filter_var($input->getArgument('target_account_id'), FILTER_VALIDATE_INT);
        $operatorReference = $input->getArgument('operator_reference');
        if (!is_int($organizationId)
            || $organizationId < 1
            || !is_int($targetAccountId)
            || $targetAccountId < 1
            || !is_string($operatorReference)
            || preg_match('/\A[A-Za-z0-9][A-Za-z0-9._:\/-]{7,127}\z/', $operatorReference) !== 1
        ) {
            $io->error('Provide positive organization and target identifiers and a valid operator reference.');

            return Command::FAILURE;
        }

        if (!$input->isInteractive()) {
            $io->error('Ownership recovery requires an interactive terminal for hidden confirmation input.');

            return Command::FAILURE;
        }

        $confirmationPhrase = sprintf(
            'RECOVER ORGANIZATION %d TO ACCOUNT %d CONFIRM %s',
            $organizationId,
            $targetAccountId,
            bin2hex(random_bytes(32)),
        );
        $io->text('Re-enter this one-time high-entropy confirmation phrase in the hidden prompt:');
        $io->writeln($confirmationPhrase);
        $question = new Question('Confirmation phrase');
        $question->setHidden(true);
        $question->setHiddenFallback(false);
        $confirmation = $io->askQuestion($question);
        if (!is_string($confirmation) || !hash_equals($confirmationPhrase, $confirmation)) {
            $io->error('The confirmation phrase did not match. No ownership changes were made.');

            return Command::FAILURE;
        }

        try {
            $this->ownership->recoverOwnership($organizationId, $targetAccountId, $operatorReference);
        } catch (AccessDeniedException|\InvalidArgumentException) {
            $io->error('Recovery could not be completed. Verify the organization and active member.');

            return Command::FAILURE;
        }

        $io->success('Ownership recovery completed and the organization audit event was recorded.');

        return Command::SUCCESS;
    }
}

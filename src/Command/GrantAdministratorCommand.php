<?php

declare(strict_types=1);

namespace App\Command;

use App\Identity\IdentityAuditLogger;
use App\Repository\LocalAccountRepository;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

#[AsCommand(
    name: 'app:account:grant-admin',
    description: 'Grant ROLE_ADMIN to an active account; trusted shell access is required.',
)]
final class GrantAdministratorCommand extends Command
{
    public function __construct(
        private readonly LocalAccountRepository $accounts,
        private readonly EntityManagerInterface $entityManager,
        private readonly IdentityAuditLogger $audit,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addArgument('email', InputArgument::REQUIRED, 'Email address of the existing active account');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $io->note('Run only from a trusted shell. This command grants administrator privileges.');
        $email = $input->getArgument('email');

        if (!is_string($email) || trim($email) === '') {
            $io->error('Provide the email address of an existing active account.');

            return Command::FAILURE;
        }

        $email = strtolower(trim($email));

        $granted = $this->entityManager->wrapInTransaction(function () use ($email): ?bool {
            $account = $this->accounts->findByEmail($email);

            if ($account === null) {
                return null;
            }

            $this->entityManager->refresh($account, LockMode::PESSIMISTIC_WRITE);

            if (!$account->isActive()) {
                return null;
            }

            $roles = $account->getRoles();

            if (in_array('ROLE_ADMIN', $roles, true)) {
                return false;
            }

            $roles[] = 'ROLE_ADMIN';
            $account->setRoles($roles);
            $this->entityManager->flush();
            $this->audit->record('account.admin_granted', $account);

            return true;
        });

        if ($granted === null) {
            $io->error('Administrator privileges require an existing active account.');

            return Command::FAILURE;
        }

        if ($granted) {
            $io->success('Administrator privileges granted.');
        } else {
            $io->success('The account already has administrator privileges.');
        }

        return Command::SUCCESS;
    }
}

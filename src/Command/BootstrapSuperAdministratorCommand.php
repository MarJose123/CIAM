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
    name: 'app:account:bootstrap-superadmin',
    description: 'Bootstrap the sole ROLE_SUPER_ADMIN from a trusted shell.',
)]
final class BootstrapSuperAdministratorCommand extends Command
{
    private const SUPER_ADMIN_ROLE = 'ROLE_SUPER_ADMIN';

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
        $io->note('Run only from a trusted shell. This command bootstraps the sole superadministrator.');
        $email = $input->getArgument('email');

        if (!is_string($email) || trim($email) === '') {
            $io->error('Provide the email address of an existing active account.');

            return Command::FAILURE;
        }

        $email = strtolower(trim($email));
        $bootstrapped = $this->entityManager->wrapInTransaction(
            fn (): ?bool => $this->bootstrap($email),
        );

        if ($bootstrapped === null) {
            $io->error('Superadministrator privileges require an existing active account and applied database migrations.');

            return Command::FAILURE;
        }

        if (!$bootstrapped) {
            $io->error('Superadministrator bootstrap is unavailable because a superadministrator already exists.');

            return Command::FAILURE;
        }

        $io->success('Superadministrator privileges bootstrapped.');

        return Command::SUCCESS;
    }

    private function bootstrap(string $email): ?bool
    {
        $lockedRows = $this->entityManager->getConnection()->executeStatement(
            'UPDATE account_role_bootstrap_lock SET id = 1 WHERE id = 1',
        );

        if ($lockedRows !== 1) {
            return null;
        }

        foreach ($this->accounts->findAll() as $account) {
            if (in_array(self::SUPER_ADMIN_ROLE, $account->getRoles(), true)) {
                return false;
            }
        }

        $account = $this->accounts->findByEmail($email);

        if ($account === null) {
            return null;
        }

        $this->entityManager->refresh($account, LockMode::PESSIMISTIC_WRITE);

        if (!$account->isActive()) {
            return null;
        }

        $roles = $account->getRoles();
        $roles[] = self::SUPER_ADMIN_ROLE;
        $account->setRoles($roles);
        $this->entityManager->flush();
        $this->audit->record('account.super_admin_bootstrapped', $account);

        return true;
    }
}

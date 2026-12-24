<?php

declare(strict_types=1);

namespace App\Command;

use App\Identity\GeoLiteDatabaseUpdater;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

#[AsCommand(
    name: 'app:geoip:database:update',
    description: 'Download and validate the latest MaxMind GeoLite2 Country and ASN databases.',
)]
final class UpdateGeoLiteDatabaseCommand extends Command
{
    public function __construct(private readonly GeoLiteDatabaseUpdater $updater)
    {
        parent::__construct();
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);

        try {
            $databases = $this->updater->update();
        } catch (\RuntimeException $exception) {
            $io->error($exception->getMessage());

            return Command::FAILURE;
        }

        $io->success(sprintf('Updated and validated %s.', implode(' and ', $databases)));

        return Command::SUCCESS;
    }
}

<?php

declare(strict_types=1);

namespace App\Tests\Support;

use App\Entity\LocalAccount;
use App\Identity\AccountReauthenticationService;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Component\HttpFoundation\Session\SessionInterface;

trait AuthenticatedAccountTestLogin
{
    private function loginUser(KernelBrowser $client, LocalAccount $account, string $firewall = 'main'): void
    {
        $client->loginUser($account, $firewall);
        $session = $client->getSession();
        if (!$session instanceof SessionInterface) {
            throw new \LogicException('The test browser session is unavailable.');
        }

        $reauthentication = static::getContainer()->get(AccountReauthenticationService::class);
        if (!$reauthentication instanceof AccountReauthenticationService) {
            throw new \LogicException('The account reauthentication service is unavailable.');
        }

        $reauthentication->bindSuccessfulAuthentication($account, $session);
        $session->save();
    }
}

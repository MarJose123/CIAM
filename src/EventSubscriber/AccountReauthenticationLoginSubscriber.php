<?php

declare(strict_types=1);

namespace App\EventSubscriber;

use App\Entity\LocalAccount;
use App\Identity\AccountReauthenticationService;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;

final readonly class AccountReauthenticationLoginSubscriber implements EventSubscriberInterface
{
    public function __construct(
        private AccountReauthenticationService $reauthentication,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [LoginSuccessEvent::class => 'onLoginSuccess'];
    }

    public function onLoginSuccess(LoginSuccessEvent $event): void
    {
        if ($event->getFirewallName() !== 'main') {
            return;
        }

        $request = $event->getRequest();
        if ($request->attributes->get('social_authentication_mode') === 'link') {
            return;
        }

        $account = $event->getAuthenticatedToken()->getUser();
        if (!$account instanceof LocalAccount || !$request->hasSession()) {
            return;
        }

        $this->reauthentication->bindSuccessfulAuthentication($account, $request->getSession());
    }
}

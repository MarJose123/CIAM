<?php

declare(strict_types=1);

namespace App\Oidc;

use Ajgarlag\Bundle\OpenIDConnectProviderBundle\Event\UserClaimsResolveEvent;
use App\Repository\LocalAccountRepository;
use League\OAuth2\Server\Exception\OAuthServerException;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;

final readonly class IdentityClaimsSubscriber implements EventSubscriberInterface
{
    public function __construct(private LocalAccountRepository $accounts)
    {
    }

    public static function getSubscribedEvents(): array
    {
        return [UserClaimsResolveEvent::class => 'onUserClaimsResolve'];
    }

    public function onUserClaimsResolve(UserClaimsResolveEvent $event): void
    {
        $account = $this->accounts->findBySubjectId($event->getIdentifier());
        if ($account === null || !$account->isActive()) {
            throw OAuthServerException::accessDenied('The account is unavailable.');
        }

        $event->setClaims([]);
    }
}

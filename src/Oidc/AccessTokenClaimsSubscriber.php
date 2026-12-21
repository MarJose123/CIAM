<?php

declare(strict_types=1);

namespace App\Oidc;

use App\Repository\LocalAccountRepository;
use League\Bundle\OAuth2ServerBundle\Event\AccessTokenExtraClaimsResolveEvent;
use League\Bundle\OAuth2ServerBundle\OAuth2Events;
use League\OAuth2\Server\Exception\OAuthServerException;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;

final readonly class AccessTokenClaimsSubscriber implements EventSubscriberInterface
{
    public function __construct(
        private LocalAccountRepository $accounts,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [OAuth2Events::ACCESS_TOKEN_EXTRA_CLAIMS_RESOLVE => 'onAccessTokenClaimsResolve'];
    }

    public function onAccessTokenClaimsResolve(AccessTokenExtraClaimsResolveEvent $event): void
    {
        $userIdentifier = $event->getUserIdentifier();
        if ($userIdentifier !== null) {
            $account = $this->accounts->findBySubjectId($userIdentifier);
            if ($account === null || !$account->isActive()) {
                throw OAuthServerException::accessDenied('The account is unavailable.');
            }
        }

    }
}
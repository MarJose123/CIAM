<?php

declare(strict_types=1);

namespace App\Oidc;

use App\Entity\LocalAccount;
use App\Entity\RegisteredOidcClient;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use League\Bundle\OAuth2ServerBundle\Event\AuthorizationRequestResolveEvent;
use League\Bundle\OAuth2ServerBundle\OAuth2Events;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;

final readonly class OidcAuthorizationConsentSubscriber implements EventSubscriberInterface
{
    public function __construct(
        private OidcAuthorizationConsentStore $consentStore,
        private RequestStack $requests,
        private UrlGeneratorInterface $urls,
        private EntityManagerInterface $entityManager,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [OAuth2Events::AUTHORIZATION_REQUEST_RESOLVE => 'onAuthorizationRequest'];
    }

    public function onAuthorizationRequest(AuthorizationRequestResolveEvent $event): void
    {
        if (
            $event->getGrantTypeId() !== 'authorization_code'
            || $event->getCodeChallenge() === null
            || $event->getCodeChallengeMethod() !== 'S256'
        ) {
            $event->setResponse(new JsonResponse(['error' => 'invalid_request'], JsonResponse::HTTP_BAD_REQUEST));

            return;
        }

        $request = $this->requests->getCurrentRequest();
        $account = $event->getUser();
        if ($request === null || !$account instanceof LocalAccount) {
            $event->setResponse(new JsonResponse(['error' => 'access_denied'], JsonResponse::HTTP_UNAUTHORIZED));

            return;
        }

        $client = $event->getClient();
        if (!$client instanceof RegisteredOidcClient) {
            $event->setResponse(new JsonResponse(['error' => 'access_denied'], JsonResponse::HTTP_UNAUTHORIZED));

            return;
        }

        $this->entityManager->refresh($client, LockMode::PESSIMISTIC_WRITE);
        $this->entityManager->refresh($account, LockMode::PESSIMISTIC_WRITE);
        if (!$account->isActive() || !$client->isActive()) {
            $event->setResponse(new JsonResponse(['error' => 'access_denied'], JsonResponse::HTTP_UNAUTHORIZED));

            return;
        }

        $decision = $this->consentStore->consumeDecision($request, $account);
        if ($decision !== null) {
            $event->resolveAuthorization($decision);

            return;
        }

        $scopes = array_values(array_map(static fn (\Stringable $scope): string => (string) $scope, $event->getScopes()));
        $forceConsent = $request->query->get('prompt') === 'consent';
        if (!$forceConsent && $this->consentStore->hasGrantedScopes($account, $client, $scopes)) {
            $event->resolveAuthorization(true);

            return;
        }

        $ticket = $this->consentStore->create($request, $account, $client, $scopes);

        $event->setResponse(new RedirectResponse($this->urls->generate('oidc_consent', ['ticket' => $ticket])));
    }
}

<?php

declare(strict_types=1);

namespace App\EventSubscriber;

use Doctrine\DBAL\Connection;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\Event\ExceptionEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

final readonly class OidcAuthorizationTokenTransactionSubscriber implements EventSubscriberInterface
{
    private const TRANSACTION_LEVEL_ATTRIBUTE = '_oidc_authorization_transaction_level';

    public function __construct(private Connection $connection)
    {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::CONTROLLER => ['beginTransaction', 100],
            KernelEvents::RESPONSE => ['finishTransaction', -1000],
            KernelEvents::EXCEPTION => ['rollBackTransaction', 1000],
        ];
    }

    public function beginTransaction(ControllerEvent $event): void
    {
        $request = $event->getRequest();
        if (
            !$event->isMainRequest()
            || !in_array($request->attributes->get('_route'), ['oauth2_authorize', 'oauth2_token'], true)
            || $request->attributes->has(self::TRANSACTION_LEVEL_ATTRIBUTE)
        ) {
            return;
        }

        $this->connection->beginTransaction();
        $request->attributes->set(self::TRANSACTION_LEVEL_ATTRIBUTE, $this->connection->getTransactionNestingLevel());
    }

    public function finishTransaction(ResponseEvent $event): void
    {
        $this->finish($event->getRequest(), $event->getResponse()->getStatusCode() < Response::HTTP_BAD_REQUEST);
    }

    public function rollBackTransaction(ExceptionEvent $event): void
    {
        $this->finish($event->getRequest(), false);
    }

    private function finish(Request $request, bool $commit): void
    {
        $level = $request->attributes->get(self::TRANSACTION_LEVEL_ATTRIBUTE);
        $request->attributes->remove(self::TRANSACTION_LEVEL_ATTRIBUTE);
        if (!is_int($level) || $this->connection->getTransactionNestingLevel() !== $level) {
            return;
        }

        if ($commit) {
            $this->connection->commit();

            return;
        }

        $this->connection->rollBack();
    }
}

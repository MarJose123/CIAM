<?php

declare(strict_types=1);

namespace App\Oidc;

use App\Entity\LocalAccount;
use Ajgarlag\Bundle\OpenIDConnectProviderBundle\Model\Identity;
use League\Bundle\OAuth2ServerBundle\Converter\UserConverterInterface;
use League\OAuth2\Server\Entities\UserEntityInterface;
use LogicException;
use Symfony\Component\Security\Core\User\UserInterface;

final class LocalAccountUserConverter implements UserConverterInterface
{
    public function toLeague(UserInterface $user): UserEntityInterface
    {
        if (!$user instanceof LocalAccount || !$user->isActive()) {
            throw new LogicException('Only active local accounts can receive user tokens.');
        }

        $identity = new Identity();
        $identity->setIdentifier($user->getSubjectId());

        return $identity;
    }
}
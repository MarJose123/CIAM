<?php

declare(strict_types=1);

namespace App\Entity;

enum RegisteredOidcClientPurpose: string
{
    case ConsumerApi = 'consumer_api';
    case FirstPartyWeb = 'first_party_web';
}

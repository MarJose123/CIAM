<?php

declare(strict_types=1);

namespace App\Identity;

use Symfony\Component\Validator\Constraints as Assert;

final class RegisteredOidcClientFormData
{
    #[Assert\NotBlank]
    #[Assert\Length(max: 128)]
    public string $name = '';

    #[Assert\Choice(choices: ['public', 'confidential'])]
    public string $clientType = 'confidential';

    #[Assert\Choice(choices: ['authorization_code', 'client_credentials'])]
    public string $grantType = 'client_credentials';

    #[Assert\Type('bool')]
    public bool $allowRefreshTokens = false;

    /** @var list<string> */
    #[Assert\Count(min: 1)]
    #[Assert\All([new Assert\Type('string')])]
    public array $scopes = [];

    #[Assert\Length(max: 16384)]
    public string $redirectUris = '';
}

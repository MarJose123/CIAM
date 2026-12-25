<?php

declare(strict_types=1);

namespace App\Controller;

use App\Identity\LegalPolicyConfiguration;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

final class LegalPolicyController extends AbstractController
{
    public function __construct(private readonly LegalPolicyConfiguration $policies)
    {
    }

    #[Route('/terms', name: 'browser_identity_terms', methods: ['GET'])]
    public function terms(): Response
    {
        $url = $this->policies->termsUrl();

        return $url === null ? $this->render('identity/terms.html.twig') : $this->redirect($url);
    }

    #[Route('/privacy', name: 'browser_identity_privacy', methods: ['GET'])]
    public function privacy(): Response
    {
        $url = $this->policies->privacyUrl();

        return $url === null ? $this->render('identity/privacy.html.twig') : $this->redirect($url);
    }
}

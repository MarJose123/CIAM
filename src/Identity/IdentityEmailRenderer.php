<?php

declare(strict_types=1);

namespace App\Identity;

use Twig\Environment;

final readonly class IdentityEmailRenderer
{
    public function __construct(
        private Environment $templates,
    ) {
    }

    /**
     * @return array{html: string, text: string}
     */
    public function render(string $template, string $url): array
    {
        $template = match ($template) {
            'verification', 'invitation', 'recovery', 'ownership_transfer' => $template,
            default => throw new \InvalidArgumentException('Unsupported identity email template.'),
        };

        return [
            'html' => $this->templates->render(sprintf('email/identity/%s.html.twig', $template), ['url' => $url]),
            'text' => $this->templates->render(sprintf('email/identity/%s.txt.twig', $template), ['url' => $url]),
        ];
    }
}

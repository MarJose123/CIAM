<?php

declare(strict_types=1);

namespace App\Identity;

final readonly class SocialProviderConfiguration
{
    /**
     * @param array<string, array{
     *     enabled: bool,
     *     client_id: string,
     *     client_secret: string,
     *     graph_api_version?: string,
     *     tenant?: string
     * }> $providers
     */
    public function __construct(private array $providers)
    {
    }

    public function isConfigured(SocialProvider $provider): bool
    {
        $settings = $this->providers[$provider->value] ?? null;

        if ($settings === null
            || !$settings['enabled']
            || trim($settings['client_id']) === ''
            || trim($settings['client_secret']) === ''
        ) {
            return false;
        }

        return match ($provider) {
            SocialProvider::Facebook => isset($settings['graph_api_version'])
                && preg_match('/\Av\d+\.\d+\z/D', $settings['graph_api_version']) === 1,
            SocialProvider::Microsoft => isset($settings['tenant']) && trim($settings['tenant']) !== '',
            default => true,
        };
    }

    /**
     * @return list<array{id: string, label: string}>
     */
    public function enabledProviders(): array
    {
        $providers = [];

        foreach (SocialProvider::cases() as $provider) {
            if ($this->isConfigured($provider)) {
                $providers[] = ['id' => $provider->value, 'label' => $provider->label()];
            }
        }

        return $providers;
    }
}

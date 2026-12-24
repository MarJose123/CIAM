<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\LocalAccount;
use App\Message\DeliverIdentityEmail;
use Symfony\Component\Messenger\MessageBusInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;

final readonly class IdentityMailer
{
    private string $publicOrigin;

    public function __construct(
        private MessageBusInterface $messageBus,
        private SecretCipher $cipher,
        private UrlGeneratorInterface $urls,
        private IdentityEmailRenderer $emailRenderer,
        private string $sender,
        string $publicBaseUrl,
        string $environment,
    ) {
        $parts = parse_url($publicBaseUrl);

        if (!is_array($parts)
            || !isset($parts['scheme'], $parts['host'])
            || $parts['host'] === ''
            || !in_array(strtolower($parts['scheme']), ['http', 'https'], true)
            || array_key_exists('user', $parts)
            || array_key_exists('pass', $parts)
            || array_key_exists('query', $parts)
            || array_key_exists('fragment', $parts)
            || (isset($parts['path']) && !in_array($parts['path'], ['', '/'], true))
            || ($environment === 'prod' && strtolower($parts['scheme']) !== 'https')
        ) {
            throw new \InvalidArgumentException('IDENTITY_PUBLIC_BASE_URL must be an origin using HTTPS in production.');
        }

        $scheme = strtolower($parts['scheme']);
        $port = isset($parts['port']) ? ':'.$parts['port'] : '';
        $this->publicOrigin = sprintf('%s://%s%s', $scheme, $parts['host'], $port);
    }

    public function sendVerification(LocalAccount $account, string $token): void
    {
        $this->queue(
            $account,
            'Verify your identity-provider email address',
            'verification',
            'browser_identity_verify',
            $token,
        );
    }

    public function sendEmailChangeVerification(LocalAccount $account, string $address, string $token): void
    {
        $this->queue(
            $account,
            'Verify your new identity-provider email address',
            'verification',
            'account_settings_email_verify',
            $token,
            $address,
        );
    }

    public function sendInvitation(LocalAccount $account, string $token): void
    {
        $this->queue(
            $account,
            'You have been invited to the identity provider',
            'invitation',
            'browser_identity_invitation_accept',
            $token,
        );
    }

    public function sendOwnershipTransferNotification(LocalAccount $account): void
    {
        $url = $this->publicOrigin.$this->urls->generate(
            'account_organization_transfers',
            [],
            UrlGeneratorInterface::ABSOLUTE_PATH,
        );
        $content = $this->emailRenderer->render('ownership_transfer', $url);
        $payload = json_encode([
            'to' => $account->getEmail(),
            'from' => $this->sender,
            'subject' => 'Organization ownership transfer requested',
            'html' => $content['html'],
            'text' => $content['text'],
        ], JSON_THROW_ON_ERROR);

        $this->messageBus->dispatch(new DeliverIdentityEmail($this->cipher->encrypt($payload)));
    }

    public function sendRecovery(LocalAccount $account, string $token): void
    {
        $this->queue(
            $account,
            'Reset your identity-provider password',
            'recovery',
            'browser_identity_recovery_reset',
            $token,
        );
    }

    private function linkFor(string $route, string $token): string
    {
        return $this->publicOrigin.$this->urls->generate(
            $route,
            ['token' => $token],
            UrlGeneratorInterface::ABSOLUTE_PATH,
        );
    }

    private function queue(
        LocalAccount $account,
        string $subject,
        string $template,
        string $route,
        string $token,
        ?string $recipient = null,
    ): void {
        $url = $this->linkFor($route, $token);
        $content = $this->emailRenderer->render($template, $url);
        $payload = json_encode([
            'to' => $recipient ?? $account->getEmail(),
            'from' => $this->sender,
            'subject' => $subject,
            'html' => $content['html'],
            'text' => $content['text'],
        ], JSON_THROW_ON_ERROR);

        $this->messageBus->dispatch(new DeliverIdentityEmail($this->cipher->encrypt($payload)));
    }
}

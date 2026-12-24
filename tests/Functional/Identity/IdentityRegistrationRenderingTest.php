<?php

declare(strict_types=1);

namespace App\Tests\Functional\Identity;

use App\Identity\LegalPolicyConfiguration;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpFoundation\Session\FlashBagAwareSessionInterface;

final class IdentityRegistrationRenderingTest extends WebTestCase
{
    public function testRegistrationRouteRendersTheForm(): void
    {
        $client = static::createClient();
        $client->request('GET', '/register');

        self::assertResponseIsSuccessful();
        self::assertSelectorExists('form[data-slot="form"]');
        self::assertSelectorExists('input[data-slot="input"]#form_given_name[autocomplete="given-name"]');
        self::assertSelectorExists('input[data-slot="input"]#form_family_name[autocomplete="family-name"]');
        self::assertSelectorExists('input[data-slot="input"]#form_email[type="email"]');
        self::assertSelectorExists('input[data-slot="input"]#form_password[type="password"]');
        self::assertSelectorExists('p[data-slot="field-description"]#form_password_help');
        self::assertSelectorExists('button[data-password-toggle][aria-controls="form_password"]');
        self::assertSelectorExists('div[data-slot="card"][role="region"][aria-labelledby="page-title"]');
        self::assertSelectorExists('div[data-slot="card"] form[data-slot="form"]');
        self::assertSelectorExists('div[data-slot="field"][data-orientation="horizontal"] > div[data-slot="checkbox"].mt-1 > input#form_policy_acknowledged[type="checkbox"]');
        self::assertStringNotContainsString('mt-1', (string) $client->getCrawler()->filter('#form_policy_acknowledged')->attr('class'));
        self::assertSelectorExists('.policy-acknowledgement-text label[data-slot="label"][for="form_policy_acknowledged"]');
        self::assertSelectorTextContains('.policy-acknowledgement-text', 'I agree to the Terms and Privacy Policy.');
        self::assertSelectorNotExists('[data-slot="form-message"]:empty');
        self::assertSelectorNotExists('[aria-describedby="false"]');
        self::assertSelectorNotExists('[aria-describedby~="form_policy_acknowledged_errors"]');
        self::assertSelectorTextContains('h1', 'Create your account');
        self::assertSelectorTextContains('p.mb-7', 'We will send an email verification link before your account can sign in.');
    }

    public function testRegistrationExplainsWhenRequiredPoliciesAreUnavailable(): void
    {
        $client = static::createClient();
        static::getContainer()->set(LegalPolicyConfiguration::class, new LegalPolicyConfiguration('', ''));

        $client->request('GET', '/register');

        self::assertResponseStatusCodeSame(503);
        self::assertSelectorTextSame('[data-slot="alert-title"]', 'Registration is temporarily unavailable');
        self::assertSelectorTextContains('[data-slot="alert-description"]', 'The required policy documents are unavailable');
        self::assertSelectorExists('form button[type="submit"][disabled]');
    }

    public function testRecoveryRequestRendersToolkitFieldsAndCsrfInput(): void
    {
        $client = static::createClient();
        $client->request('GET', '/recovery');

        self::assertResponseIsSuccessful();
        self::assertSelectorExists('form[data-slot="form"][method="post"]');
        self::assertSelectorExists('label[data-slot="field-label"][for="form_email"]');
        self::assertSelectorExists('input[data-slot="input"]#form_email[type="email"][name="form[email]"][autocomplete="email"]');
        self::assertSelectorExists('input[data-slot="input"][type="hidden"][name="form[_token]"]');

        $form = $client->getCrawler()->selectButton('Send recovery instructions')->form();
        $form['form[email]'] = 'not-an-email';
        $client->submit($form);

        self::assertResponseStatusCodeSame(422);
        self::assertSelectorExists('input#form_email[aria-invalid="true"][aria-describedby~="form_email_errors"][value="not-an-email"]');
        self::assertSame('form_email_errors', $client->getCrawler()->filter('#form_email')->attr('aria-describedby'));
        self::assertSelectorExists('div[data-slot="field"][data-invalid="true"] > div[data-slot="form-errors"]#form_email_errors > p[data-slot="form-message"]#form_email_error1');
        self::assertSelectorNotExists('p[data-slot="form-message"].field-errors');
        self::assertSelectorTextContains('#form_email_errors', 'Enter a valid email address.');
        self::assertSelectorTextContains('div[data-slot="field"]', 'Enter a valid email address.');
    }

    public function testRegistrationErrorsRenderInsideToolkitFields(): void
    {
        $client = static::createClient();
        $crawler = $client->request('GET', '/register');
        $form = $crawler->selectButton('Create account')->form([
            'form[given_name]' => '',
            'form[family_name]' => '',
            'form[email]' => 'not-an-email',
            'form[password]' => '',
        ]);
        $client->submit($form);

        self::assertResponseStatusCodeSame(422);
        self::assertSelectorExists('div[data-slot="field"][data-invalid="true"] > div[data-slot="form-errors"]#form_email_errors > p#form_email_error1');
        self::assertSelectorExists('div[data-slot="field"][data-orientation="horizontal"][data-invalid="true"] > div[data-slot="form-errors"]#form_policy_acknowledged_errors > p#form_policy_acknowledged_error1');
        self::assertSelectorExists('div[data-slot="field"][data-orientation="horizontal"].flex-wrap');
        self::assertSelectorExists('div[data-slot="form-errors"]#form_policy_acknowledged_errors > p[data-slot="form-message"].w-full#form_policy_acknowledged_error1');
        self::assertSelectorExists('#form_policy_acknowledged[aria-invalid="true"][aria-describedby~="form_policy_acknowledged_errors"]');
        self::assertSelectorExists('div[data-slot="field"][data-invalid="true"] > p[data-slot="field-description"]#form_password_help');
        self::assertStringContainsString('[[data-slot=field-label]+&]:-mt-1', (string) $client->getCrawler()->filter('#form_password_help')->attr('class'));
    }

    public function testFlashAlertsRenderPurposeHeadingsAndAppropriateRoles(): void
    {
        $client = static::createClient();
        $client->request('GET', '/signin');

        $session = $client->getRequest()->getSession();
        self::assertInstanceOf(FlashBagAwareSessionInterface::class, $session);
        $messages = [
            'success' => ['Success', 'Account settings saved.', 'status'],
            'status' => ['Status update', 'If the link is valid, the account status has been updated.', 'status'],
            'error' => ['Action could not be completed', 'Your sign-in attempt expired. Please sign in again.', 'alert'],
            'info' => ['Information', 'Review the requested access before continuing.', 'status'],
        ];
        foreach ($messages as $type => [$title, $message]) {
            $session->getFlashBag()->add($type, $message);
        }
        $session->save();

        $client->request('GET', '/signin');

        foreach ($messages as $type => [$title, $message, $role]) {
            self::assertSelectorExists(sprintf('[data-flash="%s"][data-slot="alert"][role="%s"][aria-atomic="true"]', $type, $role));
            self::assertSelectorTextSame(sprintf('[data-flash="%s"] [data-slot="alert-title"]', $type), $title);
            self::assertSelectorTextSame(sprintf('[data-flash="%s"] [data-slot="alert-description"]', $type), $message);
        }
    }

    public function testFormLevelErrorsRenderAsAnAccessibleSummary(): void
    {
        $client = static::createClient();
        $crawler = $client->request('GET', '/register');
        $form = $crawler->selectButton('Create account')->form([
            'form[given_name]' => 'Ada',
            'form[family_name]' => 'Lovelace',
            'form[email]' => sprintf('extra-field-%s@example.test', bin2hex(random_bytes(6))),
            'form[password]' => 'a sufficiently long registration password',
            'form[policy_acknowledged]' => '1',
        ]);
        $values = $form->getPhpValues();
        $values['form']['unexpected'] = 'not accepted';

        $client->request('POST', '/register', $values);

        self::assertResponseStatusCodeSame(422);
        self::assertSelectorExists('[data-slot="alert"][role="alert"] [data-slot="alert-title"]');
        self::assertSelectorTextSame('[data-slot="alert-title"]', 'Review this form');
        self::assertSelectorExists('[data-slot="alert-description"] ul li');
        self::assertSelectorTextContains('[data-slot="alert-description"]', 'extra fields');
    }
}

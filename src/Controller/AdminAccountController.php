<?php

declare(strict_types=1);

namespace App\Controller;

use App\Entity\LocalAccount;
use App\Entity\Organization;
use App\Identity\AccountLifecycleService;
use App\Identity\AccountReauthenticationService;
use App\Identity\LegalConsentRetentionPolicy;
use App\Identity\OrganizationAuthorizationService;
use App\Repository\LocalAccountRepository;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Messenger\Exception\ExceptionInterface as MessengerExceptionInterface;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Symfony\Component\Security\Http\Attribute\CurrentUser;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Symfony\Component\Validator\Constraints as Assert;
use Symfony\Component\Validator\Validator\ValidatorInterface;
use Symfony\Component\Workflow\Exception\InvalidTransitionException;

#[Route('/admin/accounts', name: 'admin_accounts_')]
#[IsGranted('ROLE_USER')]
final class AdminAccountController extends AbstractController
{
    public function __construct(
        private readonly OrganizationAuthorizationService $organizationAuthorization,
        private readonly LocalAccountRepository $accounts,
        private readonly AccountLifecycleService $lifecycle,
        private readonly AccountReauthenticationService $reauthentication,
        private readonly LegalConsentRetentionPolicy $consentRetention,
        private readonly CsrfTokenManagerInterface $csrfTokens,
        private readonly ValidatorInterface $validator,
        #[Autowire(service: 'limiter.identity_owner_lifecycle')]
        private readonly RateLimiterFactoryInterface $ownerLimiter,
        #[Autowire(service: 'limiter.identity_owner_lifecycle_ip')]
        private readonly RateLimiterFactoryInterface $ownerIpLimiter,
    ) {
    }

    #[Route('', name: 'index', methods: ['GET'])]
    public function index(#[CurrentUser] LocalAccount $actor): Response
    {
        if (!$this->organizationAuthorization->isOrganizationOwner($actor)) {
            $ownerEmail = $this->organizationAuthorization->verifiedOwnerEmailForMember($actor);
            if ($ownerEmail === null) {
                throw $this->createAccessDeniedException();
            }

            return $this->render('admin/accounts_member.html.twig', ['owner_email' => $ownerEmail]);
        }

        $organization = $this->organizationAuthorization->requireOwner($actor);

        return $this->renderOwnerAccounts($actor, $organization);
    }

    #[Route('/invite', name: 'invite', methods: ['POST'])]
    public function invite(Request $request, #[CurrentUser] LocalAccount $actor): Response
    {
        $organization = $this->organizationAuthorization->requireOwner($actor);
        $email = $request->request->get('email');
        $validationErrors = is_string($email)
            ? $this->validator->validate(trim($email), [new Assert\NotBlank(), new Assert\Email(), new Assert\Length(max: 254)])
            : null;
        $csrfTokenId = 'admin_account_invite';

        $status = $this->sensitivePostStatus($request, $actor, $csrfTokenId, 'invite');
        if ($status !== Response::HTTP_OK) {
            return $this->renderOwnerAccounts($actor, $organization, 'Your invitation could not be submitted. Reload and try again.', $status);
        }
        if (!is_string($email) || $validationErrors === null || $validationErrors->count() > 0) {
            return $this->renderOwnerAccounts($actor, $organization, 'Enter a valid email address.', Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        try {
            $this->lifecycle->invite($actor, trim($email), $request->getSession());
        } catch (MessengerExceptionInterface|\DomainException|\InvalidArgumentException) {
            return $this->renderOwnerAccounts($actor, $organization, 'The invitation could not be completed. Review the details and try again.', Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $this->addFlash('status', 'If the invitation can be sent, instructions will be delivered to that address.');

        return $this->redirectToRoute('admin_accounts_index', status: Response::HTTP_SEE_OTHER);
    }

    #[Route('/provision', name: 'provision', methods: ['POST'])]
    public function provision(Request $request, #[CurrentUser] LocalAccount $actor): Response
    {
        $organization = $this->organizationAuthorization->requireOwner($actor);
        $fields = $request->request->all();
        $email = $fields['email'] ?? null;
        $givenName = $fields['given_name'] ?? null;
        $familyName = $fields['family_name'] ?? null;
        $password = $fields['password'] ?? null;
        $csrfTokenId = 'admin_account_provision';

        $status = $this->sensitivePostStatus($request, $actor, $csrfTokenId, 'provision');
        if ($status !== Response::HTTP_OK) {
            return $this->renderOwnerAccounts($actor, $organization, 'The account could not be provisioned. Reload and try again.', $status);
        }

        if (!is_string($email)
            || !is_string($givenName)
            || !is_string($familyName)
            || !is_string($password)
            || $this->validator->validate(trim($email), [new Assert\NotBlank(), new Assert\Email(), new Assert\Length(max: 254)])->count() > 0
            || $this->validator->validate(trim($givenName), [new Assert\NotBlank(), new Assert\Length(max: 120)])->count() > 0
            || $this->validator->validate(trim($familyName), [new Assert\NotBlank(), new Assert\Length(max: 120)])->count() > 0
            || strlen($password) < 12
            || strlen($password) > 1024
        ) {
            return $this->renderOwnerAccounts($actor, $organization, 'Enter a valid email, name, and password.', Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        try {
            $this->lifecycle->provision($actor, trim($email), trim($givenName), trim($familyName), $password, $request->getSession());
        } catch (MessengerExceptionInterface|\DomainException|\InvalidArgumentException) {
            return $this->renderOwnerAccounts($actor, $organization, 'The account could not be provisioned. Review the details and try again.', Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $this->addFlash('status', 'The account was provisioned for your organization.');

        return $this->redirectToRoute('admin_accounts_index', status: Response::HTTP_SEE_OTHER);
    }

    #[Route('/{id}/email', name: 'update_email', methods: ['POST'])]
    public function updateEmail(Request $request, int $id, #[CurrentUser] LocalAccount $actor): Response
    {
        $organization = $this->organizationAuthorization->requireOwner($actor);
        $target = $this->accounts->findMemberOfOwnerById($actor, $id);
        if ($target === null || $target->getId() === $actor->getId()) {
            throw $this->createNotFoundException();
        }
        $email = $request->request->get('email');

        $status = $this->sensitivePostStatus($request, $actor, 'admin_account_email_'.$id, 'email');
        if ($status !== Response::HTTP_OK) {
            return $this->renderOwnerAccounts($actor, $organization, 'The email change could not be submitted. Reload and try again.', $status);
        }
        if (!is_string($email)
            || $this->validator->validate(trim($email), [new Assert\NotBlank(), new Assert\Email(), new Assert\Length(max: 254)])->count() > 0
        ) {
            return $this->renderOwnerAccounts($actor, $organization, 'Enter a valid email address.', Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $this->lifecycle->updateEmail($actor, $target, trim($email), $request->getSession());
        $this->addFlash('status', 'If the address can be used, a verification link will be sent; the current address remains active until verified.');

        return $this->redirectToRoute('admin_accounts_index', status: Response::HTTP_SEE_OTHER);
    }

    #[Route('/{id}/activate', name: 'activate', methods: ['POST'])]
    public function activate(Request $request, int $id, #[CurrentUser] LocalAccount $actor): Response
    {
        return $this->changeMemberState($request, $id, $actor, activate: true);
    }

    #[Route('/{id}/disable', name: 'disable', methods: ['POST'])]
    public function disable(Request $request, int $id, #[CurrentUser] LocalAccount $actor): Response
    {
        return $this->changeMemberState($request, $id, $actor, activate: false);
    }

    #[Route('/{id}/delete', name: 'delete', methods: ['POST'])]
    public function deleteMember(Request $request, int $id, #[CurrentUser] LocalAccount $actor): Response
    {
        $organization = $this->organizationAuthorization->requireOwner($actor);
        $target = $this->accounts->findMemberOfOwnerById($actor, $id);
        if ($target === null || $target->getId() === $actor->getId()) {
            throw $this->createNotFoundException();
        }

        $status = $this->sensitivePostStatus($request, $actor, 'admin_account_delete_'.$id, 'delete');
        if ($status !== Response::HTTP_OK) {
            return $this->renderOwnerAccounts($actor, $organization, 'The account could not be deleted. Reload and try again.', $status);
        }
        if ($request->request->get('confirmation') !== 'DELETE') {
            return $this->renderOwnerAccounts($actor, $organization, 'Type DELETE to confirm this account deletion.', Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        try {
            $this->lifecycle->deleteMember($actor, $target, 'DELETE', $request->getSession());
        } catch (\LogicException) {
            return $this->renderOwnerAccounts($actor, $organization, 'Account deletion is unavailable until legal-consent retention is explicitly configured.', Response::HTTP_SERVICE_UNAVAILABLE);
        }

        $this->addFlash('status', 'The organization account was deleted. Its legal-consent evidence remains retained under the configured policy.');

        return $this->redirectToRoute('admin_accounts_index', status: Response::HTTP_SEE_OTHER);
    }

    private function changeMemberState(
        Request $request,
        int $id,
        LocalAccount $owner,
        bool $activate,
    ): Response {
        $organization = $this->organizationAuthorization->requireOwner($owner);
        $account = $this->accounts->findMemberOfOwnerById($owner, $id);
        if ($account === null || $account->getId() === $owner->getId()) {
            throw $this->createNotFoundException();
        }

        $action = $activate ? 'activate' : 'disable';
        $csrfTokenId = 'admin_account_'.$action.'_'.$id;
        $status = $this->sensitivePostStatus($request, $owner, $csrfTokenId, $action);
        if ($status !== Response::HTTP_OK) {
            return $this->renderOwnerAccounts($owner, $organization, 'The account status could not be changed. Reload and try again.', $status);
        }

        try {
            if ($activate) {
                $this->lifecycle->activate($owner, $account, $request->getSession());
            } else {
                $this->lifecycle->disable($owner, $account, $request->getSession());
            }
        } catch (InvalidTransitionException|\DomainException|\InvalidArgumentException) {
            return $this->renderOwnerAccounts($owner, $organization, 'The account status could not be changed.', Response::HTTP_CONFLICT);
        }

        $this->addFlash('status', $activate ? 'The organization account was activated.' : 'The organization account was disabled.');

        return $this->redirectToRoute('admin_accounts_index', status: Response::HTTP_SEE_OTHER);
    }

    private function renderOwnerAccounts(
        LocalAccount $owner,
        Organization $organization,
        ?string $error = null,
        int $statusCode = Response::HTTP_OK,
    ): Response {
        $response = $this->render('admin/accounts.html.twig', [
            'accounts' => $this->accounts->findMembersOfOwner($owner),
            'owner' => $owner,
            'organization' => $organization,
            'error' => $error,
            'consent_retention_configured' => $this->consentRetention->isConfigured(),
        ]);
        $response->setStatusCode($statusCode);
        $response->headers->set('Cache-Control', 'private, no-store');

        return $response;
    }

    private function sensitivePostStatus(
        Request $request,
        LocalAccount $owner,
        string $csrfTokenId,
        string $purpose,
    ): int {
        $csrfToken = $request->request->get('_csrf_token');
        if (!is_string($csrfToken)
            || strlen($csrfToken) > 256
            || !$this->csrfTokens->isTokenValid(new CsrfToken($csrfTokenId, $csrfToken))
        ) {
            return Response::HTTP_FORBIDDEN;
        }

        $ownerId = $owner->getId();
        if ($ownerId === null
            || !$this->ownerLimiter->create('owner:'.$purpose.':'.$ownerId)->consume()->isAccepted()
            || !$this->ownerIpLimiter->create($request->getClientIp() ?? 'unknown')->consume()->isAccepted()
        ) {
            return Response::HTTP_TOO_MANY_REQUESTS;
        }

        $password = $request->request->get('current_password');
        if (!is_string($password)
            || $password === ''
            || strlen($password) > AccountReauthenticationService::MAX_PASSWORD_LENGTH
            || !$this->reauthentication->completePasswordStepUp($owner, $password, $request->getSession())
        ) {
            return Response::HTTP_UNPROCESSABLE_ENTITY;
        }

        return Response::HTTP_OK;
    }
}

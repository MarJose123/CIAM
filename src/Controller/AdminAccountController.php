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
use Symfony\Component\Workflow\Exception\NotEnabledTransitionException;

#[Route('/admin/accounts', name: 'admin_accounts_')]
#[IsGranted('ROLE_USER')]
final class AdminAccountController extends AbstractController
{
    private const int MEMBERS_PER_PAGE = 10;
    private const int SEARCH_MAX_LENGTH = 120;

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
    public function index(Request $request, #[CurrentUser] LocalAccount $actor): Response
    {
        if (!$this->organizationAuthorization->isOrganizationOwner($actor)) {
            $ownerEmail = $this->organizationAuthorization->verifiedOwnerEmailForMember($actor);
            if ($ownerEmail === null) {
                throw $this->createAccessDeniedException();
            }

            return $this->render('admin/accounts_member.html.twig', ['owner_email' => $ownerEmail]);
        }

        $organization = $this->organizationAuthorization->requireOwner($actor);

        return $this->renderOwnerAccounts($request, $actor, $organization);
    }

    #[Route('/invite', name: 'invite', methods: ['POST'])]
    public function invite(Request $request, #[CurrentUser] LocalAccount $actor): Response
    {
        $organization = $this->organizationAuthorization->requireOwner($actor);
        $fields = $request->request->all();
        $email = $fields['email'] ?? null;
        $email = is_string($email) ? $email : '';
        $csrfTokenId = 'admin_account_invite';

        $postStatus = $this->sensitivePostStatus($request, $actor, $csrfTokenId, 'invite');
        if ($postStatus['status'] !== Response::HTTP_OK) {
            return $this->renderSensitivePostFailure($request, $actor, $organization, 'Your invitation could not be submitted.', 'invite', $postStatus['status'], $postStatus['retryAfter']);
        }
        if (!$this->isValidEmail($email)) {
            return $this->renderOwnerAccounts(
                $request,
                $actor,
                $organization,
                errorForm: 'invite',
                statusCode: Response::HTTP_UNPROCESSABLE_ENTITY,
                fieldErrors: ['invite_email' => 'Enter a valid email address.'],
            );
        }

        try {
            $this->lifecycle->invite($actor, trim($email), $request->getSession());
        } catch (MessengerExceptionInterface|\DomainException|\InvalidArgumentException) {
            return $this->renderOwnerAccounts($request, $actor, $organization, 'The invitation could not be completed. Review the details and try again.', 'invite', statusCode: Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $this->addFlash('status', 'If the invitation can be sent, instructions will be delivered to that address.');

        return $this->redirectToRoute('admin_accounts_index', $this->directoryQueryParameters($request), status: Response::HTTP_SEE_OTHER);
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
        $email = is_string($email) ? $email : '';
        $givenName = is_string($givenName) ? $givenName : '';
        $familyName = is_string($familyName) ? $familyName : '';
        $password = is_string($password) ? $password : '';
        $csrfTokenId = 'admin_account_provision';

        $postStatus = $this->sensitivePostStatus($request, $actor, $csrfTokenId, 'provision');
        if ($postStatus['status'] !== Response::HTTP_OK) {
            return $this->renderSensitivePostFailure($request, $actor, $organization, 'The account could not be provisioned.', 'provision', $postStatus['status'], $postStatus['retryAfter']);
        }

        $fieldErrors = [];
        if (!$this->isValidEmail($email)) {
            $fieldErrors['provision_email'] = 'Enter a valid email address.';
        }
        if (!$this->isValidName($givenName)) {
            $fieldErrors['provision_given_name'] = 'Enter a given name of no more than 120 characters.';
        }
        if (!$this->isValidName($familyName)) {
            $fieldErrors['provision_family_name'] = 'Enter a family name of no more than 120 characters.';
        }
        if (strlen($password) < 12 || strlen($password) > 1024) {
            $fieldErrors['provision_password'] = 'Use a password between 12 and 1024 characters.';
        }
        if ($fieldErrors !== []) {
            return $this->renderOwnerAccounts(
                $request,
                $actor,
                $organization,
                errorForm: 'provision',
                statusCode: Response::HTTP_UNPROCESSABLE_ENTITY,
                fieldErrors: $fieldErrors,
            );
        }

        try {
            $this->lifecycle->provision($actor, trim($email), trim($givenName), trim($familyName), $password, $request->getSession());
        } catch (MessengerExceptionInterface|\DomainException|\InvalidArgumentException) {
            return $this->renderOwnerAccounts($request, $actor, $organization, 'The account could not be provisioned. Review the details and try again.', 'provision', statusCode: Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $this->addFlash('status', 'The account was provisioned for your organization.');

        return $this->redirectToRoute('admin_accounts_index', $this->directoryQueryParameters($request), status: Response::HTTP_SEE_OTHER);
    }

    #[Route('/{id}/email', name: 'update_email', methods: ['POST'])]
    public function updateEmail(Request $request, int $id, #[CurrentUser] LocalAccount $actor): Response
    {
        $organization = $this->organizationAuthorization->requireOwner($actor);
        $target = $this->accounts->findMemberOfOwnerById($actor, $id);
        if ($target === null || $target->getId() === $actor->getId()) {
            throw $this->createNotFoundException();
        }
        $fields = $request->request->all();
        $email = $fields['email'] ?? null;
        $email = is_string($email) ? $email : '';

        $postStatus = $this->sensitivePostStatus($request, $actor, 'admin_account_email_'.$id, 'email');
        if ($postStatus['status'] !== Response::HTTP_OK) {
            return $this->renderSensitivePostFailure($request, $actor, $organization, 'The email change could not be submitted.', 'account-email', $postStatus['status'], $postStatus['retryAfter'], $id);
        }
        if (!$this->isValidEmail($email)) {
            return $this->renderOwnerAccounts(
                $request,
                $actor,
                $organization,
                errorForm: 'account-email',
                errorAccountId: $id,
                statusCode: Response::HTTP_UNPROCESSABLE_ENTITY,
                fieldErrors: ['account_email' => 'Enter a valid email address.'],
            );
        }

        $this->lifecycle->updateEmail($actor, $target, trim($email), $request->getSession());
        $this->addFlash('status', 'If the address can be used, a verification link will be sent; the current address remains active until verified.');

        return $this->redirectToRoute('admin_accounts_index', $this->directoryQueryParameters($request), status: Response::HTTP_SEE_OTHER);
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

        $postStatus = $this->sensitivePostStatus($request, $actor, 'admin_account_delete_'.$id, 'delete');
        if ($postStatus['status'] !== Response::HTTP_OK) {
            return $this->renderSensitivePostFailure($request, $actor, $organization, 'The account could not be deleted.', 'account-delete', $postStatus['status'], $postStatus['retryAfter'], $id);
        }
        if ($request->request->get('confirmation') !== 'DELETE') {
            return $this->renderOwnerAccounts(
                $request,
                $actor,
                $organization,
                errorForm: 'account-delete',
                errorAccountId: $id,
                statusCode: Response::HTTP_UNPROCESSABLE_ENTITY,
                fieldErrors: ['delete_confirmation' => 'Type DELETE to confirm this account deletion.'],
            );
        }

        try {
            $this->lifecycle->deleteMember($actor, $target, 'DELETE', $request->getSession());
        } catch (\LogicException) {
            return $this->renderOwnerAccounts($request, $actor, $organization, 'Account deletion is unavailable until legal-consent retention is explicitly configured.', 'account-delete', $id, Response::HTTP_SERVICE_UNAVAILABLE);
        }

        $this->addFlash('status', 'The organization account was deleted. Its legal-consent evidence remains retained under the configured policy.');

        return $this->redirectToRoute('admin_accounts_index', $this->directoryQueryParameters($request), status: Response::HTTP_SEE_OTHER);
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
        $postStatus = $this->sensitivePostStatus($request, $owner, $csrfTokenId, $action);
        if ($postStatus['status'] !== Response::HTTP_OK) {
            return $this->renderSensitivePostFailure($request, $owner, $organization, 'The account status could not be changed.', 'account-state', $postStatus['status'], $postStatus['retryAfter'], $id);
        }

        try {
            if ($activate) {
                $this->lifecycle->activate($owner, $account, $request->getSession());
            } else {
                $this->lifecycle->disable($owner, $account, $request->getSession());
            }
        } catch (NotEnabledTransitionException|\DomainException|\InvalidArgumentException) {
            return $this->renderOwnerAccounts($request, $owner, $organization, 'The account status could not be changed.', 'account-state', $id, Response::HTTP_CONFLICT);
        }

        $this->addFlash('status', $activate ? 'The organization account was activated.' : 'The organization account was disabled.');

        return $this->redirectToRoute('admin_accounts_index', $this->directoryQueryParameters($request), status: Response::HTTP_SEE_OTHER);
    }

    /** @param array<string, string> $fieldErrors */
    private function renderOwnerAccounts(
        Request $request,
        LocalAccount $owner,
        Organization $organization,
        ?string $error = null,
        ?string $errorForm = null,
        ?int $errorAccountId = null,
        int $statusCode = Response::HTTP_OK,
        array $fieldErrors = [],
        bool $currentPasswordInvalid = false,
    ): Response {
        $search = $this->directorySearch($request);
        $resultCount = $this->accounts->countMembersOfOwner($owner, $search);
        $pageCount = max(1, intdiv($resultCount + self::MEMBERS_PER_PAGE - 1, self::MEMBERS_PER_PAGE));
        $page = min($this->directoryPage($request), $pageCount);
        $firstPage = max(1, min($page - 2, $pageCount - 4));
        $lastPage = min($pageCount, $firstPage + 4);
        $accounts = $this->accounts->searchMembersOfOwner(
            $owner,
            $search,
            self::MEMBERS_PER_PAGE,
            ($page - 1) * self::MEMBERS_PER_PAGE,
        );
        $errorAccountVisible = false;
        foreach ($accounts as $account) {
            if ($account->getId() === $errorAccountId) {
                $errorAccountVisible = match ($errorForm) {
                    'account-email' => $account->isActive(),
                    'account-state', 'account-delete' => true,
                    default => false,
                };

                break;
            }
        }
        $submittedFields = $request->request->all();
        $formValues = match ($errorForm) {
            'invite' => [
                'invite_email' => $this->safeSubmittedText($submittedFields['email'] ?? null, 254),
            ],
            'provision' => [
                'provision_email' => $this->safeSubmittedText($submittedFields['email'] ?? null, 254),
                'provision_given_name' => $this->safeSubmittedText($submittedFields['given_name'] ?? null, 120),
                'provision_family_name' => $this->safeSubmittedText($submittedFields['family_name'] ?? null, 120),
            ],
            'account-email' => [
                'account_email' => $this->safeSubmittedText($submittedFields['email'] ?? null, 254),
            ],
            default => [],
        };

        $response = $this->render('admin/accounts.html.twig', [
            'accounts' => $accounts,
            'account_count' => $resultCount,
            'owner' => $owner,
            'organization' => $organization,
            'error' => $error,
            'error_form' => $errorForm,
            'error_account_id' => $errorAccountId,
            'error_account_visible' => $errorAccountVisible,
            'field_errors' => $fieldErrors,
            'current_password_invalid' => $currentPasswordInvalid,
            'form_values' => $formValues,
            'search_query' => $search,
            'page' => $page,
            'page_count' => $pageCount,
            'page_numbers' => range($firstPage, $lastPage),
            'consent_retention_configured' => $this->consentRetention->isConfigured(),
        ]);
        $response->setStatusCode($statusCode);
        $response->headers->set('Cache-Control', 'private, no-store');

        return $response;
    }

    private function directorySearch(Request $request): string
    {
        $parameters = $request->isMethod(Request::METHOD_GET)
            ? $request->query->all()
            : $request->request->all();
        $search = $parameters[$request->isMethod(Request::METHOD_GET) ? 'q' : '_search'] ?? null;

        return is_string($search) && mb_check_encoding($search, 'UTF-8')
            ? mb_substr(trim($search), 0, self::SEARCH_MAX_LENGTH)
            : '';
    }

    private function directoryPage(Request $request): int
    {
        $parameters = $request->isMethod(Request::METHOD_GET)
            ? $request->query->all()
            : $request->request->all();
        $pageValue = $parameters[$request->isMethod(Request::METHOD_GET) ? 'page' : '_page'] ?? null;
        $page = is_string($pageValue) ? filter_var($pageValue, FILTER_VALIDATE_INT) : false;

        return is_int($page) && $page > 0 ? $page : 1;
    }

    /** @return array{q?: string, page?: int} */
    private function directoryQueryParameters(Request $request): array
    {
        $parameters = [];
        $search = $this->directorySearch($request);
        $page = $this->directoryPage($request);

        if ($search !== '') {
            $parameters['q'] = $search;
        }
        if ($page > 1) {
            $parameters['page'] = $page;
        }

        return $parameters;
    }

    /** @param mixed $value Untrusted form input, narrowed to bounded UTF-8 text before rendering. */
    private function safeSubmittedText(mixed $value, int $maxLength): string
    {
        return is_string($value)
            && mb_check_encoding($value, 'UTF-8')
            && mb_strlen($value) <= $maxLength
                ? $value
                : '';
    }

    private function isValidEmail(mixed $value): bool
    {
        return is_string($value)
            && $this->validator->validate(trim($value), [new Assert\NotBlank(), new Assert\Email(), new Assert\Length(max: 254)])->count() === 0;
    }

    private function isValidName(mixed $value): bool
    {
        return is_string($value)
            && $this->validator->validate(trim($value), [new Assert\NotBlank(), new Assert\Length(max: 120)])->count() === 0;
    }

    private function sensitivePostError(string $message, int $status): string
    {
        $guidance = match ($status) {
            Response::HTTP_UNPROCESSABLE_ENTITY => 'Check your current password and re-enter it.',
            Response::HTTP_TOO_MANY_REQUESTS => 'Wait before trying again.',
            default => 'Reload the page and try again.',
        };

        return $message.' '.$guidance;
    }

    private function renderSensitivePostFailure(
        Request $request,
        LocalAccount $owner,
        Organization $organization,
        string $message,
        string $errorForm,
        int $status,
        ?\DateTimeImmutable $retryAfter,
        ?int $errorAccountId = null,
    ): Response {
        $response = $this->renderOwnerAccounts(
            $request,
            $owner,
            $organization,
            $this->sensitivePostError($message, $status),
            $errorForm,
            $errorAccountId,
            $status,
            currentPasswordInvalid: $status === Response::HTTP_UNPROCESSABLE_ENTITY,
        );

        if ($retryAfter !== null) {
            $retryAfterSeconds = $retryAfter->getTimestamp() + $retryAfter->getMicrosecond() / 1e6 - microtime(true);
            $response->headers->set('Retry-After', (string) max(1, (int) ceil($retryAfterSeconds)));
        }

        return $response;
    }

    /** @return array{status: int, retryAfter: \DateTimeImmutable|null} */
    private function sensitivePostStatus(
        Request $request,
        LocalAccount $owner,
        string $csrfTokenId,
        string $purpose,
    ): array {
        $csrfToken = $request->request->get('_csrf_token');
        if (!is_string($csrfToken)
            || strlen($csrfToken) > 256
            || !$this->csrfTokens->isTokenValid(new CsrfToken($csrfTokenId, $csrfToken))
        ) {
            return ['status' => Response::HTTP_FORBIDDEN, 'retryAfter' => null];
        }

        $ownerId = $owner->getId();
        if ($ownerId === null) {
            return ['status' => Response::HTTP_TOO_MANY_REQUESTS, 'retryAfter' => null];
        }

        $ownerLimit = $this->ownerLimiter->create('owner:'.$purpose.':'.$ownerId)->consume();
        if (!$ownerLimit->isAccepted()) {
            return ['status' => Response::HTTP_TOO_MANY_REQUESTS, 'retryAfter' => $ownerLimit->getRetryAfter()];
        }

        $ipLimit = $this->ownerIpLimiter->create($request->getClientIp() ?? 'unknown')->consume();
        if (!$ipLimit->isAccepted()) {
            return ['status' => Response::HTTP_TOO_MANY_REQUESTS, 'retryAfter' => $ipLimit->getRetryAfter()];
        }

        $password = $request->request->get('current_password');
        if (!is_string($password)
            || $password === ''
            || strlen($password) > AccountReauthenticationService::MAX_PASSWORD_LENGTH
            || !$this->reauthentication->completePasswordStepUp($owner, $password, $request->getSession())
        ) {
            return ['status' => Response::HTTP_UNPROCESSABLE_ENTITY, 'retryAfter' => null];
        }

        return ['status' => Response::HTTP_OK, 'retryAfter' => null];
    }
}

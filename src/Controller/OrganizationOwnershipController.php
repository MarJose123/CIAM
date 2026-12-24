<?php

declare(strict_types=1);

namespace App\Controller;

use App\Entity\LocalAccount;
use App\Identity\OrganizationAuthorizationService;
use App\Identity\OrganizationOwnerActionGuard;
use App\Identity\OrganizationOwnershipService;
use App\Repository\LocalAccountRepository;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Messenger\Exception\ExceptionInterface as MessengerExceptionInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\Security\Http\Attribute\CurrentUser;
use Symfony\Component\Security\Http\Attribute\IsGranted;

#[IsGranted('ROLE_USER')]
final class OrganizationOwnershipController extends AbstractController
{
    public function __construct(
        private readonly OrganizationAuthorizationService $authorization,
        private readonly OrganizationOwnerActionGuard $actionGuard,
        private readonly OrganizationOwnershipService $ownership,
        private readonly LocalAccountRepository $accounts,
    ) {
    }

    #[Route('/account/organization/transfers', name: 'account_organization_transfers', methods: ['GET'])]
    public function index(#[CurrentUser] LocalAccount $actor): Response
    {
        return $this->renderPage($actor);
    }

    #[Route('/account/organization/transfers/request', name: 'account_organization_transfers_request', methods: ['POST'])]
    public function requestTransfer(Request $request, #[CurrentUser] LocalAccount $owner): Response
    {
        $this->authorization->requireOwner($owner);
        $status = $this->actionGuard->check($request, $owner, 'account_organization_transfer_request', 'organization-transfer-request');
        if ($status !== Response::HTTP_OK) {
            return $this->renderPage($owner, 'The ownership transfer could not be requested. Verify your request and confirm with a password or passkey step-up.', $status);
        }

        $targetId = filter_var($request->request->get('target_account_id'), FILTER_VALIDATE_INT);
        if (!is_int($targetId) || $targetId < 1) {
            return $this->renderPage($owner, 'The ownership transfer could not be requested. Choose an active member and try again.', Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        try {
            $this->ownership->requestTransfer($owner, $targetId, $request->getSession());
        } catch (AccessDeniedException|\InvalidArgumentException|MessengerExceptionInterface) {
            return $this->renderPage($owner, 'The ownership transfer could not be requested. Choose an active member and try again.', Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $this->addFlash('status', 'A transfer confirmation request was sent to the selected active member. It expires in 30 minutes.');

        return $this->redirectToRoute('account_organization_transfers', status: Response::HTTP_SEE_OTHER);
    }

    #[Route('/account/organization/transfers/{id}/confirm', name: 'account_organization_transfers_confirm', requirements: ['id' => '\\d+'], methods: ['POST'])]
    public function confirmAsTarget(Request $request, int $id, #[CurrentUser] LocalAccount $target): Response
    {
        $status = $this->actionGuard->check($request, $target, 'account_organization_transfer_confirm_'.$id, 'organization-transfer-confirm');
        if ($status !== Response::HTTP_OK) {
            if ($status === Response::HTTP_UNPROCESSABLE_ENTITY) {
                $this->ownership->recordTargetConfirmationFailure($target, $id);
            }

            return $this->renderPage($target, 'The ownership transfer could not be confirmed. Verify your request and confirm with a password or passkey step-up.', $status);
        }

        try {
            $this->ownership->confirmAsTarget($target, $id, $request->getSession());
        } catch (AccessDeniedException|\InvalidArgumentException) {
            return $this->renderPage($target, 'The ownership transfer could not be confirmed. It may have expired or changed.', Response::HTTP_CONFLICT);
        }

        $this->addFlash('status', 'Your confirmation is recorded. The current organization owner must complete the transfer within five minutes.');

        return $this->redirectToRoute('account_organization_transfers', status: Response::HTTP_SEE_OTHER);
    }

    #[Route('/account/organization/transfers/{id}/complete', name: 'account_organization_transfers_complete', requirements: ['id' => '\\d+'], methods: ['POST'])]
    public function completeAsOwner(Request $request, int $id, #[CurrentUser] LocalAccount $owner): Response
    {
        $this->authorization->requireOwner($owner);
        $status = $this->actionGuard->check($request, $owner, 'account_organization_transfer_complete_'.$id, 'organization-transfer-complete');
        if ($status !== Response::HTTP_OK) {
            return $this->renderPage($owner, 'The ownership transfer could not be completed. Verify your request and confirm with a password or passkey step-up.', $status);
        }

        try {
            $this->ownership->completeAsOwner($owner, $id, $request->getSession());
        } catch (AccessDeniedException|\InvalidArgumentException) {
            return $this->renderPage($owner, 'The ownership transfer could not be completed. It may have expired or changed.', Response::HTTP_CONFLICT);
        }

        $this->addFlash('status', 'Organization ownership was transferred.');

        return $this->redirectToRoute('account_organization_transfers', status: Response::HTTP_SEE_OTHER);
    }

    #[Route('/account/organization/transfers/{id}/cancel', name: 'account_organization_transfers_cancel', requirements: ['id' => '\\d+'], methods: ['POST'])]
    public function cancelAsOwner(Request $request, int $id, #[CurrentUser] LocalAccount $owner): Response
    {
        $this->authorization->requireOwner($owner);
        $status = $this->actionGuard->check($request, $owner, 'account_organization_transfer_cancel_'.$id, 'organization-transfer-cancel');
        if ($status !== Response::HTTP_OK) {
            return $this->renderPage($owner, 'The ownership transfer could not be cancelled. Verify your request and confirm with a password or passkey step-up.', $status);
        }

        try {
            $this->ownership->cancelAsOwner($owner, $id, $request->getSession());
        } catch (AccessDeniedException|\InvalidArgumentException) {
            return $this->renderPage($owner, 'The ownership transfer could not be cancelled. It may have expired or changed.', Response::HTTP_CONFLICT);
        }

        $this->addFlash('status', 'The ownership transfer was cancelled.');

        return $this->redirectToRoute('account_organization_transfers', status: Response::HTTP_SEE_OTHER);
    }

    private function renderPage(
        LocalAccount $actor,
        ?string $error = null,
        int $status = Response::HTTP_OK,
    ): Response {
        $ownerMode = $this->authorization->isOrganizationOwner($actor);
        $members = [];
        if ($ownerMode) {
            $members = array_values(array_filter(
                $this->accounts->findMembersOfOwner($actor),
                static fn (LocalAccount $member): bool => $member->getId() !== $actor->getId() && $member->isActive(),
            ));
            $transfers = $this->ownership->pendingForOwner($actor);
        } else {
            $transfers = $this->ownership->pendingForTarget($actor);
        }

        $response = $this->render('identity/organization_transfers.html.twig', [
            'owner_mode' => $ownerMode,
            'members' => $members,
            'transfers' => $transfers,
            'error' => $error,
        ], new Response(status: $status));
        $response->headers->set('Cache-Control', 'private, no-store');

        return $response;
    }
}

<?php

declare(strict_types=1);

namespace App\Controller;

use App\Entity\LocalAccount;
use App\Entity\Organization;
use App\Identity\OrganizationAuthorizationService;
use App\Identity\OrganizationOwnerActionGuard;
use App\Identity\OrganizationRetentionCleanupFailed;
use App\Identity\OrganizationRetentionPreview;
use App\Identity\OrganizationRetentionPreviewChanged;
use App\Identity\OrganizationRetentionService;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\CurrentUser;
use Symfony\Component\Security\Http\Attribute\IsGranted;

#[Route('/admin/accounts/retention', name: 'admin_accounts_retention_')]
#[IsGranted('ROLE_USER')]
final class OrganizationRetentionController extends AbstractController
{
    public function __construct(
        private readonly OrganizationAuthorizationService $authorization,
        private readonly OrganizationOwnerActionGuard $actionGuard,
        private readonly OrganizationRetentionService $retention,
    ) {
    }

    #[Route('', name: 'index', methods: ['GET'])]
    public function index(Request $request, #[CurrentUser] LocalAccount $owner): Response
    {
        return $this->renderRetentionPage(
            $owner,
            $this->authorization->requireOwner($owner),
            preview: $this->retention->pendingPreview($owner, $request->getSession()),
        );
    }

    #[Route('/preview', name: 'preview', methods: ['POST'])]
    public function preview(Request $request, #[CurrentUser] LocalAccount $owner): Response
    {
        $organization = $this->authorization->requireOwner($owner);
        $status = $this->actionGuard->check($request, $owner, 'organization_retention_preview', 'retention-preview');
        if ($status !== Response::HTTP_OK) {
            return $this->renderRetentionPage($owner, $organization, 'Verify your request and confirm with a password or passkey step-up before previewing retention.', $status);
        }

        $days = filter_var($request->request->get('days'), FILTER_VALIDATE_INT);
        if (!is_int($days) || $days < 30 || $days > 3650) {
            return $this->renderRetentionPage($owner, $organization, 'Choose a retention period between 30 and 3650 days.', Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        try {
            $preview = $this->retention->preview($owner, $days, $request->getSession());
        } catch (\InvalidArgumentException) {
            return $this->renderRetentionPage($owner, $organization, 'Choose a valid retention period.', Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        return $this->redirectToRoute('admin_accounts_retention_index', status: Response::HTTP_SEE_OTHER);
    }

    #[Route('/confirm', name: 'confirm', methods: ['POST'])]
    public function confirm(Request $request, #[CurrentUser] LocalAccount $owner): Response
    {
        $organization = $this->authorization->requireOwner($owner);
        $status = $this->actionGuard->check($request, $owner, 'organization_retention_confirm', 'retention-confirm');
        if ($status !== Response::HTTP_OK) {
            return $this->renderRetentionPage($owner, $organization, 'Verify your request and confirm with a password or passkey step-up before confirming retention.', $status);
        }

        $days = filter_var($request->request->get('days'), FILTER_VALIDATE_INT);
        $confirmation = $request->request->get('confirmation');
        if (!is_int($days) || !is_string($confirmation)) {
            return $this->renderRetentionPage($owner, $organization, 'Review the preview and enter its confirmation phrase.', Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        try {
            $count = $this->retention->confirm($owner, $days, $confirmation, $request->getSession());
        } catch (OrganizationRetentionPreviewChanged) {
            $preview = $this->retention->preview($owner, $days, $request->getSession());

            return $this->renderRetentionPage(
                $owner,
                $organization,
                'The affected event count changed. Review the refreshed preview and confirm again.',
                Response::HTTP_CONFLICT,
                $preview,
            );
        } catch (OrganizationRetentionCleanupFailed) {
            return $this->renderRetentionPage(
                $owner,
                $organization,
                'Immediate cleanup could not safely remove the complete preview. No retention change was saved; preview again.',
                Response::HTTP_CONFLICT,
            );
        } catch (\InvalidArgumentException) {
            return $this->renderRetentionPage($owner, $organization, 'Choose a valid retention period.', Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $this->addFlash('status', sprintf(
            'Audit retention updated. Removed %d expired organization audit events now; the daily expiry sweep will remove subsequent expiries.',
            $count,
        ));

        return $this->redirectToRoute('admin_accounts_retention_index', status: Response::HTTP_SEE_OTHER);
    }

    private function renderRetentionPage(
        LocalAccount $owner,
        Organization $organization,
        ?string $error = null,
        int $status = Response::HTTP_OK,
        ?OrganizationRetentionPreview $preview = null,
    ): Response {
        $response = $this->render('admin/account_retention.html.twig', [
            'owner' => $owner,
            'organization' => $organization,
            'preview' => $preview,
            'error' => $error,
        ], new Response(status: $status));
        $response->headers->set('Cache-Control', 'private, no-store');

        return $response;
    }
}

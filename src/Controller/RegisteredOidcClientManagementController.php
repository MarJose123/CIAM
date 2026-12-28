<?php

declare(strict_types=1);

namespace App\Controller;

use App\Entity\LocalAccount;
use App\Entity\Organization;
use App\Entity\RegisteredOidcClient;
use App\Form\RegisteredOidcClientType;
use App\Identity\AccountReauthenticationService;
use App\Identity\OrganizationAuthorizationService;
use App\Identity\OrganizationOwnerActionGuard;
use App\Identity\RegisteredOidcClientFormData;
use App\Identity\RegisteredOidcClientManagementService;
use App\Repository\RegisteredOidcClientRepository;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\Form\FormError;
use Symfony\Component\Form\FormInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Symfony\Component\Security\Http\Attribute\CurrentUser;
use Symfony\Component\Security\Http\Attribute\IsGranted;

#[IsGranted('ROLE_USER')]
final class RegisteredOidcClientManagementController extends AbstractController
{
    public function __construct(
        private readonly OrganizationAuthorizationService $authorization,
        private readonly OrganizationOwnerActionGuard $actionGuard,
        private readonly RegisteredOidcClientRepository $clients,
        private readonly RegisteredOidcClientManagementService $management,
        private readonly CsrfTokenManagerInterface $csrfTokens,
        private readonly AccountReauthenticationService $reauthentication,
        private readonly RequestStack $requestStack,
    ) {
    }

    #[Route('/account/applications', name: 'account_applications', methods: ['GET', 'POST'])]
    public function index(Request $request, #[CurrentUser] LocalAccount $owner): Response
    {
        $organization = $this->authorization->requireVerifiedOwner($owner);
        $form = $this->createForm(RegisteredOidcClientType::class, new RegisteredOidcClientFormData(), [
            'include_client_type' => true,
            'csrf_token_id' => 'registered_oidc_client_create',
        ]);
        $form->handleRequest($request);
        $secret = null;
        $status = Response::HTTP_OK;
        if ($form->isSubmitted() && $form->isValid()) {
            $status = $this->actionGuard->check(
                $request,
                $owner,
                'account_application_create',
                'oidc-client-create',
            );
            if ($status !== Response::HTTP_OK) {
                return $this->renderIndex(
                    $organization,
                    $owner,
                    $form,
                    error: 'Client creation requires a valid request and password or passkey step-up.',
                    status: $status,
                );
            }

            try {
                $data = $this->formData($form);
                $result = $this->management->create($organization, $owner, $data);
                $secret = $result['secret'];
                $status = Response::HTTP_CREATED;
            } catch (\InvalidArgumentException $exception) {
                $form->addError(new FormError($exception->getMessage()));
                $status = Response::HTTP_UNPROCESSABLE_ENTITY;
            }
        }

        return $this->renderIndex($organization, $owner, $form, $secret, status: $status);
    }

    #[Route('/account/applications/{clientId}', name: 'account_application_show', requirements: ['clientId' => '[A-Za-z0-9._-]{1,255}'], methods: ['GET'])]
    public function show(string $clientId, #[CurrentUser] LocalAccount $owner): Response
    {
        $organization = $this->authorization->requireVerifiedOwner($owner);
        $client = $this->ownedClient($organization, $clientId);

        return $this->renderDetails($organization, $owner, $client);
    }

    #[Route('/account/applications/{clientId}/update', name: 'account_application_update', requirements: ['clientId' => '[A-Za-z0-9._-]{1,255}'], methods: ['POST'])]
    public function update(Request $request, string $clientId, #[CurrentUser] LocalAccount $owner): Response
    {
        $organization = $this->authorization->requireVerifiedOwner($owner);
        $client = $this->ownedClient($organization, $clientId);
        $form = $this->updateForm($client, $clientId);
        $form->handleRequest($request);
        if ($form->isSubmitted() && $form->isValid()) {
            $status = $this->actionGuard->check(
                $request,
                $owner,
                'account_application_update_'.$clientId,
                'oidc-client-update',
            );
            if ($status !== Response::HTTP_OK) {
                return $this->renderDetails(
                    $organization,
                    $owner,
                    $client,
                    $form,
                    error: 'Updating the client requires a valid request and password or passkey step-up.',
                    status: $status,
                );
            }

            try {
                $this->management->update($client, $organization, $owner, $this->formData($form));

                return $this->redirectToRoute('account_application_show', ['clientId' => $clientId], Response::HTTP_SEE_OTHER);
            } catch (\InvalidArgumentException) {
                $form->addError(new FormError('The client configuration is invalid. Review the selected grant, API permissions, and exact callbacks.'));
            }
        }

        return $this->renderDetails(
            $organization,
            $owner,
            $client,
            $form,
            error: 'The client could not be updated.',
            status: Response::HTTP_UNPROCESSABLE_ENTITY,
        );
    }

    #[Route('/account/applications/{clientId}/deactivate', name: 'account_application_deactivate', requirements: ['clientId' => '[A-Za-z0-9._-]{1,255}'], methods: ['POST'])]
    public function deactivate(Request $request, string $clientId, #[CurrentUser] LocalAccount $owner): Response
    {
        $organization = $this->authorization->requireVerifiedOwner($owner);
        $client = $this->ownedClient($organization, $clientId);
        $status = $this->actionGuard->check(
            $request,
            $owner,
            'account_application_deactivate_'.$clientId,
            'oidc-client-deactivate',
        );
        if ($status !== Response::HTTP_OK) {
            return $this->renderDetails($organization, $owner, $client, error: 'Deactivation requires a valid request and password or passkey step-up.', status: $status);
        }

        $changed = $this->management->deactivate($client, $organization, $owner);

        return $this->renderDetails(
            $organization,
            $owner,
            $client,
            message: $changed ? 'The client was deactivated and its outstanding tokens were revoked.' : 'The client was already deactivated.',
        );
    }

    #[Route('/account/applications/{clientId}/rotate-secret', name: 'account_application_rotate_secret', requirements: ['clientId' => '[A-Za-z0-9._-]{1,255}'], methods: ['POST'])]
    public function rotateSecret(Request $request, string $clientId, #[CurrentUser] LocalAccount $owner): Response
    {
        $organization = $this->authorization->requireVerifiedOwner($owner);
        $client = $this->ownedClient($organization, $clientId);
        $status = $this->actionGuard->check(
            $request,
            $owner,
            'account_application_rotate_secret_'.$clientId,
            'oidc-client-secret-rotation',
        );
        if ($status !== Response::HTTP_OK) {
            return $this->renderDetails($organization, $owner, $client, error: 'Secret rotation requires a valid request and password or passkey step-up.', status: $status);
        }

        try {
            $secret = $this->management->rotateSecret($client, $organization, $owner);
        } catch (\InvalidArgumentException) {
            return $this->renderDetails($organization, $owner, $client, error: 'Only an active confidential client can rotate its secret.', status: Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        return $this->renderDetails($organization, $owner, $client, secret: $secret);
    }

    private function renderIndex(
        Organization $organization,
        LocalAccount $owner,
        FormInterface $form,
        ?string $secret = null,
        ?string $error = null,
        int $status = Response::HTTP_OK,
    ): Response {
        return $this->privateResponse($this->render('identity/registered_oidc_clients.html.twig', [
            'clients' => $this->clients->findConsumerClientsForOrganization($organization),
            'client' => null,
            'form' => $form,
            'secret' => $secret,
            'message' => null,
            'error' => $error,
            'create_csrf' => $this->csrfTokens->getToken('account_application_create')->getValue(),
            'show_step_up' => $this->reauthentication->hasExplicitSensitiveStepUp($owner, $this->requestStack->getSession()),
        ], new Response(status: $status)));
    }

    private function renderDetails(
        Organization $organization,
        LocalAccount $owner,
        RegisteredOidcClient $client,
        ?FormInterface $form = null,
        ?string $message = null,
        ?string $error = null,
        ?string $secret = null,
        int $status = Response::HTTP_OK,
    ): Response {
        $form ??= $this->updateForm($client, $client->getClientId());

        return $this->privateResponse($this->render('identity/registered_oidc_clients.html.twig', [
            'clients' => [],
            'client' => $client,
            'form' => $form,
            'secret' => $secret,
            'message' => $message,
            'error' => $error,
            'update_csrf' => $this->csrfTokens->getToken('account_application_update_'.$client->getClientId())->getValue(),
            'deactivate_csrf' => $this->csrfTokens->getToken('account_application_deactivate_'.$client->getClientId())->getValue(),
            'rotate_csrf' => $this->csrfTokens->getToken('account_application_rotate_secret_'.$client->getClientId())->getValue(),
            'show_step_up' => $this->reauthentication->hasExplicitSensitiveStepUp($owner, $this->requestStack->getSession()),
        ], new Response(status: $status)));
    }

    private function updateForm(RegisteredOidcClient $client, string $clientId): FormInterface
    {
        $data = new RegisteredOidcClientFormData();
        $data->name = $client->getName();
        $data->clientType = $client->getClientType()->value;
        $grants = array_map(strval(...), $client->getGrants());
        $data->grantType = in_array('authorization_code', $grants, true) ? 'authorization_code' : 'client_credentials';
        $data->allowRefreshTokens = in_array('refresh_token', $grants, true);
        $data->scopes = array_values(array_filter(
            array_map(strval(...), $client->getScopes()),
            static fn (string $scope): bool => $scope !== 'offline_access',
        ));
        $data->redirectUris = implode("\n", array_map(strval(...), $client->getRedirectUris()));

        return $this->createForm(RegisteredOidcClientType::class, $data, [
            'csrf_token_id' => 'registered_oidc_client_update_'.$clientId,
        ]);
    }

    private function ownedClient(Organization $organization, string $clientId): RegisteredOidcClient
    {
        return $this->clients->findOwnedByClientId($organization, $clientId)
            ?? throw $this->createNotFoundException();
    }

    private function formData(FormInterface $form): RegisteredOidcClientFormData
    {
        $data = $form->getData();
        if (!$data instanceof RegisteredOidcClientFormData) {
            throw new \LogicException('The registered OIDC client form has invalid data.');
        }

        return $data;
    }

    private function privateResponse(Response $response): Response
    {
        $response->headers->set('Cache-Control', 'private, no-store');

        return $response;
    }
}

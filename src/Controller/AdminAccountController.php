<?php

declare(strict_types=1);

namespace App\Controller;

use App\Entity\LocalAccount;
use App\Identity\AccountLifecycleService;
use App\Repository\LocalAccountRepository;
use DomainException;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use LogicException;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\Form\Extension\Core\Type\EmailType;
use Symfony\Component\Form\Extension\Core\Type\FormType;
use Symfony\Component\Form\Extension\Core\Type\PasswordType;
use Symfony\Component\Form\Extension\Core\Type\SubmitType;
use Symfony\Component\Form\FormError;
use Symfony\Component\Form\FormFactoryInterface;
use Symfony\Component\Form\FormInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Symfony\Component\Validator\Constraints as Assert;
use Symfony\Component\Workflow\Exception\NotEnabledTransitionException;
use Symfony\Component\Workflow\Registry;

#[Route('/admin/accounts', name: 'admin_accounts_')]
#[IsGranted('ROLE_ADMIN')]
final class AdminAccountController extends AbstractController
{
    public function __construct(
        private readonly AccountLifecycleService $lifecycle,
        private readonly LocalAccountRepository $accounts,
        private readonly FormFactoryInterface $forms,
        private readonly Registry $workflows,
    ) {
    }

    #[Route('', name: 'index', methods: ['GET'])]
    public function index(): Response
    {
        return $this->renderAccounts();
    }

    #[Route('/invite', name: 'invite', methods: ['POST'])]
    public function invite(Request $request): Response
    {
        $form = $this->inviteForm();
        $form->handleRequest($request);

        if (!$form->isSubmitted() || !$form->isValid()) {
            return $this->renderAccounts($form, Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        if (!$this->lifecycle->invite($this->stringField($form, 'email'))) {
            $this->addFlash('error', 'An account with that email address already exists.');
        } else {
            $this->addFlash('status', 'Invitation sent.');
        }

        return $this->redirectToRoute('admin_accounts_index');
    }

    #[Route('/provision', name: 'provision', methods: ['POST'])]
    public function provision(Request $request): Response
    {
        $form = $this->provisionForm();
        $form->handleRequest($request);

        if (!$form->isSubmitted() || !$form->isValid()) {
            return $this->renderAccounts($form, Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        try {
            $this->lifecycle->provision(
                $this->stringField($form, 'email'),
                $this->stringField($form, 'password'),
            );
        } catch (DomainException $exception) {
            if ($exception->getPrevious() instanceof UniqueConstraintViolationException) {
                $this->addFlash('error', $exception->getMessage());

                return $this->redirectToRoute('admin_accounts_index');
            }

            $form->get('email')->addError(new FormError($exception->getMessage()));

            return $this->renderAccounts($form, Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $this->addFlash('status', 'Account provisioned.');

        return $this->redirectToRoute('admin_accounts_index');
    }

    #[Route('/{id}/email', name: 'update_email', methods: ['POST'])]
    public function updateEmail(Request $request, int $id): Response
    {
        $account = $this->account($id);
        $form = $this->emailForm($account);
        $form->handleRequest($request);

        if (!$form->isSubmitted() || !$form->isValid()) {
            return $this->renderAccounts($form, Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $email = strtolower(trim($this->stringField($form, 'email')));
        $existingAccount = $this->accounts->findByEmail($email);

        if ($existingAccount !== null && $existingAccount->getId() !== $account->getId()) {
            $form->get('email')->addError(new FormError('An account with that email address already exists.'));

            return $this->renderAccounts($form, Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        try {
            $this->lifecycle->updateEmail($account, $email);
        } catch (DomainException $exception) {
            if (!($exception->getPrevious() instanceof UniqueConstraintViolationException)) {
                throw $exception;
            }

            $this->addFlash('error', $exception->getMessage());

            return $this->redirectToRoute('admin_accounts_index');
        }

        $this->addFlash('status', 'Account email updated.');

        return $this->redirectToRoute('admin_accounts_index');
    }

    #[Route('/{id}/activate', name: 'activate', methods: ['POST'])]
    public function activate(Request $request, int $id): Response
    {
        $account = $this->account($id);
        $form = $this->activationForm($account);
        $form->handleRequest($request);

        if (!$form->isSubmitted() || !$form->isValid()) {
            return $this->renderAccounts($form, Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        if (!$this->workflows->get($account, 'identity_account')->can($account, 'activate')) {
            return new Response(status: Response::HTTP_CONFLICT);
        }

        try {
            $this->lifecycle->activate($account);
        } catch (NotEnabledTransitionException) {
            return new Response(status: Response::HTTP_CONFLICT);
        }

        $this->addFlash('status', 'Account activated.');

        return $this->redirectToRoute('admin_accounts_index');
    }

    #[Route('/{id}/disable', name: 'disable', methods: ['POST'])]
    public function disable(Request $request, int $id): Response
    {
        $account = $this->account($id);
        $form = $this->disableForm($account);
        $form->handleRequest($request);

        if (!$form->isSubmitted() || !$form->isValid()) {
            return $this->renderAccounts($form, Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        if (!$this->workflows->get($account, 'identity_account')->can($account, 'disable')) {
            return new Response(status: Response::HTTP_CONFLICT);
        }

        try {
            $this->lifecycle->disable($account);
        } catch (NotEnabledTransitionException) {
            return new Response(status: Response::HTTP_CONFLICT);
        }

        $this->addFlash('status', 'Account disabled.');

        return $this->redirectToRoute('admin_accounts_index');
    }

    private function renderAccounts(?FormInterface $submittedForm = null, int $statusCode = Response::HTTP_OK): Response
    {
        $accounts = $this->accounts->findBy([], ['id' => 'ASC']);
        $inviteForm = $this->inviteForm();
        $provisionForm = $this->provisionForm();
        $emailForms = [];
        $activationForms = [];
        $disableForms = [];

        foreach ($accounts as $account) {
            $accountId = $account->getId();

            if ($accountId === null) {
                continue;
            }

            $emailForm = $this->emailForm($account);
            $emailForms[$accountId] = $this->submittedForm($emailForm, $submittedForm);

            $workflow = $this->workflows->get($account, 'identity_account');

            if ($workflow->can($account, 'activate')) {
                $activationForm = $this->activationForm($account);
                $activationForms[$accountId] = $this->submittedForm($activationForm, $submittedForm);
            }

            if ($workflow->can($account, 'disable')) {
                $disableForm = $this->disableForm($account);
                $disableForms[$accountId] = $this->submittedForm($disableForm, $submittedForm);
            }
        }

        if ($submittedForm !== null) {
            if ($submittedForm->getName() === $inviteForm->getName()) {
                $inviteForm = $submittedForm;
            } elseif ($submittedForm->getName() === $provisionForm->getName()) {
                $provisionForm = $submittedForm;
            }
        }

        $response = $this->render('admin/accounts.html.twig', [
            'accounts' => $accounts,
            'invite_form' => $inviteForm->createView(),
            'provision_form' => $provisionForm->createView(),
            'email_forms' => array_map(static fn (FormInterface $form) => $form->createView(), $emailForms),
            'activation_forms' => array_map(static fn (FormInterface $form) => $form->createView(), $activationForms),
            'disable_forms' => array_map(static fn (FormInterface $form) => $form->createView(), $disableForms),
        ]);
        $response->setStatusCode($statusCode);

        return $response;
    }

    private function inviteForm(): FormInterface
    {
        return $this->forms->createNamedBuilder('invite', FormType::class, [], [
            'action' => $this->generateUrl('admin_accounts_invite'),
            'method' => 'POST',
            'csrf_token_id' => 'admin_account_invite',
        ])
            ->add('email', EmailType::class, [
                'label' => 'Email address',
                'constraints' => [
                    new Assert\NotBlank(message: 'Enter an email address.'),
                    new Assert\Email(message: 'Enter a valid email address.'),
                    new Assert\Length(max: 254, maxMessage: 'Email address must be 254 characters or fewer.'),
                ],
                'attr' => ['autocomplete' => 'email', 'maxlength' => 254],
            ])
            ->add('submit', SubmitType::class, ['label' => 'Send invitation'])
            ->getForm();
    }

    private function provisionForm(): FormInterface
    {
        return $this->forms->createNamedBuilder('provision', FormType::class, [], [
            'action' => $this->generateUrl('admin_accounts_provision'),
            'method' => 'POST',
            'csrf_token_id' => 'admin_account_provision',
        ])
            ->add('email', EmailType::class, [
                'label' => 'Email address',
                'constraints' => [
                    new Assert\NotBlank(message: 'Enter an email address.'),
                    new Assert\Email(message: 'Enter a valid email address.'),
                    new Assert\Length(max: 254, maxMessage: 'Email address must be 254 characters or fewer.'),
                ],
                'attr' => ['autocomplete' => 'email', 'maxlength' => 254],
            ])
            ->add('password', PasswordType::class, [
                'label' => 'Initial password',
                'help' => 'Use a strong password with at least 12 characters.',
                'constraints' => [
                    new Assert\NotBlank(message: 'Enter a password.'),
                    new Assert\Regex(
                        pattern: '/\A[\s\S]{12,1024}\z/',
                        message: 'Use a strong password with at least 12 characters.',
                    ),
                    new Assert\NotCompromisedPassword(
                        message: 'This password has appeared in a data breach. Please choose a different password.',
                    ),
                ],
                'attr' => ['autocomplete' => 'new-password', 'maxlength' => 1024],
            ])
            ->add('submit', SubmitType::class, ['label' => 'Provision account'])
            ->getForm();
    }

    private function emailForm(LocalAccount $account): FormInterface
    {
        $id = $account->getId();

        if ($id === null) {
            throw new LogicException('An account must be persisted before its email can be updated.');
        }

        return $this->forms->createNamedBuilder('email_'.$id, FormType::class, [], [
            'action' => $this->generateUrl('admin_accounts_update_email', ['id' => $id]),
            'method' => 'POST',
            'csrf_token_id' => 'admin_account_email_'.$id,
        ])
            ->add('email', EmailType::class, [
                'label' => 'New email address',
                'constraints' => [
                    new Assert\NotBlank(message: 'Enter an email address.'),
                    new Assert\Email(message: 'Enter a valid email address.'),
                    new Assert\Length(max: 254, maxMessage: 'Email address must be 254 characters or fewer.'),
                ],
                'attr' => ['autocomplete' => 'email', 'maxlength' => 254],
            ])
            ->add('submit', SubmitType::class, ['label' => 'Update email'])
            ->getForm();
    }

    private function activationForm(LocalAccount $account): FormInterface
    {
        $id = $account->getId();

        if ($id === null) {
            throw new LogicException('An account must be persisted before it can be activated.');
        }

        return $this->forms->createNamedBuilder('activate_'.$id, FormType::class, [], [
            'action' => $this->generateUrl('admin_accounts_activate', ['id' => $id]),
            'method' => 'POST',
            'csrf_token_id' => 'admin_account_activate_'.$id,
        ])
            ->add('submit', SubmitType::class, ['label' => 'Activate account'])
            ->getForm();
    }

    private function disableForm(LocalAccount $account): FormInterface
    {
        $id = $account->getId();

        if ($id === null) {
            throw new LogicException('An account must be persisted before it can be disabled.');
        }

        return $this->forms->createNamedBuilder('disable_'.$id, FormType::class, [], [
            'action' => $this->generateUrl('admin_accounts_disable', ['id' => $id]),
            'method' => 'POST',
            'csrf_token_id' => 'admin_account_disable_'.$id,
        ])
            ->add('submit', SubmitType::class, ['label' => 'Disable account'])
            ->getForm();
    }

    private function submittedForm(FormInterface $form, ?FormInterface $submittedForm): FormInterface
    {
        return $submittedForm?->getName() === $form->getName() ? $submittedForm : $form;
    }

    private function account(int $id): LocalAccount
    {
        $account = $this->accounts->find($id);

        if (!$account instanceof LocalAccount) {
            throw $this->createNotFoundException();
        }

        return $account;
    }

    private function stringField(FormInterface $form, string $field): string
    {
        $value = $form->get($field)->getData();

        if (!is_string($value)) {
            throw new LogicException(sprintf('The %s form field must contain a string.', $field));
        }

        return $value;
    }
}
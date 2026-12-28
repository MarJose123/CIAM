<?php

declare(strict_types=1);

namespace App\Form;

use App\Identity\RegisteredOidcClientFormData;
use App\Oidc\CiamScopeRegistry;
use Symfony\Component\Form\AbstractType;
use Symfony\Component\Form\Extension\Core\Type\CheckboxType;
use Symfony\Component\Form\Extension\Core\Type\ChoiceType;
use Symfony\Component\Form\Extension\Core\Type\TextareaType;
use Symfony\Component\Form\Extension\Core\Type\TextType;
use Symfony\Component\Form\FormBuilderInterface;
use Symfony\Component\OptionsResolver\OptionsResolver;

final class RegisteredOidcClientType extends AbstractType
{
    public function __construct(private readonly CiamScopeRegistry $scopeRegistry)
    {
    }

    public function buildForm(FormBuilderInterface $builder, array $options): void
    {
        $builder
            ->add('name', TextType::class, [
                'label' => 'Application name',
                'attr' => ['maxlength' => 128, 'autocomplete' => 'off'],
            ]);

        if ($options['include_client_type']) {
            $builder->add('clientType', ChoiceType::class, [
                'label' => 'Client type',
                'choices' => [
                    'Confidential — secret stored by your server' => 'confidential',
                    'Public — no client secret' => 'public',
                ],
            ]);
        }

        $scopeChoices = [];
        foreach ($this->scopeRegistry->publicProjection()['applications'] as $application) {
            foreach ($application['scopes'] as $scope => $metadata) {
                $scopeChoices[sprintf('%s — %s — %s', $application['display_name'], $scope, $metadata['description'])] = $scope;
            }
        }

        $builder
            ->add('grantType', ChoiceType::class, [
                'label' => 'Authorization grant',
                'choices' => [
                    'Authorization Code — delegated user access' => 'authorization_code',
                    'Client Credentials — server-to-server access' => 'client_credentials',
                ],
            ])
            ->add('allowRefreshTokens', CheckboxType::class, [
                'label' => 'Allow refresh tokens (Authorization Code only)',
                'help' => 'Allows offline_access; the user must explicitly approve it on the consent screen before a refresh token is issued.',
                'required' => false,
            ])
            ->add('scopes', ChoiceType::class, [
                'label' => 'API permissions',
                'choices' => $scopeChoices,
                'multiple' => true,
                'expanded' => true,
                'required' => true,
            ])
            ->add('redirectUris', TextareaType::class, [
                'label' => 'Exact callback URIs (one per line; required for Authorization Code)',
                'required' => false,
                'empty_data' => '',
                'attr' => ['rows' => 4, 'autocomplete' => 'off'],
            ]);
    }

    public function configureOptions(OptionsResolver $resolver): void
    {
        $resolver->setDefaults([
            'data_class' => RegisteredOidcClientFormData::class,
            'csrf_token_id' => 'registered_oidc_client',
            'include_client_type' => false,
        ]);
        $resolver->setAllowedTypes('include_client_type', 'bool');
    }
}

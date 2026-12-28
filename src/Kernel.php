<?php

declare(strict_types=1);

namespace App;

use App\DependencyInjection\Compiler\OidcProtocolCompilerPass;
use App\DependencyInjection\OidcProtocolExtension;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\HttpKernel\Kernel as BaseKernel;

class Kernel extends BaseKernel
{
    use MicroKernelTrait;

    protected function build(ContainerBuilder $container): void
    {
        parent::build($container);
        $container->registerExtension(new OidcProtocolExtension());
        $container->addCompilerPass(new OidcProtocolCompilerPass());
    }

    /**
     * @return list<string> An array of allowed values for APP_ENV
     */
    private function getAllowedEnvs(): array
    {
        return ['prod', 'dev', 'test', 'performance'];
    }
}

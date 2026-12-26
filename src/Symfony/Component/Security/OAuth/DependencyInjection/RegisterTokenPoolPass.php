<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\DependencyInjection;

use Symfony\Component\DependencyInjection\ChildDefinition;
use Symfony\Component\DependencyInjection\Compiler\AbstractRecursivePass;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;

/**
 * Registers the pool the access tokens are kept in when a service references it, such as a token provider, the metadata of an authorization server or the factory of a bridge.
 *
 * The pool is a child of "cache.app", and is not registered without it. A pool the application defines under that id is left alone.
 * It must run before CachePoolPass.
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 *
 * @internal
 */
final class RegisterTokenPoolPass extends AbstractRecursivePass
{
    public const POOL = 'cache.oauth';

    protected bool $skipScalars = true;

    private bool $referenced = false;

    public function process(ContainerBuilder $container): void
    {
        if ($container->has(self::POOL) || !$container->has('cache.app')) {
            return;
        }

        parent::process($container);

        $referenced = $this->referenced;
        $this->referenced = false;

        if ($referenced) {
            $container->setDefinition(self::POOL, new ChildDefinition('cache.app'))
                ->addTag('cache.pool')
                ->addTag('kernel.test_state', ['method' => 'clear']);
        }
    }

    protected function processValue(mixed $value, bool $isRoot = false): mixed
    {
        if ($this->referenced) {
            return $value;
        }

        if ($value instanceof Reference && self::POOL === (string) $value) {
            $this->referenced = true;

            return $value;
        }

        return parent::processValue($value, $isRoot);
    }
}

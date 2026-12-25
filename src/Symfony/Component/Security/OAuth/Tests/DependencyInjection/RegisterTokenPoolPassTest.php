<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\Tests\DependencyInjection;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\DependencyInjection\Argument\ServiceClosureArgument;
use Symfony\Component\DependencyInjection\ChildDefinition;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\Security\OAuth\DependencyInjection\RegisterTokenPoolPass;

class RegisterTokenPoolPassTest extends TestCase
{
    #[DataProvider('provideReferences')]
    public function testRegistersThePoolWhenAServiceReferencesIt(\Closure $register)
    {
        $container = new ContainerBuilder();
        $container->register('cache.app', ArrayAdapter::class);
        $register($container);

        (new RegisterTokenPoolPass())->process($container);

        $pool = $container->getDefinition('cache.oauth');
        $this->assertInstanceOf(ChildDefinition::class, $pool);
        $this->assertSame('cache.app', $pool->getParent());
        $this->assertFalse($pool->isPublic());
        $this->assertSame(['cache.pool' => [[]], 'kernel.test_state' => [['method' => 'clear']]], $pool->getTags());
    }

    public static function provideReferences(): iterable
    {
        yield 'an argument' => [static fn (ContainerBuilder $container) => $container->register('app.factory', \stdClass::class)->setArguments([null, new Reference('cache.oauth', ContainerInterface::NULL_ON_INVALID_REFERENCE)])];
        yield 'a method call' => [static fn (ContainerBuilder $container) => $container->register('app.factory', \stdClass::class)->addMethodCall('setPool', [new Reference('cache.oauth')])];
        yield 'a service closure' => [static fn (ContainerBuilder $container) => $container->register('app.factory', \stdClass::class)->setArguments([new ServiceClosureArgument(new Reference('cache.oauth'))])];
        yield 'an inline definition' => [static fn (ContainerBuilder $container) => $container->register('app.factory', \stdClass::class)->setArguments([new Definition(\stdClass::class, [new Reference('cache.oauth')])])];
    }

    public function testRegistersNoPoolWhenNoServiceReferencesIt()
    {
        $container = new ContainerBuilder();
        $container->register('cache.app', ArrayAdapter::class);
        $container->register('app.factory', \stdClass::class)->setArguments([new Reference('cache.app'), 'cache.oauth']);

        (new RegisterTokenPoolPass())->process($container);

        $this->assertFalse($container->hasDefinition('cache.oauth'));
    }

    public function testRegistersNoPoolWithoutTheApplicationPool()
    {
        $container = new ContainerBuilder();
        $container->register('app.factory', \stdClass::class)->setArguments([new Reference('cache.oauth', ContainerInterface::NULL_ON_INVALID_REFERENCE)]);

        (new RegisterTokenPoolPass())->process($container);

        $this->assertFalse($container->hasDefinition('cache.oauth'));
    }

    public function testLeavesAPoolOfTheApplicationAlone()
    {
        $container = new ContainerBuilder();
        $container->register('cache.app', ArrayAdapter::class);
        $pool = $container->register('cache.oauth', ArrayAdapter::class);
        $container->register('app.factory', \stdClass::class)->setArguments([new Reference('cache.oauth')]);

        (new RegisterTokenPoolPass())->process($container);

        $this->assertSame($pool, $container->getDefinition('cache.oauth'));
    }
}

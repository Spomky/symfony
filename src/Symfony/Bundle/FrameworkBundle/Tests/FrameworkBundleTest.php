<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Bundle\FrameworkBundle\Tests;

use PHPUnit\Framework\TestCase;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\UndefinedExtensionHandler;

class FrameworkBundleTest extends TestCase
{
    public function testNamesThePackageOfTheSecurityOAuthConfiguration()
    {
        $container = new ContainerBuilder();
        $container->setParameter('kernel.debug', false);

        (new FrameworkBundle())->build($container);

        $this->assertSame('symfony/security-oauth', UndefinedExtensionHandler::getPackages($container)['security_oauth'] ?? null);
    }
}

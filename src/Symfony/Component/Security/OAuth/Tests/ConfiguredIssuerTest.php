<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\Tests;

use PHPUnit\Framework\TestCase;
use Symfony\Component\Security\OAuth\ConfiguredIssuer;

class ConfiguredIssuerTest extends TestCase
{
    public function testReturnsTheConfiguredIssuer()
    {
        $this->assertSame('https://auth.example.com', (new ConfiguredIssuer('https://auth.example.com'))->getIssuer());
    }
}

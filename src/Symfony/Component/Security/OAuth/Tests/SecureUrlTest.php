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

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Security\OAuth\SecureUrl;

class SecureUrlTest extends TestCase
{
    #[DataProvider('provideSecureUrls')]
    public function testAcceptsHttpsAndHttpOnALoopbackHost(string $url)
    {
        $this->assertTrue(SecureUrl::isSecure($url));
    }

    public static function provideSecureUrls(): iterable
    {
        yield 'HTTPS' => ['https://as.example.com/token'];
        yield 'HTTPS in capitals' => ['HTTPS://as.example.com/token'];
        yield 'localhost' => ['http://localhost:8080/token'];
        yield 'localhost in capitals' => ['http://LOCALHOST/token'];
        yield 'IPv4 loopback' => ['http://127.0.0.1/token'];
        yield 'IPv6 loopback' => ['http://[::1]:8080/token'];
        yield 'a name under localhost' => ['http://idp.localhost/token'];
    }

    #[DataProvider('provideInsecureUrls')]
    public function testRefusesAnyOtherUrl(string $url)
    {
        $this->assertFalse(SecureUrl::isSecure($url));
    }

    public static function provideInsecureUrls(): iterable
    {
        yield 'HTTP' => ['http://as.example.com/token'];
        yield 'a host starting like localhost' => ['http://localhost.example.com/token'];
        yield 'a host ending like localhost' => ['http://evillocalhost/token'];
        yield 'another IPv4 address' => ['http://127.0.0.2/token'];
        yield 'no scheme' => ['as.example.com/token'];
        yield 'not a URL' => ['http:///token'];
    }
}

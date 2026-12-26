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
use Symfony\Component\Security\OAuth\ConfiguredIssuer;

class ConfiguredIssuerTest extends TestCase
{
    public function testReturnsTheConfiguredIssuer()
    {
        $this->assertSame('https://auth.example.com', (new ConfiguredIssuer('https://auth.example.com'))->getIssuer());
    }

    /**
     * The "jwt_bearer" grant names its audience with it too, which RFC 7523, Section 3 does not restrict to an issuer identifier.
     */
    public function testKeepsAnAudienceThatIsNotAnIssuerIdentifier()
    {
        $this->assertSame('https://auth.example.com/token?realm=acme', (new ConfiguredIssuer('https://auth.example.com/token?realm=acme'))->getIssuer());
    }

    #[DataProvider('provideIssuerIdentifiers')]
    public function testRecognizesAnIssuerIdentifier(string $issuer)
    {
        $this->assertTrue(ConfiguredIssuer::isIssuerIdentifier($issuer));
    }

    public static function provideIssuerIdentifiers(): iterable
    {
        yield 'HTTPS' => ['https://auth.example.com'];
        yield 'HTTPS with a path' => ['https://auth.example.com/realms/acme'];
        yield 'HTTPS with a trailing slash' => ['https://auth.example.com/'];
        yield 'HTTPS with a port' => ['https://auth.example.com:8443'];
        yield 'HTTPS in capitals' => ['HTTPS://auth.example.com'];
        yield 'localhost' => ['http://localhost:8080'];
        yield 'IPv4 loopback' => ['http://127.0.0.1'];
        yield 'IPv6 loopback' => ['http://[::1]:8080/'];
        yield 'a name under localhost' => ['http://idp.localhost'];
    }

    #[DataProvider('provideValuesThatAreNotIssuerIdentifiers')]
    public function testRecognizesAValueThatIsNotAnIssuerIdentifier(string $issuer)
    {
        $this->assertFalse(ConfiguredIssuer::isIssuerIdentifier($issuer));
    }

    public static function provideValuesThatAreNotIssuerIdentifiers(): iterable
    {
        yield 'empty' => [''];
        yield 'relative' => ['auth.example.com'];
        yield 'a path' => ['/realms/acme'];
        yield 'HTTP' => ['http://auth.example.com'];
        yield 'another scheme' => ['ftp://auth.example.com'];
        yield 'a query' => ['https://auth.example.com/?tenant=acme'];
        yield 'an empty query' => ['https://auth.example.com/?'];
        yield 'a fragment' => ['https://auth.example.com/#acme'];
        yield 'an empty fragment' => ['https://auth.example.com#'];
        yield 'not a URL' => ['https://'];
    }
}

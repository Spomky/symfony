<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\Http\Tests\OAuth2\ClientAuthentication;

use Jose\Component\Core\JWK;
use Jose\Component\Signature\Algorithm\HS256;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\IgnoreDeprecations;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\JsonMockResponse;
use Symfony\Component\Security\Http\OAuth2\ClientAuthentication\ClientSecretJwt;
use Symfony\Component\Security\Http\Oidc\OidcDiscovery;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientAuthenticationInterface;

#[Group('legacy')]
#[IgnoreDeprecations]
class ClientSecretJwtTest extends TestCase
{
    private const CLIENT_SECRET = 'a-client-secret-of-thirty-two-by';

    /**
     * The discovery is still accepted, and the issuer it announces is still the audience.
     */
    public function testNamesTheIssuerTheDiscoveryAnnouncesAsAudience()
    {
        $clientAuthentication = new ClientSecretJwt(self::CLIENT_SECRET, 'HS256', 60, null, self::createDiscovery('https://provider.example.com/'));

        $options = $clientAuthentication->authenticate('test-client-id', 'https://provider.example.com/token', ['body' => []]);

        [$header, $payload, $signature] = explode('.', $options['body']['client_assertion']);
        $this->assertSame(ClientSecretJwt::ASSERTION_TYPE, $options['body']['client_assertion_type']);
        $this->assertSame('https://provider.example.com/', json_decode(self::decodeBase64Url($payload), true)['aud']);
        $this->assertSame(ClientSecretJwt::EXPLICIT_TYPE, json_decode(self::decodeBase64Url($header), true)['typ']);
        $this->assertTrue((new HS256())->verify(new JWK(['kty' => 'oct', 'k' => rtrim(strtr(base64_encode(self::CLIENT_SECRET), '+/', '-_'), '=')]), $header.'.'.$payload, self::decodeBase64Url($signature)));
    }

    /**
     * The deprecated name gets the deprecation of the class it aliases, and the token endpoint until 9.0.
     */
    #[DataProvider('provideConstructionsWithoutADiscovery')]
    public function testNamesTheTokenEndpointWithoutADiscovery(\Closure $construct)
    {
        $this->expectUserDeprecationMessage('Since symfony/security-oauth 8.3: Not passing an issuer to "Symfony\Component\Security\OAuth\ClientAuthentication\ClientSecretJwt" is deprecated, as RFC 10070 forbids the token endpoint as the audience of a client assertion. The issuer will be required in 9.0.');

        $options = $construct()->authenticate('test-client-id', 'https://provider.example.com/token', ['body' => []]);

        [$header, $payload] = explode('.', $options['body']['client_assertion']);
        $this->assertSame('https://provider.example.com/token', json_decode(self::decodeBase64Url($payload), true)['aud']);
        $this->assertArrayNotHasKey('typ', json_decode(self::decodeBase64Url($header), true));
    }

    public static function provideConstructionsWithoutADiscovery(): iterable
    {
        yield 'the argument omitted' => [static fn (): ClientSecretJwt => new ClientSecretJwt(self::CLIENT_SECRET)];
        yield 'null' => [static fn (): ClientSecretJwt => new ClientSecretJwt(self::CLIENT_SECRET, 'HS256', 60, null, null)];
    }

    public function testNamesAnIssuerGivenAsAString()
    {
        $clientAuthentication = new ClientSecretJwt(self::CLIENT_SECRET, 'HS256', 60, null, 'https://provider.example.com/');

        $options = $clientAuthentication->authenticate('test-client-id', 'https://provider.example.com/token', ['body' => []]);

        [$header, $payload] = explode('.', $options['body']['client_assertion']);
        $this->assertSame('https://provider.example.com/', json_decode(self::decodeBase64Url($payload), true)['aud']);
        $this->assertSame(ClientSecretJwt::EXPLICIT_TYPE, json_decode(self::decodeBase64Url($header), true)['typ']);
    }

    public function testIsAClientAuthenticationReportingItsMethod()
    {
        $clientAuthentication = new ClientSecretJwt(self::CLIENT_SECRET, 'HS256', 60, null, 'https://provider.example.com/');

        $this->assertInstanceOf(ClientAuthenticationInterface::class, $clientAuthentication);
        $this->assertInstanceOf('Symfony\Component\Security\Http\OAuth2\ClientAuthentication\ClientAuthenticationInterface', $clientAuthentication);
        $this->assertSame('client_secret_jwt', $clientAuthentication->getMethod());
    }

    public function testRejectsAnAsymmetricAlgorithm()
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('The "RS256" algorithm cannot sign a "client_secret_jwt" client assertion.');

        new ClientSecretJwt(self::CLIENT_SECRET, 'RS256');
    }

    private static function createDiscovery(string $announcedIssuer): OidcDiscovery
    {
        return new OidcDiscovery(
            new MockHttpClient(new JsonMockResponse(['issuer' => $announcedIssuer])),
            new ArrayAdapter(),
            'https://provider.example.com/.well-known/openid-configuration',
            'https://provider.example.com',
        );
    }

    private static function decodeBase64Url(string $value): string
    {
        return base64_decode(strtr($value, '-_', '+/'));
    }
}

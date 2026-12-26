<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\Tests\ClientAuthentication;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientAuthenticationFactory;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientSecretBasic;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientSecretJwt;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientSecretPost;
use Symfony\Component\Security\OAuth\ClientAuthentication\NoClientAuthentication;
use Symfony\Component\Security\OAuth\ClientAuthentication\PrivateKeyJwt;
use Symfony\Component\Security\OAuth\ClientAuthentication\SelfSignedTlsClientAuth;
use Symfony\Component\Security\OAuth\ClientAuthentication\TlsClientAuth;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;

class ClientAuthenticationFactoryTest extends TestCase
{
    private const JWK = [
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => '0QEAsI1wGI-dmYatdUZoWSRWggLEpyzopuhwk-YUnA4',
        'y' => 'KYl-qyZ26HobuYwlQh-r0iHX61thfP82qqEku7i0woo',
        'd' => 'iA_TV2zvftni_9aFAQwFO_9aypfJFCSpcCyevDvz220',
    ];

    /**
     * 64 bytes, long enough for every MAC algorithm.
     */
    private const SECRET = 'a-client-secret-of-sixty-four-bytes-long-enough-for-hs512-keying';

    private const TOKEN_ENDPOINT = 'https://auth.example.com/token';

    private const ISSUER = 'https://auth.example.com';

    #[DataProvider('provideMethods')]
    public function testCreatesEachMethod(string $name, array $options, string $class)
    {
        $clientAuthentication = (new ClientAuthenticationFactory())->create($name, $options, self::ISSUER);

        $this->assertInstanceOf($class, $clientAuthentication);
        $this->assertSame($name, $clientAuthentication->getMethod());
    }

    public static function provideMethods(): iterable
    {
        yield 'client_secret_basic' => ['client_secret_basic', ['secret' => 'secret'], ClientSecretBasic::class];
        yield 'client_secret_post' => ['client_secret_post', ['secret' => 'secret'], ClientSecretPost::class];
        yield 'none' => ['none', [], NoClientAuthentication::class];
        yield 'client_secret_jwt' => ['client_secret_jwt', ['secret' => self::SECRET, 'algorithm' => 'HS256', 'lifetime' => 60], ClientSecretJwt::class];
        yield 'private_key_jwt' => ['private_key_jwt', ['key' => json_encode(self::JWK), 'algorithm' => 'ES256', 'lifetime' => 60], PrivateKeyJwt::class];
        yield 'tls_client_auth' => ['tls_client_auth', [], TlsClientAuth::class];
        yield 'self_signed_tls_client_auth' => ['self_signed_tls_client_auth', [], SelfSignedTlsClientAuth::class];
    }

    public function testSendsTheSecret()
    {
        $factory = new ClientAuthenticationFactory();

        $this->assertSame('client:secret', $factory->create('client_secret_basic', ['secret' => 'secret'])->authenticate('client', self::TOKEN_ENDPOINT, [])['auth_basic']);
        $this->assertSame('secret', $factory->create('client_secret_post', ['secret' => 'secret'])->authenticate('client', self::TOKEN_ENDPOINT, [])['body']['client_secret']);
    }

    #[DataProvider('provideAssertions')]
    #[RequiresPhpExtension('openssl')]
    public function testSignsTheAssertionWithItsOptions(string $name, array $options, string $algorithm, int $lifetime)
    {
        $clock = new MockClock('2026-12-25 10:00:00');

        $assertion = (new ClientAuthenticationFactory($clock))->create($name, $options, self::ISSUER)->authenticate('client', self::TOKEN_ENDPOINT, [])['body']['client_assertion'];
        $claims = self::decode($assertion, 1);

        $this->assertSame($algorithm, self::decode($assertion, 0)['alg']);
        $this->assertSame($clock->now()->getTimestamp(), $claims['iat']);
        $this->assertSame($lifetime, $claims['exp'] - $claims['iat']);
    }

    public static function provideAssertions(): iterable
    {
        $key = json_encode(self::JWK);

        yield 'client_secret_jwt' => ['client_secret_jwt', ['secret' => self::SECRET, 'algorithm' => 'HS256', 'lifetime' => 60], 'HS256', 60];
        yield 'client_secret_jwt with other options' => ['client_secret_jwt', ['secret' => self::SECRET, 'algorithm' => 'HS512', 'lifetime' => 30], 'HS512', 30];
        yield 'private_key_jwt' => ['private_key_jwt', ['key' => $key, 'algorithm' => 'ES256', 'lifetime' => 60], 'ES256', 60];
        yield 'private_key_jwt with another lifetime' => ['private_key_jwt', ['key' => $key, 'algorithm' => 'ES256', 'lifetime' => 30], 'ES256', 30];
    }

    /**
     * RFC 10070, Section 4: the audience of a client assertion is the issuer identifier and nothing else, explicitly typed.
     */
    #[DataProvider('provideAssertionMethods')]
    #[RequiresPhpExtension('openssl')]
    public function testNamesTheIssuerAsTheAudienceOfTheAssertion(string $name, array $options)
    {
        $assertion = (new ClientAuthenticationFactory())->create($name, $options, 'https://auth.example.com/realms/acme')->authenticate('client', self::TOKEN_ENDPOINT, [])['body']['client_assertion'];

        $this->assertSame('https://auth.example.com/realms/acme', self::decode($assertion, 1)['aud']);
        $this->assertSame('client-authentication+jwt', self::decode($assertion, 0)['typ']);
    }

    #[DataProvider('provideAssertionMethods')]
    public function testRefusesAnAssertionMethodWithoutIssuer(string $name, array $options)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(\sprintf('The OAuth "%s" client authentication method requires the "issuer" option of the client.', $name));

        (new ClientAuthenticationFactory())->create($name, $options);
    }

    /**
     * An env var is only read at runtime, so the configuration could not check the issuer it gives.
     */
    #[DataProvider('provideAssertionMethodsAndValuesThatAreNotIssuerIdentifiers')]
    public function testRefusesAnIssuerThatIsNotAnIssuerIdentifier(string $name, array $options, string $issuer)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(\sprintf('The OAuth issuer "%s" is not an issuer identifier, an HTTPS URL without query nor fragment (RFC 8414, Section 2).', $issuer));

        (new ClientAuthenticationFactory())->create($name, $options, $issuer);
    }

    public static function provideAssertionMethodsAndValuesThatAreNotIssuerIdentifiers(): iterable
    {
        foreach (self::provideAssertionMethods() as $method => [$name, $options]) {
            yield $method.' over HTTP' => [$name, $options, 'http://auth.example.com'];
            yield $method.' with a query' => [$name, $options, 'https://auth.example.com/?tenant=acme'];
            yield $method.' with a fragment' => [$name, $options, 'https://auth.example.com/#acme'];
        }
    }

    public static function provideAssertionMethods(): iterable
    {
        yield 'client_secret_jwt' => ['client_secret_jwt', ['secret' => self::SECRET, 'algorithm' => 'HS256', 'lifetime' => 60]];
        yield 'private_key_jwt' => ['private_key_jwt', ['key' => json_encode(self::JWK), 'algorithm' => 'ES256', 'lifetime' => 60]];
    }

    #[DataProvider('provideMethodsWithoutAssertion')]
    public function testCreatesTheOtherMethodsWithoutIssuer(string $name, array $options, string $class)
    {
        $this->assertInstanceOf($class, (new ClientAuthenticationFactory())->create($name, $options));
    }

    public static function provideMethodsWithoutAssertion(): iterable
    {
        foreach (self::provideMethods() as $method => $arguments) {
            if (!\in_array($method, ['client_secret_jwt', 'private_key_jwt'], true)) {
                yield $method => $arguments;
            }
        }
    }

    public function testRefusesAMethodOfAnotherFactory()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The OAuth "attest_jwt_client_auth" client authentication method is not created by this factory.');

        (new ClientAuthenticationFactory())->create('attest_jwt_client_auth', []);
    }

    private static function decode(string $jwt, int $part): array
    {
        return json_decode(base64_decode(strtr(explode('.', $jwt)[$part], '-_', '+/')), true, 512, \JSON_THROW_ON_ERROR);
    }
}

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

    #[DataProvider('provideMethods')]
    public function testCreatesEachMethod(string $name, array $options, string $class)
    {
        $clientAuthentication = (new ClientAuthenticationFactory())->create($name, $options);

        $this->assertInstanceOf($class, $clientAuthentication);
        $this->assertSame($name, $clientAuthentication->getMethod());
    }

    public static function provideMethods(): iterable
    {
        yield 'client_secret_basic' => ['client_secret_basic', ['secret' => 'secret'], ClientSecretBasic::class];
        yield 'client_secret_post' => ['client_secret_post', ['secret' => 'secret'], ClientSecretPost::class];
        yield 'none' => ['none', [], NoClientAuthentication::class];
        yield 'client_secret_jwt' => ['client_secret_jwt', ['secret' => self::SECRET, 'algorithm' => 'HS256', 'lifetime' => 60, 'audience' => null], ClientSecretJwt::class];
        yield 'private_key_jwt' => ['private_key_jwt', ['key' => json_encode(self::JWK), 'algorithm' => 'ES256', 'lifetime' => 60, 'audience' => null], PrivateKeyJwt::class];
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
    public function testSignsTheAssertionWithItsOptions(string $name, array $options, string $algorithm, int $lifetime, string $audience)
    {
        $clock = new MockClock('2026-12-25 10:00:00');

        $assertion = (new ClientAuthenticationFactory($clock))->create($name, $options)->authenticate('client', self::TOKEN_ENDPOINT, [])['body']['client_assertion'];
        $claims = self::decode($assertion, 1);

        $this->assertSame($algorithm, self::decode($assertion, 0)['alg']);
        $this->assertSame($clock->now()->getTimestamp(), $claims['iat']);
        $this->assertSame($lifetime, $claims['exp'] - $claims['iat']);
        $this->assertSame($audience, $claims['aud']);
    }

    public static function provideAssertions(): iterable
    {
        $key = json_encode(self::JWK);

        yield 'client_secret_jwt naming the token endpoint' => ['client_secret_jwt', ['secret' => self::SECRET, 'algorithm' => 'HS256', 'lifetime' => 60, 'audience' => null], 'HS256', 60, self::TOKEN_ENDPOINT];
        yield 'client_secret_jwt' => ['client_secret_jwt', ['secret' => self::SECRET, 'algorithm' => 'HS512', 'lifetime' => 30, 'audience' => 'https://auth.example.com'], 'HS512', 30, 'https://auth.example.com'];
        yield 'private_key_jwt naming the token endpoint' => ['private_key_jwt', ['key' => $key, 'algorithm' => 'ES256', 'lifetime' => 60, 'audience' => null], 'ES256', 60, self::TOKEN_ENDPOINT];
        yield 'private_key_jwt naming the issuer' => ['private_key_jwt', ['key' => $key, 'algorithm' => 'ES256', 'lifetime' => 30, 'audience' => 'https://auth.example.com'], 'ES256', 30, 'https://auth.example.com'];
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

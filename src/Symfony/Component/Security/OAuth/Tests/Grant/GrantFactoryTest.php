<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\Tests\Grant;

use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;
use Symfony\Component\Security\OAuth\Grant\ClientCredentialsGrant;
use Symfony\Component\Security\OAuth\Grant\GrantFactory;
use Symfony\Component\Security\OAuth\Grant\JwtBearerGrant;

class GrantFactoryTest extends TestCase
{
    private const JWK = [
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => '0QEAsI1wGI-dmYatdUZoWSRWggLEpyzopuhwk-YUnA4',
        'y' => 'KYl-qyZ26HobuYwlQh-r0iHX61thfP82qqEku7i0woo',
        'd' => 'iA_TV2zvftni_9aFAQwFO_9aypfJFCSpcCyevDvz220',
    ];

    private const TOKEN_ENDPOINT = 'https://auth.example.com/token';

    public function testCreatesAClientCredentialsGrant()
    {
        $grant = (new GrantFactory())->create('client_credentials', ['scopes' => [], 'resources' => [], 'parameters' => []]);

        $this->assertInstanceOf(ClientCredentialsGrant::class, $grant);
        $this->assertSame([], $grant->getParameters(self::TOKEN_ENDPOINT));
    }

    public function testCreatesAClientCredentialsGrantWithItsOptions()
    {
        $grant = (new GrantFactory())->create('client_credentials', ['scopes' => ['invoices:read', 'invoices:write'], 'resources' => ['https://invoices.example.com/'], 'parameters' => ['audience' => 'invoices']]);

        $this->assertSame(['scope' => 'invoices:read invoices:write', 'resource' => ['https://invoices.example.com/'], 'audience' => 'invoices'], $grant->getParameters(self::TOKEN_ENDPOINT));
    }

    public function testCreatesAJwtBearerGrantNamingTheTokenEndpoint()
    {
        $grant = (new GrantFactory())->create('jwt_bearer', ['key' => json_encode(self::JWK), 'issuer' => 'issuer', 'subject' => null, 'scopes' => [], 'claims' => [], 'parameters' => [], 'algorithm' => 'ES256', 'lifetime' => 60, 'audience' => null]);

        $this->assertInstanceOf(JwtBearerGrant::class, $grant);
        $this->assertSame(['assertion' => ['iss' => 'issuer', 'aud' => self::TOKEN_ENDPOINT]], $grant->getStableParameters(self::TOKEN_ENDPOINT));
    }

    #[RequiresPhpExtension('openssl')]
    public function testCreatesAJwtBearerGrantWithItsOptions()
    {
        $clock = new MockClock('2026-12-25 10:00:00');
        $grant = (new GrantFactory($clock))->create('jwt_bearer', [
            'key' => json_encode(self::JWK),
            'issuer' => 'sa@project.iam.gserviceaccount.com',
            'subject' => 'user@example.com',
            'scopes' => ['read'],
            'claims' => ['scope' => 'https://www.googleapis.com/auth/gmail.send'],
            'parameters' => ['audience' => 'gmail'],
            'algorithm' => 'ES256',
            'lifetime' => 30,
            'audience' => 'https://oauth2.googleapis.com/token',
        ]);

        $this->assertSame([
            'assertion' => ['iss' => 'sa@project.iam.gserviceaccount.com', 'sub' => 'user@example.com', 'aud' => 'https://oauth2.googleapis.com/token', 'scope' => 'https://www.googleapis.com/auth/gmail.send'],
            'scope' => 'read',
            'audience' => 'gmail',
        ], $grant->getStableParameters(self::TOKEN_ENDPOINT));

        $assertion = $grant->getParameters(self::TOKEN_ENDPOINT)['assertion'];
        $claims = self::decode($assertion, 1);

        $this->assertSame('ES256', self::decode($assertion, 0)['alg']);
        $this->assertSame($clock->now()->getTimestamp(), $claims['iat']);
        $this->assertSame(30, $claims['exp'] - $claims['iat']);
    }

    public function testRefusesAGrantOfAnotherFactory()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The OAuth "token_exchange" grant is not created by this factory.');

        (new GrantFactory())->create('token_exchange', []);
    }

    private static function decode(string $jwt, int $part): array
    {
        return json_decode(base64_decode(strtr(explode('.', $jwt)[$part], '-_', '+/')), true, 512, \JSON_THROW_ON_ERROR);
    }
}

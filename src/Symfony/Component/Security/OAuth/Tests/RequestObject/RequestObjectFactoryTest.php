<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\Tests\RequestObject;

use Jose\Component\Core\JWK;
use Jose\Component\Signature\Algorithm\ES256;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;
use Symfony\Bridge\PhpUnit\ClockMock;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;
use Symfony\Component\Security\OAuth\RequestObject\RequestObjectFactory;

#[RequiresPhpExtension('openssl')]
class RequestObjectFactoryTest extends TestCase
{
    private const PRIVATE_JWK = [
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => '0QEAsI1wGI-dmYatdUZoWSRWggLEpyzopuhwk-YUnA4',
        'y' => 'KYl-qyZ26HobuYwlQh-r0iHX61thfP82qqEku7i0woo',
        'd' => 'iA_TV2zvftni_9aFAQwFO_9aypfJFCSpcCyevDvz220',
    ];

    public function testTypesTheRequestObject()
    {
        $requestObject = $this->createFactory()->createRequestObject('my-client', 'https://provider.example.com', []);

        $this->assertSame(['alg' => 'ES256', 'typ' => 'oauth-authz-req+jwt'], self::decodeHeader($requestObject));
    }

    public function testNamesTheKeyWhenItHasAnIdentifier()
    {
        $factory = new RequestObjectFactory(new JWK(self::PRIVATE_JWK + ['kid' => 'key-1']), 'ES256', new MockClock('2026-12-27 10:00:00'));

        $requestObject = $factory->createRequestObject('my-client', 'https://provider.example.com', []);

        $this->assertSame(['alg' => 'ES256', 'typ' => 'oauth-authz-req+jwt', 'kid' => 'key-1'], self::decodeHeader($requestObject));
    }

    public function testNamesTheClientAndTheAuthorizationServerAndDatesTheRequestObject()
    {
        $requestObject = $this->createFactory()->createRequestObject('my-client', 'https://provider.example.com', []);

        $claims = self::decodePayload($requestObject);
        $now = strtotime('2026-12-27 10:00:00 UTC');
        $this->assertSame('my-client', $claims['iss']);
        $this->assertSame('my-client', $claims['client_id']);
        $this->assertSame('https://provider.example.com', $claims['aud']);
        $this->assertSame($now, $claims['iat']);
        $this->assertSame($now, $claims['nbf']);
        $this->assertSame($now + 300, $claims['exp']);
        $this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $claims['jti']);
    }

    #[Group('time-sensitive')]
    public function testDatesTheRequestObjectWithTheCurrentTimeWithoutAClock()
    {
        ClockMock::withClockMock(strtotime('2026-12-27 10:00:00 UTC'));

        $requestObject = (new RequestObjectFactory(new JWK(self::PRIVATE_JWK), 'ES256'))->createRequestObject('my-client', 'https://provider.example.com', []);

        $this->assertSame(strtotime('2026-12-27 10:00:00 UTC'), self::decodePayload($requestObject)['iat']);
    }

    public function testEachRequestObjectIsSingleUse()
    {
        $factory = $this->createFactory();

        $first = self::decodePayload($factory->createRequestObject('my-client', 'https://provider.example.com', []));
        $second = self::decodePayload($factory->createRequestObject('my-client', 'https://provider.example.com', []));

        $this->assertNotSame($first['jti'], $second['jti']);
    }

    public function testCarriesTheParametersOfTheAuthorizationRequest()
    {
        $parameters = [
            'response_type' => 'code',
            'redirect_uri' => 'https://client.example.com/callback',
            'scope' => 'openid profile',
            'state' => 'a-state',
            'nonce' => 'a-nonce',
            'code_challenge' => 'a-challenge',
            'code_challenge_method' => 'S256',
            'max_age' => 3600,
        ];

        $claims = self::decodePayload($this->createFactory()->createRequestObject('my-client', 'https://provider.example.com', $parameters));

        $this->assertSame($parameters, array_intersect_key($claims, $parameters));
    }

    public function testWritesAListAsAJsonArray()
    {
        $requestObject = $this->createFactory()->createRequestObject('my-client', 'https://provider.example.com', ['resource' => ['https://api.example.com', 'https://other.example.com']]);

        $this->assertSame(['https://api.example.com', 'https://other.example.com'], self::decodePayload($requestObject)['resource']);
    }

    public function testAParameterCannotReplaceARegisteredClaim()
    {
        $requestObject = $this->createFactory()->createRequestObject('my-client', 'https://provider.example.com', [
            'iss' => 'another-client',
            'aud' => 'https://attacker.example.com',
            'client_id' => 'another-client',
            'exp' => 4102444800,
            'state' => 'a-state',
        ]);

        $claims = self::decodePayload($requestObject);
        $this->assertSame('my-client', $claims['iss']);
        $this->assertSame('https://provider.example.com', $claims['aud']);
        $this->assertSame('my-client', $claims['client_id']);
        $this->assertSame(strtotime('2026-12-27 10:05:00 UTC'), $claims['exp']);
        $this->assertSame('a-state', $claims['state']);
    }

    public function testSignsTheRequestObjectWithThePrivateKey()
    {
        $requestObject = $this->createFactory()->createRequestObject('my-client', 'https://provider.example.com', ['state' => 'a-state']);

        [$header, $payload, $signature] = explode('.', $requestObject);
        $publicKey = new JWK(array_diff_key(self::PRIVATE_JWK, ['d' => null]));
        $this->assertTrue((new ES256())->verify($publicKey, $header.'.'.$payload, self::decodeBase64Url($signature)));
    }

    public function testRejectsAPublicKey()
    {
        $publicKey = new JWK(array_diff_key(self::PRIVATE_JWK, ['d' => null]));

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('A request object must be signed with the private key of the client, and the given JWK has no "d" parameter. It is the public key.');

        new RequestObjectFactory($publicKey, 'ES256');
    }

    #[DataProvider('provideAlgorithmsThatCannotSign')]
    public function testRejectsAnAlgorithmThatIsNotAsymmetric(string $algorithm)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(\sprintf('The "%s" algorithm cannot sign a request object. Use one of "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512".', $algorithm));

        new RequestObjectFactory(new JWK(self::PRIVATE_JWK), $algorithm);
    }

    public static function provideAlgorithmsThatCannotSign(): iterable
    {
        yield 'a MAC algorithm' => ['HS256'];
        yield 'no signature' => ['none'];
        yield 'an unknown algorithm' => ['ES256K'];
    }

    public function testRejectsAKeyOfTheWrongType()
    {
        $rsaKey = new JWK(['kty' => 'RSA', 'n' => 'xGkQ', 'e' => 'AQAB', 'd' => 'Vh6-Q']);

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "ES256" algorithm signs with a key of the "EC" type, and the given JWK is of the "RSA" type.');

        new RequestObjectFactory($rsaKey, 'ES256');
    }

    public function testRejectsASymmetricKey()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "PS256" algorithm signs with a key of the "RSA" type, and the given JWK is of the "oct" type.');

        new RequestObjectFactory(new JWK(['kty' => 'oct', 'k' => 'c2VjcmV0']), 'PS256');
    }

    public function testRejectsAKeyOnTheWrongCurve()
    {
        $onP384 = new JWK(['kty' => 'EC', 'crv' => 'P-384'] + array_diff_key(self::PRIVATE_JWK, ['kty' => null, 'crv' => null]));

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "ES256" algorithm signs with a key on the "P-256" curve (RFC 7518, Section 3.4), and the given JWK is on the "P-384" curve.');

        new RequestObjectFactory($onP384, 'ES256');
    }

    public function testAcceptsAnRsaKeyUnderAnRsaAlgorithm()
    {
        $this->expectNotToPerformAssertions();

        new RequestObjectFactory(new JWK(['kty' => 'RSA', 'n' => 'xGkQ', 'e' => 'AQAB', 'd' => 'Vh6-Q']), 'PS256');
    }

    private function createFactory(): RequestObjectFactory
    {
        return new RequestObjectFactory(new JWK(self::PRIVATE_JWK), 'ES256', new MockClock('2026-12-27 10:00:00'));
    }

    private static function decodeHeader(string $jwt): array
    {
        return json_decode(self::decodeBase64Url(explode('.', $jwt)[0]), true, flags: \JSON_THROW_ON_ERROR);
    }

    private static function decodePayload(string $jwt): array
    {
        return json_decode(self::decodeBase64Url(explode('.', $jwt)[1]), true, flags: \JSON_THROW_ON_ERROR);
    }

    private static function decodeBase64Url(string $value): string
    {
        return base64_decode(strtr($value, '-_', '+/').str_repeat('=', 3 - (3 + \strlen($value)) % 4));
    }
}

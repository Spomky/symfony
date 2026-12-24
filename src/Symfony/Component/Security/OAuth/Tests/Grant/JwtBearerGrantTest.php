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

use Jose\Component\Core\JWK;
use Jose\Component\Signature\Algorithm\ES256;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;
use Symfony\Component\Security\OAuth\Exception\LogicException;
use Symfony\Component\Security\OAuth\Grant\JwtBearerGrant;
use Symfony\Component\Security\OAuth\IssuerProviderInterface;

#[RequiresPhpExtension('openssl')]
class JwtBearerGrantTest extends TestCase
{
    private const PRIVATE_JWK = [
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => '0QEAsI1wGI-dmYatdUZoWSRWggLEpyzopuhwk-YUnA4',
        'y' => 'KYl-qyZ26HobuYwlQh-r0iHX61thfP82qqEku7i0woo',
        'd' => 'iA_TV2zvftni_9aFAQwFO_9aypfJFCSpcCyevDvz220',
    ];

    public function testHasTheGrantTypeOfRfc7523()
    {
        $this->assertSame('urn:ietf:params:oauth:grant-type:jwt-bearer', JwtBearerGrant::GRANT_TYPE);
        $this->assertSame(JwtBearerGrant::GRANT_TYPE, $this->createGrant()->getGrantType());
    }

    public function testSendsASignedAssertionAndNothingElse()
    {
        $parameters = $this->createGrant()->getParameters('https://as.example.com/token');

        $this->assertSame(['assertion'], array_keys($parameters));
        [$header, $payload, $signature] = explode('.', $parameters['assertion']);
        $this->assertTrue((new ES256())->verify((new JWK(self::PRIVATE_JWK))->toPublic(), $header.'.'.$payload, self::decodeBase64Url($signature)));
    }

    public function testNamesTheIssuerTheSubjectAndTheTokenEndpoint()
    {
        $clock = new MockClock('2026-12-24 10:00:00 UTC');
        $grant = new JwtBearerGrant(new JWK(self::PRIVATE_JWK), 'sa@project.iam.gserviceaccount.com', 'user@example.com', [], [], [], 'ES256', 300, $clock);

        $claims = self::decodePayload($grant->getParameters('https://as.example.com/token')['assertion']);

        $this->assertSame(['iss', 'sub', 'aud', 'jti', 'iat', 'exp'], array_keys($claims));
        $this->assertSame('sa@project.iam.gserviceaccount.com', $claims['iss']);
        $this->assertSame('user@example.com', $claims['sub']);
        $this->assertSame('https://as.example.com/token', $claims['aud']);
        $this->assertSame($clock->now()->getTimestamp(), $claims['iat']);
        $this->assertSame($clock->now()->getTimestamp() + 300, $claims['exp']);
        $this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $claims['jti']);
    }

    public function testNamesTheIssuerIdentifierOfTheServerWhenGivenOne()
    {
        $issuers = ['https://as.example.com', 'https://as.example.net'];
        $audience = $this->createStub(IssuerProviderInterface::class);
        $audience->method('getIssuer')->willReturnCallback(static function () use (&$issuers): string {
            return array_shift($issuers);
        });
        $grant = new JwtBearerGrant(new JWK(self::PRIVATE_JWK), 'issuer', null, [], [], [], 'ES256', 60, null, $audience);

        $this->assertSame('https://as.example.com', self::decodePayload($grant->getParameters('https://as.example.com/token')['assertion'])['aud']);
        $this->assertSame('https://as.example.net', self::decodePayload($grant->getParameters('https://as.example.com/token')['assertion'])['aud']);
    }

    public function testLeavesTheSubjectOutWhenThereIsNone()
    {
        $claims = self::decodePayload($this->createGrant()->getParameters('https://as.example.com/token')['assertion']);

        $this->assertArrayNotHasKey('sub', $claims);
    }

    public function testAddsTheOtherClaims()
    {
        $grant = new JwtBearerGrant(new JWK(self::PRIVATE_JWK), 'issuer', null, [], ['scope' => 'https://www.googleapis.com/auth/cloudkms', 'nbf' => 1], [], 'ES256');

        $claims = self::decodePayload($grant->getParameters('https://as.example.com/token')['assertion']);

        $this->assertSame('https://www.googleapis.com/auth/cloudkms', $claims['scope']);
        $this->assertSame(1, $claims['nbf']);
    }

    public function testSendsTheScopesAsAParameter()
    {
        $grant = new JwtBearerGrant(new JWK(self::PRIVATE_JWK), 'issuer', null, ['read', 'write'], [], [], 'ES256');

        $parameters = $grant->getParameters('https://as.example.com/token');

        $this->assertSame(['assertion', 'scope'], array_keys($parameters));
        $this->assertSame('read write', $parameters['scope']);
        $this->assertArrayNotHasKey('scope', self::decodePayload($parameters['assertion']));
    }

    public function testRejectsAScopeTheRfcDoesNotAllow()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The OAuth2 scope "read write" is invalid');

        new JwtBearerGrant(new JWK(self::PRIVATE_JWK), 'issuer', null, ['read write'], [], [], 'ES256');
    }

    public function testAddsTheOtherParameters()
    {
        $grant = new JwtBearerGrant(new JWK(self::PRIVATE_JWK), 'issuer', null, ['read'], [], ['resource' => ['https://api.example.com/', 'urn:example:resource']], 'ES256');

        $parameters = $grant->getParameters('https://as.example.com/token');

        $this->assertSame(['assertion', 'scope', 'resource'], array_keys($parameters));
        $this->assertSame(['https://api.example.com/', 'urn:example:resource'], $parameters['resource']);
    }

    #[DataProvider('provideParametersSetElsewhere')]
    public function testRefusesAParameterSetElsewhere(string $name)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(\sprintf('The "%s" parameter of an OAuth2 token request is set by the grant, the token endpoint or the client authentication.', $name));

        new JwtBearerGrant(new JWK(self::PRIVATE_JWK), 'issuer', null, [], [], [$name => 'value'], 'ES256');
    }

    public static function provideParametersSetElsewhere(): iterable
    {
        foreach (['grant_type', 'client_id', 'client_secret', 'client_assertion', 'client_assertion_type', 'assertion', 'scope'] as $name) {
            yield $name => [$name];
        }
    }

    public function testRefusesAParameterThatIsNoStringNorListOfStrings()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "resource" parameter of an OAuth2 token request must be a string or a list of strings, got "int".');

        new JwtBearerGrant(new JWK(self::PRIVATE_JWK), 'issuer', null, [], [], ['resource' => 42], 'ES256');
    }

    public function testSignsANewAssertionForEachRequest()
    {
        $grant = $this->createGrant();

        $first = self::decodePayload($grant->getParameters('https://as.example.com/token')['assertion']);
        $second = self::decodePayload($grant->getParameters('https://as.example.com/token')['assertion']);

        $this->assertNotSame($first['jti'], $second['jti']);
    }

    public function testTypesTheAssertionAsAPlainJwt()
    {
        $header = self::decodeHeader($this->createGrant()->getParameters('https://as.example.com/token')['assertion']);

        $this->assertSame(['alg' => 'ES256', 'typ' => 'JWT'], $header);
    }

    public function testNamesTheKeyItSignsWith()
    {
        $grant = new JwtBearerGrant(new JWK(self::PRIVATE_JWK + ['kid' => 'key-1']), 'issuer', null, [], [], [], 'ES256');

        $this->assertSame(['alg' => 'ES256', 'typ' => 'JWT', 'kid' => 'key-1'], self::decodeHeader($grant->getParameters('https://as.example.com/token')['assertion']));
    }

    public function testItsStableParametersHoldTheClaimsInPlaceOfTheAssertion()
    {
        $grant = new JwtBearerGrant(new JWK(self::PRIVATE_JWK), 'sa@project.iam.gserviceaccount.com', 'user@example.com', ['read'], ['scope' => 'https://www.googleapis.com/auth/gmail.send'], ['resource' => 'https://api.example.com/'], 'ES256');

        $this->assertSame([
            'assertion' => [
                'iss' => 'sa@project.iam.gserviceaccount.com',
                'sub' => 'user@example.com',
                'aud' => 'https://as.example.com/token',
                'scope' => 'https://www.googleapis.com/auth/gmail.send',
            ],
            'scope' => 'read',
            'resource' => 'https://api.example.com/',
        ], $grant->getStableParameters('https://as.example.com/token'));
    }

    public function testItsStableParametersNameTheAudienceOfTheAssertionAndNoSubjectWhenThereIsNone()
    {
        $audience = $this->createStub(IssuerProviderInterface::class);
        $audience->method('getIssuer')->willReturn('https://as.example.com');
        $grant = new JwtBearerGrant(new JWK(self::PRIVATE_JWK), 'issuer', null, [], [], [], 'ES256', 60, null, $audience);

        $this->assertSame(['assertion' => ['iss' => 'issuer', 'aud' => 'https://as.example.com']], $grant->getStableParameters('https://as.example.com/token'));
    }

    public function testItsStableParametersStayTheSameFromOneRequestToTheNext()
    {
        $clock = new MockClock('2026-12-24 10:00:00 UTC');
        $grant = new JwtBearerGrant(new JWK(self::PRIVATE_JWK), 'issuer', 'subject', [], [], [], 'ES256', 60, $clock);

        $stableParameters = $grant->getStableParameters('https://as.example.com/token');
        $grant->getParameters('https://as.example.com/token');
        $clock->sleep(3600);

        $this->assertSame($stableParameters, $grant->getStableParameters('https://as.example.com/token'));
    }

    public function testItsStableParametersHoldNeitherTheKeyNorTheAssertion()
    {
        $stableParameters = $this->createGrant()->getStableParameters('https://as.example.com/token');
        $encoded = json_encode($stableParameters, \JSON_THROW_ON_ERROR);

        $this->assertIsArray($stableParameters['assertion']);
        foreach (['d', 'x', 'y'] as $member) {
            $this->assertStringNotContainsString(self::PRIVATE_JWK[$member], $encoded);
        }
        array_walk_recursive($stableParameters, function (mixed $value): void {
            $this->assertDoesNotMatchRegularExpression('/^[\w-]+\.[\w-]+\.[\w-]+$/', (string) $value);
        });
    }

    #[DataProvider('provideRegisteredClaims')]
    public function testRefusesAClaimTheGrantSets(string $claim)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(\sprintf('The "%s" claims of an OAuth2 JWT authorization grant are set by the grant itself.', $claim));

        new JwtBearerGrant(new JWK(self::PRIVATE_JWK), 'issuer', null, [], ['scope' => 'read', $claim => 'value'], [], 'ES256');
    }

    public static function provideRegisteredClaims(): iterable
    {
        foreach (['iss', 'sub', 'aud', 'jti', 'iat', 'exp'] as $claim) {
            yield $claim => [$claim];
        }
    }

    public function testRefusesAnEmptyIssuer()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "iss" and "sub" claims of an OAuth2 JWT authorization grant cannot be empty.');

        new JwtBearerGrant(new JWK(self::PRIVATE_JWK), '', null, [], [], [], 'ES256');
    }

    public function testRefusesAnEmptySubject()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "iss" and "sub" claims of an OAuth2 JWT authorization grant cannot be empty.');

        new JwtBearerGrant(new JWK(self::PRIVATE_JWK), 'issuer', '', [], [], [], 'ES256');
    }

    #[DataProvider('provideInvalidLifetimes')]
    public function testRefusesALifetimeThatIsNotPositive(int $lifetime)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(\sprintf('The lifetime of an OAuth2 JWT authorization grant must be a positive number of seconds, got %d.', $lifetime));

        new JwtBearerGrant(new JWK(self::PRIVATE_JWK), 'issuer', null, [], [], [], 'ES256', $lifetime);
    }

    public static function provideInvalidLifetimes(): iterable
    {
        yield 'zero' => [0];
        yield 'negative' => [-60];
    }

    #[DataProvider('provideRefusedAlgorithms')]
    public function testRefusesAnAlgorithmThatIsNotAsymmetric(string $algorithm)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(\sprintf('The "%s" algorithm cannot sign an OAuth2 JWT authorization grant. Use one of "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512".', $algorithm));

        new JwtBearerGrant(new JWK(self::PRIVATE_JWK), 'issuer', null, [], [], [], $algorithm);
    }

    public static function provideRefusedAlgorithms(): iterable
    {
        yield 'a MAC' => ['HS256'];
        yield 'none' => ['none'];
    }

    public function testRefusesAKeyOfAnotherType()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "RS256" algorithm signs with a key of the "RSA" type, and the given JWK is of the "EC" type.');

        new JwtBearerGrant(new JWK(self::PRIVATE_JWK), 'issuer');
    }

    public function testRefusesAKeyOnAnotherCurve()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "ES384" algorithm signs with a key on the "P-384" curve (RFC 7518, Section 3.4), and the given JWK is on the "P-256" curve.');

        new JwtBearerGrant(new JWK(self::PRIVATE_JWK), 'issuer', null, [], [], [], 'ES384');
    }

    public function testRefusesAPublicKey()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('An OAuth2 JWT authorization grant must be signed with a private key, and the given JWK has no "d" parameter: it is the public key.');

        new JwtBearerGrant((new JWK(self::PRIVATE_JWK))->toPublic(), 'issuer', null, [], [], [], 'ES256');
    }

    public function testRefusesToBeSerialized()
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('An instance of "Symfony\Component\Security\OAuth\Grant\JwtBearerGrant" cannot be serialized: it holds a private key.');

        serialize($this->createGrant());
    }

    /**
     * The signing key is replaced by a SensitiveParameterValue in the arguments of a stack trace, which PHP only records with zend.exception_ignore_args off.
     */
    public function testKeepsTheSigningKeyOutOfStackTraces()
    {
        $ignoreArgs = ini_set('zend.exception_ignore_args', '0');

        try {
            new JwtBearerGrant(new JWK(self::PRIVATE_JWK), '');
            $this->fail('The grant must refuse an empty issuer.');
        } catch (InvalidArgumentException $e) {
            $frame = $e->getTrace()[0];
        } finally {
            ini_set('zend.exception_ignore_args', $ignoreArgs);
        }

        $this->assertSame([JwtBearerGrant::class, '__construct'], [$frame['class'], $frame['function']]);
        $this->assertInstanceOf(\SensitiveParameterValue::class, $frame['args'][0]);
        $this->assertSame('', $frame['args'][1]);
    }

    private function createGrant(): JwtBearerGrant
    {
        return new JwtBearerGrant(new JWK(self::PRIVATE_JWK), 'issuer', null, [], [], [], 'ES256');
    }

    private static function decodeHeader(string $assertion): array
    {
        return json_decode(self::decodeBase64Url(explode('.', $assertion)[0]), true, flags: \JSON_THROW_ON_ERROR);
    }

    private static function decodePayload(string $assertion): array
    {
        return json_decode(self::decodeBase64Url(explode('.', $assertion)[1]), true, flags: \JSON_THROW_ON_ERROR);
    }

    private static function decodeBase64Url(string $value): string
    {
        return base64_decode(strtr($value, '-_', '+/'), true);
    }
}

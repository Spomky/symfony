<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\Tests\AccessTokenType;

use Jose\Component\Core\JWK;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Security\OAuth\AccessTokenType\AccessTokenTypeFactory;
use Symfony\Component\Security\OAuth\AccessTokenType\BearerTokenType;
use Symfony\Component\Security\OAuth\AccessTokenType\DpopTokenType;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;

class AccessTokenTypeFactoryTest extends TestCase
{
    private const JWK = [
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => '0QEAsI1wGI-dmYatdUZoWSRWggLEpyzopuhwk-YUnA4',
        'y' => 'KYl-qyZ26HobuYwlQh-r0iHX61thfP82qqEku7i0woo',
        'd' => 'iA_TV2zvftni_9aFAQwFO_9aypfJFCSpcCyevDvz220',
    ];

    public function testCreatesABearerTokenType()
    {
        $this->assertInstanceOf(BearerTokenType::class, (new AccessTokenTypeFactory())->create('bearer', []));
    }

    #[RequiresPhpExtension('openssl')]
    public function testCreatesADpopTokenTypeSigningWithTheKeyTheAlgorithmAndTheClock()
    {
        $tokenType = (new AccessTokenTypeFactory(new MockClock('2026-12-25 10:00:00')))->create('dpop', ['key' => json_encode(self::JWK), 'algorithm' => 'ES256']);

        $this->assertInstanceOf(DpopTokenType::class, $tokenType);
        $this->assertSame(['jkt' => (new JWK(self::JWK))->thumbprint('sha256')], $tokenType->getConfirmation());

        $proof = $tokenType->prepareTokenRequest('https://auth.example.com/token', [])['headers']['DPoP'];

        $this->assertSame('ES256', self::decode($proof, 0)['alg']);
        $this->assertSame((new MockClock('2026-12-25 10:00:00'))->now()->getTimestamp(), self::decode($proof, 1)['iat']);
    }

    public function testCreatesADpopTokenTypeWithTheAlgorithm()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "ES384" algorithm signs with a key on the "P-384" curve (RFC 7518, Section 3.4), and the given JWK is on the "P-256" curve.');

        (new AccessTokenTypeFactory())->create('dpop', ['key' => json_encode(self::JWK), 'algorithm' => 'ES384']);
    }

    public function testRefusesATypeOfAnotherFactory()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The OAuth "mac" access token type is not created by this factory.');

        (new AccessTokenTypeFactory())->create('mac', []);
    }

    private static function decode(string $jwt, int $part): array
    {
        return json_decode(base64_decode(strtr(explode('.', $jwt)[$part], '-_', '+/')), true, 512, \JSON_THROW_ON_ERROR);
    }
}

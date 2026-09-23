<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\Http\Tests\Oidc;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\Core\JWKSet;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A256GCM;
use Jose\Component\Encryption\Algorithm\KeyEncryption\ECDHES;
use Jose\Component\Encryption\JWEBuilder;
use Jose\Component\Encryption\Serializer\CompactSerializer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Security\Http\Oidc\OidcJweDecrypter;

#[RequiresPhpExtension('openssl')]
class OidcJweDecrypterTest extends TestCase
{
    /**
     * The key of the reader: the provider was given its public half at registration.
     */
    private const PRIVATE_JWK = [
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => '0QEAsI1wGI-dmYatdUZoWSRWggLEpyzopuhwk-YUnA4',
        'y' => 'KYl-qyZ26HobuYwlQh-r0iHX61thfP82qqEku7i0woo',
        'd' => 'iA_TV2zvftni_9aFAQwFO_9aypfJFCSpcCyevDvz220',
    ];

    public function testOpensADocumentAddressedToItsKey()
    {
        // Given
        $decrypter = $this->createDecrypter();

        // When
        $payload = $decrypter->decrypt($this->encrypt('{"sub":"user-1"}'));

        // Then
        $this->assertSame('{"sub":"user-1"}', $payload);
    }

    /**
     * RFC 7519, Section 5.2: a JWE carrying a JWT says so, which is what a provider
     * signing before it encrypts sets.
     */
    public function testOpensANestedDocument()
    {
        // Given
        $decrypter = $this->createDecrypter();

        // When
        $payload = $decrypter->decrypt($this->encrypt('a.signed.token', ['cty' => 'JWT']));

        // Then
        $this->assertSame('a.signed.token', $payload);
    }

    public function testRefusesADocumentAnnouncingACtyItIsNot()
    {
        // Given
        $decrypter = $this->createDecrypter();

        // Then
        $this->expectException(\InvalidArgumentException::class);

        // When
        $decrypter->decrypt($this->encrypt('{"sub":"user-1"}', ['cty' => 'something-else']));
    }

    /**
     * The sender does not get to name what opens its document.
     */
    public function testRefusesADocumentEncryptedWithAnAlgorithmItIsNotConfiguredFor()
    {
        // Given
        $decrypter = OidcJweDecrypter::fromAlgorithmNames(
            new JWKSet([new JWK(self::PRIVATE_JWK)]),
            ['ECDH-ES', 'A128GCM'],
        );

        // Then
        $this->expectException(\InvalidArgumentException::class);

        // When
        $decrypter->decrypt($this->encrypt('{"sub":"user-1"}'));
    }

    public function testRefusesADocumentAddressedToAnotherKey()
    {
        // Given
        $another = new JWK([
            'kty' => 'EC',
            'crv' => 'P-256',
            'x' => 'N1aUu8Pd2WdClkpCQ4QCPnGjYe_bTmDgEaSoxy5LhTw',
            'y' => 'Yr1v-tCNxE8QgAGlartrJAi343bI8VlAaNvgCOp8Azs',
            'd' => 'sSl8FKNBzHBAcLJ0Cdd5J5bpMSSpYJAqbUKGmVJJxqE',
        ]);
        $decrypter = OidcJweDecrypter::fromAlgorithmNames(new JWKSet([$another]), ['ECDH-ES', 'A256GCM']);

        // Then
        $this->expectException(\RuntimeException::class);

        // When
        $decrypter->decrypt($this->encrypt('{"sub":"user-1"}'));
    }

    public function testRefusesAnAlgorithmItDoesNotKnow()
    {
        // Then
        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('Unsupported OIDC encryption algorithm "RSA1_5".');

        // When
        OidcJweDecrypter::fromAlgorithmNames(new JWKSet([new JWK(self::PRIVATE_JWK)]), ['RSA1_5', 'A256GCM']);
    }

    /**
     * The key wrapping of RFC 7518, Section 4.6 lives in another package.
     */
    public function testNamesThePackageAKeyWrappingAlgorithmNeeds()
    {
        if (interface_exists(\AESKW\Wrapper::class)) {
            $this->markTestSkipped('The "spomky-labs/aes-key-wrap" package is installed.');
        }

        // Then
        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('The "spomky-labs/aes-key-wrap" package is required to decrypt with the "ECDH-ES+A256KW" algorithm.');

        // When
        OidcJweDecrypter::fromAlgorithmNames(new JWKSet([new JWK(self::PRIVATE_JWK)]), ['ECDH-ES+A256KW', 'A256GCM']);
    }

    /**
     * RFC 7516, Section 3.1 gives a JWE five parts where a JWS has three.
     */
    #[DataProvider('provideTokens')]
    public function testTellsAJweFromAJws(string $token, bool $isJwe)
    {
        $this->assertSame($isJwe, OidcJweDecrypter::isJwe($token));
    }

    public static function provideTokens(): iterable
    {
        yield 'JWS' => ['header.payload.signature', false];
        yield 'JWE' => ['header.key.iv.ciphertext.tag', true];
        yield 'neither' => ['not-a-token', false];
        yield 'empty' => ['', false];
    }

    private function createDecrypter(): OidcJweDecrypter
    {
        return OidcJweDecrypter::fromAlgorithmNames(
            new JWKSet([new JWK(self::PRIVATE_JWK)]),
            ['ECDH-ES', 'A256GCM'],
        );
    }

    /**
     * @param array<string, string> $header
     */
    private function encrypt(string $payload, array $header = []): string
    {
        // a fresh builder needs no create(), which 4.3 deprecated and 3.x only used to reset
        $jwe = (new JWEBuilder(new AlgorithmManager([new ECDHES(), new A256GCM()])))
            ->withPayload($payload)
            ->withSharedProtectedHeader($header + ['alg' => 'ECDH-ES', 'enc' => 'A256GCM'])
            ->addRecipient((new JWK(self::PRIVATE_JWK))->toPublic())
            ->build();

        return (new CompactSerializer())->serialize($jwe, 0);
    }
}

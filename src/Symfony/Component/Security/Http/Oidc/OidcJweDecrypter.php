<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\Http\Oidc;

use AESKW\Wrapper;
use Jose\Component\Checker;
use Jose\Component\Core\Algorithm;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\Exception\JoseException;
use Jose\Component\Core\JWKSet;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A128CBCHS256;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A128GCM;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A192CBCHS384;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A192GCM;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A256CBCHS512;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A256GCM;
use Jose\Component\Encryption\Algorithm\KeyEncryption\ECDHES;
use Jose\Component\Encryption\Algorithm\KeyEncryption\ECDHESA128KW;
use Jose\Component\Encryption\Algorithm\KeyEncryption\ECDHESA192KW;
use Jose\Component\Encryption\Algorithm\KeyEncryption\ECDHESA256KW;
use Jose\Component\Encryption\Algorithm\KeyEncryption\RSAOAEP;
use Jose\Component\Encryption\Algorithm\KeyEncryption\RSAOAEP256;
use Jose\Component\Encryption\JWEDecrypter;
use Jose\Component\Encryption\JWETokenSupport;
use Jose\Component\Encryption\Serializer\CompactSerializer as JweCompactSerializer;
use Jose\Component\Encryption\Serializer\JWESerializerManager;
use Psr\Clock\ClockInterface;
use Symfony\Component\Clock\Clock;

/**
 * Opens what an OIDC provider wrote for one reader and nobody else.
 *
 * A provider encrypts for a key that reader holds: the access token of a resource server
 * (RFC 7516), and the ID token or the UserInfo answer of a client (OIDC Core 1.0, Sections
 * 3.1.3.7 and 5.3.2). What comes out is a document to verify and not something to trust,
 * since a provider signs before it encrypts (Section 16.14) and the signature travels
 * inside what hides it.
 *
 * Only the opening is here. What a failure costs is the caller's: a resource server may
 * carry on with a token that was never encrypted, where a client that registered an
 * encryption has to refuse what arrives in the clear.
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
final class OidcJweDecrypter
{
    /**
     * The key management algorithms a provider addresses a document to a published key with.
     *
     * All asymmetric: a client that registered an encryption gave the provider a public key,
     * so nothing here derives a key from the client secret. "RSA1_5" is left out, its padding
     * being the one RFC 8017 replaced and the one OIDC Core deployments are moving off.
     *
     * @var array<string, class-string>
     */
    private const KEY_ENCRYPTION_ALGORITHMS = [
        'RSA-OAEP' => RSAOAEP::class,
        'RSA-OAEP-256' => RSAOAEP256::class,
        'ECDH-ES' => ECDHES::class,
        'ECDH-ES+A128KW' => ECDHESA128KW::class,
        'ECDH-ES+A192KW' => ECDHESA192KW::class,
        'ECDH-ES+A256KW' => ECDHESA256KW::class,
    ];

    /**
     * The content encryption algorithms, which is what actually hides the document.
     *
     * @var array<string, class-string>
     */
    private const CONTENT_ENCRYPTION_ALGORITHMS = [
        'A128CBC-HS256' => A128CBCHS256::class,
        'A192CBC-HS384' => A192CBCHS384::class,
        'A256CBC-HS512' => A256CBCHS512::class,
        'A128GCM' => A128GCM::class,
        'A192GCM' => A192GCM::class,
        'A256GCM' => A256GCM::class,
    ];

    private readonly ClockInterface $clock;

    /**
     * @param JWKSet           $keyset           The private keys the documents are addressed to
     * @param AlgorithmManager $algorithms       The key management and content encryption algorithms accepted
     * @param int              $allowedTimeDrift The clock skew allowed on the time headers a JWE may carry
     */
    public function __construct(
        private readonly JWKSet $keyset,
        private readonly AlgorithmManager $algorithms,
        ?ClockInterface $clock = null,
        private readonly int $allowedTimeDrift = 0,
    ) {
        if (null === $clock && !class_exists(Clock::class)) {
            throw new \LogicException(\sprintf('The "symfony/clock" component is required to build "%s" without a clock. Try running "composer require symfony/clock", or pass any PSR-20 clock to the constructor.', self::class));
        }

        $this->clock = $clock ?? new Clock();
    }

    /**
     * Builds a decrypter from the JWA names of the algorithms, as a firewall configures them.
     *
     * @param list<string> $algorithms The key management and content encryption algorithms accepted,
     *                                 at least one of each
     */
    public static function fromAlgorithmNames(JWKSet $keyset, array $algorithms, ?ClockInterface $clock = null, int $allowedTimeDrift = 0): self
    {
        $known = self::KEY_ENCRYPTION_ALGORITHMS + self::CONTENT_ENCRYPTION_ALGORITHMS;

        return new self(
            $keyset,
            new AlgorithmManager(array_map(static function (string $name) use ($known): Algorithm {
                if (!isset($known[$name])) {
                    throw new \LogicException(\sprintf('Unsupported OIDC encryption algorithm "%s". Supported algorithms are: "%s".', $name, implode('", "', array_keys($known))));
                }

                // the key wrapping of RFC 7518, Section 4.6 is the one part of the library
                // that another package carries, so a configuration naming it without that
                // package says so here rather than when the first document arrives
                if (str_contains($name, 'KW') && !interface_exists(Wrapper::class)) {
                    throw new \LogicException(\sprintf('The "spomky-labs/aes-key-wrap" package is required to decrypt with the "%s" algorithm. Try running "composer require spomky-labs/aes-key-wrap".', $name));
                }

                return new $known[$name]();
            }, $algorithms)),
            $clock,
            $allowedTimeDrift,
        );
    }

    /**
     * Returns what the JWE carries.
     *
     * The algorithms are checked against the ones configured before anything is decrypted,
     * so that the sender does not get to name what opens its document.
     *
     * A header the reader does not accept is an \InvalidArgumentException like any other
     * malformed input: the library reports it as a JoseException, which extends nothing a
     * caller would think to catch, and a caller that has to choose what a failure costs
     * should not have to know the library to do it.
     *
     * @throws \InvalidArgumentException If the string is not a JWE this reader accepts
     * @throws \RuntimeException         If it is one and it cannot be opened
     */
    public function decrypt(string $jwe): string
    {
        $headerChecker = new Checker\HeaderCheckerManager(
            [
                new Checker\AlgorithmChecker($this->algorithms->list()),
                new Checker\CallableChecker('enc', fn ($value) => \in_array($value, $this->algorithms->list(), true)),
                // RFC 7519, Section 5.2: a JWE carrying a JWT says so, which a provider
                // signing before it encrypts sets. A document encrypted and not signed
                // carries none, and is then the JSON itself.
                new Checker\CallableChecker('cty', static fn ($value) => 'JWT' === $value),
                new Checker\IssuedAtChecker(clock: $this->clock, allowedTimeDrift: $this->allowedTimeDrift, protectedHeaderOnly: true),
                new Checker\NotBeforeChecker(clock: $this->clock, allowedTimeDrift: $this->allowedTimeDrift, protectedHeaderOnly: true),
                new Checker\ExpirationTimeChecker(clock: $this->clock, allowedTimeDrift: $this->allowedTimeDrift, protectedHeaderOnly: true),
            ],
            [new JWETokenSupport()]
        );

        $decrypter = new JWEDecrypter($this->algorithms, null);
        $serializerManager = new JWESerializerManager([new JweCompactSerializer()]);

        $jweObject = $serializerManager->unserialize($jwe);

        try {
            $headerChecker->check($jweObject, 0);
        } catch (JoseException $e) {
            throw new \InvalidArgumentException(\sprintf('The JWE headers are not ones this reader accepts: "%s"', $e->getMessage()), previous: $e);
        }

        if (method_exists($decrypter, 'decrypt')) { // web-token/jwt-library >= 4.3
            $result = $decrypter->decrypt($jweObject, $this->keyset, 0);
            $jweObject = $result->getJwe();
            $decrypted = $result->isDecrypted();
        } else {
            $decrypted = $decrypter->decryptUsingKeySet($jweObject, $this->keyset, 0);
        }

        if (!$decrypted) {
            throw new \RuntimeException('The JWE could not be decrypted.');
        }

        return $jweObject->getPayload() ?? throw new \RuntimeException('The JWE payload is empty.');
    }

    /**
     * Tells a compact JWE from a compact JWS, which is the number of parts and nothing else.
     *
     * RFC 7516, Section 3.1 gives a JWE five parts where RFC 7515, Section 3.1 gives a JWS
     * three, so what a document is does not have to be announced anywhere to be known.
     */
    public static function isJwe(string $token): bool
    {
        return 5 === substr_count($token, '.') + 1;
    }
}

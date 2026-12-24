<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth;

use Jose\Component\Core\Algorithm;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\Serializer\CompactSerializer;

/**
 * Signs the JWTs a client sends, the client assertion and the authorization grant of RFC 7523.
 *
 * The "kid" header is set whenever the key carries one, so that a server holding several
 * public keys for the issuer knows which one verifies the signature.
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 *
 * @internal
 */
final class JwtSigner
{
    public function __construct(
        private readonly JWK $key,
        private readonly Algorithm $algorithm,
    ) {
    }

    /**
     * @param array<string, mixed>  $claims
     * @param array<string, string> $header The header parameters to add next to "alg" and "kid"
     */
    public function sign(array $claims, array $header = []): string
    {
        $header = ['alg' => $this->algorithm->name()] + $header;

        if ($this->key->has('kid') && \is_string($kid = $this->key->get('kid'))) {
            $header['kid'] = $kid;
        }

        $jws = (new JWSBuilder(new AlgorithmManager([$this->algorithm])))
            ->withPayload(json_encode($claims, \JSON_THROW_ON_ERROR))
            ->addSignature($this->key, $header)
            ->build();

        return (new CompactSerializer())->serialize($jws, 0);
    }
}

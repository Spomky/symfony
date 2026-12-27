<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\RequestObject;

use Jose\Component\Core\Algorithm;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\Serializer\CompactSerializer;
use Psr\Clock\ClockInterface;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;
use Symfony\Component\Security\OAuth\Exception\LogicException;
use Symfony\Component\Security\OAuth\JwsAlgorithms;

/**
 * Signs the request objects of RFC 9101, which carry an authorization request as a JWT.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc9101 JWT-Secured Authorization Request (JAR)
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
final class RequestObjectFactory
{
    /**
     * The "typ" of a request object, RFC 9101, Section 10.8.
     */
    private const TYPE = 'oauth-authz-req+jwt';

    /**
     * How long a request object is valid after its "nbf", in seconds.
     */
    private const LIFETIME = 300;

    private readonly Algorithm $algorithm;

    /**
     * The key is checked here, before anything is signed.
     *
     * @param JWK             $signingKey The private key of the client
     * @param string          $algorithm  The JWA name of an asymmetric signature algorithm
     * @param ?ClockInterface $clock      The clock a request object is dated with
     */
    public function __construct(
        private readonly JWK $signingKey,
        string $algorithm,
        private readonly ?ClockInterface $clock = null,
    ) {
        if (!class_exists(JWSBuilder::class)) {
            throw new LogicException('You cannot sign request objects since the "web-token/jwt-library" package is not installed. Try running "composer require web-token/jwt-library".');
        }

        if (!isset(JwsAlgorithms::ASYMMETRIC[$algorithm])) {
            throw new InvalidArgumentException(\sprintf('The "%s" algorithm cannot sign a request object. Use one of "%s".', $algorithm, implode('", "', array_keys(JwsAlgorithms::ASYMMETRIC))));
        }

        $this->algorithm = new (JwsAlgorithms::ASYMMETRIC[$algorithm])();
        JwsAlgorithms::checkKey($signingKey, $this->algorithm);

        if (!$signingKey->has('d')) {
            throw new InvalidArgumentException('A request object must be signed with the private key of the client, and the given JWK has no "d" parameter. It is the public key.');
        }
    }

    /**
     * Signs a request object carrying the parameters of an authorization request.
     *
     * The registered claims replace the parameters of the same name. A list becomes a JSON array.
     *
     * @param string               $clientId   The client identifier, which becomes "iss" and "client_id"
     * @param string               $audience   The issuer identifier of the authorization server, which becomes "aud"
     * @param array<string, mixed> $parameters The parameters of the authorization request
     *
     * @return string The compact serialization of the signed JWT
     */
    public function createRequestObject(string $clientId, string $audience, array $parameters): string
    {
        $now = $this->clock?->now()->getTimestamp() ?? time();

        $claims = [
            'iss' => $clientId,
            'aud' => $audience,
            'client_id' => $clientId,
            'jti' => bin2hex(random_bytes(16)),
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + self::LIFETIME,
        ] + $parameters;

        $header = [
            'alg' => $this->algorithm->name(),
            'typ' => self::TYPE,
        ];
        if ($this->signingKey->has('kid') && \is_string($kid = $this->signingKey->get('kid'))) {
            $header['kid'] = $kid;
        }

        $jws = (new JWSBuilder(new AlgorithmManager([$this->algorithm])))
            ->withPayload(json_encode($claims, \JSON_THROW_ON_ERROR))
            ->addSignature($this->signingKey, $header)
            ->build();

        return (new CompactSerializer())->serialize($jws, 0);
    }
}

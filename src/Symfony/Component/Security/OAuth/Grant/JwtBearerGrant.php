<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\Grant;

use Jose\Component\Core\JWK;
use Jose\Component\Signature\JWSBuilder;
use Psr\Clock\ClockInterface;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;
use Symfony\Component\Security\OAuth\Exception\LogicException;
use Symfony\Component\Security\OAuth\IssuerProviderInterface;
use Symfony\Component\Security\OAuth\JwsAlgorithms;
use Symfony\Component\Security\OAuth\JwtSigner;

/**
 * The JWT authorization grant of RFC 7523, Section 2.1, such as a Google service account uses.
 *
 * A new assertion is signed for each request, with its own "jti", "iat" and "exp".
 * Its audience is the issuer identifier of the authorization server when one is given, and the token endpoint otherwise, the two values RFC 10070, Section 4 allows for a grant.
 * The assertion is typed "JWT": the "client-authentication+jwt" type of RFC 10070 is for client authentication only.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc7523#section-2.1 Using JWTs as authorization grants
 * @see https://datatracker.ietf.org/doc/html/rfc10070#section-4  Updates to RFC 7523
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
final class JwtBearerGrant implements GrantInterface
{
    public const GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:jwt-bearer';

    /**
     * The claims this grant sets.
     */
    private const REGISTERED_CLAIMS = ['iss', 'sub', 'aud', 'jti', 'iat', 'exp'];

    private readonly JwtSigner $signer;

    /**
     * RFC 7523, Section 3 requires a "sub" claim, which some servers do without: Google reads none for a service account acting on its own behalf.
     *
     * @param JWK                                $signingKey The private key the assertion is signed with
     * @param string                             $issuer     The "iss" claim, e.g. the e-mail of a Google service account
     * @param ?string                            $subject    The "sub" claim, the principal the token is requested for, or null to send none
     * @param list<string>                       $scopes     The scopes of the token, sent as the "scope" parameter of RFC 7521, Section 4.1; Google reads a "scope" claim instead, which goes in $claims
     * @param array<string, mixed>               $claims     Other claims, e.g. the "scope" Google reads
     * @param array<string, string|list<string>> $parameters Other parameters of the token request; a list is sent as a repeated parameter
     * @param string                             $algorithm  The JWA name of the signature algorithm
     * @param int                                $lifetime   How long the assertion is valid, in seconds
     * @param ?ClockInterface                    $clock      The clock the assertion is dated with
     * @param ?IssuerProviderInterface           $audience   The issuer identifier of the authorization server, which the assertion names as its audience, or null to name the token endpoint
     */
    public function __construct(
        #[\SensitiveParameter] JWK $signingKey,
        private readonly string $issuer,
        private readonly ?string $subject = null,
        private readonly array $scopes = [],
        private readonly array $claims = [],
        private readonly array $parameters = [],
        string $algorithm = 'RS256',
        private readonly int $lifetime = 60,
        private readonly ?ClockInterface $clock = null,
        private readonly ?IssuerProviderInterface $audience = null,
    ) {
        if (!class_exists(JWSBuilder::class)) {
            throw new LogicException('You cannot use the OAuth2 JWT authorization grant since the "web-token/jwt-library" package is not installed. Try running "composer require web-token/jwt-library".');
        }

        if ('' === $issuer || '' === $subject) {
            throw new InvalidArgumentException('The "iss" and "sub" claims of an OAuth2 JWT authorization grant cannot be empty.');
        }

        if ($registered = array_intersect(array_keys($claims), self::REGISTERED_CLAIMS)) {
            throw new InvalidArgumentException(\sprintf('The "%s" claims of an OAuth2 JWT authorization grant are set by the grant itself.', implode('", "', $registered)));
        }

        GrantParameters::checkScopes($scopes);
        GrantParameters::checkParameters($parameters, ['assertion', 'scope']);

        if (0 >= $lifetime) {
            throw new InvalidArgumentException(\sprintf('The lifetime of an OAuth2 JWT authorization grant must be a positive number of seconds, got %d.', $lifetime));
        }

        if (!isset(JwsAlgorithms::ASYMMETRIC[$algorithm])) {
            throw new InvalidArgumentException(\sprintf('The "%s" algorithm cannot sign an OAuth2 JWT authorization grant. Use one of "%s".', $algorithm, implode('", "', array_keys(JwsAlgorithms::ASYMMETRIC))));
        }

        $signatureAlgorithm = new (JwsAlgorithms::ASYMMETRIC[$algorithm])();
        JwsAlgorithms::checkKey($signingKey, $signatureAlgorithm);

        if (!$signingKey->has('d')) {
            throw new InvalidArgumentException('An OAuth2 JWT authorization grant must be signed with a private key, and the given JWK has no "d" parameter: it is the public key.');
        }

        $this->signer = new JwtSigner($signingKey, $signatureAlgorithm);
    }

    public function __serialize(): array
    {
        throw new LogicException(\sprintf('An instance of "%s" cannot be serialized: it holds a private key.', self::class));
    }

    public function getGrantType(): string
    {
        return self::GRANT_TYPE;
    }

    public function getParameters(string $tokenEndpoint): array
    {
        $now = $this->clock?->now()->getTimestamp() ?? time();

        $claims = $this->getIdentityClaims($tokenEndpoint) + [
            'jti' => bin2hex(random_bytes(16)),
            'iat' => $now,
            'exp' => $now + $this->lifetime,
        ];

        return ['assertion' => $this->signer->sign($claims + $this->claims, ['typ' => 'JWT'])] + $this->getOtherParameters();
    }

    /**
     * The parameters, with the claims of the assertion other than "jti", "iat" and "exp" in place of the signed assertion.
     */
    public function getStableParameters(string $tokenEndpoint): array
    {
        return ['assertion' => $this->getIdentityClaims($tokenEndpoint) + $this->claims] + $this->getOtherParameters();
    }

    /**
     * @return array{iss: string, sub?: string, aud: string}
     */
    private function getIdentityClaims(string $tokenEndpoint): array
    {
        $claims = ['iss' => $this->issuer];
        if (null !== $this->subject) {
            $claims['sub'] = $this->subject;
        }
        $claims['aud'] = $this->audience?->getIssuer() ?? $tokenEndpoint;

        return $claims;
    }

    /**
     * The parameters of the request other than the assertion.
     *
     * @return array<string, string|list<string>>
     */
    private function getOtherParameters(): array
    {
        $parameters = [];

        if ($this->scopes) {
            $parameters['scope'] = implode(' ', $this->scopes);
        }

        return $parameters + $this->parameters;
    }
}

<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\ClientAuthentication;

use Jose\Component\Core\Algorithm;
use Jose\Component\Core\JWK;
use Psr\Clock\ClockInterface;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;
use Symfony\Component\Security\OAuth\IssuerProviderInterface;
use Symfony\Component\Security\OAuth\JwtSigner;

/**
 * Authenticates the client with a JWT it signs itself, the assertion of RFC 7523, Section 2.2.
 *
 * Nothing secret is then sent to the provider: the request carries a short-lived assertion
 * naming the client as both its issuer and its subject, and the provider as its audience,
 * so that an assertion captured at one provider cannot be replayed at another.
 * What signs it is what tells the two methods built on this apart, {@see PrivateKeyJwt}
 * holding a key the provider only knows the public half of, {@see ClientSecretJwt} the
 * shared secret itself.
 *
 * The provider is named by its issuer identifier, given as a string or by an issuer provider.
 * Naming the token endpoint instead, without an issuer, is deprecated, as RFC 10070, Section 4 forbids it.
 *
 * The assertion is single use: it carries a "jti" and a lifetime of a minute by default,
 * which is what RFC 7523, Section 3, item 7 lets the provider reject a replay against.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc7523#section-2.2                    JWT client authentication
 * @see https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication   OIDC Core 1.0, Section 9
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 *
 * @internal
 */
abstract class AbstractClientAssertion implements ClientAuthenticationInterface
{
    /**
     * The assertion format RFC 7523, Section 2.2 registers.
     *
     * It is the only value the "client_assertion_type" parameter takes when the assertion is
     * a JWT.
     */
    public const ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

    /**
     * The explicit type of a client authentication JWT, which draft-ietf-oauth-rfc7523bis adds to Section 3.2 of RFC 7523.
     *
     * It is the "application/client-authentication+jwt" media type the draft registers, without the "application/" prefix, as RFC 8725, Section 3.11 recommends.
     */
    public const EXPLICIT_TYPE = 'client-authentication+jwt';

    private readonly JwtSigner $signer;

    /**
     * @param JWK                                 $signingKey The key the assertion is signed with
     * @param Algorithm                           $algorithm  The algorithm it is signed with, which the subclass picked from
     *                                                        the ones its method allows, see {@see createAlgorithm()}
     * @param int                                 $lifetime   How long the assertion is valid, in seconds; it is built for one
     *                                                        request and sent right away, so it is short by design
     * @param IssuerProviderInterface|string|null $issuer     The issuer identifier of the provider, which the assertion names as its audience, typed {@see EXPLICIT_TYPE}, or null to name the endpoint the request is made to, untyped, which is deprecated since RFC 10070 forbids it, see {@see createAssertion()}
     */
    protected function __construct(
        JWK $signingKey,
        Algorithm $algorithm,
        private readonly int $lifetime,
        private readonly ?ClockInterface $clock,
        private readonly IssuerProviderInterface|string|null $issuer = null,
    ) {
        if (0 >= $lifetime) {
            throw new InvalidArgumentException(\sprintf('The lifetime of an OAuth2 client assertion must be a positive number of seconds, got %d.', $lifetime));
        }

        if ('' === $issuer) {
            throw new InvalidArgumentException('The issuer identifier an OAuth2 client assertion names as its audience cannot be empty.');
        }

        if (null === $issuer) {
            trigger_deprecation('symfony/security-oauth', '8.3', 'Not passing an issuer to "%s" is deprecated, as RFC 10070 forbids the token endpoint as the audience of a client assertion. The issuer will be required in 9.0.', static::class);
        }

        $this->signer = new JwtSigner($signingKey, $algorithm);
    }

    /**
     * Adds the assertion to the token request body, per RFC 7523, Section 2.2.
     *
     * It goes next to the "client_assertion_type" naming its format, and nothing else the
     * request already carries is touched, the "client_id" of RFC 7521, Section 4.2 among it.
     */
    final public function authenticate(string $clientId, string $tokenEndpoint, array $options): array
    {
        $options['body']['client_assertion_type'] = self::ASSERTION_TYPE;
        $options['body']['client_assertion'] = $this->createAssertion($clientId, $tokenEndpoint);

        return $options;
    }

    /**
     * Resolves an algorithm name to the implementation of it.
     *
     * The ones the method does not allow are refused.
     *
     * The algorithm decides what the key may be, so this allowlist is what keeps a shared
     * secret out of "private_key_jwt" and an asymmetric key out of "client_secret_jwt":
     * either confusion turns a value one party holds into a signature the other party is
     * supposed to be the only one able to make.
     *
     * @template T of Algorithm
     *
     * @param array<string, class-string<T>> $allowedAlgorithms The algorithms the method allows, indexed by their JWA name
     * @param string                         $method            The RFC 7591, Section 2 name of the method, quoted in the error messages
     *
     * @return T
     */
    protected static function createAlgorithm(string $algorithm, array $allowedAlgorithms, string $method): Algorithm
    {
        if (!isset($allowedAlgorithms[$algorithm])) {
            throw new InvalidArgumentException(\sprintf('The "%s" algorithm cannot sign a "%s" client assertion. Use one of "%s".', $algorithm, $method, implode('", "', array_keys($allowedAlgorithms))));
        }

        return new $allowedAlgorithms[$algorithm]();
    }

    /**
     * Builds the assertion of RFC 7523, Section 3.
     *
     * The client is both the issuer and the subject, as Section 3, items 1 and 2 require
     * from a client authenticating itself. The audience is the issuer identifier of the
     * provider when one was given to the constructor, which draft-ietf-oauth-rfc7523bis makes
     * the sole accepted value and FAPI 2.0 Security Profile, Section 5.3.3.1 already requires,
     * because an assertion made for one endpoint of a provider is otherwise an assertion for
     * every other endpoint of that same provider. Without one it is the endpoint the request
     * is about to be made to, the value Section 3, item 3 and OIDC Core 1.0, Section 9 allowed
     * a provider to expect. RFC 10070, Section 4 forbids it, so this is deprecated.
     *
     * The "kid" header is set whenever the key carries one, so that a provider holding
     * several public keys for the client knows which one verifies the signature without
     * trying them all, as OIDC Core 1.0, Section 10.1 asks of a rotating client.
     *
     * The assertion is explicitly typed only when it names the issuer: draft-ietf-oauth-rfc7523bis makes the type the signal that an assertion follows its rules, the issuer audience among them, and asks servers not to reject an untyped assertion.
     */
    private function createAssertion(string $clientId, string $tokenEndpoint): string
    {
        $now = $this->clock?->now()->getTimestamp() ?? time();

        $claims = [
            'iss' => $clientId,
            'sub' => $clientId,
            'aud' => ($this->issuer instanceof IssuerProviderInterface ? $this->issuer->getIssuer() : $this->issuer) ?? $tokenEndpoint,
            'jti' => bin2hex(random_bytes(16)),
            'iat' => $now,
            'exp' => $now + $this->lifetime,
        ];

        return $this->signer->sign($claims, null !== $this->issuer ? ['typ' => self::EXPLICIT_TYPE] : []);
    }
}

if (!class_exists('Symfony\Component\Security\Http\OAuth2\ClientAuthentication\AbstractClientAssertion', false)) {
    class_alias(AbstractClientAssertion::class, 'Symfony\Component\Security\Http\OAuth2\ClientAuthentication\AbstractClientAssertion');
}

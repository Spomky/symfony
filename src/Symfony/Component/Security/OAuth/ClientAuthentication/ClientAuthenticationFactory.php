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

use Jose\Component\Core\JWK;
use Psr\Clock\ClockInterface;
use Symfony\Component\Security\OAuth\ConfiguredIssuer;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;

/**
 * Creates the client authentication methods of RFC 6749, RFC 8705 and OIDC Core 1.0, from the options the "security_oauth" configuration checked.
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 *
 * @internal
 */
final class ClientAuthenticationFactory implements ClientAuthenticationFactoryInterface
{
    public function __construct(
        private readonly ?ClockInterface $clock = null,
    ) {
    }

    public function create(string $name, array $options, ?string $issuer = null): ClientAuthenticationInterface
    {
        return match ($name) {
            'client_secret_basic' => new ClientSecretBasic($options['secret']),
            'client_secret_post' => new ClientSecretPost($options['secret']),
            'none' => new NoClientAuthentication(),
            'tls_client_auth' => new TlsClientAuth(),
            'self_signed_tls_client_auth' => new SelfSignedTlsClientAuth(),
            'client_secret_jwt' => new ClientSecretJwt(
                $options['secret'],
                $options['algorithm'],
                $options['lifetime'],
                $this->clock,
                self::createIssuer($name, $issuer),
            ),
            'private_key_jwt' => new PrivateKeyJwt(
                JWK::createFromJson($options['key']),
                $options['algorithm'],
                $options['lifetime'],
                $this->clock,
                self::createIssuer($name, $issuer),
            ),
            default => throw new InvalidArgumentException(\sprintf('The OAuth "%s" client authentication method is not created by this factory.', $name)),
        };
    }

    /**
     * Creates the audience of a client assertion, which RFC 10070, Section 4 restricts to the issuer identifier.
     *
     * The issuer is checked again here, since an env var is only read at runtime.
     */
    private static function createIssuer(string $method, ?string $issuer): ConfiguredIssuer
    {
        if (null === $issuer) {
            throw new InvalidArgumentException(\sprintf('The OAuth "%s" client authentication method requires the "issuer" option of the client.', $method));
        }

        if (!ConfiguredIssuer::isIssuerIdentifier($issuer)) {
            throw new InvalidArgumentException(\sprintf('The OAuth issuer "%s" is not an issuer identifier, an HTTPS URL without query nor fragment (RFC 8414, Section 2).', $issuer));
        }

        return new ConfiguredIssuer($issuer);
    }
}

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

    public function create(string $name, array $options): ClientAuthenticationInterface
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
                null === $options['audience'] ? null : new ConfiguredIssuer($options['audience']),
            ),
            'private_key_jwt' => new PrivateKeyJwt(
                JWK::createFromJson($options['key']),
                $options['algorithm'],
                $options['lifetime'],
                $this->clock,
                null === $options['audience'] ? null : new ConfiguredIssuer($options['audience']),
            ),
            default => throw new InvalidArgumentException(\sprintf('The OAuth "%s" client authentication method is not created by this factory.', $name)),
        };
    }
}

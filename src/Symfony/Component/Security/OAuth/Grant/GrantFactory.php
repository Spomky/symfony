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
use Psr\Clock\ClockInterface;
use Symfony\Component\Security\OAuth\ConfiguredIssuer;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;

/**
 * Creates the "client_credentials" and "jwt_bearer" grants, from the options the "security_oauth" configuration checked.
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 *
 * @internal
 */
final class GrantFactory implements GrantFactoryInterface
{
    public function __construct(
        private readonly ?ClockInterface $clock = null,
    ) {
    }

    public function create(string $name, array $options): GrantInterface
    {
        return match ($name) {
            'client_credentials' => new ClientCredentialsGrant($options['scopes'], $options['resources'], $options['parameters']),
            'jwt_bearer' => new JwtBearerGrant(
                JWK::createFromJson($options['key']),
                $options['issuer'],
                $options['subject'],
                $options['scopes'],
                $options['claims'],
                $options['parameters'],
                $options['algorithm'],
                $options['lifetime'],
                $this->clock,
                null === $options['audience'] ? null : new ConfiguredIssuer($options['audience']),
            ),
            default => throw new InvalidArgumentException(\sprintf('The OAuth "%s" grant is not created by this factory.', $name)),
        };
    }
}

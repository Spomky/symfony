<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\AccessTokenType;

use Jose\Component\Core\JWK;
use Psr\Clock\ClockInterface;
use Symfony\Component\Security\OAuth\Dpop\DpopProofFactory;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;

/**
 * Creates the "bearer" and "dpop" access token types, from the options the "security_oauth" configuration checked.
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 *
 * @internal
 */
final class AccessTokenTypeFactory implements AccessTokenTypeFactoryInterface
{
    public function __construct(
        private readonly ?ClockInterface $clock = null,
    ) {
    }

    public function create(string $name, array $options): AccessTokenTypeInterface
    {
        return match ($name) {
            'bearer' => new BearerTokenType(),
            'dpop' => new DpopTokenType(new DpopProofFactory(JWK::createFromJson($options['key']), $options['algorithm'], $this->clock)),
            default => throw new InvalidArgumentException(\sprintf('The OAuth "%s" access token type is not created by this factory.', $name)),
        };
    }
}

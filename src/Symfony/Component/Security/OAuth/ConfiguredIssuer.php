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

/**
 * The issuer identifier of an authorization server, as the "security_oauth" configuration gives it.
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 *
 * @internal
 */
final class ConfiguredIssuer implements IssuerProviderInterface
{
    public function __construct(
        private readonly string $issuer,
    ) {
    }

    public function getIssuer(): string
    {
        return $this->issuer;
    }
}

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

    /**
     * Whether a value is an issuer identifier, an absolute HTTPS URL without query nor fragment (RFC 8414, Section 2).
     *
     * HTTP is accepted on a loopback host, as for a token endpoint, see SecureUrl.
     */
    public static function isIssuerIdentifier(string $issuer): bool
    {
        $parts = parse_url($issuer);

        if (!\is_array($parts) || !isset($parts['scheme'], $parts['host']) || isset($parts['query']) || isset($parts['fragment'])) {
            return false;
        }

        return match (strtolower($parts['scheme'])) {
            'https' => true,
            'http' => SecureUrl::isSecure($issuer),
            default => false,
        };
    }

    public function getIssuer(): string
    {
        return $this->issuer;
    }
}

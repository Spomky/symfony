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
 * Tells the URLs a client authentication or an access token may be sent to.
 *
 * HTTPS keeps them confidential, and so does HTTP to a loopback host: "localhost", "127.0.0.1", "::1", or a name under "localhost", which DNS resolvers return the loopback address for (RFC 6761, Section 6.3).
 * This is the rule of OidcDiscovery::isSecureUrl() in security-http, which this package cannot depend on.
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 *
 * @internal
 */
final class SecureUrl
{
    /**
     * The scheme is compared without case, as parse_url() returns it as written, and an IPv6 host without the square brackets parse_url() keeps.
     */
    public static function isSecure(string $url): bool
    {
        if ('https' === strtolower((string) parse_url($url, \PHP_URL_SCHEME))) {
            return true;
        }

        $host = strtolower(trim((string) parse_url($url, \PHP_URL_HOST), '[]'));

        return \in_array($host, ['localhost', '127.0.0.1', '::1'], true) || str_ends_with($host, '.localhost');
    }
}

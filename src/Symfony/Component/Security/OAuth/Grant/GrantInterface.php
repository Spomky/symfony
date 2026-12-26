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

/**
 * An authorization grant a client presents at the token endpoint, RFC 6749, Section 1.3.
 *
 * A grant is immutable and can be presented again, so that a token can be renewed with the
 * grant it was obtained with. The client identifier and the client authentication are not part
 * of it: the token endpoint adds them.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-1.3 Authorization grant
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
interface GrantInterface
{
    /**
     * The "grant_type" of the token request, e.g. "client_credentials".
     */
    public function getGrantType(): string;

    /**
     * The parameters the grant adds to the token request.
     *
     * They are read for each request, a request sent again included, so that a grant can build
     * them anew, as an assertion carrying a "jti" must be.
     *
     * @param string $tokenEndpoint The URL of the token endpoint
     *
     * @return array<string, string|list<string>> A list is sent as a repeated parameter
     */
    public function getParameters(string $tokenEndpoint): array;

    /**
     * The parameters of the token request that stay the same from one request to the next, and nothing secret.
     *
     * Two grants that return the same ones obtain interchangeable tokens, which is what a cached token is found by.
     * A parameter built anew for each request is replaced by what it says that does not change, such as an assertion by its claims other than "jti", "iat" and "exp".
     *
     * @param string $tokenEndpoint The URL of the token endpoint, or the URL of the metadata it is read from (RFC 8414), which reading no document gives
     *
     * @return array<string, mixed>
     */
    public function getStableParameters(string $tokenEndpoint): array;
}

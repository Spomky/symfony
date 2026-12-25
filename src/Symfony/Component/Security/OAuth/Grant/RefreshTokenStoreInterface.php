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
 * Keeps the refresh token a RefreshTokenGrant presents for one resource owner.
 *
 * It must be durable and shared by every instance of the application, as the server may issue a new refresh token in place of the one presented and revoke the old one (RFC 6749, Section 6).
 * A refresh token is a secret there.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-6 Refreshing an access token
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
interface RefreshTokenStoreInterface
{
    /**
     * What tells the access tokens of this resource owner apart in the cache of TokenProvider, such as the identifier of a user.
     *
     * It is the same on every instance, and nothing secret.
     */
    public function getKey(): string;

    /**
     * The refresh token to present, read for each request.
     */
    public function getRefreshToken(): string;

    /**
     * Saves the refresh token the server issued in place of the one presented.
     */
    public function saveRefreshToken(#[\SensitiveParameter] string $refreshToken): void;
}

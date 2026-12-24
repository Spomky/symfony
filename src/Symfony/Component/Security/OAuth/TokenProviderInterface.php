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

use Symfony\Component\Security\OAuth\Exception\InvalidTokenResponseException;
use Symfony\Component\Security\OAuth\Exception\TokenRequestException;

/**
 * Provides the access token a client presents to a resource server.
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
interface TokenProviderInterface
{
    /**
     * @throws TokenRequestException         When the server issued no token
     * @throws InvalidTokenResponseException When the response holds no token the client can use
     */
    public function getAccessToken(): AccessToken;

    /**
     * Forgets a token a resource server refused, unless a newer one has already replaced it.
     */
    public function invalidate(AccessToken $token): void;
}

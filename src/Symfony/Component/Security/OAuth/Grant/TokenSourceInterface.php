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
 * Gives the subject token or the actor token a TokenExchangeGrant presents (RFC 8693, Section 2.1).
 *
 * It is read for each request, so it can give a token that rotates, such as a Kubernetes service account token read from its file, or the token of the request being served.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc8693#section-2.1 Request
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
interface TokenSourceInterface
{
    /**
     * The token, read for each request; a source that has none throws instead of returning an empty string.
     */
    public function getToken(): string;
}

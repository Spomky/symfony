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

/**
 * An access token type whose tokens are bound to something the client holds.
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
interface BoundTokenTypeInterface extends AccessTokenTypeInterface
{
    /**
     * The confirmation members the tokens are bound to (RFC 7800), such as ["jkt" => <JWK thumbprint>].
     *
     * @return non-empty-array<string, string>
     */
    public function getConfirmation(): array;
}

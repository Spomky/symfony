<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\Exception;

/**
 * Thrown when the metadata of an authorization server cannot be read, or announce no endpoint the client can use (RFC 8414).
 *
 * @see https://datatracker.ietf.org/doc/html/rfc8414 OAuth 2.0 Authorization Server Metadata
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
class AuthorizationServerMetadataException extends \RuntimeException implements ExceptionInterface
{
}

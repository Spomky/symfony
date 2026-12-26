<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\ClientAuthentication;

use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;

/**
 * Creates the client authentication methods the "client_authentication" option of a client names.
 *
 * A factory is tagged "security_oauth.client_authentication_factory" once per method it creates, with the "type" attribute, or named with #[AsTaggedItem] when autoconfigured.
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
interface ClientAuthenticationFactoryInterface
{
    /**
     * @param string               $name    The name of the method, as the configuration writes it
     * @param array<string, mixed> $options The options of the method, as the configuration writes them
     * @param ?string              $issuer  The "issuer" option of the client, the issuer identifier a client assertion names as its audience (RFC 10070)
     *
     * @throws InvalidArgumentException When an option is unknown or invalid, naming the method and the option
     */
    public function create(string $name, array $options, ?string $issuer = null): ClientAuthenticationInterface;
}

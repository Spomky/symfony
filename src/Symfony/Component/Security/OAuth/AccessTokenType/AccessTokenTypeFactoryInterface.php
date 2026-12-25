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

use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;

/**
 * Creates the access token types the "token_type" option of a client names.
 *
 * A factory is tagged "security_oauth.access_token_type_factory" once per type it creates, with the "type" attribute, or named with #[AsTaggedItem] when autoconfigured.
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
interface AccessTokenTypeFactoryInterface
{
    /**
     * @param string               $name    The name of the type, as the configuration writes it
     * @param array<string, mixed> $options The options of the type, as the configuration writes them
     *
     * @throws InvalidArgumentException When an option is unknown or invalid, naming the type and the option
     */
    public function create(string $name, array $options): AccessTokenTypeInterface;
}

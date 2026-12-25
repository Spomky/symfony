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

use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;

/**
 * Creates the grants the "grant" option of an HTTP client names.
 *
 * A factory is tagged "security_oauth.grant_factory" once per grant it creates, with the "type" attribute, or named with #[AsTaggedItem] when autoconfigured.
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
interface GrantFactoryInterface
{
    /**
     * @param string               $name    The name of the grant, as the configuration writes it
     * @param array<string, mixed> $options The options of the grant, as the configuration writes them
     *
     * @throws InvalidArgumentException When an option is unknown or invalid, naming the grant and the option
     */
    public function create(string $name, array $options): GrantInterface;
}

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
 * The client credentials grant of RFC 6749, Section 4.4, for a client acting on its own behalf.
 *
 * The client authentication is the grant, so the server must refuse a public client.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-4.4 Client credentials grant
 * @see https://datatracker.ietf.org/doc/html/rfc8707             Resource indicators
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
final class ClientCredentialsGrant implements GrantInterface
{
    /**
     * @param list<string>                       $scopes     The scopes of the token, RFC 6749, Section 3.3
     * @param list<string>                       $resources  The absolute URIs of the resources the token is meant for, RFC 8707, Section 2
     * @param array<string, string|list<string>> $parameters Other parameters of the token request, e.g. the "audience" Auth0 reads; a list is sent as a repeated parameter
     */
    public function __construct(
        private readonly array $scopes = [],
        private readonly array $resources = [],
        private readonly array $parameters = [],
    ) {
        GrantParameters::checkScopes($scopes);

        foreach ($resources as $resource) {
            if (!\is_string($resource) || !preg_match('/^[a-zA-Z][a-zA-Z0-9+.-]*+:[^#]*+$/', $resource)) {
                throw new InvalidArgumentException(\sprintf('The OAuth2 resource "%s" is invalid: a resource is an absolute URI without a fragment (RFC 8707, Section 2).', \is_string($resource) ? $resource : get_debug_type($resource)));
            }
        }

        GrantParameters::checkParameters($parameters, ['scope', 'resource']);
    }

    public function getGrantType(): string
    {
        return 'client_credentials';
    }

    public function getParameters(string $tokenEndpoint): array
    {
        $parameters = [];

        if ($this->scopes) {
            $parameters['scope'] = implode(' ', $this->scopes);
        }

        if ($this->resources) {
            $parameters['resource'] = $this->resources;
        }

        return $parameters + $this->parameters;
    }

    public function getStableParameters(string $tokenEndpoint): array
    {
        return $this->getParameters($tokenEndpoint);
    }
}

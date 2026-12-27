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
 * The refresh token grant of RFC 6749, Section 6, for a client acting on behalf of a resource owner.
 *
 * The refresh token is read from the store for each request, and TokenProvider saves there the one the server issues in its place.
 * With strict refresh token rotation, two instances that share no lock can present the same refresh token, which the server may take for a replay and answer by revoking the one it just issued (RFC 9700, Section 4.14.2).
 * With a lock factory, TokenProvider presents it only under its lock.
 * A refresh token issued to a public client with a DPoP proof is bound to its key, so the proof goes with each refresh (RFC 9449, Section 5).
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-6      Refreshing an access token
 * @see https://datatracker.ietf.org/doc/html/rfc9700#section-4.14.2 Refresh token protection
 * @see https://datatracker.ietf.org/doc/html/rfc8707#section-2.2    Resource indicators in the access token request
 * @see https://datatracker.ietf.org/doc/html/rfc9449#section-5      DPoP access token request
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
final class RefreshTokenGrant implements GrantInterface
{
    /**
     * @param list<string>                       $scopes     The scopes of the token, within the ones originally granted, RFC 6749, Section 6
     * @param list<string>                       $resources  The absolute URIs of the resources the token is meant for, RFC 8707, Section 2.2
     * @param array<string, string|list<string>> $parameters Other parameters of the token request; a list is sent as a repeated parameter
     */
    public function __construct(
        private readonly RefreshTokenStoreInterface $store,
        private readonly array $scopes = [],
        private readonly array $resources = [],
        private readonly array $parameters = [],
    ) {
        GrantParameters::checkScopes($scopes);
        GrantParameters::checkResources($resources);
        GrantParameters::checkParameters($parameters, ['refresh_token', 'scope', 'resource']);
    }

    public function getGrantType(): string
    {
        return 'refresh_token';
    }

    public function getParameters(string $tokenEndpoint): array
    {
        return ['refresh_token' => $this->store->getRefreshToken()] + $this->getOtherParameters();
    }

    /**
     * The parameters, with the key of the store in place of the refresh token.
     */
    public function getStableParameters(string $tokenEndpoint): array
    {
        return ['refresh_token' => ['key' => $this->store->getKey()]] + $this->getOtherParameters();
    }

    /**
     * The store the refresh token is read from, where TokenProvider saves the one the server issues.
     */
    public function getStore(): RefreshTokenStoreInterface
    {
        return $this->store;
    }

    /**
     * The parameters of the request other than the refresh token.
     *
     * @return array<string, string|list<string>>
     */
    private function getOtherParameters(): array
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
}

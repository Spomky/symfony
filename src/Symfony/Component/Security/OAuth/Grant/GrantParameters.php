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
 * Checks the scopes and the other parameters a grant adds to a token request.
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 *
 * @internal
 */
final class GrantParameters
{
    /**
     * The parameters the token endpoint and the client authentication set.
     */
    private const RESERVED = ['grant_type', 'client_id', 'client_secret', 'client_assertion', 'client_assertion_type'];

    /**
     * @param list<string> $scopes
     */
    public static function checkScopes(array $scopes): void
    {
        foreach ($scopes as $scope) {
            if (!\is_string($scope) || !preg_match('/^[\x21\x23-\x5B\x5D-\x7E]++$/', $scope)) {
                throw new InvalidArgumentException(\sprintf('The OAuth2 scope "%s" is invalid: a scope is a non-empty string of printable ASCII characters other than space, double quote and backslash (RFC 6749, Section 3.3).', \is_string($scope) ? $scope : get_debug_type($scope)));
            }
        }
    }

    /**
     * @param list<string> $resources
     */
    public static function checkResources(array $resources): void
    {
        foreach ($resources as $resource) {
            if (!\is_string($resource) || !preg_match('/^[a-zA-Z][a-zA-Z0-9+.-]*+:[^#]*+$/', $resource)) {
                throw new InvalidArgumentException(\sprintf('The OAuth2 resource "%s" is invalid: a resource is an absolute URI without a fragment (RFC 8707, Section 2).', \is_string($resource) ? $resource : get_debug_type($resource)));
            }
        }
    }

    /**
     * @param array<string, string|list<string>> $parameters
     * @param list<string>                       $owned      The parameters the grant sets itself
     */
    public static function checkParameters(array $parameters, array $owned): void
    {
        foreach ($parameters as $name => $value) {
            if (!\is_string($name) || '' === $name) {
                throw new InvalidArgumentException('The name of an OAuth2 token request parameter must be a non-empty string.');
            }

            if (\in_array($name, self::RESERVED, true) || \in_array($name, $owned, true)) {
                throw new InvalidArgumentException(\sprintf('The "%s" parameter of an OAuth2 token request is set by the grant, the token endpoint or the client authentication.', $name));
            }

            if (!\is_string($value) && (!\is_array($value) || !array_is_list($value) || array_filter($value, static fn (mixed $item): bool => !\is_string($item)))) {
                throw new InvalidArgumentException(\sprintf('The "%s" parameter of an OAuth2 token request must be a string or a list of strings, got "%s".', $name, get_debug_type($value)));
            }
        }
    }
}

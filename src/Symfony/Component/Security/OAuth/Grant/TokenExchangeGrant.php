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
use Symfony\Component\Security\OAuth\Exception\LogicException;

/**
 * The token exchange grant of RFC 8693, Section 2.1, for a client that trades a token it holds, such as a Kubernetes service account token or the token of the request it serves, for an access token.
 *
 * The subject token and the actor token are read from their source once for each request, and the stable parameters hold a hash of each, so a new token makes a new exchange and two subjects never share an access token.
 * The "issued_token_type" of the response is in AccessToken::getExtraParameters().
 * An exchange for anything but an access token, which the server answers with a "token_type" of "N_A", goes through TokenEndpoint::request().
 *
 * @see https://datatracker.ietf.org/doc/html/rfc8693#section-2.1 Request
 * @see https://datatracker.ietf.org/doc/html/rfc8693#section-2.2 Response
 * @see https://datatracker.ietf.org/doc/html/rfc8693#section-3   Token type identifiers
 * @see https://datatracker.ietf.org/doc/html/rfc8707#section-2   Resource indicators
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
final class TokenExchangeGrant implements GrantInterface
{
    public const GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:token-exchange';

    public const TOKEN_TYPE_ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';
    public const TOKEN_TYPE_REFRESH_TOKEN = 'urn:ietf:params:oauth:token-type:refresh_token';
    public const TOKEN_TYPE_ID_TOKEN = 'urn:ietf:params:oauth:token-type:id_token';
    public const TOKEN_TYPE_SAML1 = 'urn:ietf:params:oauth:token-type:saml1';
    public const TOKEN_TYPE_SAML2 = 'urn:ietf:params:oauth:token-type:saml2';
    public const TOKEN_TYPE_JWT = 'urn:ietf:params:oauth:token-type:jwt';

    /**
     * @param TokenSourceInterface               $subjectToken       Gives the token of the party the access token is requested for
     * @param string                             $subjectTokenType   The type of the subject token, an absolute URI such as one of the TOKEN_TYPE_* constants, RFC 8693, Section 3
     * @param list<string>                       $scopes             The scopes of the access token, RFC 6749, Section 3.3
     * @param list<string>                       $audiences          The logical names of the services the access token is meant for, RFC 8693, Section 2.1
     * @param list<string>                       $resources          The absolute URIs of the resources the access token is meant for, RFC 8707, Section 2
     * @param ?string                            $requestedTokenType The type of token asked for, an absolute URI, or null to leave it to the server
     * @param ?TokenSourceInterface              $actorToken         Gives the token of the party acting for the subject, or null when none does, RFC 8693, Section 1.1
     * @param ?string                            $actorTokenType     The type of the actor token, an absolute URI, given with an actor token only
     * @param array<string, string|list<string>> $parameters         Other parameters of the token request, e.g. the "options" Google reads; a list is sent as a repeated parameter
     */
    public function __construct(
        #[\SensitiveParameter] private readonly TokenSourceInterface $subjectToken,
        private readonly string $subjectTokenType,
        private readonly array $scopes = [],
        private readonly array $audiences = [],
        private readonly array $resources = [],
        private readonly ?string $requestedTokenType = null,
        #[\SensitiveParameter] private readonly ?TokenSourceInterface $actorToken = null,
        private readonly ?string $actorTokenType = null,
        private readonly array $parameters = [],
    ) {
        if (null !== $actorToken && null === $actorTokenType) {
            throw new InvalidArgumentException('The "actor_token_type" of an OAuth2 token exchange is required with an actor token (RFC 8693, Section 2.1).');
        }

        if (null === $actorToken && null !== $actorTokenType) {
            throw new InvalidArgumentException('The "actor_token_type" of an OAuth2 token exchange cannot be given without an actor token (RFC 8693, Section 2.1).');
        }

        foreach (['subject_token_type' => $subjectTokenType, 'requested_token_type' => $requestedTokenType, 'actor_token_type' => $actorTokenType] as $name => $tokenType) {
            if (null !== $tokenType && !preg_match('/^[a-zA-Z][a-zA-Z0-9+.-]*+:[^#]*+$/', $tokenType)) {
                throw new InvalidArgumentException(\sprintf('The "%s" of an OAuth2 token exchange must be an absolute URI, such as "%s", got "%s" (RFC 8693, Section 3).', $name, self::TOKEN_TYPE_ACCESS_TOKEN, $tokenType));
            }
        }

        foreach ($audiences as $audience) {
            if (!\is_string($audience) || '' === $audience) {
                throw new InvalidArgumentException('The audiences of an OAuth2 token exchange must be non-empty strings (RFC 8693, Section 2.1).');
            }
        }

        GrantParameters::checkScopes($scopes);
        GrantParameters::checkResources($resources);
        GrantParameters::checkParameters($parameters, ['subject_token', 'subject_token_type', 'actor_token', 'actor_token_type', 'requested_token_type', 'audience', 'resource', 'scope']);
    }

    public function getGrantType(): string
    {
        return self::GRANT_TYPE;
    }

    public function getParameters(string $tokenEndpoint): array
    {
        $parameters = ['subject_token' => self::read($this->subjectToken, 'subject_token'), 'subject_token_type' => $this->subjectTokenType];

        if (null !== $this->actorToken) {
            $parameters += ['actor_token' => self::read($this->actorToken, 'actor_token'), 'actor_token_type' => $this->actorTokenType];
        }

        return $parameters + $this->getOtherParameters();
    }

    /**
     * The parameters, with a SHA-256 hash of the subject token and of the actor token in place of the tokens.
     */
    public function getStableParameters(string $tokenEndpoint): array
    {
        $parameters = ['subject_token' => ['sha256' => hash('sha256', self::read($this->subjectToken, 'subject_token'))], 'subject_token_type' => $this->subjectTokenType];

        if (null !== $this->actorToken) {
            $parameters += ['actor_token' => ['sha256' => hash('sha256', self::read($this->actorToken, 'actor_token'))], 'actor_token_type' => $this->actorTokenType];
        }

        return $parameters + $this->getOtherParameters();
    }

    /**
     * Reads a token from its source, which gives it anew for each request.
     *
     * @throws LogicException When the source gives an empty token
     */
    private static function read(#[\SensitiveParameter] TokenSourceInterface $source, string $name): string
    {
        if ('' === $token = $source->getToken()) {
            throw new LogicException(\sprintf('The "%s" source of an OAuth2 token exchange gave an empty token.', $name));
        }

        return $token;
    }

    /**
     * The parameters of the request other than the subject token and the actor token.
     *
     * @return array<string, string|list<string>>
     */
    private function getOtherParameters(): array
    {
        $parameters = [];

        if (null !== $this->requestedTokenType) {
            $parameters['requested_token_type'] = $this->requestedTokenType;
        }

        if ($this->scopes) {
            $parameters['scope'] = implode(' ', $this->scopes);
        }

        if ($this->audiences) {
            $parameters['audience'] = $this->audiences;
        }

        if ($this->resources) {
            $parameters['resource'] = $this->resources;
        }

        return $parameters + $this->parameters;
    }
}

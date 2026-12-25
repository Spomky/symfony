<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth;

use Psr\Clock\ClockInterface;
use Symfony\Component\Security\OAuth\AccessTokenType\AccessTokenTypeInterface;
use Symfony\Component\Security\OAuth\AccessTokenType\BearerTokenType;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientAuthenticationInterface;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;
use Symfony\Component\Security\OAuth\Exception\InvalidTokenResponseException;
use Symfony\Component\Security\OAuth\Exception\TokenRequestException;
use Symfony\Component\Security\OAuth\Grant\GrantInterface;
use Symfony\Contracts\HttpClient\Exception\DecodingExceptionInterface;
use Symfony\Contracts\HttpClient\Exception\ExceptionInterface as HttpClientExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Symfony\Contracts\HttpClient\ResponseInterface;

/**
 * The token endpoint of an authorization server, as one client talks to it (RFC 6749, Section 3.2).
 *
 * Each request carries the "client_id", the client authentication, and the proof the access token type signs (RFC 9449, Section 5).
 * The client certificate is presented, and redirects are not followed.
 *
 * Nothing is kept from one request to the next but the DPoP nonces of the access token type, which a process that lacks them gets back at the cost of one request.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-3.2 Token endpoint
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
final class TokenEndpoint
{
    private const TOKEN_RESPONSE_PARAMETERS = ['access_token', 'token_type', 'expires_in', 'scope', 'refresh_token'];

    private readonly AccessTokenTypeInterface $accessTokenType;

    /**
     * @param string                    $url                The URL of the token endpoint
     * @param string                    $clientId           The client the requests are made for
     * @param ?AccessTokenTypeInterface $accessTokenType    The type of access token the client asks for, a bearer token by default
     * @param array<string, mixed>      $certificateOptions The "local_cert", "local_pk" and "passphrase" HTTP client options of the client certificate, or none
     * @param ?ClockInterface           $clock              The clock the expiration of a token is computed with
     */
    public function __construct(
        private readonly HttpClientInterface $httpClient,
        private readonly string $url,
        private readonly string $clientId,
        private readonly ClientAuthenticationInterface $clientAuthentication,
        ?AccessTokenTypeInterface $accessTokenType = null,
        private readonly array $certificateOptions = [],
        private readonly ?ClockInterface $clock = null,
    ) {
        self::checkUrl($url);

        $this->accessTokenType = $accessTokenType ?? new BearerTokenType();
    }

    public function getUrl(): string
    {
        return $this->url;
    }

    public function getClientId(): string
    {
        return $this->clientId;
    }

    /**
     * The type of access token the client asks for, which also presents it to a resource server.
     */
    public function getAccessTokenType(): AccessTokenTypeInterface
    {
        return $this->accessTokenType;
    }

    /**
     * Requests an access token with a grant.
     *
     * The expiration is counted from before the request, so that it never comes after the one the server meant.
     * The scopes are the ones the response names, or the ones the request asked for when it names none (RFC 6749, Section 5.1).
     * A response naming an error is an error whatever its status code, as some servers answer errors with a 200.
     * An exception carries the response it was read from, if one was received.
     *
     * @throws TokenRequestException         When the server issued no token
     * @throws InvalidTokenResponseException When the response holds no token the client can use
     */
    public function requestToken(GrantInterface $grant): AccessToken
    {
        $now = $this->clock?->now() ?? new \DateTimeImmutable();
        $requestedScope = null;
        $response = null;

        try {
            $response = $this->send($this->url, function () use ($grant, &$requestedScope): array {
                $body = ['grant_type' => $grant->getGrantType(), 'client_id' => $this->clientId] + $grant->getParameters($this->url);
                $requestedScope = \is_string($body['scope'] ?? null) ? $body['scope'] : null;

                return $body;
            }, ['headers' => ['Accept' => 'application/json']], true, true);

            $statusCode = $response->getStatusCode();
            $tokenResponse = self::decode($response);
        } catch (HttpClientExceptionInterface $e) {
            throw new TokenRequestException(\sprintf('The token request to "%s" failed: "%s".', $this->url, $e->getMessage()), null, null, $e, $response);
        }

        if (\is_string($error = $tokenResponse['error'] ?? null)) {
            $description = \is_string($description = $tokenResponse['error_description'] ?? null) ? $description : null;
            $message = null === $description
                ? \sprintf('The token endpoint "%s" refused the request with the "%s" error.', $this->url, $error)
                : \sprintf('The token endpoint "%s" refused the request with the "%s" error: "%s".', $this->url, $error, $description);

            throw new TokenRequestException($message, $error, $description, null, $response);
        }

        if (200 > $statusCode || 300 <= $statusCode) {
            throw new TokenRequestException(\sprintf('The token endpoint "%s" answered with the HTTP status code %d and no OAuth 2.0 error.', $this->url, $statusCode), null, null, null, $response);
        }

        if (null === $tokenResponse) {
            throw new InvalidTokenResponseException(\sprintf('The token endpoint "%s" did not answer a JSON object.', $this->url), $response);
        }

        if (!\is_string($accessToken = $tokenResponse['access_token'] ?? null) || '' === $accessToken) {
            throw new InvalidTokenResponseException(\sprintf('The token endpoint "%s" answered without an "access_token".', $this->url), $response);
        }

        try {
            $this->accessTokenType->checkTokenResponse($tokenResponse);
        } catch (InvalidTokenResponseException $e) {
            throw new InvalidTokenResponseException($e->getMessage(), $response, $e);
        }

        $scope = $tokenResponse['scope'] ?? $requestedScope;
        if (null !== $scope && !\is_string($scope)) {
            throw new InvalidTokenResponseException(\sprintf('The token endpoint "%s" answered a "scope" of the "%s" type instead of a string.', $this->url, get_debug_type($scope)), $response);
        }

        $refreshToken = $tokenResponse['refresh_token'] ?? null;
        if (null !== $refreshToken && (!\is_string($refreshToken) || '' === $refreshToken)) {
            throw new InvalidTokenResponseException(\sprintf('The token endpoint "%s" answered a "refresh_token" that is not a non-empty string.', $this->url), $response);
        }

        return new AccessToken(
            $accessToken,
            $this->accessTokenType->getTokenType(),
            $this->expiresAt($tokenResponse['expires_in'] ?? null, $now, $response),
            null === $scope ? [] : array_values(array_filter(explode(' ', $scope), static fn (string $scope): bool => '' !== $scope)),
            $refreshToken,
            array_diff_key($tokenResponse, array_flip(self::TOKEN_RESPONSE_PARAMETERS)),
        );
    }

    /**
     * Sends a request authenticated as the client, to the token endpoint or to another endpoint of the same server.
     *
     * The client authentication is told the token endpoint whatever the URL: an assertion names the audience the registration says, not the endpoint being called.
     * The raw response is returned, an endpoint being free to answer a JSON object, a JWT, or nothing at all.
     *
     * @param array<string, mixed> $body    The form body, which the "client_id" is added to
     * @param array<string, mixed> $options The HttpClient options, over which the body, the redirects, the client authentication and the certificate win
     * @param ?string              $url     The URL of the endpoint, such as the pushed authorization request endpoint, or null for the token endpoint
     * @param bool                 $proof   Whether the request carries the proof of the access token type, as RFC 9449 has it at the token endpoint (Section 5) and at the pushed authorization request endpoint (Section 10.1)
     *
     * @throws InvalidArgumentException When the URL is neither HTTPS nor on a loopback host
     */
    public function request(array $body, array $options = [], ?string $url = null, bool $proof = true): ResponseInterface
    {
        if (null !== $url) {
            self::checkUrl($url);
        }

        return $this->send($url ?? $this->url, fn (): array => ['client_id' => $this->clientId] + $body, $options, $proof, false);
    }

    /**
     * Sends a request, and sends it again once when the access token type reads in the answer what the next one has to carry.
     *
     * A second refusal is a refusal and not an instruction. The request is built anew, the client authentication included,
     * since an assertion carries a "jti" a server remembers (RFC 7523, Section 3).
     *
     * @param \Closure(): array<string, mixed> $body
     * @param array<string, mixed>             $options
     * @param bool                             $encodeLists Whether the body is encoded here, a list being sent as a repeated parameter (RFC 8707, Section 2)
     */
    private function send(string $url, \Closure $body, array $options, bool $proof, bool $encodeLists): ResponseInterface
    {
        $send = function () use ($url, $body, $options, $proof, $encodeLists): ResponseInterface {
            $options['body'] = $body();
            $options = $this->clientAuthentication->authenticate($this->clientId, $this->url, $options);
            $options['max_redirects'] = 0;

            if ($proof) {
                $options = $this->accessTokenType->prepareTokenRequest($url, $options);
            }

            if ($encodeLists && \is_array($options['body'] ?? null)) {
                $options['body'] = self::encodeForm($options['body']);
                $options['headers']['Content-Type'] = 'application/x-www-form-urlencoded';
            }

            return $this->httpClient->request('POST', $url, $this->certificateOptions + $options);
        };

        $response = $send();

        if ($this->accessTokenType->onResponse($response, $url)) {
            $response = $send();
            $this->accessTokenType->onResponse($response, $url);
        }

        return $response;
    }

    /**
     * Reads "expires_in", the lifetime of the token in seconds, as an integer or a string of digits.
     */
    private function expiresAt(mixed $expiresIn, \DateTimeImmutable $now, ResponseInterface $response): ?\DateTimeImmutable
    {
        if (null === $expiresIn) {
            return null;
        }

        if (\is_string($expiresIn) && preg_match('/^\d++$/', $expiresIn)) {
            $expiresIn = (int) $expiresIn;
        }

        try {
            if (\is_int($expiresIn) && 0 <= $expiresIn) {
                return $now->add(new \DateInterval('PT'.$expiresIn.'S'));
            }
        } catch (\DateMalformedIntervalStringException) {
        }

        throw new InvalidTokenResponseException(\sprintf('The token endpoint "%s" answered an "expires_in" that is not a number of seconds.', $this->url), $response);
    }

    /**
     * @return array<mixed>|null
     */
    private static function decode(ResponseInterface $response): ?array
    {
        try {
            return $response->toArray(false);
        } catch (DecodingExceptionInterface) {
            return null;
        }
    }

    /**
     * Refuses a URL the client authentication and the tokens would travel in clear to.
     *
     * @throws InvalidArgumentException
     */
    private static function checkUrl(string $url): void
    {
        if (!SecureUrl::isSecure($url)) {
            throw new InvalidArgumentException(\sprintf('The OAuth endpoint "%s" must use HTTPS, as the client authentication and the tokens are only confidential over TLS. Use HTTPS, or a loopback host for local development (RFC 6761, Section 6.3).', $url));
        }
    }

    /**
     * @param array<string, mixed> $body
     */
    private static function encodeForm(array $body): string
    {
        $pairs = [];

        foreach ($body as $name => $value) {
            foreach (\is_array($value) && array_is_list($value) ? $value : [$value] as $item) {
                if ('' !== $pair = http_build_query([$name => $item], '', '&')) {
                    $pairs[] = $pair;
                }
            }
        }

        return implode('&', $pairs);
    }
}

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
use Symfony\Component\Security\OAuth\Exception\AuthorizationServerMetadataException;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;
use Symfony\Component\Security\OAuth\Exception\InvalidTokenResponseException;
use Symfony\Component\Security\OAuth\Exception\LogicException;
use Symfony\Component\Security\OAuth\Exception\TokenRequestException;
use Symfony\Component\Security\OAuth\Grant\GrantInterface;
use Symfony\Component\Security\OAuth\Grant\GrantParameters;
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
 * The endpoints can be read from the metadata of the authorization server, again for each request (RFC 8414).
 * A client presenting a certificate then uses their mutual-TLS aliases (RFC 8705, Section 5).
 *
 * Nothing is kept from one request to the next but the DPoP nonces of the access token type, which a process that lacks them gets back at the cost of one request.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-3.2 Token endpoint
 * @see https://datatracker.ietf.org/doc/html/rfc8414             OAuth 2.0 Authorization Server Metadata
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
final class TokenEndpoint
{
    private const TOKEN_RESPONSE_PARAMETERS = ['access_token', 'token_type', 'expires_in', 'scope', 'refresh_token'];
    private const DEVICE_AUTHORIZATION_RESPONSE_PARAMETERS = ['device_code', 'user_code', 'verification_uri', 'verification_url', 'verification_uri_complete', 'expires_in', 'interval'];

    private readonly ?string $url;
    private readonly ?AuthorizationServerMetadata $metadata;
    private readonly AccessTokenTypeInterface $accessTokenType;

    /**
     * @param string|AuthorizationServerMetadata $url                The URL of the token endpoint, or the metadata of the authorization server it is read from
     * @param string                             $clientId           The client the requests are made for
     * @param ?AccessTokenTypeInterface          $accessTokenType    The type of access token the client asks for, a bearer token by default
     * @param array<string, mixed>               $certificateOptions The "local_cert", "local_pk" and "passphrase" HTTP client options of the client certificate, or none
     * @param ?ClockInterface                    $clock              The clock the expiration of a token is computed with
     */
    public function __construct(
        private readonly HttpClientInterface $httpClient,
        string|AuthorizationServerMetadata $url,
        private readonly string $clientId,
        private readonly ClientAuthenticationInterface $clientAuthentication,
        ?AccessTokenTypeInterface $accessTokenType = null,
        private readonly array $certificateOptions = [],
        private readonly ?ClockInterface $clock = null,
    ) {
        if (\is_string($url)) {
            self::checkUrl($url);
        }

        $this->url = \is_string($url) ? $url : null;
        $this->metadata = \is_string($url) ? null : $url;
        $this->accessTokenType = $accessTokenType ?? new BearerTokenType();
    }

    /**
     * The URL of the token endpoint, read from the metadata of the authorization server when built on it.
     *
     * @throws AuthorizationServerMetadataException When the metadata cannot be read, or announces no token endpoint the client can use
     */
    public function getUrl(): string
    {
        return $this->url ?? $this->readEndpoint('token_endpoint');
    }

    /**
     * The metadata of the authorization server the endpoints are read from, or null when the URL of the token endpoint was given.
     */
    public function getMetadata(): ?AuthorizationServerMetadata
    {
        return $this->metadata;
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
     * Metadata that cannot be read, or that announces no token endpoint the client can use, fails the request as a server that cannot be reached does.
     *
     * @throws TokenRequestException         When the server issued no token
     * @throws InvalidTokenResponseException When the response holds no token the client can use
     */
    public function requestToken(GrantInterface $grant): AccessToken
    {
        $now = $this->clock?->now() ?? new \DateTimeImmutable();

        try {
            $url = $this->getUrl();
        } catch (AuthorizationServerMetadataException $e) {
            throw new TokenRequestException(\sprintf('The token request could not be sent: "%s".', $e->getMessage()), null, null, $e);
        }

        $requestedScope = null;
        $response = null;

        try {
            $response = $this->send($url, $url, function () use ($grant, $url, &$requestedScope): array {
                $body = ['grant_type' => $grant->getGrantType(), 'client_id' => $this->clientId] + $grant->getParameters($url);
                $requestedScope = \is_string($body['scope'] ?? null) ? $body['scope'] : null;

                return $body;
            }, ['headers' => ['Accept' => 'application/json']], true, true);

            $statusCode = $response->getStatusCode();
            $tokenResponse = self::decode($response);
        } catch (HttpClientExceptionInterface $e) {
            throw new TokenRequestException(\sprintf('The token request to "%s" failed: "%s".', $url, $e->getMessage()), null, null, $e, $response);
        }

        if (\is_string($error = $tokenResponse['error'] ?? null)) {
            $description = \is_string($description = $tokenResponse['error_description'] ?? null) ? $description : null;
            $message = null === $description
                ? \sprintf('The token endpoint "%s" refused the request with the "%s" error.', $url, $error)
                : \sprintf('The token endpoint "%s" refused the request with the "%s" error: "%s".', $url, $error, $description);

            throw new TokenRequestException($message, $error, $description, null, $response);
        }

        if (200 > $statusCode || 300 <= $statusCode) {
            throw new TokenRequestException(\sprintf('The token endpoint "%s" answered with the HTTP status code %d and no OAuth 2.0 error.', $url, $statusCode), null, null, null, $response);
        }

        if (null === $tokenResponse) {
            throw new InvalidTokenResponseException(\sprintf('The token endpoint "%s" did not answer a JSON object.', $url), $response);
        }

        if (!\is_string($accessToken = $tokenResponse['access_token'] ?? null) || '' === $accessToken) {
            throw new InvalidTokenResponseException(\sprintf('The token endpoint "%s" answered without an "access_token".', $url), $response);
        }

        try {
            $this->accessTokenType->checkTokenResponse($tokenResponse);
        } catch (InvalidTokenResponseException $e) {
            throw new InvalidTokenResponseException($e->getMessage(), $response, $e);
        }

        $scope = $tokenResponse['scope'] ?? $requestedScope;
        if (null !== $scope && !\is_string($scope)) {
            throw new InvalidTokenResponseException(\sprintf('The token endpoint "%s" answered a "scope" of the "%s" type instead of a string.', $url, get_debug_type($scope)), $response);
        }

        $refreshToken = $tokenResponse['refresh_token'] ?? null;
        if (null !== $refreshToken && (!\is_string($refreshToken) || '' === $refreshToken)) {
            throw new InvalidTokenResponseException(\sprintf('The token endpoint "%s" answered a "refresh_token" that is not a non-empty string.', $url), $response);
        }

        $expiresAt = null;
        if (null !== $expiresIn = $tokenResponse['expires_in'] ?? null) {
            $expiresAt = self::expiresAt($expiresIn, $now) ?? throw new InvalidTokenResponseException(\sprintf('The token endpoint "%s" answered an "expires_in" that is not a number of seconds.', $url), $response);
        }

        return new AccessToken(
            $accessToken,
            $this->accessTokenType->getTokenType(),
            $expiresAt,
            null === $scope ? [] : array_values(array_filter(explode(' ', $scope), static fn (string $scope): bool => '' !== $scope)),
            $refreshToken,
            array_diff_key($tokenResponse, array_flip(self::TOKEN_RESPONSE_PARAMETERS)),
        );
    }

    /**
     * Requests a device code and a user code at the device authorization endpoint (RFC 8628, Section 3.1).
     *
     * The request carries the "client_id", the client authentication and the client certificate, but no DPoP proof, which RFC 9449 does not define at this endpoint.
     * The "verification_url" Google answers stands for a missing "verification_uri", and the verification URIs must be HTTPS or on a loopback host, the user signing in there.
     * The expiration is counted from before the request, and an error is reported as the token endpoint reports one (RFC 8628, Section 3.2).
     * Metadata that cannot be read, or that announces no endpoint the client can use, fails the request as a server that cannot be reached does.
     *
     * @param list<string>                       $scopes     The scopes of the access token, RFC 6749, Section 3.3
     * @param array<string, string|list<string>> $parameters Other parameters of the request, e.g. the "resource" of RFC 8707; a list is sent as a repeated parameter
     * @param ?string                            $url        The URL of the device authorization endpoint, or null to read the "device_authorization_endpoint" of the metadata
     *
     * @throws LogicException                When no URL is given to a token endpoint built without metadata
     * @throws InvalidArgumentException      When the URL is neither HTTPS nor on a loopback host, or a scope or a parameter is invalid
     * @throws TokenRequestException         When the server issued no device code
     * @throws InvalidTokenResponseException When the response holds no device code the client can use
     */
    public function requestDeviceAuthorization(array $scopes = [], array $parameters = [], ?string $url = null): DeviceAuthorization
    {
        if (null !== $url) {
            self::checkUrl($url);
        } elseif (null === $this->metadata) {
            throw new LogicException('The URL of the device authorization endpoint must be given to a token endpoint built without the metadata of its authorization server.');
        }

        GrantParameters::checkScopes($scopes);
        GrantParameters::checkParameters($parameters, ['scope']);

        try {
            $tokenEndpoint = $this->getUrl();
            $url ??= $this->readEndpoint('device_authorization_endpoint');
        } catch (AuthorizationServerMetadataException $e) {
            throw new TokenRequestException(\sprintf('The device authorization request could not be sent: "%s".', $e->getMessage()), null, null, $e);
        }

        $body = ['client_id' => $this->clientId];
        if ($scopes) {
            $body['scope'] = implode(' ', $scopes);
        }
        $body += $parameters;

        $now = $this->clock?->now() ?? new \DateTimeImmutable();
        $response = null;

        try {
            $response = $this->send($url, $tokenEndpoint, static fn (): array => $body, ['headers' => ['Accept' => 'application/json']], false, true);

            $statusCode = $response->getStatusCode();
            $authorization = self::decode($response);
        } catch (HttpClientExceptionInterface $e) {
            throw new TokenRequestException(\sprintf('The device authorization request to "%s" failed: "%s".', $url, $e->getMessage()), null, null, $e, $response);
        }

        if (\is_string($error = $authorization['error'] ?? null)) {
            $description = \is_string($description = $authorization['error_description'] ?? null) ? $description : null;
            $message = null === $description
                ? \sprintf('The device authorization endpoint "%s" refused the request with the "%s" error.', $url, $error)
                : \sprintf('The device authorization endpoint "%s" refused the request with the "%s" error: "%s".', $url, $error, $description);

            throw new TokenRequestException($message, $error, $description, null, $response);
        }

        if (200 > $statusCode || 300 <= $statusCode) {
            throw new TokenRequestException(\sprintf('The device authorization endpoint "%s" answered with the HTTP status code %d and no OAuth 2.0 error.', $url, $statusCode), null, null, null, $response);
        }

        if (null === $authorization) {
            throw new InvalidTokenResponseException(\sprintf('The device authorization endpoint "%s" did not answer a JSON object.', $url), $response);
        }

        foreach (['device_code', 'user_code'] as $member) {
            if (!\is_string($authorization[$member] ?? null) || '' === $authorization[$member]) {
                throw new InvalidTokenResponseException(\sprintf('The device authorization endpoint "%s" answered without a "%s".', $url, $member), $response);
            }
        }

        $verificationUriMember = isset($authorization['verification_uri']) ? 'verification_uri' : 'verification_url';
        if (!\is_string($verificationUri = $authorization[$verificationUriMember] ?? null) || '' === $verificationUri) {
            throw new InvalidTokenResponseException(\sprintf('The device authorization endpoint "%s" answered without a "verification_uri".', $url), $response);
        }

        $verificationUriComplete = $authorization['verification_uri_complete'] ?? null;
        if (null !== $verificationUriComplete && (!\is_string($verificationUriComplete) || '' === $verificationUriComplete)) {
            throw new InvalidTokenResponseException(\sprintf('The device authorization endpoint "%s" answered a "verification_uri_complete" that is not a non-empty string.', $url), $response);
        }

        foreach ([$verificationUriMember => $verificationUri, 'verification_uri_complete' => $verificationUriComplete] as $member => $uri) {
            if (null !== $uri && !SecureUrl::isSecure($uri)) {
                throw new InvalidTokenResponseException(\sprintf('The device authorization endpoint "%s" answered a "%s" that is neither HTTPS nor on a loopback host.', $url, $member), $response);
            }
        }

        if (null === $expiresIn = $authorization['expires_in'] ?? null) {
            throw new InvalidTokenResponseException(\sprintf('The device authorization endpoint "%s" answered without an "expires_in".', $url), $response);
        }

        $expiresAt = self::expiresAt($expiresIn, $now) ?? throw new InvalidTokenResponseException(\sprintf('The device authorization endpoint "%s" answered an "expires_in" that is not a number of seconds.', $url), $response);

        if (null !== $interval = $authorization['interval'] ?? null) {
            $interval = self::seconds($interval);

            if (null === $interval || 0 === $interval) {
                throw new InvalidTokenResponseException(\sprintf('The device authorization endpoint "%s" answered an "interval" that is not a positive number of seconds.', $url), $response);
            }
        }

        return new DeviceAuthorization(
            $authorization['device_code'],
            $authorization['user_code'],
            $verificationUri,
            $expiresAt,
            $interval,
            $verificationUriComplete,
            array_diff_key($authorization, array_flip(self::DEVICE_AUTHORIZATION_RESPONSE_PARAMETERS)),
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
     * @throws InvalidArgumentException             When the URL is neither HTTPS nor on a loopback host
     * @throws AuthorizationServerMetadataException When the token endpoint cannot be read from the metadata of the authorization server
     */
    public function request(array $body, array $options = [], ?string $url = null, bool $proof = true): ResponseInterface
    {
        if (null !== $url) {
            self::checkUrl($url);
        }

        $tokenEndpoint = $this->getUrl();

        return $this->send($url ?? $tokenEndpoint, $tokenEndpoint, fn (): array => ['client_id' => $this->clientId] + $body, $options, $proof, false);
    }

    /**
     * Sends a request, and sends it again once when the access token type reads in the answer what the next one has to carry.
     *
     * A second refusal is a refusal and not an instruction. The request is built anew, the client authentication included,
     * since an assertion carries a "jti" a server remembers (RFC 7523, Section 3).
     *
     * @param string                           $tokenEndpoint The URL of the token endpoint, which the client authentication is told
     * @param \Closure(): array<string, mixed> $body
     * @param array<string, mixed>             $options
     * @param bool                             $encodeLists   Whether the body is encoded here, a list being sent as a repeated parameter (RFC 8707, Section 2)
     */
    private function send(string $url, string $tokenEndpoint, \Closure $body, array $options, bool $proof, bool $encodeLists): ResponseInterface
    {
        $send = function () use ($url, $tokenEndpoint, $body, $options, $proof, $encodeLists): ResponseInterface {
            $options['body'] = $body();
            $options = $this->clientAuthentication->authenticate($this->clientId, $tokenEndpoint, $options);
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
     * Reads an endpoint from the metadata, its mutual-TLS alias when the client presents a certificate.
     *
     * @throws AuthorizationServerMetadataException
     */
    private function readEndpoint(string $name): string
    {
        return $this->metadata->getEndpoint($name, [] !== $this->certificateOptions);
    }

    /**
     * Adds "expires_in", a lifetime in seconds, to the time of the request, or returns null when it is not a number of seconds.
     */
    private static function expiresAt(mixed $expiresIn, \DateTimeImmutable $now): ?\DateTimeImmutable
    {
        if (null === $seconds = self::seconds($expiresIn)) {
            return null;
        }

        try {
            return $now->add(new \DateInterval('PT'.$seconds.'S'));
        } catch (\DateMalformedIntervalStringException) {
            return null;
        }
    }

    /**
     * Reads a number of seconds as an integer or a string of digits, or returns null when it is neither.
     */
    private static function seconds(mixed $value): ?int
    {
        if (\is_string($value) && preg_match('/^\d++$/', $value)) {
            $value = (int) $value;
        }

        return \is_int($value) && 0 <= $value ? $value : null;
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

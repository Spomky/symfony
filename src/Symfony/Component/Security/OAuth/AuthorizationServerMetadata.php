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

use Psr\Cache\CacheItemPoolInterface;
use Symfony\Component\Security\OAuth\Exception\AuthorizationServerMetadataException;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;
use Symfony\Contracts\HttpClient\Exception\ExceptionInterface as HttpClientExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * The metadata of an authorization server, which a client reads its endpoints from (RFC 8414).
 *
 * The document is requested at the well-known URI the issuer identifier and the suffix of the application give (Section 3), without following redirects.
 * It is used only when it names that issuer, compared as given (Section 3.3).
 * It is kept in a cache pool, which every instance of the application must share, and read from it again for each endpoint.
 * The issuer is checked before the document is kept and each time it is read, and a refused document is never kept.
 *
 * An endpoint is checked when it is read, so that a malformed one leaves the others usable.
 * A client presenting a certificate uses the alias of the endpoint in "mtls_endpoint_aliases" when there is one (RFC 8705, Section 5).
 *
 * @see https://datatracker.ietf.org/doc/html/rfc8414          OAuth 2.0 Authorization Server Metadata
 * @see https://datatracker.ietf.org/doc/html/rfc8705#section-5 Metadata for mutual-TLS endpoint aliases
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
final class AuthorizationServerMetadata implements IssuerProviderInterface
{
    /**
     * The largest document read, in bytes.
     */
    private const MAX_SIZE = 1024 * 1024;

    private readonly string $url;
    private readonly string $cacheKey;

    /**
     * @param CacheItemPoolInterface $pool     The pool the document is kept in, shared by every instance of the application
     * @param string                 $issuer   The issuer identifier of the authorization server (RFC 8414, Section 2)
     * @param string                 $suffix   The well-known URI suffix the application reads (RFC 8414, Section 3)
     * @param ?int                   $lifetime How long the document is kept, in seconds; null leaves it to the pool
     *
     * @throws InvalidArgumentException When the issuer is not an issuer identifier, the suffix is not a path segment, or the lifetime is not positive
     */
    public function __construct(
        private readonly HttpClientInterface $httpClient,
        private readonly CacheItemPoolInterface $pool,
        private readonly string $issuer,
        string $suffix = 'oauth-authorization-server',
        private readonly ?int $lifetime = 3600,
    ) {
        if (!ConfiguredIssuer::isIssuerIdentifier($issuer)) {
            throw new InvalidArgumentException(\sprintf('The OAuth issuer "%s" is not an issuer identifier, an HTTPS URL without query nor fragment (RFC 8414, Section 2).', $issuer));
        }

        if (!preg_match('{^[A-Za-z0-9\-._~!$&\'()*+,;=:@%]++$}D', $suffix)) {
            throw new InvalidArgumentException(\sprintf('The well-known URI suffix "%s" must be a non-empty path segment (RFC 8615, Section 3).', $suffix));
        }

        if (null !== $lifetime && 0 >= $lifetime) {
            throw new InvalidArgumentException(\sprintf('The lifetime of the authorization server metadata must be a positive number of seconds, got %d.', $lifetime));
        }

        $path = (string) parse_url($issuer, \PHP_URL_PATH);
        $this->url = substr($issuer, 0, \strlen($issuer) - \strlen($path)).'/.well-known/'.$suffix.rtrim($path, '/');
        $this->cacheKey = 'oauth_metadata.'.hash('xxh128', $suffix.'/'.$issuer);
    }

    /**
     * The issuer identifier as given, read from no document.
     */
    public function getIssuer(): string
    {
        return $this->issuer;
    }

    /**
     * The URL of the document: the issuer with "/.well-known/" and the suffix inserted between its authority and its path, which loses its terminating "/" (RFC 8414, Section 3.1).
     */
    public function getUrl(): string
    {
        return $this->url;
    }

    /**
     * Reads an endpoint, such as "token_endpoint" or "device_authorization_endpoint".
     *
     * It must be an absolute URL without fragment, over HTTPS when the issuer is, and over HTTP only on a loopback host and when the issuer is too.
     * The alias in "mtls_endpoint_aliases" is checked the same way, and is used in place of the endpoint when there is one and the client presents a certificate (RFC 8705, Section 5).
     *
     * @param bool $mutualTls Whether the client presents a certificate
     *
     * @throws AuthorizationServerMetadataException When the document cannot be read, or announces no such endpoint the client can use
     */
    public function getEndpoint(string $name, bool $mutualTls = false): string
    {
        $document = $this->getDocument();

        if ($mutualTls && null !== $aliases = $document['mtls_endpoint_aliases'] ?? null) {
            if (!\is_array($aliases) || ($aliases && array_is_list($aliases))) {
                throw new AuthorizationServerMetadataException(\sprintf('The "mtls_endpoint_aliases" the authorization server "%s" announces is not a JSON object.', $this->issuer));
            }

            if (null !== $alias = $aliases[$name] ?? null) {
                return $this->checkEndpoint('mtls_endpoint_aliases.'.$name, $alias);
            }
        }

        if (null === $endpoint = $document[$name] ?? null) {
            throw new AuthorizationServerMetadataException(\sprintf('The authorization server "%s" announces no "%s".', $this->issuer, $name));
        }

        return $this->checkEndpoint($name, $endpoint);
    }

    /**
     * Reads the document from the pool, or requests and keeps it when the pool holds none.
     *
     * @return array<string, mixed>
     */
    private function getDocument(): array
    {
        $item = $this->pool->getItem($this->cacheKey);

        if ($item->isHit() && \is_string($body = $item->get())) {
            return $this->decode($body);
        }

        $body = $this->request();
        $document = $this->decode($body);

        if (null !== $this->lifetime) {
            $item->expiresAfter($this->lifetime);
        }

        $this->pool->save($item->set($body));

        return $document;
    }

    /**
     * Requests the document, which only a 200 answers (RFC 8414, Section 3.2).
     */
    private function request(): string
    {
        try {
            $response = $this->httpClient->request('GET', $this->url, ['headers' => ['Accept' => 'application/json'], 'max_redirects' => 0]);

            if (200 !== $statusCode = $response->getStatusCode()) {
                $response->cancel();

                throw new AuthorizationServerMetadataException(\sprintf('The authorization server metadata at "%s" answered with the HTTP status code %d instead of 200.', $this->url, $statusCode));
            }

            $body = '';

            foreach ($this->httpClient->stream($response) as $chunk) {
                $body .= $chunk->getContent();

                if (self::MAX_SIZE < \strlen($body)) {
                    $response->cancel();

                    throw new AuthorizationServerMetadataException(\sprintf('The authorization server metadata at "%s" exceeds the maximum size of 1 MiB.', $this->url));
                }
            }
        } catch (HttpClientExceptionInterface $e) {
            throw new AuthorizationServerMetadataException(\sprintf('The authorization server metadata could not be read from "%s": "%s".', $this->url, $e->getMessage()), 0, $e);
        }

        return $body;
    }

    /**
     * Decodes the document, which must be a JSON object naming the issuer, code point by code point (RFC 8414, Sections 3.3 and 4).
     *
     * @return array<string, mixed>
     */
    private function decode(string $body): array
    {
        try {
            $document = json_decode($body, true, 512, \JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new AuthorizationServerMetadataException(\sprintf('The authorization server metadata at "%s" is not JSON: "%s".', $this->url, $e->getMessage()), 0, $e);
        }

        if (!\is_array($document) || ($document && array_is_list($document))) {
            throw new AuthorizationServerMetadataException(\sprintf('The authorization server metadata at "%s" is not a JSON object.', $this->url));
        }

        if (!\is_string($issuer = $document['issuer'] ?? null)) {
            throw new AuthorizationServerMetadataException(\sprintf('The authorization server metadata at "%s" names no issuer.', $this->url));
        }

        if ($issuer !== $this->issuer) {
            throw new AuthorizationServerMetadataException(\sprintf('The authorization server metadata at "%s" names the issuer "%s" instead of "%s", so it is not used (RFC 8414, Section 3.3).', $this->url, $issuer, $this->issuer));
        }

        return $document;
    }

    /**
     * Refuses an endpoint that is relative, carries a fragment, or downgrades the transport of the issuer.
     */
    private function checkEndpoint(string $member, mixed $endpoint): string
    {
        if (!\is_string($endpoint) || !\is_array($parts = parse_url($endpoint)) || !isset($parts['scheme'], $parts['host']) || isset($parts['fragment'])) {
            throw new AuthorizationServerMetadataException(\sprintf('The "%s" the authorization server "%s" announces is not an absolute URL without fragment.', $member, $this->issuer));
        }

        $scheme = strtolower($parts['scheme']);

        if ('https' !== $scheme && ('http' !== $scheme || 'https' === strtolower((string) parse_url($this->issuer, \PHP_URL_SCHEME)) || !SecureUrl::isSecure($endpoint))) {
            throw new AuthorizationServerMetadataException(\sprintf('The "%s" the authorization server "%s" announces must use HTTPS, or HTTP on a loopback host when the issuer does, got "%s".', $member, $this->issuer, $endpoint));
        }

        return $endpoint;
    }
}

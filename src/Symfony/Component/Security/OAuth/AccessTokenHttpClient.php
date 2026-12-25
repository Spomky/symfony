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

use Symfony\Component\HttpClient\AsyncDecoratorTrait;
use Symfony\Component\HttpClient\Exception\InvalidArgumentException as HttpClientInvalidArgumentException;
use Symfony\Component\HttpClient\Exception\TransportException;
use Symfony\Component\HttpClient\HttpClientTrait;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\AsyncContext;
use Symfony\Component\HttpClient\Response\AsyncResponse;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Security\OAuth\AccessTokenType\AccessTokenTypeInterface;
use Symfony\Component\Security\OAuth\AccessTokenType\BearerTokenType;
use Symfony\Component\Security\OAuth\Exception\ExceptionInterface;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;
use Symfony\Component\Security\OAuth\Exception\LogicException;
use Symfony\Contracts\HttpClient\ChunkInterface;
use Symfony\Contracts\HttpClient\Exception\TransportExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Symfony\Contracts\HttpClient\ResponseInterface;
use Symfony\Contracts\Service\ResetInterface;

/**
 * Presents the access token of a token provider on the requests made under a base URI.
 *
 * The access token type comes from the configuration of the client, and no response makes it change.
 * A request outside the base URI is sent without the token, and a request under it that carries credentials of its own is refused.
 * A request is sent again once when the access token type reads a DPoP nonce challenge in the response, and once on any other 401, with the token the provider gives after forgetting the refused one.
 * The redirects of a request presenting the token are followed here, and the token is presented again, with a new proof, only under the base URI.
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
final class AccessTokenHttpClient implements HttpClientInterface, ResetInterface
{
    use AsyncDecoratorTrait;
    use HttpClientTrait;

    private readonly AccessTokenTypeInterface $accessTokenType;

    /**
     * The scheme, the authority and the path of the base URI, the path without its trailing slash.
     *
     * @var array{scheme: string, authority: string, path: string}
     */
    private readonly array $scope;

    /**
     * What a relative URL resolves against, the base URI or the "base_uri" option given to withOptions().
     */
    private mixed $baseUri;

    private int $maxRedirects = HttpClientInterface::OPTIONS_DEFAULTS['max_redirects'];

    /**
     * @var array<string, bool>
     */
    private array $defaultCredentials = [];

    /**
     * @param string                    $baseUri         The URI the token is presented under, over HTTPS unless the host is a loopback one (RFC 6761, Section 6.3)
     * @param ?AccessTokenTypeInterface $accessTokenType The type of the tokens the provider gives, a bearer token by default
     */
    public function __construct(
        HttpClientInterface $client,
        private readonly TokenProviderInterface $tokenProvider,
        string $baseUri,
        ?AccessTokenTypeInterface $accessTokenType = null,
    ) {
        try {
            $url = self::parseUrl($baseUri);
        } catch (HttpClientInvalidArgumentException $e) {
            throw new InvalidArgumentException('The base URI of an "AccessTokenHttpClient" must be an absolute URL without user information, query nor fragment.', 0, $e);
        }

        if (null === $url['scheme'] || null === $url['authority'] || str_contains($url['authority'], '@') || null !== $url['query'] || null !== $url['fragment']) {
            throw new InvalidArgumentException('The base URI of an "AccessTokenHttpClient" must be an absolute URL without user information, query nor fragment.');
        }

        if (!SecureUrl::isSecure($baseUri)) {
            throw new InvalidArgumentException(\sprintf('The base URI "%s" of an "AccessTokenHttpClient" must use HTTPS, as an access token is only sent over TLS (RFC 6750, Section 5.3).', $baseUri));
        }

        $url = self::resolveUrl($url, null);

        $this->client = $client;
        $this->accessTokenType = $accessTokenType ?? new BearerTokenType();
        $this->scope = ['scheme' => $url['scheme'], 'authority' => $url['authority'], 'path' => rtrim($url['path'], '/')];
        $this->baseUri = $baseUri;
    }

    /**
     * Presents the token when the resolved URL is under the base URI, and sends the request as it is otherwise.
     *
     * A relative URL resolves against the "base_uri" option, which the base URI is the default of.
     * A URL that does not resolve is left to the decorated client.
     *
     * @throws HttpClientInvalidArgumentException When a request under the base URI carries credentials of its own
     * @throws TransportException                 When the provider gives no token
     * @throws LogicException                     When the token is not of the access token type
     */
    public function request(string $method, string $url, array $options = []): ResponseInterface
    {
        $baseUri = \array_key_exists('base_uri', $options) ? $options['base_uri'] : $this->baseUri;

        try {
            $resolved = self::resolveUrl(self::parseUrl($url), \is_string($baseUri) ? self::parseUrl($baseUri) : null);
        } catch (HttpClientInvalidArgumentException) {
            return new AsyncResponse($this->client, $method, $url, $options);
        }

        $url = implode('', $resolved);

        if (!$this->inScope($resolved)) {
            return new AsyncResponse($this->client, $method, $url, $options);
        }

        $credentials = array_keys(array_filter(self::credentials($options) + $this->defaultCredentials));

        if (str_contains($resolved['authority'], '@')) {
            $credentials[] = 'userinfo';
        }

        if ($credentials) {
            throw new HttpClientInvalidArgumentException(\sprintf('A request under the base URI "%s" carries the "%s" credentials, and cannot carry any but the access token.', $this->scope['scheme'].$this->scope['authority'].$this->scope['path'], implode('", "', $credentials)));
        }

        foreach (['auth_basic', 'auth_bearer'] as $name) {
            if (\array_key_exists($name, $options)) {
                $options[$name] = null;
            }
        }

        $token = $this->getAccessToken($url);
        $presented = $this->present($token, $method, $url, $options);

        return new AsyncResponse($this->client, $method, $url, $presented, $this->createPassthru($method, $url, $options, $token));
    }

    public function withOptions(array $options): static
    {
        $clone = clone $this;
        $clone->client = $this->client->withOptions($options);
        $clone->defaultCredentials = self::credentials($options) + $this->defaultCredentials;
        $clone->maxRedirects = (int) ($options['max_redirects'] ?? $this->maxRedirects);

        if (\array_key_exists('base_uri', $options)) {
            $clone->baseUri = $options['base_uri'];
        }

        return $clone;
    }

    /**
     * Reads each response to a request presenting the token, and sends it again or follows its redirect when one is due.
     *
     * The access token type reads every response, a copy holding the body for a 400 or a 401 and the headers only otherwise, so that the other responses stream.
     * Nothing of a response that is not returned reaches the caller.
     * Once a redirect leaves the base URI, the decorated client follows the next ones in what remains of the "max_redirects" budget, and the token is not presented again.
     *
     * @param array<string, mixed> $options The options of the request, without the token
     */
    private function createPassthru(string $method, string $url, array $options, #[\SensitiveParameter] AccessToken $token): \Closure
    {
        $maxRedirects = (int) ($options['max_redirects'] ?? $this->maxRedirects);
        $rewind = self::createBodyRewinder($options['body'] ?? '');
        $nonceReplayed = $tokenReplayed = false;
        $redirectCount = 0;
        $firstChunk = null;
        $content = '';

        return function (ChunkInterface $chunk, AsyncContext $context) use (&$method, &$url, &$options, &$token, &$rewind, &$nonceReplayed, &$tokenReplayed, &$redirectCount, &$firstChunk, &$content, $maxRedirects): \Generator {
            try {
                if ($context->getInfo('canceled') || $chunk->isTimeout() || null !== $chunk->getInformationalStatus()) {
                    yield $chunk;

                    return;
                }
            } catch (TransportExceptionInterface) {
                yield from self::flush($context, $firstChunk, $content, $chunk);

                return;
            }

            if ($chunk->isFirst()) {
                $firstChunk = null;
                $content = '';
                $statusCode = $context->getStatusCode();

                if (400 === $statusCode || 401 === $statusCode) {
                    $firstChunk = $chunk;

                    return;
                }
            } elseif (!$chunk->isLast()) {
                $content .= $chunk->getContent();

                return;
            } else {
                $statusCode = $context->getStatusCode();
            }

            if ($this->accessTokenType->onResponse(self::copy($context, $content), $url)) {
                if (!$nonceReplayed && $rewind()) {
                    $nonceReplayed = true;
                    $context->getResponse()->cancel();
                    $context->replaceRequest($method, $url, $this->present($token, $method, $url, $options));

                    return;
                }
            } elseif (401 === $statusCode && !$tokenReplayed) {
                $tokenReplayed = true;
                $this->tokenProvider->invalidate($token);

                if ($rewind() && !hash_equals($token->getToken(), ($refreshed = $this->getAccessToken($url))->getToken())) {
                    $token = $refreshed;
                    $context->getResponse()->cancel();
                    $context->replaceRequest($method, $url, $this->present($token, $method, $url, $options));

                    return;
                }
            } elseif (300 <= $statusCode && 400 > $statusCode && $redirectCount < $maxRedirects && null !== $target = self::getRedirectTarget($context, $url)) {
                if (303 === $statusCode || 'POST' === $method && \in_array($statusCode, [301, 302], true)) {
                    $method = 'HEAD' === $method ? 'HEAD' : 'GET';
                    unset($options['body'], $options['json']);
                    $options['headers'] = self::removeHeaders($options['headers'] ?? [], ['content-length', 'content-type', 'transfer-encoding']);
                    $rewind = static fn (): bool => true;
                } elseif (!$rewind()) {
                    yield from self::flush($context, $firstChunk, $content, $chunk);

                    return;
                }

                unset($options['query']);
                $context->setInfo('redirect_count', ++$redirectCount);
                $context->getResponse()->cancel();
                $url = implode('', $target);

                if ($this->inScope($target)) {
                    $context->replaceRequest($method, $url, $this->present($token, $method, $url, $options));

                    return;
                }

                if ($target['scheme'] !== $this->scope['scheme'] || self::removeUserInfo($target['authority']) !== $this->scope['authority']) {
                    $options['headers'] = self::removeHeaders($options['headers'] ?? [], ['cookie', 'host']);
                }

                $options['max_redirects'] = $maxRedirects - $redirectCount;
                $context->replaceRequest($method, $url, $options);
                $context->passthru();

                return;
            }

            yield from self::flush($context, $firstChunk, $content, $chunk);
        };
    }

    /**
     * The options of a request presenting a token, which the decorated client sends without following its redirects.
     *
     * Every token is checked before it is presented, the one a 401 gets included, so that a token of another type is never presented.
     *
     * @param array<string, mixed> $options
     *
     * @return array<string, mixed>
     */
    private function present(#[\SensitiveParameter] AccessToken $token, string $method, string $url, array $options): array
    {
        if (0 !== strcasecmp($token->getTokenType(), $this->accessTokenType->getTokenType())) {
            throw new LogicException(\sprintf('The token provider gave a "%s" access token, and this client presents "%s" access tokens only (RFC 6749, Section 7.1).', $token->getTokenType(), $this->accessTokenType->getTokenType()));
        }

        $options = $this->accessTokenType->presentToken($token->getToken(), $method, $url, $options);
        $options['max_redirects'] = 0;

        return $options;
    }

    private function getAccessToken(string $url): AccessToken
    {
        try {
            return $this->tokenProvider->getAccessToken();
        } catch (ExceptionInterface $e) {
            throw new TransportException(\sprintf('No access token could be obtained for the request to "%s": "%s".', $url, $e->getMessage()), 0, $e);
        }
    }

    /**
     * Whether a resolved URL has the scheme, the host and the port of the base URI, and its path or a path below it.
     *
     * @param array<string, string|null> $url
     */
    private function inScope(array $url): bool
    {
        return $url['scheme'] === $this->scope['scheme']
            && self::removeUserInfo($url['authority']) === $this->scope['authority']
            && ($url['path'] === $this->scope['path'] || str_starts_with($url['path'], $this->scope['path'].'/'));
    }

    private static function removeUserInfo(string $authority): string
    {
        return false === ($i = strrpos($authority, '@')) ? $authority : '//'.substr($authority, $i + 1);
    }

    /**
     * The credentials the options name, each set or removed.
     *
     * @param array<string, mixed> $options
     *
     * @return array<string, bool>
     */
    private static function credentials(array $options): array
    {
        $credentials = [];

        foreach (['auth_basic', 'auth_bearer', 'auth_ntlm'] as $name) {
            if (\array_key_exists($name, $options)) {
                $credentials[$name] = !\in_array($options[$name], [null, '', []], true);
            }
        }

        foreach ($options['headers'] ?? [] as $name => $value) {
            if (\is_int($name)) {
                [$name, $value] = explode(':', (string) $value, 2) + [1 => ''];
                $value = trim($value);
            }

            if (null !== $header = ['authorization' => 'Authorization', 'dpop' => 'DPoP'][strtolower(trim($name))] ?? null) {
                $credentials[$header] = ($credentials[$header] ?? false) || !\in_array($value, [null, '', []], true);
            }
        }

        return $credentials;
    }

    /**
     * The URL the "Location" header of a redirect resolves to, unless it is invalid or leaves HTTPS for HTTP.
     *
     * @return array<string, string|null>|null
     */
    private static function getRedirectTarget(AsyncContext $context, string $url): ?array
    {
        if (null === $location = $context->getHeaders()['location'][0] ?? null) {
            return null;
        }

        try {
            $target = self::resolveUrl(self::parseUrl($location), self::parseUrl($url));
        } catch (HttpClientInvalidArgumentException) {
            return null;
        }

        return 'http:' === $target['scheme'] && str_starts_with($url, 'https:') ? null : $target;
    }

    /**
     * A response holding the status, the headers and the given body of the current one, which the access token type reads without consuming what the caller gets.
     *
     * Its status is read here, so that a copy the type does not read never throws when it is destructed.
     */
    private static function copy(AsyncContext $context, string $content): ResponseInterface
    {
        $headers = [];

        foreach ($context->getHeaders() as $name => $values) {
            foreach ($values as $value) {
                $headers[] = $name.': '.$value;
            }
        }

        $copy = (new MockHttpClient(new MockResponse($content, ['http_code' => $context->getStatusCode(), 'response_headers' => $headers])))->request('GET', $context->getInfo('url'));
        $copy->getStatusCode();

        return $copy;
    }

    /**
     * Returns a closure that rewinds the body for the request to be sent again, or that returns false when the body cannot be read again.
     *
     * A string, an array and a generator closure are sent again as they are, and a seekable stream from where it started.
     * Any other closure, an iterable and a stream that cannot seek are read once.
     */
    private static function createBodyRewinder(mixed $body): \Closure
    {
        $streams = [];

        if (\is_resource($body)) {
            $streams[] = $body;
        } elseif (\is_array($body)) {
            array_walk_recursive($body, static function (mixed $value) use (&$streams): void {
                if (\is_resource($value)) {
                    $streams[] = $value;
                }
            });
        } elseif (!\is_string($body) && !($body instanceof \Closure && (new \ReflectionFunction($body))->isGenerator())) {
            return static fn (): bool => false;
        }

        $offsets = [];

        foreach ($streams as $stream) {
            if (!stream_get_meta_data($stream)['seekable'] || false === $offset = ftell($stream)) {
                return static fn (): bool => false;
            }

            $offsets[] = [$stream, $offset];
        }

        return static function () use ($offsets): bool {
            foreach ($offsets as [$stream, $offset]) {
                if (0 !== fseek($stream, $offset)) {
                    return false;
                }
            }

            return true;
        };
    }

    /**
     * @param list<string>|array<string, mixed> $headers
     * @param list<string>                      $names   The lowercase names of the headers to remove
     *
     * @return list<string>|array<string, mixed>
     */
    private static function removeHeaders(array $headers, array $names): array
    {
        foreach ($headers as $name => $value) {
            if (\in_array(strtolower(trim(\is_int($name) ? strstr((string) $value, ':', true) ?: '' : $name)), $names, true)) {
                unset($headers[$name]);
            }
        }

        return $headers;
    }

    /**
     * Returns the response being read to the caller, the chunks held back included.
     */
    private static function flush(AsyncContext $context, ?ChunkInterface $firstChunk, string $content, ChunkInterface $lastChunk): \Generator
    {
        $context->passthru();

        if (null !== $firstChunk) {
            yield $firstChunk;
        }

        if ('' !== $content) {
            yield $context->createChunk($content);
        }

        yield $lastChunk;
    }
}

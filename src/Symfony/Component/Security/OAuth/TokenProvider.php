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

use Psr\Cache\CacheItemInterface;
use Psr\Cache\CacheItemPoolInterface;
use Psr\Clock\ClockInterface;
use Symfony\Component\Lock\Exception\ExceptionInterface as LockExceptionInterface;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\LockInterface;
use Symfony\Component\Security\OAuth\AccessTokenType\BoundTokenTypeInterface;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;
use Symfony\Component\Security\OAuth\Exception\InvalidTokenResponseException;
use Symfony\Component\Security\OAuth\Exception\TokenRequestException;
use Symfony\Component\Security\OAuth\Grant\GrantInterface;
use Symfony\Component\Security\OAuth\Grant\RefreshTokenGrant;
use Symfony\Contracts\HttpClient\Exception\ExceptionInterface as HttpClientExceptionInterface;

/**
 * Provides the access tokens a client obtains with a grant, and keeps them in a cache pool until they expire.
 *
 * The pool is the only place a token is kept, so it must be shared by every instance of the application.
 * A token is a secret there. Encrypt it with the marshaller of the pool, such as SodiumMarshaller, as this class encrypts nothing.
 *
 * A token is kept until its expiration minus a margin, which also covers the clock skew between instances.
 * A token that expires within the margin is not kept, nor is a token without expiration unless a default lifetime is given.
 * RFC 6749, Section 5.1 lets the server document that lifetime, and a token kept too long is refused with a 401, after which invalidate() forgets it.
 *
 * With a lock factory on a store every instance shares, one instance requests a new token while the others wait a bounded time for it.
 * Without one, or once the wait is over, each instance requests its own.
 * A RefreshTokenGrant requires a lock factory, and its refresh token is presented only under the lock, with a pool or without.
 * The others wait as long as the lock lives, and an instance that cannot get it throws a TokenRequestException rather than present the refresh token.
 * The server may take a refresh token presented twice for a replay, and revoke the one it just issued (RFC 9700, Section 4.14.2).
 *
 * With a lock factory, a token enters its refresh window once 80% of its time in the pool has passed.
 * The instance that then gets the lock without waiting requests a new token, while the others return the kept one, as does that instance when the request fails.
 * After such a failure, no instance tries again for that token before half the time it has left in the pool has passed, a second at least.
 *
 * Without a pool, each call requests a token, invalidate() does nothing, and the lock factory is used only for a RefreshTokenGrant.
 *
 * With a token endpoint read from the metadata of the authorization server, a token is kept under the issuer and the metadata URL, so that a kept token stays usable while the metadata cannot be read.
 * Metadata that cannot be read in the refresh window is a failed request.
 *
 * A token is kept and returned without its refresh token.
 * With a RefreshTokenGrant, the refresh token the server issues is saved in the store of the grant before the token is kept or returned, even from a response the token endpoint refuses, since the server has already consumed the old one.
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
final class TokenProvider implements TokenProviderInterface
{
    /**
     * The share of its time in the pool after which a token enters its refresh window.
     */
    private const REFRESH_WINDOW = 0.8;

    /**
     * How long the lock lives at most, in seconds, longer than a token request takes.
     */
    private const LOCK_TTL = 30.0;

    /**
     * How long an instance waits for the lock before requesting a token anyway, in seconds.
     */
    private const LOCK_WAIT = 5.0;

    /**
     * How long an instance waiting for the lock sleeps between two attempts, in microseconds.
     */
    private const LOCK_RETRY_DELAY = 100_000;

    /**
     * @param ?CacheItemPoolInterface $pool            The pool the tokens are kept in, or null to keep none
     * @param int                     $margin          How long before its expiration a token is no longer kept, in seconds
     * @param ?ClockInterface         $clock           The clock the lifetime of a token in the pool is counted with
     * @param ?int                    $defaultLifetime How long a token without expiration is kept, in seconds; null keeps none
     */
    public function __construct(
        private readonly TokenEndpoint $tokenEndpoint,
        private readonly GrantInterface $grant,
        private readonly ?CacheItemPoolInterface $pool,
        private readonly ?LockFactory $lockFactory = null,
        private readonly int $margin = 60,
        private readonly ?ClockInterface $clock = null,
        private readonly ?int $defaultLifetime = null,
    ) {
        if (0 > $margin) {
            throw new InvalidArgumentException(\sprintf('The margin of an OAuth2 token provider cannot be negative, got %d seconds.', $margin));
        }

        if (null !== $defaultLifetime && 0 >= $defaultLifetime) {
            throw new InvalidArgumentException('The default lifetime of the tokens of an OAuth2 token provider must be a positive number of seconds.');
        }

        if (null === $lockFactory && $grant instanceof RefreshTokenGrant) {
            throw new InvalidArgumentException('An OAuth2 token provider needs a lock factory to present a refresh token.');
        }
    }

    public function getAccessToken(): AccessToken
    {
        if (null === $this->pool) {
            return null !== $this->lockFactory && $this->grant instanceof RefreshTokenGrant ? $this->refreshUnderLock($this->lockFactory) : $this->requestToken();
        }

        $hash = $this->hashKey();
        $key = 'oauth_token.'.$hash;
        $item = $this->pool->getItem($key);
        $kept = self::read($item);

        if (null !== $kept && (null === $this->lockFactory || $this->now() < $kept[1])) {
            return $kept[0];
        }

        if (null === $this->lockFactory) {
            return $this->requestAndKeepToken($item);
        }

        if (null !== $kept && $this->isBackingOff($hash, $kept)) {
            return $kept[0];
        }

        $lock = $this->lockFactory->createLock('oauth_token_lock.'.$hash, self::LOCK_TTL, false);

        if (null !== $kept) {
            return $this->refreshEarly($lock, $hash, $kept[0]);
        }

        $acquired = $this->acquire($lock, $key);

        try {
            $item = $this->pool->getItem($key);

            if (null !== $kept = self::read($item)) {
                return $kept[0];
            }

            if (!$acquired && $this->grant instanceof RefreshTokenGrant) {
                throw self::createLockNotAcquiredException();
            }

            return $this->requestAndKeepToken($item);
        } finally {
            if ($acquired) {
                $this->release($lock);
            }
        }
    }

    public function invalidate(AccessToken $token): void
    {
        if (null === $this->pool) {
            return;
        }

        $key = 'oauth_token.'.$this->hashKey();
        $cached = self::read($this->pool->getItem($key));

        if (null !== $cached && hash_equals($cached[0]->getToken(), $token->getToken())) {
            $this->pool->deleteItem($key);
        }
    }

    /**
     * Hashes the token endpoint, the client, the type of token and the grant, which tell the tokens of this client apart from any other.
     *
     * A token endpoint read from the metadata goes in as the issuer and the metadata URL, which reading no document gives, and the grant is given that URL.
     * A bound token goes under its confirmation, sorted by member, so instances bound to a new key never get a token bound to the old one.
     * Nothing secret goes in, neither the client authentication nor an assertion.
     */
    private function hashKey(): string
    {
        $metadata = $this->tokenEndpoint->getMetadata();
        $url = $metadata?->getUrl() ?? $this->tokenEndpoint->getUrl();
        $tokenType = $this->tokenEndpoint->getAccessTokenType();
        $confirmation = $tokenType instanceof BoundTokenTypeInterface ? $tokenType->getConfirmation() : null;

        if (null !== $confirmation) {
            ksort($confirmation, \SORT_STRING);
        }

        return hash('sha256', json_encode([
            null === $metadata ? $url : [$metadata->getIssuer(), $url],
            $this->tokenEndpoint->getClientId(),
            $tokenType->getTokenType(),
            $confirmation,
            $this->grant->getGrantType(),
            $this->grant->getStableParameters($url),
        ], \JSON_THROW_ON_ERROR));
    }

    /**
     * Waits a bounded time for the lock, as long as the lock lives with a RefreshTokenGrant, and stops waiting once another instance has stored a token under the given key, if any.
     *
     * A lock store that fails counts as a lock not acquired, the lock being there to save requests and not to get a token.
     * With a RefreshTokenGrant, the lock protects the refresh token, so a lock store that fails throws.
     */
    private function acquire(LockInterface $lock, ?string $key): bool
    {
        $deadline = microtime(true) + ($this->grant instanceof RefreshTokenGrant ? self::LOCK_TTL : self::LOCK_WAIT);

        try {
            while (!$lock->acquire()) {
                if (microtime(true) >= $deadline) {
                    return false;
                }

                usleep(self::LOCK_RETRY_DELAY);

                if (null !== $key && $this->pool->hasItem($key)) {
                    return false;
                }
            }
        } catch (LockExceptionInterface $e) {
            if ($this->grant instanceof RefreshTokenGrant) {
                throw self::createLockNotAcquiredException($e);
            }

            return false;
        }

        return true;
    }

    /**
     * Requests a token with a RefreshTokenGrant under its lock, without a pool to keep it in.
     */
    private function refreshUnderLock(LockFactory $lockFactory): AccessToken
    {
        $lock = $lockFactory->createLock('oauth_token_lock.'.$this->hashKey(), self::LOCK_TTL, false);

        if (!$this->acquire($lock, null)) {
            throw self::createLockNotAcquiredException();
        }

        try {
            return $this->requestToken();
        } finally {
            $this->release($lock);
        }
    }

    /**
     * Requests a new token in the refresh window of the kept one, if the lock is free, and returns the kept one otherwise.
     *
     * Under the lock, the pool is read again, as another instance may have replaced the token.
     * A request that fails returns the token still kept and backs off, and throws only when the pool no longer holds one.
     */
    private function refreshEarly(LockInterface $lock, string $hash, AccessToken $token): AccessToken
    {
        try {
            if (!$lock->acquire(false)) {
                return $token;
            }
        } catch (LockExceptionInterface) {
            return $token;
        }

        try {
            $item = $this->pool->getItem('oauth_token.'.$hash);
            $kept = self::read($item);

            if (null !== $kept && $this->now() < $kept[1]) {
                return $kept[0];
            }

            try {
                return $this->requestAndKeepToken($item);
            } catch (TokenRequestException|InvalidTokenResponseException $e) {
                if (null === $kept) {
                    throw $e;
                }

                $this->backOff($hash, $kept);

                return $kept[0];
            }
        } finally {
            $this->release($lock);
        }
    }

    /**
     * Holds back the early requests for a kept token until half the time it has left in the pool has passed, a second at least.
     *
     * The delay goes in an entry of its own, so that a failure never writes over the token entry, which another instance may have just invalidated.
     * It names the token by the times it was kept with, which a token kept later does not have, rather than by the token, a secret.
     *
     * @param array{AccessToken, int, int} $kept
     */
    private function backOff(string $hash, array $kept): void
    {
        $now = $this->now();
        $left = $kept[2] - $now;
        $item = $this->pool->getItem('oauth_token_backoff.'.$hash);

        $this->pool->save($item->set([$kept[1], $kept[2], $now + max(1, intdiv($left, 2))])->expiresAfter(max(1, $left)));
    }

    /**
     * Tells whether an early request for a kept token is held back by a failed one.
     *
     * @param array{AccessToken, int, int} $kept
     */
    private function isBackingOff(string $hash, array $kept): bool
    {
        $item = $this->pool->getItem('oauth_token_backoff.'.$hash);
        $backoff = $item->isHit() ? $item->get() : null;

        return \is_array($backoff) && $kept[1] === ($backoff[0] ?? null) && $kept[2] === ($backoff[1] ?? null) && \is_int($until = $backoff[2] ?? null) && $this->now() < $until;
    }

    /**
     * Releases the lock, which expires on its own when the store fails to.
     */
    private function release(LockInterface $lock): void
    {
        try {
            $lock->release();
        } catch (LockExceptionInterface) {
        }
    }

    /**
     * Requests a token, and keeps it until its expiration, or the default lifetime when it has none, minus the margin.
     *
     * The token is kept with the time its refresh window opens and the time it leaves the pool, counted with the clock of this instance, so that every instance agrees on them.
     */
    private function requestAndKeepToken(CacheItemInterface $item): AccessToken
    {
        $token = $this->requestToken();

        $now = $this->now();
        $expiresAt = $token->getExpiresAt();
        $lifetime = null === $expiresAt ? $this->defaultLifetime : $expiresAt->getTimestamp() - $now;

        if (null !== $lifetime && $lifetime > $this->margin) {
            $keptFor = $lifetime - $this->margin;
            $this->pool->save($item->set([$token, $now + (int) ($keptFor * self::REFRESH_WINDOW), $now + $keptFor])->expiresAfter($keptFor));
        }

        return $token;
    }

    /**
     * Requests a token, and returns it without its refresh token, which goes to the store of a RefreshTokenGrant.
     *
     * The refresh token of a response the token endpoint refuses is saved too, when it is a non-empty string.
     */
    private function requestToken(): AccessToken
    {
        $store = $this->grant instanceof RefreshTokenGrant ? $this->grant->getStore() : null;

        try {
            $token = $this->tokenEndpoint->requestToken($this->grant);
        } catch (InvalidTokenResponseException $e) {
            if (null !== $store) {
                try {
                    $refreshToken = $e->getResponse()?->toArray(false)['refresh_token'] ?? null;
                } catch (HttpClientExceptionInterface) {
                    $refreshToken = null;
                }

                if (\is_string($refreshToken) && '' !== $refreshToken) {
                    $store->saveRefreshToken($refreshToken);
                }
            }

            throw $e;
        }

        if (null === $refreshToken = $token->getRefreshToken()) {
            return $token;
        }

        $store?->saveRefreshToken($refreshToken);

        return new AccessToken($token->getToken(), $token->getTokenType(), $token->getExpiresAt(), $token->getScopes(), null, $token->getExtraParameters());
    }

    /**
     * The exception that replaces the request of a RefreshTokenGrant made without its lock.
     */
    private static function createLockNotAcquiredException(?\Throwable $previous = null): TokenRequestException
    {
        return new TokenRequestException('The lock of the OAuth2 refresh token could not be acquired, so no token was requested.', null, null, $previous);
    }

    private function now(): int
    {
        return ($this->clock?->now() ?? new \DateTimeImmutable())->getTimestamp();
    }

    /**
     * Reads a kept token, the time its refresh window opens and the time it leaves the pool, or null when the item holds anything else.
     *
     * @return array{AccessToken, int, int}|null
     */
    private static function read(CacheItemInterface $item): ?array
    {
        $value = $item->isHit() ? $item->get() : null;

        return \is_array($value) && ($value[0] ?? null) instanceof AccessToken && \is_int($value[1] ?? null) && \is_int($value[2] ?? null) ? [$value[0], $value[1], $value[2]] : null;
    }
}

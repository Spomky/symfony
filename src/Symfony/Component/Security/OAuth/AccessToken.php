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

/**
 * An access token the token endpoint issued, with what its response said about it (RFC 6749, Section 5.1).
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-5.1 Successful response
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
final class AccessToken
{
    /**
     * @param string               $token           The access token
     * @param string               $tokenType       The type the client presents it as, e.g. "Bearer" or "DPoP"
     * @param ?\DateTimeImmutable  $expiresAt       When it expires, or null when the response did not say
     * @param list<string>         $scopes          The scopes it was granted
     * @param ?string              $refreshToken    The refresh token issued with it, if any
     * @param array<string, mixed> $extraParameters The other members of the response, e.g. "id_token"
     */
    public function __construct(
        #[\SensitiveParameter] private readonly string $token,
        private readonly string $tokenType,
        private readonly ?\DateTimeImmutable $expiresAt = null,
        private readonly array $scopes = [],
        #[\SensitiveParameter] private readonly ?string $refreshToken = null,
        private readonly array $extraParameters = [],
    ) {
    }

    public function getToken(): string
    {
        return $this->token;
    }

    public function getTokenType(): string
    {
        return $this->tokenType;
    }

    public function getExpiresAt(): ?\DateTimeImmutable
    {
        return $this->expiresAt;
    }

    /**
     * @return list<string>
     */
    public function getScopes(): array
    {
        return $this->scopes;
    }

    public function getRefreshToken(): ?string
    {
        return $this->refreshToken;
    }

    /**
     * @return array<string, mixed>
     */
    public function getExtraParameters(): array
    {
        return $this->extraParameters;
    }
}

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
 * The codes the device authorization endpoint issued, with what its response said about them (RFC 8628, Section 3.2).
 *
 * @see https://datatracker.ietf.org/doc/html/rfc8628#section-3.2 Device authorization response
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
final class DeviceAuthorization
{
    private readonly int $interval;

    /**
     * @param string               $deviceCode              The code the client polls the token endpoint with
     * @param string               $userCode                The code the user enters at the verification URI
     * @param string               $verificationUri         The URI the user visits to enter the user code
     * @param \DateTimeImmutable   $expiresAt               When the two codes expire
     * @param ?int                 $interval                The seconds the client waits between two polls, or null for the 5 seconds of RFC 8628, Section 3.2
     * @param ?string              $verificationUriComplete The verification URI with the user code in it, if any
     * @param array<string, mixed> $extraParameters         The other members of the response, e.g. the "message" Microsoft adds
     */
    public function __construct(
        #[\SensitiveParameter] private readonly string $deviceCode,
        private readonly string $userCode,
        private readonly string $verificationUri,
        private readonly \DateTimeImmutable $expiresAt,
        ?int $interval = null,
        private readonly ?string $verificationUriComplete = null,
        private readonly array $extraParameters = [],
    ) {
        $this->interval = $interval ?? 5;
    }

    public function getDeviceCode(): string
    {
        return $this->deviceCode;
    }

    public function getUserCode(): string
    {
        return $this->userCode;
    }

    public function getVerificationUri(): string
    {
        return $this->verificationUri;
    }

    public function getExpiresAt(): \DateTimeImmutable
    {
        return $this->expiresAt;
    }

    /**
     * The seconds the client waits between two polls, before any "slow_down" (RFC 8628, Section 3.5).
     */
    public function getInterval(): int
    {
        return $this->interval;
    }

    public function getVerificationUriComplete(): ?string
    {
        return $this->verificationUriComplete;
    }

    /**
     * @return array<string, mixed>
     */
    public function getExtraParameters(): array
    {
        return $this->extraParameters;
    }
}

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
 * The device authorization grant of RFC 8628, Section 3.4, for a device without a browser or with limited input, which presents the device code of a DeviceAuthorization.
 *
 * It goes to TokenEndpoint::requestToken(), not to TokenProvider, and the caller saves the refresh token the server issues in its RefreshTokenStoreInterface.
 * While the user has not answered, the TokenRequestException carries the "authorization_pending" error, and the caller polls again after the interval.
 * "slow_down" adds 5 seconds to the interval, for this poll and every later one; any other error, such as "access_denied" or "expired_token", ends the polling (RFC 8628, Section 3.5).
 *
 * @see https://datatracker.ietf.org/doc/html/rfc8628#section-3.4 Device access token request
 * @see https://datatracker.ietf.org/doc/html/rfc8628#section-3.5 Device access token response
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
final class DeviceCodeGrant implements GrantInterface
{
    public function __construct(
        #[\SensitiveParameter] private readonly string $deviceCode,
    ) {
        if ('' === $deviceCode) {
            throw new InvalidArgumentException('The device code of an OAuth2 device authorization grant cannot be empty.');
        }
    }

    public function getGrantType(): string
    {
        return 'urn:ietf:params:oauth:grant-type:device_code';
    }

    public function getParameters(string $tokenEndpoint): array
    {
        return ['device_code' => $this->deviceCode];
    }

    /**
     * The parameters, with a hash of the device code in place of the code, which is presented once.
     */
    public function getStableParameters(string $tokenEndpoint): array
    {
        return ['device_code' => ['sha256' => hash('sha256', $this->deviceCode)]];
    }
}

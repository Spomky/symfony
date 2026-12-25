<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\Exception;

use Symfony\Contracts\HttpClient\ResponseInterface;

/**
 * Thrown when a token response holds no access token the client can use.
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
class InvalidTokenResponseException extends \RuntimeException implements ExceptionInterface
{
    public function __construct(
        string $message,
        private readonly ?ResponseInterface $response = null,
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, 0, $previous);
    }

    /**
     * The response of the token endpoint, or null when none was received.
     */
    public function getResponse(): ?ResponseInterface
    {
        return $this->response;
    }
}

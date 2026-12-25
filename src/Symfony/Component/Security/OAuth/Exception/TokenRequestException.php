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
 * Thrown when the token endpoint issues no token.
 *
 * It carries the error code of RFC 6749, Section 5.2 when the server answered one, and none when the server could not be reached or answered no OAuth 2.0 error.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-5.2 Error response
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
class TokenRequestException extends \RuntimeException implements ExceptionInterface
{
    public function __construct(
        string $message,
        private readonly ?string $error = null,
        private readonly ?string $errorDescription = null,
        ?\Throwable $previous = null,
        private readonly ?ResponseInterface $response = null,
    ) {
        parent::__construct($message, 0, $previous);
    }

    /**
     * The "error" code of RFC 6749, Section 5.2, such as "invalid_client" or "invalid_grant".
     */
    public function getError(): ?string
    {
        return $this->error;
    }

    /**
     * The "error_description" the server added to the error, if any.
     */
    public function getErrorDescription(): ?string
    {
        return $this->errorDescription;
    }

    /**
     * The response of the token endpoint, or null when none was received.
     */
    public function getResponse(): ?ResponseInterface
    {
        return $this->response;
    }
}

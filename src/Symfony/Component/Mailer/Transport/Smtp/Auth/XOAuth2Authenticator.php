<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Mailer\Transport\Smtp\Auth;

use Symfony\Component\Mailer\Exception\LogicException;
use Symfony\Component\Mailer\Exception\TransportException;
use Symfony\Component\Mailer\Exception\UnexpectedResponseException;
use Symfony\Component\Mailer\Transport\Smtp\EsmtpTransport;
use Symfony\Component\Security\OAuth\AccessToken;
use Symfony\Component\Security\OAuth\Exception\InvalidTokenResponseException;
use Symfony\Component\Security\OAuth\Exception\TokenRequestException;
use Symfony\Component\Security\OAuth\TokenProviderInterface;

/**
 * Handles XOAUTH2 authentication.
 *
 * @author xu.li<AthenaLightenedMyPath@gmail.com>
 *
 * @see https://developers.google.com/google-apps/gmail/xoauth2_protocol
 */
class XOAuth2Authenticator implements AuthenticatorInterface
{
    private ?TokenProviderInterface $tokenProvider = null;

    /**
     * @param ?TokenProviderInterface $tokenProvider The provider of the access tokens, presented in place of the password of the transport
     */
    public function __construct(?TokenProviderInterface $tokenProvider = null)
    {
        $this->tokenProvider = $tokenProvider;
    }

    public function getAuthKeyword(): string
    {
        return 'XOAUTH2';
    }

    /**
     * A token of the provider the server refuses is invalidated, and the refusal is thrown without trying again.
     *
     * @see https://developers.google.com/google-apps/gmail/xoauth2_protocol#the_sasl_xoauth2_mechanism
     */
    public function authenticate(EsmtpTransport $client): void
    {
        $token = null !== $this->tokenProvider ? $this->getAccessToken($this->tokenProvider) : null;

        try {
            $client->executeCommand('AUTH XOAUTH2 '.base64_encode('user='.$client->getUsername()."\1auth=Bearer ".($token?->getToken() ?? $client->getPassword())."\1\1")."\r\n", [235]);
        } catch (UnexpectedResponseException $e) {
            if (null !== $token) {
                $this->tokenProvider->invalidate($token);
            }

            throw $e;
        }
    }

    private function getAccessToken(TokenProviderInterface $tokenProvider): AccessToken
    {
        try {
            $token = $tokenProvider->getAccessToken();
        } catch (TokenRequestException|InvalidTokenResponseException $e) {
            throw new TransportException('Unable to get the XOAUTH2 access token: '.$e->getMessage(), 0, $e);
        }

        if (0 !== strcasecmp('Bearer', $token->getTokenType())) {
            throw new LogicException(\sprintf('The token provider gave a "%s" access token, and XOAUTH2 presents bearer tokens only.', $token->getTokenType()));
        }

        return $token;
    }
}

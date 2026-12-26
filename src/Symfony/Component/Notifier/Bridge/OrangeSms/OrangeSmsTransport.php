<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Notifier\Bridge\OrangeSms;

use Symfony\Component\Notifier\Exception\InvalidArgumentException;
use Symfony\Component\Notifier\Exception\RuntimeException;
use Symfony\Component\Notifier\Exception\TransportException;
use Symfony\Component\Notifier\Exception\UnsupportedMessageTypeException;
use Symfony\Component\Notifier\Message\MessageInterface;
use Symfony\Component\Notifier\Message\SentMessage;
use Symfony\Component\Notifier\Message\SmsMessage;
use Symfony\Component\Notifier\Transport\AbstractTransport;
use Symfony\Component\Security\OAuth\AccessToken;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientSecretBasic;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException as OAuthInvalidArgumentException;
use Symfony\Component\Security\OAuth\Exception\InvalidTokenResponseException;
use Symfony\Component\Security\OAuth\Exception\TokenRequestException;
use Symfony\Component\Security\OAuth\Grant\ClientCredentialsGrant;
use Symfony\Component\Security\OAuth\TokenEndpoint;
use Symfony\Component\Security\OAuth\TokenProvider;
use Symfony\Component\Security\OAuth\TokenProviderInterface;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;
use Symfony\Contracts\HttpClient\Exception\ExceptionInterface as HttpClientExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

final class OrangeSmsTransport extends AbstractTransport
{
    protected const HOST = 'api.orange.com';

    /**
     * @param ?TokenProviderInterface $tokenProvider The provider of the access tokens; without one, a token is requested with the client credentials for each SMS
     */
    public function __construct(
        private string $clientID,
        #[\SensitiveParameter] private string $clientSecret,
        private string $from,
        private ?string $senderName = null,
        ?HttpClientInterface $client = null,
        ?EventDispatcherInterface $dispatcher = null,
        private ?TokenProviderInterface $tokenProvider = null,
    ) {
        parent::__construct($client, $dispatcher);
    }

    public function __toString(): string
    {
        if (null !== $this->senderName) {
            return \sprintf('orange-sms://%s?from=%s&sender_name=%s', $this->getEndpoint(), $this->from, $this->senderName);
        }

        return \sprintf('orange-sms://%s?from=%s', $this->getEndpoint(), $this->from);
    }

    public function supports(MessageInterface $message): bool
    {
        return $message instanceof SmsMessage;
    }

    /**
     * A token of the provider that the API refuses with a 401 is invalidated, and the SMS is not sent again.
     */
    public function doSend(MessageInterface $message): SentMessage
    {
        if (!$message instanceof SmsMessage) {
            throw new UnsupportedMessageTypeException(__CLASS__, SmsMessage::class, $message);
        }

        $from = $message->getFrom() ?: $this->from;
        $endpoint = \sprintf('%s://%s/smsmessaging/v1/outbound/%s/requests', $this->getHttpScheme(), $this->getEndpoint(), urlencode('tel:'.$from));
        $payload = [
            'outboundSMSMessageRequest' => [
                'address' => 'tel:'.$message->getPhone(),
                'senderAddress' => 'tel:'.$from,
                'outboundSMSTextMessage' => [
                    'message' => $message->getSubject(),
                ],
            ],
        ];

        if (null !== $this->senderName) {
            $payload['outboundSMSMessageRequest']['senderName'] = urlencode($this->senderName);
        }

        $token = $this->getAccessToken();
        $response = $this->client->request('POST', $endpoint, [
            'auth_bearer' => $token->getToken(),
            'json' => $payload,
        ]);

        if (201 !== $statusCode = $response->getStatusCode()) {
            if (401 === $statusCode) {
                $this->tokenProvider?->invalidate($token);
            }

            $content = $response->toArray(false);
            $errorMessage = $content['requestError']['serviceException']['messageId'] ?? '';
            $errorInfo = $content['requestError']['serviceException']['text'] ?? '';

            throw new TransportException(\sprintf('Unable to send the SMS: "%s" (%s).', $errorMessage, $errorInfo), $response);
        }

        return new SentMessage($message, (string) $this);
    }

    /**
     * A token the server refused is reported with the response of the token endpoint.
     * A request the HTTP client could not send at all is reported with the exception of the HTTP client.
     */
    private function getAccessToken(): AccessToken
    {
        try {
            return ($this->tokenProvider ?? $this->createTokenProvider())->getAccessToken();
        } catch (TokenRequestException|InvalidTokenResponseException $e) {
            if (null !== $response = $e->getResponse()) {
                throw new TransportException('Failed to get Orange access token: '.$e->getMessage(), $response, 0, $e);
            }

            throw $e->getPrevious() instanceof HttpClientExceptionInterface ? $e->getPrevious() : new RuntimeException('Failed to get Orange access token: '.$e->getMessage(), 0, $e);
        }
    }

    /**
     * Builds a provider that keeps no token, for a transport built without one.
     */
    private function createTokenProvider(): TokenProviderInterface
    {
        try {
            $tokenEndpoint = new TokenEndpoint($this->client, \sprintf('%s://%s/oauth/v3/token', $this->getHttpScheme(), $this->getEndpoint()), $this->clientID, new ClientSecretBasic($this->clientSecret));
        } catch (OAuthInvalidArgumentException $e) {
            throw new InvalidArgumentException($e->getMessage(), 0, $e);
        }

        return new TokenProvider($tokenEndpoint, new ClientCredentialsGrant(), null);
    }
}

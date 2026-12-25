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

use Psr\Cache\CacheItemPoolInterface;
use Symfony\Component\HttpClient\HttpClient;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Notifier\Exception\InvalidArgumentException;
use Symfony\Component\Notifier\Exception\UnsupportedSchemeException;
use Symfony\Component\Notifier\Transport\AbstractTransportFactory;
use Symfony\Component\Notifier\Transport\Dsn;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientSecretBasic;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException as OAuthInvalidArgumentException;
use Symfony\Component\Security\OAuth\Grant\ClientCredentialsGrant;
use Symfony\Component\Security\OAuth\TokenEndpoint;
use Symfony\Component\Security\OAuth\TokenProvider;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * The client credentials travel to the token endpoint, so "ssl=false" is refused unless the host is a loopback one.
 */
final class OrangeSmsTransportFactory extends AbstractTransportFactory
{
    private const DEFAULT_HOST = 'api.orange.com';

    /**
     * @param ?CacheItemPoolInterface $pool        The pool the access tokens are kept in, shared by every instance of the application; none keeps no token
     * @param ?LockFactory            $lockFactory The lock factory that lets one instance request a token at a time
     */
    public function __construct(
        ?EventDispatcherInterface $dispatcher = null,
        ?HttpClientInterface $client = null,
        private readonly ?CacheItemPoolInterface $pool = null,
        private readonly ?LockFactory $lockFactory = null,
    ) {
        parent::__construct($dispatcher, $client);
    }

    public function create(Dsn $dsn): OrangeSmsTransport
    {
        $scheme = $dsn->getScheme();

        if ('orange-sms' !== $scheme) {
            throw new UnsupportedSchemeException($dsn, 'orange-sms', $this->getSupportedSchemes());
        }

        $user = $this->getUser($dsn);
        $password = $this->getPassword($dsn);
        $from = $dsn->getRequiredOption('from');
        $senderName = $dsn->getOption('sender_name');
        $host = 'default' === $dsn->getHost() ? null : $dsn->getHost();
        $port = $dsn->getPort();
        $ssl = $this->getSsl($dsn);
        $client = $this->client ?? HttpClient::create();

        try {
            $tokenEndpoint = new TokenEndpoint($client, \sprintf('%s://%s%s/oauth/v3/token', false === $ssl ? 'http' : 'https', $host ?? self::DEFAULT_HOST, $port ? ':'.$port : ''), $user, new ClientSecretBasic($password));
        } catch (OAuthInvalidArgumentException $e) {
            throw new InvalidArgumentException(false === $ssl ? \sprintf('The "orange-sms" transport cannot send the client credentials in clear to "%s": the "ssl=false" option is only accepted on a loopback host, such as "localhost".', $host ?? self::DEFAULT_HOST) : $e->getMessage(), 0, $e);
        }

        $tokenProvider = new TokenProvider($tokenEndpoint, new ClientCredentialsGrant(), $this->pool, $this->lockFactory);

        return (new OrangeSmsTransport($user, $password, $from, $senderName, $client, $this->dispatcher, $tokenProvider))->setHost($host)->setPort($port)->setSsl($ssl);
    }

    protected function getSupportedSchemes(): array
    {
        return ['orange-sms'];
    }
}

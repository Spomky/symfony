<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Mailer\Bridge\MicrosoftGraph\Transport;

use Psr\Cache\CacheItemPoolInterface;
use Psr\EventDispatcher\EventDispatcherInterface;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpClient\HttpClient;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Mailer\Exception\IncompleteDsnException;
use Symfony\Component\Mailer\Exception\InvalidArgumentException;
use Symfony\Component\Mailer\Exception\UnsupportedSchemeException;
use Symfony\Component\Mailer\Transport\AbstractTransportFactory;
use Symfony\Component\Mailer\Transport\Dsn;
use Symfony\Component\Mailer\Transport\TransportInterface;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientSecretPost;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException as OAuthInvalidArgumentException;
use Symfony\Component\Security\OAuth\Grant\ClientCredentialsGrant;
use Symfony\Component\Security\OAuth\TokenEndpoint;
use Symfony\Component\Security\OAuth\TokenProvider;
use Symfony\Contracts\HttpClient\HttpClientInterface;

class MicrosoftGraphTransportFactory extends AbstractTransportFactory
{
    /**
     * @param ?CacheItemPoolInterface $pool        The pool the access tokens of the transports are kept in, shared by every instance of the application; none keeps no token
     * @param ?LockFactory            $lockFactory The lock factory that lets one instance request a token at a time
     */
    public function __construct(
        ?EventDispatcherInterface $dispatcher = null,
        ?HttpClientInterface $client = null,
        ?LoggerInterface $logger = null,
        private readonly ?CacheItemPoolInterface $pool = null,
        private readonly ?LockFactory $lockFactory = null,
    ) {
        parent::__construct($dispatcher, $client, $logger);
    }

    public function create(Dsn $dsn): TransportInterface
    {
        if ('microsoftgraph+api' !== $dsn->getScheme()) {
            throw new UnsupportedSchemeException($dsn, 'microsoft graph api', $this->getSupportedSchemes());
        }

        if (null === $tenantId = $dsn->getOption('tenantId')) {
            throw new IncompleteDsnException('Transport "microsoftgraph+api" requires the "tenant" option.');
        }

        $graphEndpoint = $dsn->getHost();
        $authEndpoint = $dsn->getOption('authEndpoint');
        if ('default' === $graphEndpoint) {
            $graphEndpoint = 'graph.microsoft.com';
            if (null === $authEndpoint) {
                $authEndpoint = 'login.microsoftonline.com';
            }
        }

        if (null === $authEndpoint) {
            throw new IncompleteDsnException('Transport "microsoftgraph+api" requires the "authEndpoint" option when not using the default graph endpoint.');
        }

        if (preg_match('#^https?://#', $authEndpoint)) {
            throw new InvalidArgumentException('Auth endpoint needs to be provided without "http(s)://".');
        }

        if (preg_match('#^https?://#', $graphEndpoint)) {
            throw new InvalidArgumentException('Graph endpoint needs to be provided without "http(s)://".');
        }

        $client = $this->client ?? HttpClient::create();

        try {
            $tokenEndpoint = new TokenEndpoint($client, "https://$authEndpoint/$tenantId/oauth2/v2.0/token", $this->getUser($dsn), new ClientSecretPost($this->getPassword($dsn)));
        } catch (OAuthInvalidArgumentException $e) {
            throw new InvalidArgumentException($e->getMessage(), 0, $e);
        }

        $tokenProvider = new TokenProvider($tokenEndpoint, new ClientCredentialsGrant(["https://$graphEndpoint/.default"]), $this->pool, $this->lockFactory);

        return new MicrosoftGraphApiTransport($graphEndpoint, $tokenProvider, $dsn->getBooleanOption('noSave'), $client, $this->dispatcher, $this->logger);
    }

    protected function getSupportedSchemes(): array
    {
        return ['microsoftgraph+api'];
    }
}

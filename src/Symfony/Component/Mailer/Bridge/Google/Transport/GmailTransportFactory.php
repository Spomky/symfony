<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Mailer\Bridge\Google\Transport;

use Jose\Component\Core\JWK;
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
use Symfony\Component\Security\OAuth\ClientAuthentication\NoClientAuthentication;
use Symfony\Component\Security\OAuth\Grant\JwtBearerGrant;
use Symfony\Component\Security\OAuth\TokenEndpoint;
use Symfony\Component\Security\OAuth\TokenProvider;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * @author Konstantin Myakshin <molodchick@gmail.com>
 */
final class GmailTransportFactory extends AbstractTransportFactory
{
    private const TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token';
    private const GMAIL_SEND_SCOPE = 'https://www.googleapis.com/auth/gmail.send';

    /**
     * Google refuses an assertion whose "exp" is more than one hour after its "iat".
     */
    private const ASSERTION_LIFETIME = 3600;

    /**
     * @param ?CacheItemPoolInterface $pool        The pool the access tokens of the "gmail+api" transports are kept in, shared by every instance of the application; none keeps no token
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
        if (!\in_array($dsn->getScheme(), $this->getSupportedSchemes(), true)) {
            throw new UnsupportedSchemeException($dsn, 'gmail', $this->getSupportedSchemes());
        }

        if ('gmail+api' !== $dsn->getScheme()) {
            return new GmailSmtpTransport($this->getUser($dsn), $this->getPassword($dsn), $this->dispatcher, $this->logger);
        }

        $userEmail = $dsn->getOption('user');
        if (null === $userEmail) {
            throw new IncompleteDsnException('Transport "gmail+api" requires the "user" option to specify the email address to send from.');
        }

        $serviceAccountEmail = $this->getUser($dsn);
        $privateKey = $this->getPassword($dsn);

        // The private key must be base64-encoded in the DSN to avoid parsing issues
        $decodedPrivateKey = base64_decode($privateKey, true);
        if (false === $decodedPrivateKey) {
            throw new IncompleteDsnException('Transport "gmail+api" requires a valid base64-encoded private key.');
        }

        $client = $this->client;
        if (null === $client) {
            if (!class_exists(HttpClient::class)) {
                throw new \LogicException(\sprintf('You cannot use "%s" as the HttpClient component is not installed. Try running "composer require symfony/http-client".', GmailApiTransport::class));
            }

            $client = HttpClient::create();
        }

        $tokenProvider = new TokenProvider(
            new TokenEndpoint($client, self::TOKEN_ENDPOINT, $serviceAccountEmail, new NoClientAuthentication()),
            self::createGrant($decodedPrivateKey, $serviceAccountEmail, $userEmail),
            $this->pool,
            $this->lockFactory,
        );

        return new GmailApiTransport($tokenProvider, $userEmail, $client, $this->dispatcher, $this->logger);
    }

    /**
     * Builds the grant of the service account, which impersonates the user to send as (domain-wide delegation).
     */
    private static function createGrant(#[\SensitiveParameter] string $privateKey, string $serviceAccountEmail, string $userEmail): JwtBearerGrant
    {
        $key = self::createKey($privateKey);

        try {
            return new JwtBearerGrant($key, $serviceAccountEmail, $userEmail, [], ['scope' => self::GMAIL_SEND_SCOPE], [], 'RS256', self::ASSERTION_LIFETIME);
        } catch (\InvalidArgumentException $e) {
            throw new InvalidArgumentException('Invalid service account provided for the "gmail+api" transport: '.$e->getMessage(), 0, $e);
        }
    }

    /**
     * Reads the RSA private key in PEM of the service account as a JWK (RFC 7518, Section 6.3).
     */
    private static function createKey(#[\SensitiveParameter] string $privateKey): JWK
    {
        if (false === $key = openssl_pkey_get_private($privateKey)) {
            throw new InvalidArgumentException('Invalid service account provided for the "gmail+api" transport: the private key is not a PEM-encoded private key.');
        }

        $details = openssl_pkey_get_details($key);
        if (\OPENSSL_KEYTYPE_RSA !== ($details['type'] ?? null)) {
            throw new InvalidArgumentException('Invalid service account provided for the "gmail+api" transport: the private key must be an RSA private key.');
        }

        $parameters = ['kty' => 'RSA'];
        foreach (['n' => 'n', 'e' => 'e', 'd' => 'd', 'p' => 'p', 'q' => 'q', 'dp' => 'dmp1', 'dq' => 'dmq1', 'qi' => 'iqmp'] as $parameter => $detail) {
            $parameters[$parameter] = rtrim(strtr(base64_encode($details['rsa'][$detail]), '+/', '-_'), '=');
        }

        return new JWK($parameters);
    }

    protected function getSupportedSchemes(): array
    {
        return ['gmail', 'gmail+smtp', 'gmail+smtps', 'gmail+api'];
    }
}

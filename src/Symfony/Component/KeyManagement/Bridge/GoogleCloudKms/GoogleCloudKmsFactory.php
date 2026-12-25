<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\KeyManagement\Bridge\GoogleCloudKms;

use Jose\Component\Core\JWK;
use Psr\Cache\CacheItemPoolInterface;
use Psr\Clock\ClockInterface;
use Symfony\Component\HttpClient\HttpClient;
use Symfony\Component\KeyManagement\Base64UrlSafe;
use Symfony\Component\KeyManagement\DecrypterInterface;
use Symfony\Component\KeyManagement\Dsn;
use Symfony\Component\KeyManagement\EncrypterInterface;
use Symfony\Component\KeyManagement\Exception\InvalidArgumentException;
use Symfony\Component\KeyManagement\Exception\UnsupportedSchemeException;
use Symfony\Component\KeyManagement\Factory\KmsFactoryInterface;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Security\OAuth\ClientAuthentication\NoClientAuthentication;
use Symfony\Component\Security\OAuth\Grant\JwtBearerGrant;
use Symfony\Component\Security\OAuth\TokenEndpoint;
use Symfony\Component\Security\OAuth\TokenProvider;
use Symfony\Component\Security\OAuth\TokenProviderInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * Builds a {@see GoogleCloudKms} from a DSN of the form:
 *
 *     gcp-kms://default?credentials=/path/to/service-account.json[&timeout=...&max_duration=...]
 *
 * The host is `default` (the public Cloud KMS endpoint
 * `https://cloudkms.googleapis.com/v1/`); any other host is treated as a
 * custom endpoint (private service connect, regional endpoint, ...). The
 * `credentials` query option points at a service-account JSON key file,
 * whose RSA key signs the JWT exchanged for an access token at its `token_uri`.
 *
 * When no HTTP client is given, the factory builds one with a 5-second idle timeout and a 10-second maximum duration.
 * The token requests use the same client and the same timeouts.
 * The `timeout` and `max_duration` options, in seconds, override the timeouts on either client.
 * Requests don't follow redirects, whatever the client. On a 307 or 308 redirect to another host, the request body would be sent again, with the signed assertion or the plaintext in it.
 *
 * Users that need Application Default Credentials, the metadata server, or
 * any other Google-AD flow should wire {@see GoogleCloudKms} manually with
 * their own {@see TokenProviderInterface} of symfony/security-oauth.
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 *
 * @experimental
 */
final class GoogleCloudKmsFactory implements KmsFactoryInterface
{
    private const string SCHEME = 'gcp-kms';
    private const string DEFAULT_BASE_URI = 'https://cloudkms.googleapis.com/v1/';
    private const float DEFAULT_TIMEOUT = 5.0;
    private const float DEFAULT_MAX_DURATION = 10.0;
    private const string SCOPE = 'https://www.googleapis.com/auth/cloudkms';
    private const string DEFAULT_TOKEN_URI = 'https://oauth2.googleapis.com/token';

    /**
     * Google refuses an assertion whose `exp` is more than one hour after `iat`.
     */
    private const int ASSERTION_LIFETIME_SECONDS = 3600;

    /**
     * How far in the past the assertion is dated, so that a local clock slightly ahead of Google's does not issue it in the future.
     */
    private const int IAT_CLOCK_SKEW_SECONDS = 10;

    /**
     * @param HttpClientInterface|null    $client      The client the DSN's base URI is applied to, so that a timeout, a retry policy or the profiler set on the application's client reach the KMS; a client of its own is built when none is given
     * @param CacheItemPoolInterface|null $pool        The pool the access tokens are kept in; none keeps no token
     * @param LockFactory|null            $lockFactory The lock factory that lets one process request a token at a time
     */
    public function __construct(
        private readonly ?HttpClientInterface $client = null,
        private readonly ?CacheItemPoolInterface $pool = null,
        private readonly ?LockFactory $lockFactory = null,
    ) {
    }

    public function supports(#[\SensitiveParameter] Dsn $dsn): bool
    {
        return self::SCHEME === $dsn->scheme;
    }

    public function create(#[\SensitiveParameter] Dsn $dsn): EncrypterInterface&DecrypterInterface
    {
        if (!$this->supports($dsn)) {
            throw new UnsupportedSchemeException($dsn, [self::SCHEME]);
        }

        self::validateOptions($dsn, ['credentials', 'timeout', 'max_duration']);
        $timeouts = self::timeoutOptions($dsn);

        if (null === $dsn->host || '' === $dsn->host) {
            throw new InvalidArgumentException('The "gcp-kms://" DSN must include a host (use "default" for the public Cloud KMS endpoint).');
        }

        $credentials = $dsn->getRequiredOption('credentials');

        $port = null !== $dsn->port ? ':'.$dsn->port : '';
        $baseUri = 'default' === $dsn->host
            ? self::DEFAULT_BASE_URI
            : 'https://'.$dsn->host.$port.('' !== $dsn->path ? rtrim($dsn->path, '/').'/' : '/v1/');

        $client = $this->scopedClient($baseUri, $timeouts);

        return new GoogleCloudKms($client, $this->createTokenProvider($client, $credentials));
    }

    /**
     * Reads a service-account JSON key file as downloaded from the GCP console.
     */
    private function createTokenProvider(HttpClientInterface $client, string $path): TokenProviderInterface
    {
        $contents = @file_get_contents($path);
        if (false === $contents) {
            throw new InvalidArgumentException(\sprintf('Cannot read service-account JSON file "%s".', $path));
        }

        try {
            $payload = json_decode($contents, true, flags: \JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new InvalidArgumentException('Service-account JSON is not valid JSON.', 0, $e);
        }
        if (!\is_array($payload)) {
            throw new InvalidArgumentException('Service-account JSON must decode to an object.');
        }
        foreach (['client_email', 'private_key'] as $required) {
            if (!isset($payload[$required]) || !\is_string($payload[$required]) || '' === $payload[$required]) {
                throw new InvalidArgumentException(\sprintf('Service-account JSON is missing the "%s" field.', $required));
            }
        }
        $tokenUri = $payload['token_uri'] ?? self::DEFAULT_TOKEN_URI;
        if (!\is_string($tokenUri)) {
            throw new InvalidArgumentException('The "token_uri" field of the service-account JSON must be a string.');
        }

        $key = self::createKey($payload['private_key']);

        try {
            return new TokenProvider(
                new TokenEndpoint($client, $tokenUri, $payload['client_email'], new NoClientAuthentication()),
                new JwtBearerGrant($key, $payload['client_email'], null, [], ['scope' => self::SCOPE], [], 'RS256', self::ASSERTION_LIFETIME_SECONDS, self::createSkewedClock()),
                $this->pool,
                $this->lockFactory,
            );
        } catch (\InvalidArgumentException $e) {
            throw new InvalidArgumentException('Invalid service-account JSON: '.$e->getMessage(), 0, $e);
        }
    }

    /**
     * Reads the RSA private key in PEM of the service account as a JWK (RFC 7518, Section 6.3).
     */
    private static function createKey(#[\SensitiveParameter] string $privateKey): JWK
    {
        if (false === $key = openssl_pkey_get_private($privateKey)) {
            throw new InvalidArgumentException('The service-account private key is not a valid PEM-encoded RSA key.');
        }

        $details = openssl_pkey_get_details($key);
        if (\OPENSSL_KEYTYPE_RSA !== ($details['type'] ?? null)) {
            throw new InvalidArgumentException('The service-account private key must be an RSA private key.');
        }

        $parameters = ['kty' => 'RSA'];
        foreach (['n' => 'n', 'e' => 'e', 'd' => 'd', 'p' => 'p', 'q' => 'q', 'dp' => 'dmp1', 'dq' => 'dmq1', 'qi' => 'iqmp'] as $parameter => $detail) {
            $parameters[$parameter] = Base64UrlSafe::encode($details['rsa'][$detail]);
        }

        return new JWK($parameters);
    }

    private static function createSkewedClock(): ClockInterface
    {
        return new class(self::IAT_CLOCK_SKEW_SECONDS) implements ClockInterface {
            public function __construct(
                private readonly int $skew,
            ) {
            }

            public function now(): \DateTimeImmutable
            {
                return new \DateTimeImmutable(\sprintf('-%d seconds', $this->skew));
            }
        };
    }

    /**
     * @param list<string> $supported
     */
    private static function validateOptions(Dsn $dsn, array $supported): void
    {
        foreach ($dsn->options as $option => $value) {
            if (!\in_array($option, $supported, true)) {
                throw new InvalidArgumentException(\sprintf('Unknown option "%s" in the "%s://" DSN; supported options are "%s".', $option, $dsn->scheme, implode('", "', $supported)));
            }
            if (!\is_scalar($value)) {
                throw new InvalidArgumentException(\sprintf('The "%s" option of the "%s://" DSN must be a scalar value.', $option, $dsn->scheme));
            }
        }
    }

    /**
     * @return array{timeout?: float, max_duration?: float}
     */
    private static function timeoutOptions(Dsn $dsn): array
    {
        $options = [];
        foreach (['timeout', 'max_duration'] as $option) {
            if (null === $value = $dsn->getOption($option)) {
                continue;
            }
            if (!is_numeric($value) || !is_finite((float) $value) || (float) $value <= 0) {
                throw new InvalidArgumentException(\sprintf('The "%s" option of the "%s://" DSN must be positive.', $option, $dsn->scheme));
            }
            $options[$option] = (float) $value;
        }

        return $options;
    }

    /**
     * @param array{timeout?: float, max_duration?: float} $timeouts
     */
    private function scopedClient(string $baseUri, array $timeouts): HttpClientInterface
    {
        $client = $this->client ?? HttpClient::create(['timeout' => self::DEFAULT_TIMEOUT, 'max_duration' => self::DEFAULT_MAX_DURATION, 'max_redirects' => 0]);

        return $client->withOptions(['base_uri' => $baseUri] + $timeouts);
    }
}

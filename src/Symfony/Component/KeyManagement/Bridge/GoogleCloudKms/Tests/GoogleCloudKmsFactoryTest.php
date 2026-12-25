<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\KeyManagement\Bridge\GoogleCloudKms\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\KeyManagement\Base64UrlSafe;
use Symfony\Component\KeyManagement\Bridge\GoogleCloudKms\GoogleCloudKms;
use Symfony\Component\KeyManagement\Bridge\GoogleCloudKms\GoogleCloudKmsFactory;
use Symfony\Component\KeyManagement\Dsn;
use Symfony\Component\KeyManagement\Exception\InvalidArgumentException;
use Symfony\Component\KeyManagement\Exception\UnsupportedSchemeException;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\InMemoryStore;
use Symfony\Component\Security\OAuth\TokenEndpoint;
use Symfony\Component\Security\OAuth\TokenProvider;

class GoogleCloudKmsFactoryTest extends TestCase
{
    private const string KEY = 'projects/my-proj/locations/global/keyRings/app/cryptoKeys/master';

    private string $credentialsPath;

    /**
     * @var list<string>
     */
    private array $extraPaths = [];

    protected function setUp(): void
    {
        $this->credentialsPath = sys_get_temp_dir().'/symfony-gcp-kms-'.bin2hex(random_bytes(4)).'.json';
        file_put_contents($this->credentialsPath, json_encode([
            'type' => 'service_account',
            'client_email' => 'sa@my-proj.iam.gserviceaccount.com',
            'private_key' => file_get_contents(__DIR__.'/Fixtures/private_key.pem'),
        ]));
    }

    protected function tearDown(): void
    {
        foreach ([$this->credentialsPath, ...$this->extraPaths] as $path) {
            @unlink($path);
        }
    }

    public function testSupportsTheGcpScheme()
    {
        $this->assertTrue((new GoogleCloudKmsFactory())->supports(Dsn::fromString('gcp-kms://default?credentials=/tmp/sa.json')));
    }

    public function testRejectsForeignSchemes()
    {
        $this->assertFalse((new GoogleCloudKmsFactory())->supports(Dsn::fromString('aws-kms://default?region=eu-west-1')));
    }

    public function testCreateOnUnsupportedSchemeThrows()
    {
        $this->expectException(UnsupportedSchemeException::class);
        (new GoogleCloudKmsFactory())->create(Dsn::fromString('aws-kms://default?region=eu-west-1'));
    }

    public function testCreateBuildsGoogleCloudKms()
    {
        $kms = (new GoogleCloudKmsFactory())->create(Dsn::fromString('gcp-kms://default?credentials='.urlencode($this->credentialsPath)));

        $this->assertInstanceOf(GoogleCloudKms::class, $kms);
    }

    public function testHostIsRequired()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('host');
        (new GoogleCloudKmsFactory())->create(new Dsn(scheme: 'gcp-kms', options: ['credentials' => $this->credentialsPath]));
    }

    public function testCredentialsOptionIsRequired()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('credentials');
        (new GoogleCloudKmsFactory())->create(Dsn::fromString('gcp-kms://default'));
    }

    public function testUnknownDsnOptionIsRejected()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Unknown option "credential"');
        (new GoogleCloudKmsFactory())->create(Dsn::fromString('gcp-kms://default?credential='.urlencode($this->credentialsPath)));
    }

    public function testArrayDsnOptionIsRejected()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('"credentials" option');
        (new GoogleCloudKmsFactory())->create(Dsn::fromString('gcp-kms://default?credentials[]='.urlencode($this->credentialsPath)));
    }

    public function testMissingCredentialsFileSurfaces()
    {
        $this->expectException(InvalidArgumentException::class);
        (new GoogleCloudKmsFactory())->create(Dsn::fromString('gcp-kms://default?credentials=/nope/missing.json'));
    }

    public function testTheGivenHttpClientIsScopedToTheDsn()
    {
        $key = 'projects/my-proj/locations/global/keyRings/app/cryptoKeys/master';
        $urls = [];
        $client = new MockHttpClient(static function (string $method, string $url) use (&$urls, $key): MockResponse {
            $urls[] = $url;

            return str_contains($url, 'oauth2.googleapis.com')
                ? new MockResponse(json_encode(['access_token' => 'TOKEN', 'expires_in' => 3600]))
                : new MockResponse(json_encode(['name' => $key.'/cryptoKeyVersions/1', 'ciphertext' => base64_encode('CipherFromGcp'), 'ciphertextCrc32c' => base_convert(hash('crc32c', 'CipherFromGcp'), 16, 10), 'verifiedPlaintextCrc32c' => true]));
        });

        $kms = (new GoogleCloudKmsFactory($client))->create(Dsn::fromString('gcp-kms://kms.local:8443/v2/?credentials='.urlencode($this->credentialsPath)));
        $kms->encrypt($key, 'hello');

        $this->assertCount(2, $urls);
        $this->assertSame('https://oauth2.googleapis.com/token', $urls[0]);
        $this->assertSame('https://kms.local:8443/v2/'.$key.':encrypt', $urls[1]);
    }

    public function testTimeoutOptionsAreAppliedToTheGivenHttpClient()
    {
        $key = 'projects/my-proj/locations/global/keyRings/app/cryptoKeys/master';
        $timeouts = [];
        $client = new MockHttpClient(static function (string $method, string $url, array $options) use (&$timeouts, $key): MockResponse {
            $timeouts[] = [$options['timeout'], $options['max_duration']];

            return str_contains($url, 'oauth2.googleapis.com')
                ? new MockResponse(json_encode(['access_token' => 'TOKEN', 'expires_in' => 3600]))
                : new MockResponse(json_encode(['name' => $key.'/cryptoKeyVersions/1', 'ciphertext' => base64_encode('CipherFromGcp'), 'ciphertextCrc32c' => base_convert(hash('crc32c', 'CipherFromGcp'), 16, 10), 'verifiedPlaintextCrc32c' => true]));
        });

        $kms = (new GoogleCloudKmsFactory($client))->create(Dsn::fromString('gcp-kms://default?credentials='.urlencode($this->credentialsPath).'&timeout=2.5&max_duration=7'));
        $kms->encrypt($key, 'hello');

        $this->assertSame([[2.5, 7.0], [2.5, 7.0]], $timeouts);
    }

    public function testTheGivenHttpClientKeepsItsOwnTimeouts()
    {
        $key = 'projects/my-proj/locations/global/keyRings/app/cryptoKeys/master';
        $timeouts = [];
        $client = (new MockHttpClient(static function (string $method, string $url, array $options) use (&$timeouts, $key): MockResponse {
            $timeouts[] = [$options['timeout'], $options['max_duration']];

            return str_contains($url, 'oauth2.googleapis.com')
                ? new MockResponse(json_encode(['access_token' => 'TOKEN', 'expires_in' => 3600]))
                : new MockResponse(json_encode(['name' => $key.'/cryptoKeyVersions/1', 'ciphertext' => base64_encode('CipherFromGcp'), 'ciphertextCrc32c' => base_convert(hash('crc32c', 'CipherFromGcp'), 16, 10), 'verifiedPlaintextCrc32c' => true]));
        }))->withOptions(['timeout' => 42.0, 'max_duration' => 120.0]);

        $kms = (new GoogleCloudKmsFactory($client))->create(Dsn::fromString('gcp-kms://default?credentials='.urlencode($this->credentialsPath)));
        $kms->encrypt($key, 'hello');

        $this->assertSame([[42.0, 120.0], [42.0, 120.0]], $timeouts);
    }

    public function testTheClientBuiltByTheFactoryHasDefaultTimeouts()
    {
        $kms = (new GoogleCloudKmsFactory())->create(Dsn::fromString('gcp-kms://default?credentials='.urlencode($this->credentialsPath)));

        $client = (new \ReflectionProperty(GoogleCloudKms::class, 'client'))->getValue($kms);
        $options = (new \ReflectionProperty($client, 'defaultOptions'))->getValue($client);
        $tokens = (new \ReflectionProperty(GoogleCloudKms::class, 'tokens'))->getValue($kms);

        $this->assertSame(5.0, $options['timeout']);
        $this->assertSame(10.0, $options['max_duration']);
        $this->assertSame(0, $options['max_redirects']);
        $tokenEndpoint = (new \ReflectionProperty(TokenProvider::class, 'tokenEndpoint'))->getValue($tokens);
        $this->assertSame($client, (new \ReflectionProperty(TokenEndpoint::class, 'httpClient'))->getValue($tokenEndpoint));
    }

    public function testTimeoutOptionsOverrideTheDefaultsOfTheClientBuiltByTheFactory()
    {
        $kms = (new GoogleCloudKmsFactory())->create(Dsn::fromString('gcp-kms://default?credentials='.urlencode($this->credentialsPath).'&timeout=3&max_duration=60'));

        $client = (new \ReflectionProperty(GoogleCloudKms::class, 'client'))->getValue($kms);
        $options = (new \ReflectionProperty($client, 'defaultOptions'))->getValue($client);

        $this->assertSame(3.0, $options['timeout']);
        $this->assertSame(60.0, $options['max_duration']);
    }

    #[DataProvider('provideInvalidTimeoutOptions')]
    public function testInvalidTimeoutOptionIsRejected(string $query, string $option)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(\sprintf('The "%s" option of the "gcp-kms://" DSN must be positive.', $option));
        (new GoogleCloudKmsFactory())->create(Dsn::fromString('gcp-kms://default?credentials='.urlencode($this->credentialsPath).'&'.$query));
    }

    public static function provideInvalidTimeoutOptions(): iterable
    {
        yield ['timeout=0', 'timeout'];
        yield ['timeout=-1', 'timeout'];
        yield ['timeout=abc', 'timeout'];
        yield ['timeout=1e999', 'timeout'];
        yield ['max_duration=0', 'max_duration'];
        yield ['max_duration=-5', 'max_duration'];
    }

    public function testRequestsATokenWithAnAssertionSignedByTheServiceAccount()
    {
        $requests = [];
        $before = time();
        (new GoogleCloudKmsFactory(self::createHttpClient($requests)))->create(self::createDsn($this->credentialsPath))->encrypt(self::KEY, 'hello');
        $after = time();

        $this->assertCount(2, $requests);
        [$method, $url, $options] = $requests[0];
        $this->assertSame('POST', $method);
        $this->assertSame('https://oauth2.googleapis.com/token', $url);
        $this->assertContains('Content-Type: application/x-www-form-urlencoded', $options['headers']);
        $this->assertContains('Accept: application/json', $options['headers']);
        $this->assertSame(0, $options['max_redirects']);

        parse_str($options['body'], $form);
        $this->assertSame(['grant_type', 'client_id', 'assertion'], array_keys($form));
        $this->assertSame('urn:ietf:params:oauth:grant-type:jwt-bearer', $form['grant_type']);
        $this->assertSame('sa@my-proj.iam.gserviceaccount.com', $form['client_id']);

        [$header64, $claims64, $signature64] = explode('.', $form['assertion']);
        $header = json_decode(Base64UrlSafe::decode($header64), true);
        $claims = json_decode(Base64UrlSafe::decode($claims64), true);

        $this->assertSame(['alg' => 'RS256', 'typ' => 'JWT'], $header);
        $this->assertSame(['iss', 'aud', 'jti', 'iat', 'exp', 'scope'], array_keys($claims));
        $this->assertSame('sa@my-proj.iam.gserviceaccount.com', $claims['iss']);
        $this->assertSame('https://oauth2.googleapis.com/token', $claims['aud']);
        $this->assertSame('https://www.googleapis.com/auth/cloudkms', $claims['scope']);
        $this->assertGreaterThanOrEqual($before - 10, $claims['iat']);
        $this->assertLessThanOrEqual($after - 10, $claims['iat']);
        $this->assertSame(3600, $claims['exp'] - $claims['iat']);
        $this->assertSame(1, openssl_verify($header64.'.'.$claims64, Base64UrlSafe::decode($signature64), file_get_contents(__DIR__.'/Fixtures/public_key.pem'), \OPENSSL_ALGO_SHA256));

        $this->assertContains('Authorization: Bearer T1', $requests[1][2]['headers']);
    }

    public function testRequestsTheTokenAtTheTokenUriOfTheServiceAccount()
    {
        $requests = [];
        $path = $this->writeCredentials(['token_uri' => 'https://oauth2.example.com/token']);
        (new GoogleCloudKmsFactory(self::createHttpClient($requests, 'https://oauth2.example.com/token')))->create(self::createDsn($path))->encrypt(self::KEY, 'hello');

        $this->assertSame('https://oauth2.example.com/token', $requests[0][1]);
        parse_str($requests[0][2]['body'], $form);
        $claims = json_decode(Base64UrlSafe::decode(explode('.', $form['assertion'])[1]), true);
        $this->assertSame('https://oauth2.example.com/token', $claims['aud']);
    }

    public function testRunsTwoOperationsWithOneToken()
    {
        $requests = [];
        $kms = (new GoogleCloudKmsFactory(self::createHttpClient($requests), new ArrayAdapter()))->create(self::createDsn($this->credentialsPath));
        $kms->encrypt(self::KEY, 'first');
        $kms->encrypt(self::KEY, 'second');

        $this->assertSame(1, self::countTokenRequests($requests));
        $this->assertCount(3, $requests);
    }

    /**
     * A token is kept until 60 seconds before it expires, so one expiring within a minute is not kept.
     */
    public function testDoesNotKeepATokenExpiringWithinAMinute()
    {
        $requests = [];
        $kms = (new GoogleCloudKmsFactory(self::createHttpClient($requests, 'https://oauth2.googleapis.com/token', [], 60), new ArrayAdapter()))->create(self::createDsn($this->credentialsPath));
        $kms->encrypt(self::KEY, 'first');
        $kms->encrypt(self::KEY, 'second');

        $this->assertSame(2, self::countTokenRequests($requests));
    }

    public function testTwoKmsShareTheTokenOfThePool()
    {
        $requests = [];
        $pool = new ArrayAdapter();
        $client = self::createHttpClient($requests);
        (new GoogleCloudKmsFactory($client, $pool))->create(self::createDsn($this->credentialsPath))->encrypt(self::KEY, 'first');
        (new GoogleCloudKmsFactory($client, $pool))->create(self::createDsn($this->credentialsPath))->encrypt(self::KEY, 'second');

        $this->assertSame(1, self::countTokenRequests($requests));
    }

    public function testRequestsATokenForEachOperationWithoutAPool()
    {
        $requests = [];
        $kms = (new GoogleCloudKmsFactory(self::createHttpClient($requests)))->create(self::createDsn($this->credentialsPath));
        $kms->encrypt(self::KEY, 'first');
        $kms->encrypt(self::KEY, 'second');

        $this->assertSame(2, self::countTokenRequests($requests));
    }

    public function testRequestsATokenUnderTheLock()
    {
        $requests = [];
        $lockFactory = $this->createMock(LockFactory::class);
        $lockFactory->expects($this->once())->method('createLock')->willReturn((new LockFactory(new InMemoryStore()))->createLock('test'));
        (new GoogleCloudKmsFactory(self::createHttpClient($requests), new ArrayAdapter(), $lockFactory))->create(self::createDsn($this->credentialsPath))->encrypt(self::KEY, 'hello');

        $this->assertSame(1, self::countTokenRequests($requests));
    }

    public function testAnUnauthorizedResponseRemovesTheTokenFromThePool()
    {
        $requests = [];
        $pool = new ArrayAdapter();
        $client = self::createHttpClient($requests, 'https://oauth2.googleapis.com/token', [1]);
        $kms = (new GoogleCloudKmsFactory($client, $pool))->create(self::createDsn($this->credentialsPath));
        $kms->encrypt(self::KEY, 'first');
        (new GoogleCloudKmsFactory($client, $pool))->create(self::createDsn($this->credentialsPath))->encrypt(self::KEY, 'second');

        $this->assertSame(2, self::countTokenRequests($requests));
        $this->assertContains('Authorization: Bearer T1', $requests[1][2]['headers']);
        $this->assertContains('Authorization: Bearer T2', $requests[3][2]['headers']);
        $this->assertContains('Authorization: Bearer T2', $requests[4][2]['headers']);
    }

    public static function provideInvalidCredentials(): iterable
    {
        yield 'invalid JSON' => ['{', 'Service-account JSON is not valid JSON.'];
        yield 'not an object' => ['"sa"', 'Service-account JSON must decode to an object.'];
        yield 'no client_email' => [json_encode(['private_key' => 'key']), 'Service-account JSON is missing the "client_email" field.'];
        yield 'no private_key' => [json_encode(['client_email' => 'sa@my-proj.iam.gserviceaccount.com']), 'Service-account JSON is missing the "private_key" field.'];
        yield 'token_uri not a string' => [json_encode(['client_email' => 'sa@my-proj.iam.gserviceaccount.com', 'private_key' => 'key', 'token_uri' => ['x']]), 'The "token_uri" field of the service-account JSON must be a string.'];
    }

    #[DataProvider('provideInvalidCredentials')]
    public function testInvalidCredentialsAreRejected(string $json, string $message)
    {
        $path = $this->writeCredentials([]);
        file_put_contents($path, $json);

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($message);
        (new GoogleCloudKmsFactory(new MockHttpClient([])))->create(self::createDsn($path));
    }

    public function testAPrivateKeyThatIsNotPemIsRejected()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The service-account private key is not a valid PEM-encoded RSA key.');
        (new GoogleCloudKmsFactory(new MockHttpClient([])))->create(self::createDsn($this->writeCredentials(['private_key' => 'not a real PEM'])));
    }

    public function testAnEcPrivateKeyIsRejected()
    {
        $key = openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        if (false === $key || !openssl_pkey_export($key, $pem)) {
            $this->markTestSkipped('This OpenSSL build cannot create an EC key.');
        }

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The service-account private key must be an RSA private key.');
        (new GoogleCloudKmsFactory(new MockHttpClient([])))->create(self::createDsn($this->writeCredentials(['private_key' => $pem])));
    }

    public function testATokenUriInClearIsRejected()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Invalid service-account JSON: The OAuth endpoint "http://oauth2.example.com/token" must use HTTPS');
        (new GoogleCloudKmsFactory(new MockHttpClient([])))->create(self::createDsn($this->writeCredentials(['token_uri' => 'http://oauth2.example.com/token'])));
    }

    private function writeCredentials(array $replace): string
    {
        $path = $this->credentialsPath.'.'.bin2hex(random_bytes(4)).'.json';
        file_put_contents($path, json_encode(array_replace(json_decode(file_get_contents($this->credentialsPath), true), $replace)));
        $this->extraPaths[] = $path;

        return $path;
    }

    private static function createDsn(string $credentials): Dsn
    {
        return Dsn::fromString('gcp-kms://default?credentials='.urlencode($credentials));
    }

    /**
     * Answers each token request with a new token, "T1", "T2", and so on, and each KMS request with a ciphertext, or a 401 for the KMS requests whose position is listed.
     *
     * @param list<int> $unauthorized
     */
    private static function createHttpClient(array &$requests, string $tokenUri = 'https://oauth2.googleapis.com/token', array $unauthorized = [], int $expiresIn = 3600): MockHttpClient
    {
        $tokens = 0;
        $kmsRequests = 0;

        return new MockHttpClient(static function (string $method, string $url, array $options) use (&$requests, &$tokens, &$kmsRequests, $tokenUri, $unauthorized, $expiresIn): MockResponse {
            $requests[] = [$method, $url, $options];

            if ($tokenUri === $url) {
                return new MockResponse(json_encode(['access_token' => 'T'.++$tokens, 'expires_in' => $expiresIn, 'token_type' => 'Bearer']));
            }

            if (\in_array(++$kmsRequests, $unauthorized, true)) {
                return new MockResponse(json_encode(['error' => ['message' => 'expired']]), ['http_code' => 401]);
            }

            return new MockResponse(json_encode(['name' => self::KEY.'/cryptoKeyVersions/1', 'ciphertext' => base64_encode('CipherFromGcp'), 'ciphertextCrc32c' => base_convert(hash('crc32c', 'CipherFromGcp'), 16, 10), 'verifiedPlaintextCrc32c' => true]));
        });
    }

    private static function countTokenRequests(array $requests): int
    {
        return \count(array_filter($requests, static fn (array $request): bool => str_contains($request[1], '/token')));
    }
}

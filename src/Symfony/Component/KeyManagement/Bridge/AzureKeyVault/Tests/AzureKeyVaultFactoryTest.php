<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\KeyManagement\Bridge\AzureKeyVault\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\KeyManagement\Bridge\AzureKeyVault\AzureKeyVault;
use Symfony\Component\KeyManagement\Bridge\AzureKeyVault\AzureKeyVaultFactory;
use Symfony\Component\KeyManagement\Dsn;
use Symfony\Component\KeyManagement\Exception\InvalidArgumentException;
use Symfony\Component\KeyManagement\Exception\UnsupportedSchemeException;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\InMemoryStore;
use Symfony\Component\Security\OAuth\Grant\ClientCredentialsGrant;
use Symfony\Component\Security\OAuth\TokenEndpoint;
use Symfony\Component\Security\OAuth\TokenProvider;

class AzureKeyVaultFactoryTest extends TestCase
{
    private const string DSN = 'azure-keyvault://id:secret@my-vault.vault.azure.net?tenant=t';

    public function testSupportsTheAzureScheme()
    {
        $this->assertTrue((new AzureKeyVaultFactory())->supports(Dsn::fromString('azure-keyvault://id:secret@my-vault.vault.azure.net?tenant=t')));
    }

    public function testRejectsForeignSchemes()
    {
        $this->assertFalse((new AzureKeyVaultFactory())->supports(Dsn::fromString('sodium://?keys[a]=AAAA')));
    }

    public function testCreateOnUnsupportedSchemeThrows()
    {
        $this->expectException(UnsupportedSchemeException::class);
        (new AzureKeyVaultFactory())->create(Dsn::fromString('sodium://?keys[a]=AAAA'));
    }

    public function testCreateBuildsAzureKeyVault()
    {
        $kms = (new AzureKeyVaultFactory())->create(Dsn::fromString('azure-keyvault://id:secret@my-vault.vault.azure.net?tenant=t'));

        $this->assertInstanceOf(AzureKeyVault::class, $kms);
    }

    public function testCreateAcceptsCustomAlgorithmAndApiVersion()
    {
        $kms = (new AzureKeyVaultFactory())->create(Dsn::fromString('azure-keyvault://id:secret@v.managedhsm.azure.net?tenant=t&algorithm=A256GCM&wrap_algorithm=A256KW&api_version=7.5'));

        $this->assertInstanceOf(AzureKeyVault::class, $kms);
    }

    public function testUnknownAlgorithmIsRejected()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "algorithm" option of the "azure-keyvault://" DSN must be one of "RSA-OAEP-256", "A128GCM", "A192GCM", "A256GCM", "RSA-OAEP-265" given.');
        (new AzureKeyVaultFactory())->create(Dsn::fromString('azure-keyvault://id:secret@my-vault.vault.azure.net?tenant=t&algorithm=RSA-OAEP-265'));
    }

    public function testUnknownWrapAlgorithmIsRejected()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "wrap_algorithm" option of the "azure-keyvault://" DSN must be one of "RSA-OAEP-256", "A128GCM", "A192GCM", "A256GCM", "A128KW", "A192KW", "A256KW", "A256GCMKW" given.');
        (new AzureKeyVaultFactory())->create(Dsn::fromString('azure-keyvault://id:secret@my-hsm.managedhsm.azure.net?tenant=t&wrap_algorithm=A256GCMKW'));
    }

    public function testHostIsRequired()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('vault host');
        (new AzureKeyVaultFactory())->create(new Dsn(scheme: 'azure-keyvault', user: 'id', password: 'secret', options: ['tenant' => 't']));
    }

    public function testClientIdIsRequired()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('client id');
        (new AzureKeyVaultFactory())->create(Dsn::fromString('azure-keyvault://my-vault.vault.azure.net?tenant=t'));
    }

    public function testClientSecretIsRequired()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('client secret');
        (new AzureKeyVaultFactory())->create(Dsn::fromString('azure-keyvault://id@my-vault.vault.azure.net?tenant=t'));
    }

    public function testTenantIsRequired()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('tenant');
        (new AzureKeyVaultFactory())->create(Dsn::fromString('azure-keyvault://id:secret@my-vault.vault.azure.net'));
    }

    public function testUnknownDsnOptionIsRejected()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Unknown option "algorithms"');
        (new AzureKeyVaultFactory())->create(Dsn::fromString('azure-keyvault://id:secret@my-vault.vault.azure.net?tenant=t&algorithms=A256GCM'));
    }

    public function testArrayDsnOptionIsRejected()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('"tenant" option');
        (new AzureKeyVaultFactory())->create(Dsn::fromString('azure-keyvault://id:secret@my-vault.vault.azure.net?tenant[]=t'));
    }

    public function testStandardVaultHostUsesTheVaultAudience()
    {
        $kms = (new AzureKeyVaultFactory())->create(Dsn::fromString('azure-keyvault://id:secret@my-vault.vault.azure.net?tenant=t'));

        $this->assertSame('https://vault.azure.net/.default', self::audienceOf($kms));
    }

    public function testManagedHsmHostUsesTheManagedHsmAudience()
    {
        $kms = (new AzureKeyVaultFactory())->create(Dsn::fromString('azure-keyvault://id:secret@my-hsm.managedhsm.azure.net?tenant=t'));

        $this->assertSame('https://managedhsm.azure.net/.default', self::audienceOf($kms));
    }

    public function testLookAlikeHostDoesNotMatchManagedHsm()
    {
        $kms = (new AzureKeyVaultFactory())->create(Dsn::fromString('azure-keyvault://id:secret@managedhsm-fake.example.com?tenant=t'));

        $this->assertSame('https://vault.azure.net/.default', self::audienceOf($kms));
    }

    public function testAudienceOptionOverridesTheHostHeuristic()
    {
        $kms = (new AzureKeyVaultFactory())->create(Dsn::fromString('azure-keyvault://id:secret@my-hsm.managedhsm.azure.net?tenant=t&audience=https%3A%2F%2Fvault.usgovcloudapi.net%2F.default'));

        $this->assertSame('https://vault.usgovcloudapi.net/.default', self::audienceOf($kms));
    }

    private static function audienceOf(AzureKeyVault $kms): string
    {
        $tokens = (new \ReflectionProperty(AzureKeyVault::class, 'tokens'))->getValue($kms);
        $grant = (new \ReflectionProperty(TokenProvider::class, 'grant'))->getValue($tokens);

        return (new \ReflectionProperty(ClientCredentialsGrant::class, 'scopes'))->getValue($grant)[0];
    }

    public function testTheGivenHttpClientIsScopedToTheDsn()
    {
        $urls = [];
        $client = new MockHttpClient(static function (string $method, string $url) use (&$urls): MockResponse {
            $urls[] = $url;

            return str_contains($url, '/oauth2/')
                ? new MockResponse(json_encode(['access_token' => 'TOKEN', 'expires_in' => 3600]))
                : new MockResponse(json_encode(['kid' => 'https://my-vault.vault.azure.net/keys/app/v1', 'value' => 'CipherFromAzure']));
        });

        $kms = (new AzureKeyVaultFactory($client))->create(Dsn::fromString('azure-keyvault://id:secret@my-vault.vault.azure.net?tenant=t'));
        $ciphertext = $kms->encrypt('app', 'hello');

        $this->assertSame('app/v1', $ciphertext->keyId);
        $this->assertCount(2, $urls);
        $this->assertStringStartsWith('https://login.microsoftonline.com/t/oauth2/', $urls[0]);
        $this->assertStringStartsWith('https://my-vault.vault.azure.net/keys/app/encrypt', $urls[1]);
    }

    public function testTimeoutOptionsAreAppliedToTheGivenHttpClient()
    {
        $timeouts = [];
        $client = new MockHttpClient(static function (string $method, string $url, array $options) use (&$timeouts): MockResponse {
            $timeouts[] = [$options['timeout'], $options['max_duration']];

            return str_contains($url, '/oauth2/')
                ? new MockResponse(json_encode(['access_token' => 'TOKEN', 'expires_in' => 3600]))
                : new MockResponse(json_encode(['kid' => 'https://my-vault.vault.azure.net/keys/app/v1', 'value' => 'CipherFromAzure']));
        });

        $kms = (new AzureKeyVaultFactory($client))->create(Dsn::fromString('azure-keyvault://id:secret@my-vault.vault.azure.net?tenant=t&timeout=2.5&max_duration=7'));
        $kms->encrypt('app', 'hello');

        $this->assertSame([[2.5, 7.0], [2.5, 7.0]], $timeouts);
    }

    public function testTheGivenHttpClientKeepsItsOwnTimeouts()
    {
        $timeouts = [];
        $client = (new MockHttpClient(static function (string $method, string $url, array $options) use (&$timeouts): MockResponse {
            $timeouts[] = [$options['timeout'], $options['max_duration']];

            return str_contains($url, '/oauth2/')
                ? new MockResponse(json_encode(['access_token' => 'TOKEN', 'expires_in' => 3600]))
                : new MockResponse(json_encode(['kid' => 'https://my-vault.vault.azure.net/keys/app/v1', 'value' => 'CipherFromAzure']));
        }))->withOptions(['timeout' => 42.0, 'max_duration' => 120.0]);

        $kms = (new AzureKeyVaultFactory($client))->create(Dsn::fromString('azure-keyvault://id:secret@my-vault.vault.azure.net?tenant=t'));
        $kms->encrypt('app', 'hello');

        $this->assertSame([[42.0, 120.0], [42.0, 120.0]], $timeouts);
    }

    public function testTheClientBuiltByTheFactoryHasDefaultTimeouts()
    {
        $kms = (new AzureKeyVaultFactory())->create(Dsn::fromString('azure-keyvault://id:secret@my-vault.vault.azure.net?tenant=t'));

        $client = (new \ReflectionProperty(AzureKeyVault::class, 'client'))->getValue($kms);
        $options = (new \ReflectionProperty($client, 'defaultOptions'))->getValue($client);
        $tokens = (new \ReflectionProperty(AzureKeyVault::class, 'tokens'))->getValue($kms);

        $this->assertSame(5.0, $options['timeout']);
        $this->assertSame(10.0, $options['max_duration']);
        $this->assertSame(0, $options['max_redirects']);
        $tokenEndpoint = (new \ReflectionProperty(TokenProvider::class, 'tokenEndpoint'))->getValue($tokens);
        $this->assertSame($client, (new \ReflectionProperty(TokenEndpoint::class, 'httpClient'))->getValue($tokenEndpoint));
    }

    public function testTimeoutOptionsOverrideTheDefaultsOfTheClientBuiltByTheFactory()
    {
        $kms = (new AzureKeyVaultFactory())->create(Dsn::fromString('azure-keyvault://id:secret@my-vault.vault.azure.net?tenant=t&timeout=3&max_duration=60'));

        $client = (new \ReflectionProperty(AzureKeyVault::class, 'client'))->getValue($kms);
        $options = (new \ReflectionProperty($client, 'defaultOptions'))->getValue($client);

        $this->assertSame(3.0, $options['timeout']);
        $this->assertSame(60.0, $options['max_duration']);
    }

    #[DataProvider('provideInvalidTimeoutOptions')]
    public function testInvalidTimeoutOptionIsRejected(string $query, string $option)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(\sprintf('The "%s" option of the "azure-keyvault://" DSN must be positive.', $option));
        (new AzureKeyVaultFactory())->create(Dsn::fromString('azure-keyvault://id:secret@my-vault.vault.azure.net?tenant=t&'.$query));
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

    public function testRequestsATokenWithTheClientCredentialsOfTheDsn()
    {
        $requests = [];
        (new AzureKeyVaultFactory(self::createHttpClient($requests)))->create(Dsn::fromString('azure-keyvault://client%20id:s%26cret@my-vault.vault.azure.net?tenant=my%2Ftenant'))->encrypt('app', 'hello');

        $this->assertCount(2, $requests);
        [$method, $url, $options] = $requests[0];
        $this->assertSame('POST', $method);
        $this->assertSame('https://login.microsoftonline.com/my%2Ftenant/oauth2/v2.0/token', $url);
        $this->assertSame('grant_type=client_credentials&client_id=client+id&scope=https%3A%2F%2Fvault.azure.net%2F.default&client_secret=s%26cret', $options['body']);
        $this->assertContains('Content-Type: application/x-www-form-urlencoded', $options['headers']);
        $this->assertContains('Accept: application/json', $options['headers']);
        $this->assertSame(0, $options['max_redirects']);
        $this->assertContains('Authorization: Bearer T1', $requests[1][2]['headers']);
    }

    public function testRunsTwoOperationsWithOneToken()
    {
        $requests = [];
        $kms = (new AzureKeyVaultFactory(self::createHttpClient($requests), new ArrayAdapter()))->create(Dsn::fromString(self::DSN));
        $kms->encrypt('app', 'first');
        $kms->encrypt('app', 'second');

        $this->assertSame(1, self::countTokenRequests($requests));
        $this->assertCount(3, $requests);
    }

    /**
     * A token is kept until 60 seconds before it expires, so one expiring within a minute is not kept.
     */
    public function testDoesNotKeepATokenExpiringWithinAMinute()
    {
        $requests = [];
        $kms = (new AzureKeyVaultFactory(self::createHttpClient($requests, [], 60), new ArrayAdapter()))->create(Dsn::fromString(self::DSN));
        $kms->encrypt('app', 'first');
        $kms->encrypt('app', 'second');

        $this->assertSame(2, self::countTokenRequests($requests));
    }

    public function testTwoKmsShareTheTokenOfThePool()
    {
        $requests = [];
        $pool = new ArrayAdapter();
        $client = self::createHttpClient($requests);
        (new AzureKeyVaultFactory($client, $pool))->create(Dsn::fromString(self::DSN))->encrypt('app', 'first');
        (new AzureKeyVaultFactory($client, $pool))->create(Dsn::fromString(self::DSN))->encrypt('app', 'second');

        $this->assertSame(1, self::countTokenRequests($requests));
    }

    public function testRequestsATokenForEachOperationWithoutAPool()
    {
        $requests = [];
        $kms = (new AzureKeyVaultFactory(self::createHttpClient($requests)))->create(Dsn::fromString(self::DSN));
        $kms->encrypt('app', 'first');
        $kms->encrypt('app', 'second');

        $this->assertSame(2, self::countTokenRequests($requests));
    }

    public function testRequestsATokenUnderTheLock()
    {
        $requests = [];
        $lockFactory = $this->createMock(LockFactory::class);
        $lockFactory->expects($this->once())->method('createLock')->willReturn((new LockFactory(new InMemoryStore()))->createLock('test'));
        (new AzureKeyVaultFactory(self::createHttpClient($requests), new ArrayAdapter(), $lockFactory))->create(Dsn::fromString(self::DSN))->encrypt('app', 'hello');

        $this->assertSame(1, self::countTokenRequests($requests));
    }

    public function testAnUnauthorizedResponseRemovesTheTokenFromThePool()
    {
        $requests = [];
        $pool = new ArrayAdapter();
        $client = self::createHttpClient($requests, [1]);
        (new AzureKeyVaultFactory($client, $pool))->create(Dsn::fromString(self::DSN))->encrypt('app', 'first');
        (new AzureKeyVaultFactory($client, $pool))->create(Dsn::fromString(self::DSN))->encrypt('app', 'second');

        $this->assertSame(2, self::countTokenRequests($requests));
        $this->assertContains('Authorization: Bearer T1', $requests[1][2]['headers']);
        $this->assertContains('Authorization: Bearer T2', $requests[3][2]['headers']);
        $this->assertContains('Authorization: Bearer T2', $requests[4][2]['headers']);
    }

    public function testAnAudienceThatIsNotAScopeIsRejected()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "azure-keyvault://" DSN cannot request an Azure AD token: The OAuth2 scope "https://vault.azure.net/ .default" is invalid');
        (new AzureKeyVaultFactory(new MockHttpClient([])))->create(Dsn::fromString(self::DSN.'&audience=https%3A%2F%2Fvault.azure.net%2F%20.default'));
    }

    /**
     * Answers each token request with a new token, "T1", "T2", and so on, and each Key Vault request with a ciphertext, or a 401 for the Key Vault requests whose position is listed.
     *
     * @param list<int> $unauthorized
     */
    private static function createHttpClient(array &$requests, array $unauthorized = [], int $expiresIn = 3599): MockHttpClient
    {
        $tokens = 0;
        $vaultRequests = 0;

        return new MockHttpClient(static function (string $method, string $url, array $options) use (&$requests, &$tokens, &$vaultRequests, $unauthorized, $expiresIn): MockResponse {
            $requests[] = [$method, $url, $options];

            if (str_starts_with($url, 'https://login.microsoftonline.com/')) {
                return new MockResponse(json_encode(['token_type' => 'Bearer', 'expires_in' => $expiresIn, 'access_token' => 'T'.++$tokens]));
            }

            if (\in_array(++$vaultRequests, $unauthorized, true)) {
                return new MockResponse(json_encode(['error' => ['message' => 'expired']]), ['http_code' => 401]);
            }

            return new MockResponse(json_encode(['kid' => 'https://my-vault.vault.azure.net/keys/app/v1', 'value' => 'CipherFromAzure']));
        });
    }

    private static function countTokenRequests(array $requests): int
    {
        return \count(array_filter($requests, static fn (array $request): bool => str_contains($request[1], '/oauth2/')));
    }
}

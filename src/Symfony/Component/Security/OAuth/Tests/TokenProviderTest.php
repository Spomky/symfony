<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\Tests;

use Jose\Component\Core\JWK;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;
use Psr\Cache\CacheItemInterface;
use Psr\Cache\CacheItemPoolInterface;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Cache\Adapter\FilesystemAdapter;
use Symfony\Component\Cache\CacheItem;
use Symfony\Component\Cache\Marshaller\SodiumMarshaller;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\JsonMockResponse;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Lock\Exception\LockAcquiringException;
use Symfony\Component\Lock\Exception\LockReleasingException;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\SharedLockInterface;
use Symfony\Component\Lock\Store\InMemoryStore;
use Symfony\Component\Security\OAuth\AccessToken;
use Symfony\Component\Security\OAuth\AccessTokenType\BoundTokenTypeInterface;
use Symfony\Component\Security\OAuth\AccessTokenType\DpopTokenType;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientAuthenticationInterface;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientSecretPost;
use Symfony\Component\Security\OAuth\Dpop\DpopProofFactory;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;
use Symfony\Component\Security\OAuth\Exception\TokenRequestException;
use Symfony\Component\Security\OAuth\Grant\ClientCredentialsGrant;
use Symfony\Component\Security\OAuth\Grant\GrantInterface;
use Symfony\Component\Security\OAuth\Grant\JwtBearerGrant;
use Symfony\Component\Security\OAuth\IssuerProviderInterface;
use Symfony\Component\Security\OAuth\TokenEndpoint;
use Symfony\Component\Security\OAuth\TokenProvider;
use Symfony\Contracts\HttpClient\ResponseInterface;

#[Group('time-sensitive')]
#[RequiresPhpExtension('openssl')]
class TokenProviderTest extends TestCase
{
    private const TOKEN_ENDPOINT = 'https://as.example.com/token';

    private const JWK = [
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => '0QEAsI1wGI-dmYatdUZoWSRWggLEpyzopuhwk-YUnA4',
        'y' => 'KYl-qyZ26HobuYwlQh-r0iHX61thfP82qqEku7i0woo',
        'd' => 'iA_TV2zvftni_9aFAQwFO_9aypfJFCSpcCyevDvz220',
    ];

    private const OTHER_JWK = [
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => 'XwYLPp3KvnnLd20Tt_T1IU_ptm_X3Fn5TO5Hzcf4A3o',
        'y' => 'R4SgryCqoVkWcG68mKdX_wr5cNiJUOTfFv0BMXsGdVw',
        'd' => 'Z9sApZZYCGARTKkodAzfD7FPBt8UX2l9giH9YolH2Vk',
    ];

    private MockClock $clock;

    private int $requests = 0;

    private ?string $directory = null;

    protected function setUp(): void
    {
        $this->clock = new MockClock('2026-12-24 10:00:00 UTC');
    }

    protected function tearDown(): void
    {
        if (null === $this->directory || !is_dir($this->directory)) {
            return;
        }

        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->directory, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST) as $file) {
            $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
        }
        rmdir($this->directory);
    }

    public function testRequestsATokenWhenThePoolHasNoneAndKeepsIt()
    {
        $pool = $this->createPool();
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), new ClientCredentialsGrant(), $pool, null, 60, $this->clock);

        $token = $provider->getAccessToken();

        $this->assertSame('access-1', $token->getToken());
        $this->assertEquals(new \DateTimeImmutable('2026-12-24 11:00:00 UTC'), $token->getExpiresAt());
        $this->assertSame(1, $this->requests);
        $this->assertMatchesRegularExpression('/^oauth_token\.[0-9a-f]{64}$/', array_key_first(self::getKeptTokens($pool)));

        $this->assertEquals($token, $provider->getAccessToken());
        $this->assertSame(1, $this->requests);
    }

    public function testRequestsATokenWhenThePoolHoldsSomethingElse()
    {
        $item = $this->createStub(CacheItemInterface::class);
        $item->method('isHit')->willReturn(true);
        $item->method('get')->willReturn('not a token');
        $item->method('set')->willReturnSelf();
        $item->method('expiresAfter')->willReturnSelf();
        $pool = $this->createStub(CacheItemPoolInterface::class);
        $pool->method('getItem')->willReturn($item);
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), new ClientCredentialsGrant(), $pool, null, 60, $this->clock);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame(1, $this->requests);
    }

    #[DataProvider('provideMargins')]
    public function testKeepsATokenUntilItsExpirationMinusTheMargin(int $margin, int $kept)
    {
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), new ClientCredentialsGrant(), $this->createPoolExpectingLifetime($kept), null, $margin, $this->clock);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
    }

    public static function provideMargins(): iterable
    {
        yield 'a minute' => [60, 3540];
        yield 'five minutes' => [300, 3300];
        yield 'none' => [0, 3600];
    }

    public function testTheMarginIsAMinuteByDefault()
    {
        $pool = new ArrayAdapter();
        $httpClient = $this->createHttpClient(self::tokenResponse('access-1', 60), self::tokenResponse('access-2', 70));
        $provider = new TokenProvider(new TokenEndpoint($httpClient, self::TOKEN_ENDPOINT, 'client-id', new ClientSecretPost('client-secret')), new ClientCredentialsGrant(), $pool);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame([], self::getKeptTokens($pool));

        $this->assertSame('access-2', $provider->getAccessToken()->getToken());
        $this->assertCount(1, self::getKeptTokens($pool));
    }

    public function testDoesNotKeepATokenWithoutExpiration()
    {
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1', null), self::tokenResponse('access-2', null)), new ClientCredentialsGrant(), $this->createPoolThatKeepsNothing(), null, 60, $this->clock);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame('access-2', $provider->getAccessToken()->getToken());
        $this->assertSame(2, $this->requests);
    }

    #[DataProvider('provideLifetimesWithinTheMargin')]
    public function testDoesNotKeepATokenThatExpiresWithinTheMargin(int $expiresIn, ?int $defaultLifetime)
    {
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1', $expiresIn), self::tokenResponse('access-2', $expiresIn)), new ClientCredentialsGrant(), $this->createPoolThatKeepsNothing(), null, 60, $this->clock, $defaultLifetime);

        $token = $provider->getAccessToken();

        $this->assertSame('access-1', $token->getToken());
        $this->assertEquals($this->clock->now()->modify(\sprintf('+%d seconds', $expiresIn)), $token->getExpiresAt());
        $this->assertSame('access-2', $provider->getAccessToken()->getToken());
    }

    public static function provideLifetimesWithinTheMargin(): iterable
    {
        yield 'as long as the margin' => [60, null];
        yield 'shorter than the margin' => [30, null];
        yield 'already expired' => [0, null];
        yield 'with a longer default lifetime' => [30, 3600];
    }

    public function testKeepsATokenWithoutExpirationForTheDefaultLifetimeMinusTheMargin()
    {
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1', null)), new ClientCredentialsGrant(), $this->createPoolExpectingLifetime(240), null, 60, $this->clock, 300);

        $token = $provider->getAccessToken();

        $this->assertSame('access-1', $token->getToken());
        $this->assertNull($token->getExpiresAt());
    }

    #[DataProvider('provideDefaultLifetimesWithinTheMargin')]
    public function testDoesNotKeepATokenWithoutExpirationWhenTheDefaultLifetimeIsWithinTheMargin(int $defaultLifetime)
    {
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1', null), self::tokenResponse('access-2', null)), new ClientCredentialsGrant(), $this->createPoolThatKeepsNothing(), null, 60, $this->clock, $defaultLifetime);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame('access-2', $provider->getAccessToken()->getToken());
    }

    public static function provideDefaultLifetimesWithinTheMargin(): iterable
    {
        yield 'as long as the margin' => [60];
        yield 'shorter than the margin' => [30];
    }

    #[DataProvider('provideExpirationsAndDefaultLifetimes')]
    public function testTheExpirationOfATokenWinsOverTheDefaultLifetime(int $expiresIn, int $defaultLifetime, int $kept)
    {
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1', $expiresIn)), new ClientCredentialsGrant(), $this->createPoolExpectingLifetime($kept), null, 60, $this->clock, $defaultLifetime);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
    }

    public static function provideExpirationsAndDefaultLifetimes(): iterable
    {
        yield 'a shorter default lifetime' => [3600, 300, 3540];
        yield 'a longer default lifetime' => [100, 3600, 40];
    }

    #[DataProvider('provideGrants')]
    public function testTwoProvidersOnTheSamePoolShareATokenObtainedWithOneRequest(\Closure $grant)
    {
        $pool = $this->createPool();
        $lockFactory = new LockFactory(new InMemoryStore());
        $first = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), $grant(), $pool, $lockFactory, 60, $this->clock);
        $second = new TokenProvider($this->createEndpoint(), $grant(), $pool, $lockFactory, 60, $this->clock);

        $this->assertSame('access-1', $first->getAccessToken()->getToken());
        $this->assertSame('access-1', $second->getAccessToken()->getToken());
        $this->assertSame(1, $this->requests);
    }

    public static function provideGrants(): iterable
    {
        yield 'client_credentials' => [static fn (): GrantInterface => new ClientCredentialsGrant(['read'], ['https://api.example.com/'], ['audience' => 'https://api.example.com'])];
        yield 'jwt-bearer' => [static fn (): GrantInterface => new JwtBearerGrant(new JWK(self::JWK), 'sa@project.iam.gserviceaccount.com', 'user@example.com', ['read'], ['scope' => 'https://www.googleapis.com/auth/gmail.send'], [], 'ES256')];
    }

    #[DataProvider('provideProvidersThatMustNotShareATokenWithEachOther')]
    public function testProvidersThatMustNotShareATokenDoNotShareOne(array $first, array $second)
    {
        $pool = $this->createPool();

        $this->assertSame('access-1', $this->createProvider($pool, 'access-1', ...$first)->getAccessToken()->getToken());
        $this->assertSame('access-2', $this->createProvider($pool, 'access-2', ...$second)->getAccessToken()->getToken());
        $this->assertSame(2, $this->requests);
        $this->assertCount(2, self::getKeptTokens($pool));
    }

    public static function provideProvidersThatMustNotShareATokenWithEachOther(): iterable
    {
        yield 'subject' => [[self::createJwtBearerGrant('alice@example.com')], [self::createJwtBearerGrant('bob@example.com')]];
        yield 'issuer' => [[self::createJwtBearerGrant('user@example.com', 'sa@tenant-a.iam.gserviceaccount.com')], [self::createJwtBearerGrant('user@example.com', 'sa@tenant-b.iam.gserviceaccount.com')]];
        yield 'audience' => [[self::createJwtBearerGrant('user@example.com', 'sa@project.iam.gserviceaccount.com', [], self::createIssuerProvider('https://tenant-a.example.com'))], [self::createJwtBearerGrant('user@example.com', 'sa@project.iam.gserviceaccount.com', [], self::createIssuerProvider('https://tenant-b.example.com'))]];
        yield 'claim' => [[self::createJwtBearerGrant('user@example.com', 'sa@project.iam.gserviceaccount.com', ['scope' => 'https://www.googleapis.com/auth/gmail.send'])], [self::createJwtBearerGrant('user@example.com', 'sa@project.iam.gserviceaccount.com', ['scope' => 'https://www.googleapis.com/auth/cloudkms'])]];
        yield 'scopes' => [[new ClientCredentialsGrant(['read'])], [new ClientCredentialsGrant(['read', 'write'])]];
        yield 'resource' => [[new ClientCredentialsGrant([], ['https://api-a.example.com/'])], [new ClientCredentialsGrant([], ['https://api-b.example.com/'])]];
        yield 'parameter' => [[new ClientCredentialsGrant([], [], ['audience' => 'https://tenant-a.example.com'])], [new ClientCredentialsGrant([], [], ['audience' => 'https://tenant-b.example.com'])]];
        yield 'grant type' => [[new ClientCredentialsGrant()], [self::createGrant('urn:example:grant-type')]];
        yield 'client' => [[new ClientCredentialsGrant(), 'client-a'], [new ClientCredentialsGrant(), 'client-b']];
        yield 'token endpoint' => [[new ClientCredentialsGrant(), 'client-id', 'https://as.example.com/token'], [new ClientCredentialsGrant(), 'client-id', 'https://as.example.net/token']];
        yield 'token type' => [[new ClientCredentialsGrant(), 'client-id', self::TOKEN_ENDPOINT, false], [new ClientCredentialsGrant(), 'client-id', self::TOKEN_ENDPOINT, true]];
        yield 'DPoP key' => [[new ClientCredentialsGrant(), 'client-id', self::TOKEN_ENDPOINT, true, null, self::JWK], [new ClientCredentialsGrant(), 'client-id', self::TOKEN_ENDPOINT, true, null, self::OTHER_JWK]];
    }

    /**
     * Each provider has its own DpopTokenType, as each instance of the application does, on the same key.
     */
    public function testProvidersOnTheSameDpopKeyShareAToken()
    {
        $pool = $this->createPool();

        $this->assertSame('access-1', $this->createProvider($pool, 'access-1', new ClientCredentialsGrant(), 'client-id', self::TOKEN_ENDPOINT, true)->getAccessToken()->getToken());
        $this->assertSame('access-1', $this->createProvider($pool, 'access-2', new ClientCredentialsGrant(), 'client-id', self::TOKEN_ENDPOINT, true)->getAccessToken()->getToken());
        $this->assertSame(1, $this->requests);
    }

    /**
     * @param non-empty-array<string, string> $first
     * @param non-empty-array<string, string> $second
     */
    #[DataProvider('provideConfirmationsThatMustNotShareAToken')]
    public function testABoundTokenTypeOfYourOwnKeepsTheTokensOfEachConfirmationApart(array $first, array $second)
    {
        $pool = $this->createPool();

        $this->assertSame('access-1', $this->createProviderPresenting($pool, 'access-1', self::createBoundTokenType($first))->getAccessToken()->getToken());
        $this->assertSame('access-2', $this->createProviderPresenting($pool, 'access-2', self::createBoundTokenType($second))->getAccessToken()->getToken());
        $this->assertSame(2, $this->requests);
        $this->assertCount(2, self::getKeptTokens($pool));
    }

    public static function provideConfirmationsThatMustNotShareAToken(): iterable
    {
        yield 'another value' => [['jkt' => 'thumbprint-1'], ['jkt' => 'thumbprint-2']];
        yield 'another member' => [['jkt' => 'thumbprint-1'], ['x5t#S256' => 'thumbprint-1']];
        yield 'one more member' => [['jkt' => 'thumbprint-1'], ['jkt' => 'thumbprint-1', 'x5t#S256' => 'thumbprint-2']];
        yield 'values swapped between members' => [['jkt' => 'thumbprint-1', 'x5t#S256' => 'thumbprint-2'], ['jkt' => 'thumbprint-2', 'x5t#S256' => 'thumbprint-1']];
    }

    public function testABoundTokenTypeOfYourOwnSharesTheTokensOfOneConfirmationInAnyOrder()
    {
        $pool = $this->createPool();

        $this->assertSame('access-1', $this->createProviderPresenting($pool, 'access-1', self::createBoundTokenType(['jkt' => 'thumbprint-1', 'x5t#S256' => 'thumbprint-2']))->getAccessToken()->getToken());
        $this->assertSame('access-1', $this->createProviderPresenting($pool, 'access-2', self::createBoundTokenType(['x5t#S256' => 'thumbprint-2', 'jkt' => 'thumbprint-1']))->getAccessToken()->getToken());
        $this->assertSame(1, $this->requests);
    }

    #[DataProvider('provideProvidersThatDifferOnlyBySecrets')]
    public function testNoSecretTellsTwoTokensApart(array $first, array $second)
    {
        $pool = $this->createPool();

        $this->assertSame('access-1', $this->createProvider($pool, 'access-1', ...$first)->getAccessToken()->getToken());
        $this->assertSame('access-1', $this->createProvider($pool, 'access-2', ...$second)->getAccessToken()->getToken());
        $this->assertSame(1, $this->requests);
    }

    public static function provideProvidersThatDifferOnlyBySecrets(): iterable
    {
        yield 'client secret' => [[new ClientCredentialsGrant(), 'client-id', self::TOKEN_ENDPOINT, false, new ClientSecretPost('secret-1')], [new ClientCredentialsGrant(), 'client-id', self::TOKEN_ENDPOINT, false, new ClientSecretPost('secret-2')]];
        yield 'signing key' => [[self::createJwtBearerGrant('user@example.com')], [new JwtBearerGrant(new JWK(self::OTHER_JWK), 'sa@project.iam.gserviceaccount.com', 'user@example.com', [], [], [], 'ES256')]];
    }

    public function testRequestsATokenUnderTheLockAndReleasesIt()
    {
        $pool = $this->createPool();
        $lock = $this->createMock(SharedLockInterface::class);
        $lock->expects($this->once())->method('acquire')->willReturn(true);
        $lock->expects($this->once())->method('release');
        $lockFactory = $this->createMock(LockFactory::class);
        $lockFactory->expects($this->once())
            ->method('createLock')
            ->with($this->matchesRegularExpression('/^oauth_token_lock\.[0-9a-f]{64}$/'), 30.0, false)
            ->willReturn($lock);
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), new ClientCredentialsGrant(), $pool, $lockFactory, 60, $this->clock);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame(1, $this->requests);
        $this->assertCount(1, self::getKeptTokens($pool));
    }

    public function testReadsThePoolAgainOnceItHoldsTheLock()
    {
        $pool = $this->createPool();
        $other = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), new ClientCredentialsGrant(), $pool, null, 60, $this->clock);
        $lock = $this->createMock(SharedLockInterface::class);
        $lock->expects($this->once())->method('acquire')->willReturnCallback(static function () use ($other): bool {
            $other->getAccessToken();

            return true;
        });
        $lock->expects($this->once())->method('release');
        $provider = new TokenProvider($this->createEndpoint(), new ClientCredentialsGrant(), $pool, $this->createLockFactory($lock), 60, $this->clock);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame(1, $this->requests);
    }

    public function testWaitsABoundedTimeForALockHeldElsewhereThenRequestsATokenAnyway()
    {
        $pool = $this->createPool();
        $lock = $this->createMock(SharedLockInterface::class);
        $lock->expects($this->atLeast(40))->method('acquire')->willReturn(false);
        $lock->expects($this->never())->method('release');
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), new ClientCredentialsGrant(), $pool, $this->createLockFactory($lock), 60, $this->clock);

        $start = microtime(true);
        $token = $provider->getAccessToken();
        $waited = microtime(true) - $start;

        $this->assertSame('access-1', $token->getToken());
        $this->assertSame(1, $this->requests);
        $this->assertGreaterThan(4.9, $waited);
        $this->assertLessThan(5.2, $waited);
        $this->assertCount(1, self::getKeptTokens($pool));
    }

    public function testStopsWaitingForALockHeldElsewhereOnceTheTokenIsInThePool()
    {
        $pool = $this->createPool();
        $other = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), new ClientCredentialsGrant(), $pool, null, 60, $this->clock);
        $lock = $this->createMock(SharedLockInterface::class);
        $lock->expects($this->once())->method('acquire')->willReturnCallback(static function () use ($other): bool {
            $other->getAccessToken();

            return false;
        });
        $lock->expects($this->never())->method('release');
        $provider = new TokenProvider($this->createEndpoint(), new ClientCredentialsGrant(), $pool, $this->createLockFactory($lock), 60, $this->clock);

        $start = microtime(true);
        $token = $provider->getAccessToken();

        $this->assertSame('access-1', $token->getToken());
        $this->assertSame(1, $this->requests);
        $this->assertLessThan(1.0, microtime(true) - $start);
    }

    public function testAnErrorOfTheTokenEndpointKeepsNothingAndLeavesTheLockFree()
    {
        $pool = $this->createPool();
        $endpoint = $this->createEndpoint(new JsonMockResponse(['error' => 'invalid_client'], ['http_code' => 401]), self::tokenResponse('access-1'));
        $provider = new TokenProvider($endpoint, new ClientCredentialsGrant(), $pool, new LockFactory(new InMemoryStore()), 60, $this->clock);

        try {
            $provider->getAccessToken();
            $this->fail('The token request should have failed.');
        } catch (TokenRequestException $e) {
            $this->assertSame('invalid_client', $e->getError());
        }
        $this->assertSame([], self::getKeptTokens($pool));

        $start = microtime(true);
        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame(0.0, microtime(true) - $start);
    }

    public function testALockStoreThatFailsDoesNotPreventGettingAToken()
    {
        $lock = $this->createMock(SharedLockInterface::class);
        $lock->expects($this->once())->method('acquire')->willThrowException(new LockAcquiringException('The lock store is down.'));
        $lock->expects($this->never())->method('release');
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), new ClientCredentialsGrant(), $this->createPool(), $this->createLockFactory($lock), 60, $this->clock);

        $start = microtime(true);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame(0.0, microtime(true) - $start);
    }

    public function testALockThatCannotBeReleasedDoesNotPreventGettingAToken()
    {
        $lock = $this->createMock(SharedLockInterface::class);
        $lock->expects($this->once())->method('acquire')->willReturn(true);
        $lock->expects($this->once())->method('release')->willThrowException(new LockReleasingException('The lock store is down.'));
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), new ClientCredentialsGrant(), $this->createPool(), $this->createLockFactory($lock), 60, $this->clock);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
    }

    public function testInvalidateForgetsTheTokenItIsGiven()
    {
        $pool = $this->createPool();
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1'), self::tokenResponse('access-2')), new ClientCredentialsGrant(), $pool, null, 60, $this->clock);

        $provider->invalidate($provider->getAccessToken());

        $this->assertSame([], self::getKeptTokens($pool));
        $this->assertSame('access-2', $provider->getAccessToken()->getToken());
        $this->assertSame(2, $this->requests);
    }

    public function testInvalidateLeavesInPlaceATokenThatAlreadyReplacedTheOneItIsGiven()
    {
        $pool = $this->createPool();
        $first = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), new ClientCredentialsGrant(), $pool, null, 60, $this->clock);
        $second = new TokenProvider($this->createEndpoint(self::tokenResponse('access-2')), new ClientCredentialsGrant(), $pool, null, 60, $this->clock);

        $refused = $first->getAccessToken();
        $second->invalidate($refused);
        $second->getAccessToken();
        $first->invalidate($refused);

        $this->assertSame('access-2', $first->getAccessToken()->getToken());
        $this->assertSame(2, $this->requests);
    }

    public function testInvalidateDoesNothingWhenThePoolHoldsNoToken()
    {
        $pool = $this->createPool();
        $provider = new TokenProvider($this->createEndpoint(), new ClientCredentialsGrant(), $pool, null, 60, $this->clock);

        $provider->invalidate(new AccessToken('access-1', 'Bearer'));

        $this->assertSame([], self::getKeptTokens($pool));
    }

    public function testRequestsATokenForEachCallWithoutAPool()
    {
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1'), self::tokenResponse('access-2')), new ClientCredentialsGrant(), null, null, 60, $this->clock);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame('access-2', $provider->getAccessToken()->getToken());
        $this->assertSame(2, $this->requests);
    }

    public function testInvalidateDoesNothingWithoutAPool()
    {
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1'), self::tokenResponse('access-2')), new ClientCredentialsGrant(), null, null, 60, $this->clock);

        $provider->invalidate($provider->getAccessToken());

        $this->assertSame('access-2', $provider->getAccessToken()->getToken());
        $this->assertSame(2, $this->requests);
    }

    public function testIgnoresTheLockFactoryWithoutAPool()
    {
        $lockFactory = $this->createMock(LockFactory::class);
        $lockFactory->expects($this->never())->method('createLock');
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1'), self::tokenResponse('access-2')), new ClientCredentialsGrant(), null, $lockFactory, 60, $this->clock);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame('access-2', $provider->getAccessToken()->getToken());
        $this->assertSame(2, $this->requests);
    }

    #[DataProvider('provideGrantsIssuedARefreshTokenAndLocks')]
    public function testNeitherKeepsNorReturnsARefreshToken(\Closure $grant, bool $withLock)
    {
        $pool = $this->createPool();
        $provider = new TokenProvider($this->createEndpoint(self::fullTokenResponse()), $grant(), $pool, $withLock ? new LockFactory(new InMemoryStore()) : null, 60, $this->clock);
        $expected = new AccessToken('access-1', 'Bearer', new \DateTimeImmutable('2026-12-24 11:00:00 UTC'), ['read'], null, ['id_token' => 'id-1']);

        $this->assertEquals($expected, $provider->getAccessToken());
        $this->assertEquals($expected, $pool->getItem(array_key_first(self::getKeptTokens($pool)))->get());
        $this->assertEquals($expected, $provider->getAccessToken());
        $this->assertSame(1, $this->requests);
    }

    public static function provideGrantsIssuedARefreshTokenAndLocks(): iterable
    {
        foreach (self::provideGrantsIssuedARefreshToken() as $grantName => [$grant]) {
            foreach (self::provideLocks() as $lockName => [$withLock]) {
                yield $grantName.' '.$lockName => [$grant, $withLock];
            }
        }
    }

    #[DataProvider('provideGrantsIssuedARefreshToken')]
    public function testReturnsNoRefreshTokenWithoutAPool(\Closure $grant)
    {
        $provider = new TokenProvider($this->createEndpoint(self::fullTokenResponse()), $grant(), null, null, 60, $this->clock);

        $this->assertEquals(new AccessToken('access-1', 'Bearer', new \DateTimeImmutable('2026-12-24 11:00:00 UTC'), ['read'], null, ['id_token' => 'id-1']), $provider->getAccessToken());
    }

    public static function provideGrantsIssuedARefreshToken(): iterable
    {
        yield 'client_credentials' => [static fn (): GrantInterface => new ClientCredentialsGrant()];
    }

    public static function provideLocks(): iterable
    {
        yield 'without a lock' => [false];
        yield 'with a lock' => [true];
    }

    #[RequiresPhpExtension('sodium')]
    public function testAPoolEncryptedBySodiumMarshallerDoesNotHoldTheTokenInClear()
    {
        $this->directory = sys_get_temp_dir().'/symfony-security-oauth-'.bin2hex(random_bytes(8));
        $keys = [sodium_crypto_box_keypair()];
        $plain = new FilesystemAdapter('plain', 0, $this->directory);
        $encrypted = new FilesystemAdapter('encrypted', 0, $this->directory, new SodiumMarshaller($keys));

        (new TokenProvider($this->createEndpoint(self::tokenResponse('plain-access-token')), new ClientCredentialsGrant(), $plain, null, 60, $this->clock))->getAccessToken();
        $token = (new TokenProvider($this->createEndpoint(self::tokenResponse('secret-access-token')), new ClientCredentialsGrant(), $encrypted, null, 60, $this->clock))->getAccessToken();

        $this->assertStringContainsString('plain-access-token', $this->readDirectory($this->directory.'/plain'));
        $this->assertStringNotContainsString('secret-access-token', $this->readDirectory($this->directory.'/encrypted'));

        $reader = new TokenProvider($this->createEndpoint(), new ClientCredentialsGrant(), new FilesystemAdapter('encrypted', 0, $this->directory, new SodiumMarshaller($keys)), null, 60, $this->clock);
        $this->assertEquals($token, $reader->getAccessToken());
        $this->assertSame(2, $this->requests);
    }

    #[DataProvider('provideDefaultLifetimesThatAreNotPositive')]
    public function testRefusesADefaultLifetimeThatIsNotPositive(int $defaultLifetime)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The default lifetime of the tokens of an OAuth2 token provider must be a positive number of seconds.');

        new TokenProvider($this->createEndpoint(), new ClientCredentialsGrant(), $this->createPool(), null, 60, $this->clock, $defaultLifetime);
    }

    public static function provideDefaultLifetimesThatAreNotPositive(): iterable
    {
        yield 'zero' => [0];
        yield 'negative' => [-300];
    }

    public function testRefusesANegativeMargin()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The margin of an OAuth2 token provider cannot be negative, got -1 seconds.');

        new TokenProvider($this->createEndpoint(), new ClientCredentialsGrant(), $this->createPool(), null, -1);
    }

    private function createProvider(CacheItemPoolInterface $pool, string $accessToken, GrantInterface $grant, string $clientId = 'client-id', string $url = self::TOKEN_ENDPOINT, bool $dpop = false, ?ClientAuthenticationInterface $clientAuthentication = null, array $dpopKey = self::JWK): TokenProvider
    {
        $response = new JsonMockResponse(['access_token' => $accessToken, 'token_type' => $dpop ? 'DPoP' : 'Bearer', 'expires_in' => 3600]);
        $tokenType = $dpop ? new DpopTokenType(new DpopProofFactory(new JWK($dpopKey), 'ES256')) : null;
        $endpoint = new TokenEndpoint($this->createHttpClient($response), $url, $clientId, $clientAuthentication ?? new ClientSecretPost('client-secret'), $tokenType, [], $this->clock);

        return new TokenProvider($endpoint, $grant, $pool, null, 60, $this->clock);
    }

    private function createProviderPresenting(CacheItemPoolInterface $pool, string $accessToken, BoundTokenTypeInterface $tokenType): TokenProvider
    {
        $response = new JsonMockResponse(['access_token' => $accessToken, 'token_type' => $tokenType->getTokenType(), 'expires_in' => 3600]);
        $endpoint = new TokenEndpoint($this->createHttpClient($response), self::TOKEN_ENDPOINT, 'client-id', new ClientSecretPost('client-secret'), $tokenType, [], $this->clock);

        return new TokenProvider($endpoint, new ClientCredentialsGrant(), $pool, null, 60, $this->clock);
    }

    private function createEndpoint(MockResponse ...$responses): TokenEndpoint
    {
        return new TokenEndpoint($this->createHttpClient(...$responses), self::TOKEN_ENDPOINT, 'client-id', new ClientSecretPost('client-secret'), null, [], $this->clock);
    }

    private function createHttpClient(MockResponse ...$responses): MockHttpClient
    {
        return new MockHttpClient(function () use (&$responses): MockResponse {
            ++$this->requests;

            return array_shift($responses) ?? throw new \LogicException('The provider made more requests than the test answers.');
        });
    }

    private function createPool(): ArrayAdapter
    {
        return new ArrayAdapter();
    }

    private function createPoolThatKeepsNothing(): CacheItemPoolInterface
    {
        $pool = $this->createMock(CacheItemPoolInterface::class);
        $pool->method('getItem')->willReturnCallback(static fn (): CacheItem => new CacheItem());
        $pool->expects($this->never())->method('save');

        return $pool;
    }

    private function createPoolExpectingLifetime(int $lifetime): CacheItemPoolInterface
    {
        $item = $this->createMock(CacheItemInterface::class);
        $item->method('isHit')->willReturn(false);
        $item->expects($this->once())->method('set')->willReturnSelf();
        $item->expects($this->once())->method('expiresAfter')->with($lifetime)->willReturnSelf();
        $pool = $this->createMock(CacheItemPoolInterface::class);
        $pool->method('getItem')->willReturn($item);
        $pool->expects($this->once())->method('save')->with($item)->willReturn(true);

        return $pool;
    }

    private function createLockFactory(SharedLockInterface $lock): LockFactory
    {
        $lockFactory = $this->createStub(LockFactory::class);
        $lockFactory->method('createLock')->willReturn($lock);

        return $lockFactory;
    }

    private function readDirectory(string $directory): string
    {
        $contents = '';

        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($directory, \FilesystemIterator::SKIP_DOTS)) as $file) {
            $contents .= file_get_contents($file->getPathname());
        }

        $this->assertNotSame('', $contents);

        return $contents;
    }

    private static function getKeptTokens(ArrayAdapter $pool): array
    {
        return array_filter($pool->getValues(), static fn (mixed $value): bool => null !== $value);
    }

    private static function tokenResponse(string $accessToken, ?int $expiresIn = 3600): JsonMockResponse
    {
        return new JsonMockResponse(['access_token' => $accessToken, 'token_type' => 'Bearer'] + (null === $expiresIn ? [] : ['expires_in' => $expiresIn]));
    }

    private static function fullTokenResponse(): JsonMockResponse
    {
        return new JsonMockResponse(['access_token' => 'access-1', 'token_type' => 'Bearer', 'expires_in' => 3600, 'scope' => 'read', 'refresh_token' => 'refresh-2', 'id_token' => 'id-1']);
    }

    private static function createJwtBearerGrant(string $subject, string $issuer = 'sa@project.iam.gserviceaccount.com', array $claims = [], ?IssuerProviderInterface $audience = null): JwtBearerGrant
    {
        return new JwtBearerGrant(new JWK(self::JWK), $issuer, $subject, [], $claims, [], 'ES256', 60, null, $audience);
    }

    private static function createGrant(string $grantType): GrantInterface
    {
        return new class($grantType) implements GrantInterface {
            public function __construct(
                private readonly string $grantType,
            ) {
            }

            public function getGrantType(): string
            {
                return $this->grantType;
            }

            public function getParameters(string $tokenEndpoint): array
            {
                return [];
            }

            public function getStableParameters(string $tokenEndpoint): array
            {
                return [];
            }
        };
    }

    /**
     * A type of token bound to what the client holds, which this package does not ship.
     *
     * @param non-empty-array<string, string> $confirmation
     */
    private static function createBoundTokenType(array $confirmation): BoundTokenTypeInterface
    {
        return new class($confirmation) implements BoundTokenTypeInterface {
            public function __construct(
                private readonly array $confirmation,
            ) {
            }

            public function getTokenType(): string
            {
                return 'PoP';
            }

            public function getConfirmation(): array
            {
                return $this->confirmation;
            }

            public function checkTokenResponse(array $tokenResponse): void
            {
            }

            public function prepareTokenRequest(string $url, array $options): array
            {
                return $options;
            }

            public function presentToken(#[\SensitiveParameter] string $accessToken, string $method, string $url, array $options): array
            {
                return $options;
            }

            public function onResponse(ResponseInterface $response, string $url): bool
            {
                return false;
            }
        };
    }

    private static function createIssuerProvider(string $issuer): IssuerProviderInterface
    {
        return new class($issuer) implements IssuerProviderInterface {
            public function __construct(
                private readonly string $issuer,
            ) {
            }

            public function getIssuer(): string
            {
                return $this->issuer;
            }
        };
    }
}

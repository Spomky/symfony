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
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\DependencyInjection\Attribute\AsTaggedItem;
use Symfony\Component\DependencyInjection\Attribute\Target;
use Symfony\Component\DependencyInjection\ChildDefinition;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\Compiler\MergeExtensionConfigurationPass;
use Symfony\Component\DependencyInjection\Compiler\PassConfig;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Dumper\PhpDumper;
use Symfony\Component\DependencyInjection\Exception\InvalidArgumentException as DependencyInjectionInvalidArgumentException;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\JsonMockResponse;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\InMemoryStore;
use Symfony\Component\Security\OAuth\AccessTokenHttpClient;
use Symfony\Component\Security\OAuth\AccessTokenType\AccessTokenTypeFactory;
use Symfony\Component\Security\OAuth\AccessTokenType\AccessTokenTypeFactoryInterface;
use Symfony\Component\Security\OAuth\AccessTokenType\AccessTokenTypeInterface;
use Symfony\Component\Security\OAuth\AccessTokenType\BearerTokenType;
use Symfony\Component\Security\OAuth\AccessTokenType\DpopTokenType;
use Symfony\Component\Security\OAuth\AuthorizationServerMetadata;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientAuthenticationFactory;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientAuthenticationFactoryInterface;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientAuthenticationInterface;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientSecretBasic;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientSecretJwt;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientSecretPost;
use Symfony\Component\Security\OAuth\ClientAuthentication\NoClientAuthentication;
use Symfony\Component\Security\OAuth\ClientAuthentication\PrivateKeyJwt;
use Symfony\Component\Security\OAuth\ClientAuthentication\SelfSignedTlsClientAuth;
use Symfony\Component\Security\OAuth\ClientAuthentication\TlsClientAuth;
use Symfony\Component\Security\OAuth\DependencyInjection\RegisterTokenPoolPass;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;
use Symfony\Component\Security\OAuth\Grant\ClientCredentialsGrant;
use Symfony\Component\Security\OAuth\Grant\GrantFactory;
use Symfony\Component\Security\OAuth\Grant\GrantFactoryInterface;
use Symfony\Component\Security\OAuth\Grant\GrantInterface;
use Symfony\Component\Security\OAuth\Grant\JwtBearerGrant;
use Symfony\Component\Security\OAuth\SecurityOAuthBundle;
use Symfony\Component\Security\OAuth\TokenEndpoint;
use Symfony\Component\Security\OAuth\TokenProvider;
use Symfony\Component\Security\OAuth\TokenProviderInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

class SecurityOAuthBundleTest extends TestCase
{
    private const JWK = [
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => '0QEAsI1wGI-dmYatdUZoWSRWggLEpyzopuhwk-YUnA4',
        'y' => 'KYl-qyZ26HobuYwlQh-r0iHX61thfP82qqEku7i0woo',
        'd' => 'iA_TV2zvftni_9aFAQwFO_9aypfJFCSpcCyevDvz220',
    ];

    private const TOKEN_ENDPOINT = 'https://auth.example.com/oauth2/token';

    private const ISSUER = 'https://auth.example.com';

    private const METADATA_URL = 'https://auth.example.com/.well-known/oauth-authorization-server';

    private const ANNOUNCED_TOKEN_ENDPOINT = 'https://auth.example.com/oauth2/v2/token';

    private const ENV_PLACEHOLDER = 'env_cac5551729145e16_TOKEN_ENDPOINT_8c8cc2e8d9f2ef8ded4be057914a1551';

    public function testTheConfigurationRootIsSecurityOauth()
    {
        $this->assertSame('security_oauth', (new SecurityOAuthBundle())->getContainerExtension()->getAlias());
    }

    public function testProcessesTheConfigurationOfEachLevel()
    {
        $key = json_encode(self::JWK);

        $config = self::process([
            'clients' => [
                'billing' => [
                    'token_endpoint' => self::TOKEN_ENDPOINT,
                    'client_id' => 'billing-client',
                    'issuer' => self::ISSUER,
                    'client_authentication' => ['private_key_jwt' => ['key' => $key, 'algorithm' => 'ES256']],
                    'token_type' => ['dpop' => ['key' => $key, 'algorithm' => 'ES256']],
                ],
                'google' => [
                    'token_endpoint' => 'https://oauth2.googleapis.com/token',
                    'client_id' => 'google-client',
                    'client_authentication' => 'none',
                    'http_client' => 'google.http_client',
                ],
            ],
            'http_clients' => [
                'invoices.client' => [
                    'base_uri' => 'https://invoices.example.com/v1/',
                    'client' => 'billing',
                    'grant' => ['client_credentials' => ['scopes' => ['invoices:read'], 'resources' => ['https://invoices.example.com/'], 'parameters' => ['audience' => 'invoices']]],
                ],
                'gmail.client' => [
                    'base_uri' => 'https://gmail.googleapis.com/',
                    'client' => 'google',
                    'grant' => ['jwt_bearer' => ['key' => $key, 'issuer' => 'sa@project.iam.gserviceaccount.com', 'subject' => 'user@example.com', 'scopes' => ['https://www.googleapis.com/auth/gmail.send']]],
                    'http_client' => 'gmail.http_client',
                    'pool' => 'cache.redis',
                    'lock_factory' => 'lock.redis.factory',
                    'margin' => 30,
                    'default_lifetime' => 3600,
                ],
                'firebase.client' => [
                    'base_uri' => 'https://fcm.googleapis.com/',
                    'token_provider' => 'app.firebase_token_provider',
                    'token_type' => 'app.firebase_token_type',
                ],
            ],
        ]);

        $this->assertSame([
            'clients' => [
                'billing' => [
                    'token_endpoint' => self::TOKEN_ENDPOINT,
                    'client_id' => 'billing-client',
                    'issuer' => self::ISSUER,
                    'client_authentication' => ['private_key_jwt' => ['key' => $key, 'algorithm' => 'ES256', 'lifetime' => 60]],
                    'token_type' => ['dpop' => ['key' => $key, 'algorithm' => 'ES256']],
                    'http_client' => 'http_client',
                ],
                'google' => [
                    'token_endpoint' => 'https://oauth2.googleapis.com/token',
                    'client_id' => 'google-client',
                    'client_authentication' => ['none' => []],
                    'http_client' => 'google.http_client',
                    'issuer' => null,
                    'token_type' => ['bearer' => []],
                ],
            ],
            'http_clients' => [
                'invoices.client' => [
                    'base_uri' => 'https://invoices.example.com/v1/',
                    'client' => 'billing',
                    'grant' => ['client_credentials' => ['scopes' => ['invoices:read'], 'resources' => ['https://invoices.example.com/'], 'parameters' => ['audience' => 'invoices']]],
                    'http_client' => 'http_client',
                    'pool' => 'cache.oauth',
                    'lock_factory' => 'auto',
                    'margin' => 60,
                    'default_lifetime' => null,
                ],
                'gmail.client' => [
                    'base_uri' => 'https://gmail.googleapis.com/',
                    'client' => 'google',
                    'grant' => ['jwt_bearer' => [
                        'key' => $key,
                        'issuer' => 'sa@project.iam.gserviceaccount.com',
                        'subject' => 'user@example.com',
                        'scopes' => ['https://www.googleapis.com/auth/gmail.send'],
                        'claims' => [],
                        'parameters' => [],
                        'algorithm' => 'RS256',
                        'lifetime' => 60,
                        'audience' => null,
                    ]],
                    'http_client' => 'gmail.http_client',
                    'pool' => 'cache.redis',
                    'lock_factory' => 'lock.redis.factory',
                    'margin' => 30,
                    'default_lifetime' => 3600,
                ],
                'firebase.client' => [
                    'base_uri' => 'https://fcm.googleapis.com/',
                    'token_provider' => 'app.firebase_token_provider',
                    'token_type' => 'app.firebase_token_type',
                    'http_client' => 'http_client',
                    'pool' => 'cache.oauth',
                    'lock_factory' => 'auto',
                    'margin' => 60,
                    'default_lifetime' => null,
                ],
            ],
        ], $config);
    }

    public function testProcessesAnEmptyConfiguration()
    {
        $this->assertSame(['clients' => [], 'http_clients' => []], self::process([]));
    }

    #[DataProvider('provideClientAuthentications')]
    public function testProcessesEachClientAuthentication(mixed $clientAuthentication, array $expected)
    {
        $config = self::process(['clients' => ['app' => self::client(['client_authentication' => $clientAuthentication, 'client_certificate' => '/path/to/client.pem', 'issuer' => self::ISSUER])]]);

        $this->assertSame($expected, $config['clients']['app']['client_authentication']);
    }

    public static function provideClientAuthentications(): iterable
    {
        $key = json_encode(self::JWK);

        yield 'client_secret_basic as a string' => [['client_secret_basic' => 'secret'], ['client_secret_basic' => ['secret' => 'secret']]];
        yield 'client_secret_basic' => [['client_secret_basic' => ['secret' => 'secret']], ['client_secret_basic' => ['secret' => 'secret']]];
        yield 'client_secret_post as a string' => [['client_secret_post' => 'secret'], ['client_secret_post' => ['secret' => 'secret']]];
        yield 'none' => [['none' => null], ['none' => []]];
        yield 'none as a string' => ['none', ['none' => []]];
        yield 'client_secret_basic from an env var' => [['client_secret_basic' => '%env(OAUTH_CLIENT_SECRET)%'], ['client_secret_basic' => ['secret' => '%env(OAUTH_CLIENT_SECRET)%']]];
        yield 'client_secret_jwt as a string' => [['client_secret_jwt' => 'secret'], ['client_secret_jwt' => ['secret' => 'secret', 'algorithm' => 'HS256', 'lifetime' => 60]]];
        yield 'client_secret_jwt' => [['client_secret_jwt' => ['secret' => 'secret', 'algorithm' => 'HS512', 'lifetime' => 30]], ['client_secret_jwt' => ['secret' => 'secret', 'algorithm' => 'HS512', 'lifetime' => 30]]];
        yield 'private_key_jwt as a string' => [['private_key_jwt' => $key], ['private_key_jwt' => ['key' => $key, 'algorithm' => 'RS256', 'lifetime' => 60]]];
        yield 'private_key_jwt' => [['private_key_jwt' => ['key' => $key, 'algorithm' => 'ES256', 'lifetime' => 30]], ['private_key_jwt' => ['key' => $key, 'algorithm' => 'ES256', 'lifetime' => 30]]];
        yield 'tls_client_auth' => [['tls_client_auth' => null], ['tls_client_auth' => []]];
        yield 'tls_client_auth as a string' => ['tls_client_auth', ['tls_client_auth' => []]];
        yield 'self_signed_tls_client_auth as a string' => ['self_signed_tls_client_auth', ['self_signed_tls_client_auth' => []]];
        yield 'a method of your own' => [['acme' => ['region' => 'eu']], ['acme' => ['region' => 'eu']]];
        yield 'a method of your own as a string' => ['acme', ['acme' => []]];
        yield 'a method of your own without options' => [['acme' => null], ['acme' => []]];
        yield 'a method of your own with options any shape' => [['acme-auth' => ['client-id' => ['%env(ACME_ID)%'], 'retries' => 3]], ['acme-auth' => ['client-id' => ['%env(ACME_ID)%'], 'retries' => 3]]];
    }

    #[DataProvider('provideTokenTypes')]
    public function testProcessesEachTokenType(array $client, array $expected)
    {
        $config = self::process(['clients' => ['app' => self::client($client)]]);

        $this->assertSame($expected, $config['clients']['app']['token_type']);
    }

    public static function provideTokenTypes(): iterable
    {
        $key = json_encode(self::JWK);

        yield 'none' => [[], ['bearer' => []]];
        yield 'bearer' => [['token_type' => 'bearer'], ['bearer' => []]];
        yield 'bearer without options' => [['token_type' => ['bearer' => null]], ['bearer' => []]];
        yield 'dpop as a string' => [['token_type' => ['dpop' => $key]], ['dpop' => ['key' => $key, 'algorithm' => 'ES256']]];
        yield 'dpop' => [['token_type' => ['dpop' => ['key' => $key, 'algorithm' => 'ES384']]], ['dpop' => ['key' => $key, 'algorithm' => 'ES384']]];
        yield 'a type of your own' => [['token_type' => ['acme' => null]], ['acme' => []]];
        yield 'a type of your own with options' => [['token_type' => ['acme' => ['header' => 'X-Api-Token']]], ['acme' => ['header' => 'X-Api-Token']]];
    }

    #[DataProvider('provideGrants')]
    public function testProcessesEachGrant(mixed $grant, array $expected)
    {
        $config = self::process([
            'clients' => ['app' => self::client()],
            'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => $grant]],
        ]);

        $this->assertSame($expected, $config['http_clients']['api.client']['grant']);
    }

    public static function provideGrants(): iterable
    {
        yield 'client_credentials as a string' => ['client_credentials', ['client_credentials' => ['scopes' => [], 'resources' => [], 'parameters' => []]]];
        yield 'client_credentials' => [['client_credentials' => ['scopes' => ['read']]], ['client_credentials' => ['scopes' => ['read'], 'resources' => [], 'parameters' => []]]];
        yield 'jwt_bearer' => [['jwt_bearer' => ['key' => '{}', 'issuer' => 'issuer']], ['jwt_bearer' => ['key' => '{}', 'issuer' => 'issuer', 'subject' => null, 'scopes' => [], 'claims' => [], 'parameters' => [], 'algorithm' => 'RS256', 'lifetime' => 60, 'audience' => null]]];
        yield 'a grant of your own' => [['token_exchange' => ['subject_token' => '%env(SUBJECT_TOKEN)%']], ['token_exchange' => ['subject_token' => '%env(SUBJECT_TOKEN)%']]];
    }

    public function testReplacesTheTypesOfAnEarlierConfiguration()
    {
        $config = self::process(
            ['clients' => ['app' => self::client(['client_authentication' => ['client_secret_basic' => 'secret'], 'token_type' => ['dpop' => '{}'], 'issuer' => self::ISSUER])]],
            ['clients' => ['app' => ['client_authentication' => ['private_key_jwt' => '{}'], 'token_type' => 'bearer']]],
        );

        $this->assertSame(['private_key_jwt' => ['key' => '{}', 'algorithm' => 'RS256', 'lifetime' => 60]], $config['clients']['app']['client_authentication']);
        $this->assertSame(['bearer' => []], $config['clients']['app']['token_type']);
    }

    public function testProcessesTheShortFormOfTheClientCertificate()
    {
        $config = self::process(['clients' => ['app' => self::client(['client_certificate' => '/path/to/client.pem'])]]);

        $this->assertSame(['certificate' => '/path/to/client.pem', 'key' => null, 'passphrase' => null], $config['clients']['app']['client_certificate']);
    }

    #[DataProvider('provideAcceptedUrls')]
    public function testAcceptsAUrl(string $url)
    {
        $config = self::process([
            'clients' => ['app' => self::client(['token_endpoint' => $url])],
            'http_clients' => ['api.client' => ['base_uri' => $url, 'client' => 'app', 'grant' => ['client_credentials' => []]]],
        ]);

        $this->assertSame($url, $config['clients']['app']['token_endpoint']);
        $this->assertSame($url, $config['http_clients']['api.client']['base_uri']);
    }

    public static function provideAcceptedUrls(): iterable
    {
        yield 'HTTPS' => ['https://auth.example.com/oauth2/'];
        yield 'HTTPS in capitals' => ['HTTPS://auth.example.com/'];
        yield 'localhost' => ['http://localhost:8080/'];
        yield 'IPv4 loopback' => ['http://127.0.0.1/'];
        yield 'IPv6 loopback' => ['http://[::1]:8080/'];
        yield 'a name under localhost' => ['http://idp.localhost/'];
        yield 'an env var' => [self::ENV_PLACEHOLDER];
        yield 'an env var host' => ['https://'.self::ENV_PLACEHOLDER.'/v1/'];
    }

    #[DataProvider('provideIssuers')]
    public function testAcceptsAnIssuer(string $issuer)
    {
        $config = self::process(['clients' => ['app' => self::client(['client_authentication' => ['private_key_jwt' => '{}'], 'issuer' => $issuer])]]);

        $this->assertSame($issuer, $config['clients']['app']['issuer']);
    }

    public static function provideIssuers(): iterable
    {
        yield 'HTTPS' => ['https://auth.example.com'];
        yield 'HTTPS with a path' => ['https://auth.example.com/realms/acme'];
        yield 'HTTPS with a trailing slash' => ['https://auth.example.com/'];
        yield 'HTTPS in capitals' => ['HTTPS://auth.example.com'];
        yield 'localhost' => ['http://localhost:8080'];
        yield 'IPv4 loopback' => ['http://127.0.0.1/'];
        yield 'IPv6 loopback' => ['http://[::1]:8080'];
        yield 'a name under localhost' => ['http://idp.localhost'];
        yield 'an env var' => ['%env(OAUTH_ISSUER)%'];
        yield 'an env var placeholder' => [self::ENV_PLACEHOLDER];
        yield 'an env var host' => ['https://'.self::ENV_PLACEHOLDER.'/realms/acme'];
    }

    #[DataProvider('provideClientAuthenticationsWithoutAssertion')]
    public function testTheIssuerIsOnlyRequiredByTheAssertionMethods(mixed $clientAuthentication)
    {
        $config = self::process(['clients' => ['app' => self::client(['client_authentication' => $clientAuthentication, 'client_certificate' => '/path/to/client.pem'])]]);

        $this->assertNull($config['clients']['app']['issuer']);
    }

    /**
     * Before Symfony 8.3, a string node turns null into an empty string, which the registration refuses.
     */
    public function testLeavesANullIssuerOut()
    {
        $container = self::load(['clients' => ['app' => self::client(['issuer' => null])]]);

        $this->assertSame(['client_secret_basic', ['secret' => 'secret'], null], $container->getDefinition('security_oauth.client_authentication.app')->getArguments());
    }

    public static function provideClientAuthenticationsWithoutAssertion(): iterable
    {
        yield 'client_secret_basic' => [['client_secret_basic' => 'secret']];
        yield 'client_secret_post' => [['client_secret_post' => 'secret']];
        yield 'none' => ['none'];
        yield 'tls_client_auth' => ['tls_client_auth'];
        yield 'self_signed_tls_client_auth' => ['self_signed_tls_client_auth'];
        yield 'a method of your own' => [['acme' => ['region' => 'eu']]];
    }

    public function testTakesAnIssuerInPlaceOfTheTokenEndpoint()
    {
        $config = self::process(['clients' => ['app' => ['issuer' => self::ISSUER, 'client_id' => 'client', 'client_authentication' => 'none']]]);

        $this->assertNull($config['clients']['app']['token_endpoint']);
        $this->assertSame(self::ISSUER, $config['clients']['app']['issuer']);
    }

    /**
     * Before Symfony 8.3, a string node turns null into an empty string, which the registration refuses.
     */
    public function testLeavesANullTokenEndpointOut()
    {
        $config = self::process(['clients' => ['app' => self::client(['token_endpoint' => null, 'issuer' => self::ISSUER])]]);

        $this->assertNull($config['clients']['app']['token_endpoint']);
    }

    #[DataProvider('provideLocks')]
    public function testProcessesTheLock(?string $lock, ?string $expected)
    {
        $config = self::process([
            'clients' => ['app' => self::client()],
            'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['client_credentials' => []], 'lock_factory' => $lock]],
        ]);

        $this->assertSame($expected, $config['http_clients']['api.client']['lock_factory']);
    }

    public static function provideLocks(): iterable
    {
        yield 'auto' => ['auto', 'auto'];
        yield 'null' => [null, null];
        yield 'a service' => ['lock.redis.factory', 'lock.redis.factory'];
    }

    public function testAcceptsTheDefaultsOfTheTokenProviderOptionsWithATokenProvider()
    {
        $config = self::process(['http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'token_provider' => 'app.token_provider', 'pool' => 'cache.oauth', 'lock_factory' => 'auto', 'margin' => 60]]]);

        $this->assertSame('app.token_provider', $config['http_clients']['api.client']['token_provider']);
    }

    #[DataProvider('provideInvalidConfigurations')]
    public function testRefusesAnInvalidConfiguration(array $config, string $message)
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage($message);

        self::process($config);
    }

    public static function provideInvalidConfigurations(): iterable
    {
        $grant = ['client_credentials' => []];

        yield 'neither a token endpoint nor an issuer' => [['clients' => ['app' => ['client_id' => 'client', 'client_authentication' => 'none']]], 'Invalid configuration for path "security_oauth.clients.app": An OAuth client needs a "token_endpoint", or an "issuer" whose metadata announces it (RFC 8414).'];
        yield 'a null token endpoint and no issuer' => [['clients' => ['app' => self::client(['token_endpoint' => null, 'client_authentication' => 'none'])]], 'An OAuth client needs a "token_endpoint", or an "issuer" whose metadata announces it (RFC 8414).'];
        yield 'no client id' => [['clients' => ['app' => ['token_endpoint' => self::TOKEN_ENDPOINT, 'client_authentication' => 'none']]], 'The child config "client_id" under "security_oauth.clients.app" must be configured'];
        yield 'no client authentication' => [['clients' => ['app' => ['token_endpoint' => self::TOKEN_ENDPOINT, 'client_id' => 'client']]], 'The child config "client_authentication" under "security_oauth.clients.app" must be configured'];
        yield 'two client authentication methods' => [['clients' => ['app' => self::client(['client_authentication' => ['client_secret_basic' => 'secret', 'client_secret_post' => 'secret']])]], 'Invalid configuration for path "security_oauth.clients.app.client_authentication": Exactly one type must be set, got "client_secret_basic", "client_secret_post".'];
        yield 'a method of your own next to a shipped one' => [['clients' => ['app' => self::client(['client_authentication' => ['client_secret_basic' => 'secret', 'acme' => []]])]], 'Invalid configuration for path "security_oauth.clients.app.client_authentication": Exactly one type must be set, got "client_secret_basic", "acme".'];
        yield 'no client authentication method' => [['clients' => ['app' => self::client(['client_authentication' => []])]], 'Invalid configuration for path "security_oauth.clients.app.client_authentication": Exactly one type must be set, got none.'];
        yield 'a client authentication of another type' => [['clients' => ['app' => self::client(['client_authentication' => 42])]], 'Invalid type for path "security_oauth.clients.app.client_authentication". Expected "array", but got "int"'];
        yield 'a list of client authentication methods' => [['clients' => ['app' => self::client(['client_authentication' => ['client_secret_basic']])]], 'Invalid configuration for path "security_oauth.clients.app.client_authentication": Expected the name of a type as a key, got a list.'];
        yield 'a public client set to true' => [['clients' => ['app' => self::client(['client_authentication' => ['none' => true]])]], 'Invalid type for path "security_oauth.clients.app.client_authentication.none". Expected "array", but got "bool"'];
        yield 'a public client set to false' => [['clients' => ['app' => self::client(['client_authentication' => ['none' => false]])]], 'Invalid type for path "security_oauth.clients.app.client_authentication.none". Expected "array", but got "bool"'];
        yield 'tls_client_auth set to true' => [['clients' => ['app' => self::client(['client_authentication' => ['tls_client_auth' => true], 'client_certificate' => '/path/to/client.pem'])]], 'Invalid type for path "security_oauth.clients.app.client_authentication.tls_client_auth". Expected "array", but got "bool"'];
        yield 'an option of none' => [['clients' => ['app' => self::client(['client_authentication' => ['none' => ['secret' => 'secret']]])]], 'Unrecognized option "secret" under "security_oauth.clients.app.client_authentication.none"'];
        yield 'an option of tls_client_auth' => [['clients' => ['app' => self::client(['client_authentication' => ['tls_client_auth' => ['certificate' => '/path/to/client.pem']], 'client_certificate' => '/path/to/client.pem'])]], 'Unrecognized option "certificate" under "security_oauth.clients.app.client_authentication.tls_client_auth"'];
        yield 'a secret of another type' => [['clients' => ['app' => self::client(['client_authentication' => ['client_secret_basic' => 42]])]], 'Invalid type for path "security_oauth.clients.app.client_authentication.client_secret_basic". Expected "array", but got "int"'];
        yield 'client_secret_basic without secret' => [['clients' => ['app' => self::client(['client_authentication' => 'client_secret_basic'])]], 'The child config "secret" under "security_oauth.clients.app.client_authentication.client_secret_basic" must be configured'];
        yield 'an empty secret' => [['clients' => ['app' => self::client(['client_authentication' => ['client_secret_post' => '']])]], 'The path "security_oauth.clients.app.client_authentication.client_secret_post.secret" cannot contain an empty value, but got "".'];
        yield 'an unknown option of client_secret_basic' => [['clients' => ['app' => self::client(['client_authentication' => ['client_secret_basic' => ['secret' => 'secret', 'algorithm' => 'HS256']]])]], 'Unrecognized option "algorithm" under "security_oauth.clients.app.client_authentication.client_secret_basic"'];
        yield 'an asymmetric algorithm for client_secret_jwt' => [['clients' => ['app' => self::client(['client_authentication' => ['client_secret_jwt' => ['secret' => 'secret', 'algorithm' => 'RS256']]])]], 'The value "RS256" is not allowed for path "security_oauth.clients.app.client_authentication.client_secret_jwt.algorithm".'];
        yield 'a zero lifetime' => [['clients' => ['app' => self::client(['client_authentication' => ['client_secret_jwt' => ['secret' => 'secret', 'lifetime' => 0]]])]], 'The value 0 is too small for path "security_oauth.clients.app.client_authentication.client_secret_jwt.lifetime".'];
        yield 'private_key_jwt without key' => [['clients' => ['app' => self::client(['client_authentication' => ['private_key_jwt' => ['algorithm' => 'ES256']]])]], 'The child config "key" under "security_oauth.clients.app.client_authentication.private_key_jwt" must be configured'];
        yield 'a MAC algorithm for private_key_jwt' => [['clients' => ['app' => self::client(['client_authentication' => ['private_key_jwt' => ['key' => '{}', 'algorithm' => 'HS256']]])]], 'The value "HS256" is not allowed for path "security_oauth.clients.app.client_authentication.private_key_jwt.algorithm".'];
        yield 'an audience for private_key_jwt' => [['clients' => ['app' => self::client(['client_authentication' => ['private_key_jwt' => ['key' => '{}', 'audience' => self::ISSUER]], 'issuer' => self::ISSUER])]], 'Unrecognized option "audience" under "security_oauth.clients.app.client_authentication.private_key_jwt"'];
        yield 'an audience for client_secret_jwt' => [['clients' => ['app' => self::client(['client_authentication' => ['client_secret_jwt' => ['secret' => 'secret', 'audience' => self::TOKEN_ENDPOINT]], 'issuer' => self::ISSUER])]], 'Unrecognized option "audience" under "security_oauth.clients.app.client_authentication.client_secret_jwt"'];
        yield 'client_secret_jwt without issuer' => [['clients' => ['app' => self::client(['client_authentication' => ['client_secret_jwt' => 'secret']])]], 'Invalid configuration for path "security_oauth.clients.app": The OAuth "client_secret_jwt" and "private_key_jwt" methods require the "issuer" option.'];
        yield 'private_key_jwt without issuer' => [['clients' => ['app' => self::client(['client_authentication' => ['private_key_jwt' => '{}']])]], 'Invalid configuration for path "security_oauth.clients.app": The OAuth "client_secret_jwt" and "private_key_jwt" methods require the "issuer" option.'];
        yield 'private_key_jwt with a null issuer' => [['clients' => ['app' => self::client(['client_authentication' => ['private_key_jwt' => '{}'], 'issuer' => null])]], 'The OAuth "client_secret_jwt" and "private_key_jwt" methods require the "issuer" option.'];
        yield 'an issuer over HTTP' => [['clients' => ['app' => self::client(['issuer' => 'http://auth.example.com'])]], 'Invalid configuration for path "security_oauth.clients.app.issuer": The OAuth "issuer" must be an issuer identifier, an HTTPS URL without query nor fragment (RFC 8414, Section 2), got "http:\/\/auth.example.com".'];
        yield 'an issuer over another scheme' => [['clients' => ['app' => self::client(['issuer' => 'ftp://auth.example.com'])]], 'The OAuth "issuer" must be an issuer identifier'];
        yield 'an issuer with a query' => [['clients' => ['app' => self::client(['issuer' => 'https://auth.example.com/?tenant=acme'])]], 'The OAuth "issuer" must be an issuer identifier'];
        yield 'an issuer with an empty query' => [['clients' => ['app' => self::client(['issuer' => 'https://auth.example.com/?'])]], 'The OAuth "issuer" must be an issuer identifier'];
        yield 'an issuer with a fragment' => [['clients' => ['app' => self::client(['issuer' => 'https://auth.example.com/#acme'])]], 'The OAuth "issuer" must be an issuer identifier'];
        yield 'an issuer with an empty fragment' => [['clients' => ['app' => self::client(['issuer' => 'https://auth.example.com#'])]], 'The OAuth "issuer" must be an issuer identifier'];
        yield 'an issuer of another type' => [['clients' => ['app' => self::client(['issuer' => 42])]], 'Invalid type for path "security_oauth.clients.app.issuer". Expected "string"'];
        yield 'a string for a method of your own' => [['clients' => ['app' => self::client(['client_authentication' => ['acme' => 'secret']])]], 'Invalid configuration for path "security_oauth.clients.app.client_authentication": The "acme" type takes an array of options, or nothing, got "string".'];
        yield 'true for a method of your own' => [['clients' => ['app' => self::client(['client_authentication' => ['acme' => true]])]], 'The "acme" type takes an array of options, or nothing, got "bool".'];
        yield 'a service id' => [['clients' => ['app' => self::client(['client_authentication' => ['id' => 'app.client_authentication']])]], 'Invalid configuration for path "security_oauth.clients.app.client_authentication": The "id" type takes an array of options, or nothing, got "string".'];
        yield 'two token types' => [['clients' => ['app' => self::client(['token_type' => ['bearer' => null, 'dpop' => '{}']])]], 'Invalid configuration for path "security_oauth.clients.app.token_type": Exactly one type must be set, got "bearer", "dpop".'];
        yield 'no token type' => [['clients' => ['app' => self::client(['token_type' => null])]], 'Invalid configuration for path "security_oauth.clients.app.token_type": Exactly one type must be set, got none.'];
        yield 'a service as token type' => [['clients' => ['app' => self::client(['token_type' => ['id' => 'app.token_type']])]], 'Invalid configuration for path "security_oauth.clients.app.token_type": The "id" type takes an array of options, or nothing, got "string".'];
        yield 'an option of bearer' => [['clients' => ['app' => self::client(['token_type' => ['bearer' => ['key' => '{}']]])]], 'Unrecognized option "key" under "security_oauth.clients.app.token_type.bearer"'];
        yield 'a key of another type for DPoP' => [['clients' => ['app' => self::client(['token_type' => ['dpop' => true]])]], 'Invalid type for path "security_oauth.clients.app.token_type.dpop". Expected "array", but got "bool"'];
        yield 'DPoP without key' => [['clients' => ['app' => self::client(['token_type' => 'dpop'])]], 'The child config "key" under "security_oauth.clients.app.token_type.dpop" must be configured'];
        yield 'an empty key for DPoP' => [['clients' => ['app' => self::client(['token_type' => ['dpop' => '']])]], 'The path "security_oauth.clients.app.token_type.dpop.key" cannot contain an empty value, but got "".'];
        yield 'a MAC algorithm for DPoP' => [['clients' => ['app' => self::client(['token_type' => ['dpop' => ['key' => '{}', 'algorithm' => 'HS256']]])]], 'The value "HS256" is not allowed for path "security_oauth.clients.app.token_type.dpop.algorithm".'];
        yield 'tls_client_auth without certificate' => [['clients' => ['app' => self::client(['client_authentication' => 'tls_client_auth'])]], 'The OAuth "tls_client_auth" and "self_signed_tls_client_auth" methods require the "client_certificate" option.'];
        yield 'self_signed_tls_client_auth without certificate' => [['clients' => ['app' => self::client(['client_authentication' => 'self_signed_tls_client_auth'])]], 'The OAuth "tls_client_auth" and "self_signed_tls_client_auth" methods require the "client_certificate" option.'];
        yield 'a token endpoint over HTTP' => [['clients' => ['app' => self::client(['token_endpoint' => 'http://auth.example.com/token'])]], 'The OAuth "token_endpoint" must use HTTPS, got "http:\/\/auth.example.com\/token". The client authentication and the tokens are only confidential over TLS.'];
        yield 'a token endpoint over another scheme' => [['clients' => ['app' => self::client(['token_endpoint' => 'ftp://auth.example.com/token'])]], 'The OAuth "token_endpoint" must use HTTPS'];
        yield 'a token endpoint of another type' => [['clients' => ['app' => self::client(['token_endpoint' => 42])]], 'Invalid type for path "security_oauth.clients.app.token_endpoint". Expected "string"'];
        yield 'no base URI' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['client' => 'app', 'grant' => $grant]]], 'The child config "base_uri" under "security_oauth.http_clients.api.client" must be configured'];
        yield 'a base URI over HTTP' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'http://api.example.com/', 'client' => 'app', 'grant' => $grant]]], 'Invalid configuration for path "security_oauth.http_clients.api.client.base_uri": The "base_uri" of an OAuth HTTP client must be an HTTPS URL without user information, query nor fragment'];
        yield 'a base URI with user information' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://user:pass@api.example.com/', 'client' => 'app', 'grant' => $grant]]], 'The "base_uri" of an OAuth HTTP client must be an HTTPS URL without user information, query nor fragment'];
        yield 'a base URI with a query' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/?a=b', 'client' => 'app', 'grant' => $grant]]], 'The "base_uri" of an OAuth HTTP client must be an HTTPS URL without user information, query nor fragment'];
        yield 'a base URI with a fragment' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/#a', 'client' => 'app', 'grant' => $grant]]], 'The "base_uri" of an OAuth HTTP client must be an HTTPS URL without user information, query nor fragment'];
        yield 'a client and a token provider' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => $grant, 'token_provider' => 'app.token_provider']]], 'Invalid configuration for path "security_oauth.http_clients.api.client": An OAuth HTTP client takes a "client" with a "grant", or a "token_provider", not both.'];
        yield 'neither a client nor a token provider' => [['http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/']]], 'An OAuth HTTP client needs a "client" with a "grant", or a "token_provider".'];
        yield 'a grant without a client' => [['http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'grant' => $grant, 'token_provider' => 'app.token_provider']]], 'The "grant" of an OAuth HTTP client needs a "client".'];
        yield 'no grant' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app']]], 'Invalid configuration for path "security_oauth.http_clients.api.client": An OAuth HTTP client with a "client" needs a "grant".'];
        yield 'an empty grant' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => null]]], 'Invalid configuration for path "security_oauth.http_clients.api.client.grant": Exactly one type must be set, got none.'];
        yield 'two grants' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['client_credentials' => [], 'jwt_bearer' => ['key' => '{}', 'issuer' => 'issuer']]]]], 'Invalid configuration for path "security_oauth.http_clients.api.client.grant": Exactly one type must be set, got "client_credentials", "jwt_bearer".'];
        yield 'a string for a grant' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['client_credentials' => 'read']]]], 'Invalid type for path "security_oauth.http_clients.api.client.grant.client_credentials". Expected "array", but got "string"'];
        yield 'an unknown option of client_credentials' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['client_credentials' => ['scope' => 'read']]]]], 'Unrecognized option "scope" under "security_oauth.http_clients.api.client.grant.client_credentials". Did you mean "scopes"?'];
        yield 'scopes of another type' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['client_credentials' => ['scopes' => 'read']]]]], 'Invalid type for path "security_oauth.http_clients.api.client.grant.client_credentials.scopes". Expected "array", but got "string"'];
        yield 'a jwt-bearer grant without key' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['jwt_bearer' => ['issuer' => 'issuer']]]]], 'The child config "key" under "security_oauth.http_clients.api.client.grant.jwt_bearer" must be configured'];
        yield 'a jwt-bearer grant without issuer' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['jwt_bearer' => ['key' => '{}']]]]], 'The child config "issuer" under "security_oauth.http_clients.api.client.grant.jwt_bearer" must be configured'];
        yield 'an empty subject' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['jwt_bearer' => ['key' => '{}', 'issuer' => 'issuer', 'subject' => '']]]]], 'The path "security_oauth.http_clients.api.client.grant.jwt_bearer.subject" cannot contain an empty value, but got "".'];
        yield 'a MAC algorithm for jwt_bearer' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['jwt_bearer' => ['key' => '{}', 'issuer' => 'issuer', 'algorithm' => 'HS256']]]]], 'The value "HS256" is not allowed for path "security_oauth.http_clients.api.client.grant.jwt_bearer.algorithm".'];
        yield 'a lifetime of another type for jwt_bearer' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['jwt_bearer' => ['key' => '{}', 'issuer' => 'issuer', 'lifetime' => '60']]]]], 'Invalid type for path "security_oauth.http_clients.api.client.grant.jwt_bearer.lifetime". Expected "int", but got "string".'];
        yield 'a string for a grant of your own' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['token_exchange' => 'subject']]]], 'Invalid configuration for path "security_oauth.http_clients.api.client.grant": The "token_exchange" type takes an array of options, or nothing, got "string".'];
        yield 'a token type without a token provider' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => $grant, 'token_type' => 'app.token_type']]], 'The "token_type" option of an OAuth HTTP client only applies to "token_provider". The token type of a "client" is the "token_type" option of that client.'];
        yield 'an unknown client' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'billing', 'grant' => $grant]]], 'Invalid configuration for path "security_oauth": The OAuth HTTP client "api.client" names the "billing" client, which "security_oauth.clients" does not declare.'];
        yield 'a pool with a token provider' => [['http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'token_provider' => 'app.token_provider', 'pool' => 'cache.redis']]], 'The "pool", "lock_factory", "margin" and "default_lifetime" options of an OAuth HTTP client configure the token provider built from its "client" and "grant", and do not apply to "token_provider".'];
        yield 'no lock with a token provider' => [['http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'token_provider' => 'app.token_provider', 'lock_factory' => null]]], 'and do not apply to "token_provider".'];
        yield 'a margin with a token provider' => [['http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'token_provider' => 'app.token_provider', 'margin' => 10]]], 'and do not apply to "token_provider".'];
        yield 'a default lifetime with a token provider' => [['http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'token_provider' => 'app.token_provider', 'default_lifetime' => 10]]], 'and do not apply to "token_provider".'];
        yield 'an empty lock' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => $grant, 'lock_factory' => '']]], 'The "lock_factory" option of an OAuth HTTP client takes "auto", null, or the id of a lock factory, got "".'];
        yield 'a boolean lock factory' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => $grant, 'lock_factory' => false]]], 'The "lock_factory" option of an OAuth HTTP client takes "auto", null, or the id of a lock factory, got false.'];
        yield 'a negative margin' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => $grant, 'margin' => -1]]], 'The value -1 is too small for path "security_oauth.http_clients.api.client.margin".'];
        yield 'a zero default lifetime' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => $grant, 'default_lifetime' => 0]]], 'The value 0 is too small for path "security_oauth.http_clients.api.client.default_lifetime".'];
    }

    public function testRefusesAnEmptyTokenEndpoint()
    {
        $this->expectException(DependencyInjectionInvalidArgumentException::class);
        $this->expectExceptionMessage('The "security_oauth.clients.app.token_endpoint" option cannot be empty.');

        self::load(['clients' => ['app' => self::client(['token_endpoint' => ''])]]);
    }

    public function testRefusesAnEmptyIssuer()
    {
        $this->expectException(DependencyInjectionInvalidArgumentException::class);
        $this->expectExceptionMessage('The "security_oauth.clients.app.issuer" option cannot be empty.');

        self::load(['clients' => ['app' => self::client(['issuer' => ''])]]);
    }

    public function testRefusesAnEmptyBaseUri()
    {
        $this->expectException(DependencyInjectionInvalidArgumentException::class);
        $this->expectExceptionMessage('The "security_oauth.http_clients.api.client.base_uri" option cannot be empty.');

        self::load(['http_clients' => ['api.client' => ['base_uri' => '', 'token_provider' => 'app.token_provider']]]);
    }

    #[DataProvider('provideConfigurationsWithASecret')]
    public function testNamesNoSecretWhenRefusingAConfiguration(array $clientAuthentication)
    {
        try {
            self::process(['clients' => ['app' => self::client(['client_authentication' => $clientAuthentication])]]);
            $this->fail('The configuration should have been refused.');
        } catch (InvalidConfigurationException $e) {
            $this->assertStringNotContainsString('very-secret', $e->getMessage());
        }
    }

    public static function provideConfigurationsWithASecret(): iterable
    {
        yield 'two methods' => [['client_secret_basic' => 'very-secret', 'client_secret_post' => 'very-secret']];
        yield 'a string for a method of your own' => [['acme' => 'very-secret']];
        yield 'a list' => [['very-secret']];
        yield 'an algorithm next to a secret' => [['client_secret_jwt' => ['secret' => 'very-secret', 'algorithm' => 'RS256']]];
        yield 'a lifetime next to a key' => [['private_key_jwt' => ['key' => 'very-secret', 'lifetime' => 0]]];
        yield 'a secret of another type' => [['client_secret_basic' => ['secret' => ['very-secret']]]];
    }

    public function testRegistersTheServicesOfAClient()
    {
        $container = self::load([
            'clients' => ['billing' => self::client(['client_authentication' => ['client_secret_basic' => 'secret'], 'http_client' => 'billing.http_client'])],
            'http_clients' => ['invoices.client' => [
                'base_uri' => 'https://invoices.example.com/v1/',
                'client' => 'billing',
                'grant' => ['client_credentials' => ['scopes' => ['invoices:read'], 'resources' => ['https://invoices.example.com/'], 'parameters' => ['audience' => 'invoices']]],
                'http_client' => 'invoices.http_client',
                'margin' => 30,
                'default_lifetime' => 3600,
            ]],
        ]);

        $clock = new Reference('clock', ContainerInterface::NULL_ON_INVALID_REFERENCE);

        $tokenEndpoint = $container->getDefinition('security_oauth.client.billing');
        $this->assertSame(TokenEndpoint::class, $tokenEndpoint->getClass());
        $this->assertEquals([
            new Reference('billing.http_client'),
            self::TOKEN_ENDPOINT,
            'client',
            new Reference('security_oauth.client_authentication.billing'),
            new Reference('security_oauth.token_type.billing'),
            [],
            $clock,
        ], $tokenEndpoint->getArguments());

        self::assertType($container, 'security_oauth.client_authentication.billing', ClientAuthenticationInterface::class, ['client_secret_basic', ['secret' => 'secret'], null], 'security_oauth.client_authentication_factory', 'security_oauth.clients.billing.client_authentication');
        self::assertType($container, 'security_oauth.token_type.billing', AccessTokenTypeInterface::class, ['bearer', []], 'security_oauth.access_token_type_factory', 'security_oauth.clients.billing.token_type');
        self::assertType($container, 'security_oauth.grant.invoices.client', GrantInterface::class, ['client_credentials', ['scopes' => ['invoices:read'], 'resources' => ['https://invoices.example.com/'], 'parameters' => ['audience' => 'invoices']]], 'security_oauth.grant_factory', 'security_oauth.http_clients.invoices.client.grant');

        $tokenProvider = $container->getDefinition('security_oauth.token_provider.invoices.client');
        $this->assertSame(TokenProvider::class, $tokenProvider->getClass());
        $this->assertEquals([
            new Reference('security_oauth.client.billing'),
            new Reference('security_oauth.grant.invoices.client'),
            new Reference('cache.oauth'),
            new Reference('lock.factory', ContainerInterface::NULL_ON_INVALID_REFERENCE),
            30,
            $clock,
            3600,
        ], $tokenProvider->getArguments());

        $httpClient = $container->getDefinition('invoices.client');
        $this->assertSame(AccessTokenHttpClient::class, $httpClient->getClass());
        $this->assertEquals([
            new Reference('invoices.http_client'),
            new Reference('security_oauth.token_provider.invoices.client'),
            'https://invoices.example.com/v1/',
            new Reference('security_oauth.token_type.billing'),
        ], $httpClient->getArguments());

        $this->assertSame('invoices.client', (string) $container->getAlias(HttpClientInterface::class.' $invoicesClient'));
        $this->assertSame('invoices.client', (string) $container->getAlias('.'.HttpClientInterface::class.' $invoices.client'));
    }

    public function testRegistersTheFactoriesOfTheTypesThisPackageShips()
    {
        $container = self::load(['clients' => ['app' => self::client()]]);
        $clock = new Reference('clock', ContainerInterface::NULL_ON_INVALID_REFERENCE);

        $factories = [
            'security_oauth.factory.access_token_type' => [AccessTokenTypeFactory::class, 'security_oauth.access_token_type_factory', ['bearer', 'dpop']],
            'security_oauth.factory.client_authentication' => [ClientAuthenticationFactory::class, 'security_oauth.client_authentication_factory', ['client_secret_basic', 'client_secret_post', 'none', 'client_secret_jwt', 'private_key_jwt', 'tls_client_auth', 'self_signed_tls_client_auth']],
            'security_oauth.factory.grant' => [GrantFactory::class, 'security_oauth.grant_factory', ['client_credentials', 'jwt_bearer']],
        ];

        foreach ($factories as $id => [$class, $tag, $types]) {
            $factory = $container->getDefinition($id);
            $this->assertSame($class, $factory->getClass());
            $this->assertEquals([$clock], $factory->getArguments());
            $this->assertSame([$tag => array_map(static fn (string $type): array => ['type' => $type], $types)], $factory->getTags());
        }
    }

    public function testAutoconfiguresTheFactories()
    {
        $instanceof = self::load([])->getAutoconfiguredInstanceof();

        $this->assertSame(['security_oauth.access_token_type_factory' => [[]]], $instanceof[AccessTokenTypeFactoryInterface::class]->getTags());
        $this->assertSame(['security_oauth.client_authentication_factory' => [[]]], $instanceof[ClientAuthenticationFactoryInterface::class]->getTags());
        $this->assertSame(['security_oauth.grant_factory' => [[]]], $instanceof[GrantFactoryInterface::class]->getTags());
    }

    public function testRegistersTheCachePoolWhenATokenProviderUsesIt()
    {
        $container = self::load([
            'clients' => ['app' => self::client()],
            'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['client_credentials' => []]]],
        ]);
        $container->register('cache.app', ArrayAdapter::class);

        $this->assertFalse($container->hasDefinition('cache.oauth'));
        (new SecurityOAuthBundle())->build($container);
        $passes = array_filter($container->getCompilerPassConfig()->getBeforeOptimizationPasses(), static fn (CompilerPassInterface $pass): bool => $pass instanceof RegisterTokenPoolPass);
        $this->assertCount(1, $passes);
        reset($passes)->process($container);

        $pool = $container->getDefinition('cache.oauth');
        $this->assertInstanceOf(ChildDefinition::class, $pool);
        $this->assertSame('cache.app', $pool->getParent());
        $this->assertFalse($pool->isPublic());
        $this->assertSame([
            'cache.pool' => [[]],
            'kernel.test_state' => [['method' => 'clear']],
        ], $pool->getTags());
    }

    public function testRegistersNoCachePoolWhenNoTokenProviderUsesIt()
    {
        $container = self::compile([
            'clients' => ['app' => self::client()],
            'http_clients' => [
                'api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['client_credentials' => []], 'pool' => 'cache.redis'],
                'other.client' => ['base_uri' => 'https://other.example.com/', 'token_provider' => 'app.token_provider'],
            ],
        ], static function (ContainerBuilder $container): void {
            $container->register('cache.redis', ArrayAdapter::class);
            $container->register('app.token_provider', TokenProviderInterface::class)->setSynthetic(true);
        });

        $this->assertFalse($container->hasDefinition('cache.oauth'));
        $this->assertSame($container->get('cache.redis'), self::read($container->get('security_oauth.token_provider.api.client'), 'pool'));
    }

    public function testRegistersTheMetadataOfTheIssuerOfAClientWithoutTokenEndpoint()
    {
        $container = self::load(['clients' => ['app' => self::client(['token_endpoint' => null, 'issuer' => self::ISSUER, 'http_client' => 'app.http_client'])]]);

        $metadata = $container->getDefinition('security_oauth.client.app')->getArgument(1);
        $this->assertInstanceOf(Definition::class, $metadata);
        $this->assertSame(AuthorizationServerMetadata::class, $metadata->getClass());
        $this->assertEquals([new Reference('app.http_client'), new Reference('cache.oauth'), self::ISSUER], $metadata->getArguments());
    }

    public function testReadsTheTokenEndpointFromTheMetadataOfTheIssuer()
    {
        $container = self::compile([
            'clients' => ['app' => self::client(['token_endpoint' => null, 'issuer' => self::ISSUER, 'http_client' => 'test.auth_http_client'])],
            'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['client_credentials' => []], 'http_client' => 'test.api_http_client']],
        ], static function (ContainerBuilder $container): void {
            $container->register('test.auth_http_client', HttpClientInterface::class)->setSynthetic(true);
            $container->register('test.api_http_client', HttpClientInterface::class)->setSynthetic(true);
        });

        $requests = [];
        $container->set('test.auth_http_client', self::createAuthorizationServer($requests));
        $container->set('test.api_http_client', new MockHttpClient(new MockResponse('ok')));

        $this->assertSame('ok', $container->get('api.client')->request('GET', 'items')->getContent());
        $this->assertSame([['GET', self::METADATA_URL], ['POST', self::ANNOUNCED_TOKEN_ENDPOINT]], array_map(static fn (array $request): array => [$request[0], $request[1]], $requests));
        $this->assertInstanceOf(ArrayAdapter::class, $container->get('cache.oauth'));
        $this->assertNotSame([], array_filter($container->get('cache.oauth')->getValues()));
    }

    /**
     * The configuration is authoritative: a token endpoint is used as given, whatever the metadata of the issuer announces.
     */
    public function testReadsNoMetadataWhenTheTokenEndpointIsGiven()
    {
        $container = self::compile([
            'clients' => ['app' => self::client(['issuer' => self::ISSUER, 'http_client' => 'test.auth_http_client'])],
            'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['client_credentials' => []], 'http_client' => 'test.api_http_client', 'pool' => 'cache.app']],
        ], static function (ContainerBuilder $container): void {
            $container->register('test.auth_http_client', HttpClientInterface::class)->setSynthetic(true);
            $container->register('test.api_http_client', HttpClientInterface::class)->setSynthetic(true);
        });

        $requests = [];
        $container->set('test.auth_http_client', self::createAuthorizationServer($requests));
        $container->set('test.api_http_client', new MockHttpClient(new MockResponse('ok')));

        $this->assertSame('ok', $container->get('api.client')->request('GET', 'items')->getContent());
        $this->assertSame([['POST', self::TOKEN_ENDPOINT]], array_map(static fn (array $request): array => [$request[0], $request[1]], $requests));
        $this->assertSame(self::TOKEN_ENDPOINT, $container->getDefinition('security_oauth.client.app')->getArgument(1));
        $this->assertNull($container->get('security_oauth.client.app')->getMetadata());
        $this->assertFalse($container->has('cache.oauth'));
    }

    public function testReadsTheMetadataOfAnEnvVarIssuerAtRuntime()
    {
        $dumped = self::dump(self::compile(['clients' => ['app' => self::client(['token_endpoint' => null, 'issuer' => '%env(OAUTH_ISSUER)%', 'http_client' => 'test.auth_http_client'])]], static function (ContainerBuilder $container): void {
            $container->register('test.auth_http_client', HttpClientInterface::class)->setSynthetic(true);
        }));
        $requests = [];
        $dumped->set('test.auth_http_client', self::createAuthorizationServer($requests, 'https://tenant.example.com/realms/acme'));
        $_ENV['OAUTH_ISSUER'] = 'https://tenant.example.com/realms/acme';

        try {
            $token = $dumped->get('security_oauth.client.app')->requestToken(new ClientCredentialsGrant());
        } finally {
            unset($_ENV['OAUTH_ISSUER']);
        }

        $this->assertSame('token-a', $token->getToken());
        $this->assertSame([['GET', 'https://tenant.example.com/.well-known/oauth-authorization-server/realms/acme'], ['POST', self::ANNOUNCED_TOKEN_ENDPOINT]], array_map(static fn (array $request): array => [$request[0], $request[1]], $requests));
    }

    public function testRefusesAnEnvVarIssuerOfTheMetadataThatIsNotAnIssuerIdentifierAtRuntime()
    {
        $dumped = self::dump(self::compile(['clients' => ['app' => self::client(['token_endpoint' => null, 'issuer' => '%env(OAUTH_ISSUER)%', 'http_client' => 'test.auth_http_client'])]], static function (ContainerBuilder $container): void {
            $container->register('test.auth_http_client', HttpClientInterface::class)->setSynthetic(true);
        }));
        $dumped->set('test.auth_http_client', new MockHttpClient());
        $_ENV['OAUTH_ISSUER'] = 'https://auth.example.com/?tenant=acme';

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The OAuth issuer "https://auth.example.com/?tenant=acme" is not an issuer identifier, an HTTPS URL without query nor fragment (RFC 8414, Section 2).');

        try {
            $dumped->get('security_oauth.client.app');
        } finally {
            unset($_ENV['OAUTH_ISSUER']);
        }
    }

    /**
     * A grant without "audience" names the token endpoint, the one read from the metadata, while the token is kept under the issuer and the metadata URL.
     */
    #[RequiresPhpExtension('openssl')]
    public function testAJwtBearerGrantWithoutTokenEndpointNamesTheTokenEndpointOfTheMetadata()
    {
        $container = self::compile([
            'clients' => ['google' => self::client(['token_endpoint' => null, 'issuer' => self::ISSUER, 'client_authentication' => 'none', 'http_client' => 'test.auth_http_client'])],
            'http_clients' => ['gmail.client' => [
                'base_uri' => 'https://gmail.googleapis.com/',
                'client' => 'google',
                'grant' => ['jwt_bearer' => ['key' => json_encode(self::JWK), 'algorithm' => 'ES256', 'issuer' => 'sa@project.iam.gserviceaccount.com']],
                'http_client' => 'test.api_http_client',
            ]],
        ], static function (ContainerBuilder $container): void {
            $container->register('test.auth_http_client', HttpClientInterface::class)->setSynthetic(true);
            $container->register('test.api_http_client', HttpClientInterface::class)->setSynthetic(true);
        });

        $requests = [];
        $container->set('test.auth_http_client', self::createAuthorizationServer($requests));
        $container->set('test.api_http_client', new MockHttpClient(new MockResponse('ok')));

        $this->assertSame('ok', $container->get('gmail.client')->request('GET', 'gmail/v1/users/me/messages')->getContent());
        $this->assertSame(['GET', 'POST'], array_column($requests, 0));
        parse_str($requests[1][2], $body);
        $this->assertSame(self::ANNOUNCED_TOKEN_ENDPOINT, $requests[1][1]);
        $this->assertSame(JwtBearerGrant::GRANT_TYPE, $body['grant_type']);
        $this->assertSame(self::ANNOUNCED_TOKEN_ENDPOINT, self::decodeJwt($body['assertion'], 1)['aud']);
    }

    public function testRegistersNothingWithoutConfiguration()
    {
        $container = self::load([]);

        $this->assertSame([], array_filter(array_keys($container->getDefinitions()), static fn (string $id): bool => 'service_container' !== $id));
    }

    public function testRegistersAnHttpClientPresentingTheTokensOfATokenProvider()
    {
        $container = self::load(['http_clients' => [
            'firebase.client' => ['base_uri' => 'https://fcm.googleapis.com/', 'token_provider' => 'app.token_provider', 'token_type' => 'app.token_type'],
            'other.client' => ['base_uri' => 'https://other.example.com/', 'token_provider' => 'app.token_provider'],
        ]]);

        $this->assertEquals([
            new Reference('http_client'),
            new Reference('app.token_provider'),
            'https://fcm.googleapis.com/',
            new Reference('app.token_type'),
        ], $container->getDefinition('firebase.client')->getArguments());
        $this->assertNull($container->getDefinition('other.client')->getArgument(3));
        $this->assertFalse($container->hasDefinition('security_oauth.token_provider.firebase.client'));
        $this->assertFalse($container->hasDefinition('cache.oauth'));
    }

    #[DataProvider('provideClientAuthenticationServices')]
    public function testBuildsEachClientAuthentication(array $config, string $class)
    {
        $container = self::compile(['clients' => ['app' => self::client($config)]]);

        $clientAuthentication = self::read($container->get('security_oauth.client.app'), 'clientAuthentication');
        $this->assertInstanceOf($class, $clientAuthentication);
        $this->assertSame($clientAuthentication, $container->get('security_oauth.client_authentication.app'));
    }

    public static function provideClientAuthenticationServices(): iterable
    {
        $key = json_encode(self::JWK);

        yield 'client_secret_basic' => [['client_authentication' => ['client_secret_basic' => 'secret']], ClientSecretBasic::class];
        yield 'client_secret_post' => [['client_authentication' => ['client_secret_post' => ['secret' => 'secret']]], ClientSecretPost::class];
        yield 'none' => [['client_authentication' => 'none'], NoClientAuthentication::class];
        yield 'tls_client_auth' => [['client_authentication' => 'tls_client_auth', 'client_certificate' => '/path/to/client.pem'], TlsClientAuth::class];
        yield 'self_signed_tls_client_auth' => [['client_authentication' => ['self_signed_tls_client_auth' => null], 'client_certificate' => '/path/to/client.pem'], SelfSignedTlsClientAuth::class];
        yield 'client_secret_jwt' => [['client_authentication' => ['client_secret_jwt' => 'a-client-secret-of-thirty-two-by'], 'issuer' => self::ISSUER], ClientSecretJwt::class];
        yield 'private_key_jwt' => [['client_authentication' => ['private_key_jwt' => ['key' => $key, 'algorithm' => 'ES256']], 'issuer' => self::ISSUER], PrivateKeyJwt::class];
    }

    /**
     * RFC 10070, Section 4: the audience of a client assertion is the issuer identifier and nothing else.
     */
    #[DataProvider('provideAssertionMethods')]
    #[RequiresPhpExtension('openssl')]
    public function testBuildsAnAssertionNamingTheIssuer(array $clientAuthentication)
    {
        $container = self::compile(['clients' => ['app' => self::client(['client_authentication' => $clientAuthentication, 'issuer' => self::ISSUER])]]);

        $assertion = $container->get('security_oauth.client_authentication.app')->authenticate('client', self::TOKEN_ENDPOINT, [])['body']['client_assertion'];

        $this->assertSame(self::ISSUER, self::decodeJwt($assertion, 1)['aud']);
        $this->assertSame('client-authentication+jwt', self::decodeJwt($assertion, 0)['typ']);
    }

    public static function provideAssertionMethods(): iterable
    {
        yield 'client_secret_jwt' => [['client_secret_jwt' => 'a-client-secret-of-thirty-two-by']];
        yield 'private_key_jwt' => [['private_key_jwt' => ['key' => json_encode(self::JWK), 'algorithm' => 'ES256']]];
    }

    public function testBuildsAClientAuthenticationFromItsShortForm()
    {
        $container = self::compile(['clients' => ['app' => self::client(['client_authentication' => ['client_secret_basic' => 'secret']])]]);

        $this->assertSame('client:secret', $container->get('security_oauth.client_authentication.app')->authenticate('client', self::TOKEN_ENDPOINT, [])['auth_basic']);
    }

    public function testPresentsTheClientCertificate()
    {
        $container = self::load(['clients' => ['app' => self::client(['client_authentication' => 'tls_client_auth', 'client_certificate' => ['certificate' => '/path/to/client.pem', 'key' => '/path/to/client.key', 'passphrase' => 'pass']])]]);

        $this->assertSame(['local_cert' => '/path/to/client.pem', 'local_pk' => '/path/to/client.key', 'passphrase' => 'pass'], $container->getDefinition('security_oauth.client.app')->getArgument(5));
    }

    public function testBuildsADpopTokenTypeFromItsShortForm()
    {
        $container = self::compile(['clients' => ['app' => self::client(['token_type' => ['dpop' => json_encode(self::JWK)]])]]);

        $tokenType = $container->get('security_oauth.token_type.app');
        $this->assertInstanceOf(DpopTokenType::class, $tokenType);
        $this->assertSame(['jkt' => (new JWK(self::JWK))->thumbprint('sha256')], $tokenType->getConfirmation());
    }

    public function testBuildsAJwtBearerGrant()
    {
        $container = self::compile([
            'clients' => ['google' => self::client()],
            'http_clients' => ['gmail.client' => ['base_uri' => 'https://gmail.googleapis.com/', 'client' => 'google', 'grant' => ['jwt_bearer' => [
                'key' => json_encode(self::JWK),
                'issuer' => 'sa@project.iam.gserviceaccount.com',
                'subject' => 'user@example.com',
                'claims' => ['scope' => 'https://www.googleapis.com/auth/gmail.send'],
                'algorithm' => 'ES256',
                'audience' => 'https://oauth2.googleapis.com/token',
            ]]]],
        ]);

        $grant = self::read($container->get('security_oauth.token_provider.gmail.client'), 'grant');
        $this->assertInstanceOf(JwtBearerGrant::class, $grant);
        $this->assertSame(['assertion' => ['iss' => 'sa@project.iam.gserviceaccount.com', 'sub' => 'user@example.com', 'aud' => 'https://oauth2.googleapis.com/token', 'scope' => 'https://www.googleapis.com/auth/gmail.send']], $grant->getStableParameters(self::TOKEN_ENDPOINT));
    }

    public function testBuildsEachTypeWithTheFactoryOfTheApplication()
    {
        $container = self::compile([
            'clients' => [
                'app' => self::client(['client_authentication' => ['acme_auth' => ['region' => 'eu']], 'token_type' => ['acme_token' => ['proof' => 'none']]]),
                'other' => self::client(),
            ],
            'http_clients' => [
                'api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['acme_one' => ['audience' => 'api']]],
                'other.client' => ['base_uri' => 'https://other.example.com/', 'client' => 'other', 'grant' => 'client_credentials'],
            ],
        ], self::registerFactoriesOfTheApplication(...));

        $httpClient = $container->get('api.client');
        $tokenProvider = $container->get('security_oauth.token_provider.api.client');
        $tokenEndpoint = $container->get('security_oauth.client.app');
        $otherTokenProvider = $container->get('security_oauth.token_provider.other.client');
        $otherTokenEndpoint = $container->get('security_oauth.client.other');
        $tokenTypeFactory = $container->get('test.token_type_factory');
        $clientAuthenticationFactory = $container->get('test.client_authentication_factory');
        $grantFactory = $container->get('test.grant_factory');

        $this->assertSame([['acme_token', ['proof' => 'none']]], $tokenTypeFactory->calls);
        $this->assertSame($tokenTypeFactory->created[0], $tokenEndpoint->getAccessTokenType());
        $this->assertSame($tokenTypeFactory->created[0], self::read($httpClient, 'accessTokenType'));

        $this->assertSame([['acme_auth', ['region' => 'eu'], null]], $clientAuthenticationFactory->calls);
        $this->assertSame($clientAuthenticationFactory->created[0], self::read($tokenEndpoint, 'clientAuthentication'));

        $this->assertSame([['acme_one', ['audience' => 'api']]], $grantFactory->calls);
        $this->assertSame($grantFactory->created[0], self::read($tokenProvider, 'grant'));

        $this->assertInstanceOf(BearerTokenType::class, $otherTokenEndpoint->getAccessTokenType());
        $this->assertInstanceOf(ClientSecretBasic::class, self::read($otherTokenEndpoint, 'clientAuthentication'));
        $this->assertInstanceOf(ClientCredentialsGrant::class, self::read($otherTokenProvider, 'grant'));
        $this->assertSame([], $container->findTaggedServiceIds('security_oauth.type'));
    }

    public function testGivesTheIssuerToTheFactoryOfTheApplication()
    {
        $container = self::compile([
            'clients' => ['app' => self::client(['client_authentication' => ['acme_auth' => ['region' => 'eu']], 'issuer' => self::ISSUER])],
        ], self::registerFactoriesOfTheApplication(...));

        $container->get('security_oauth.client.app');

        $this->assertSame([['acme_auth', ['region' => 'eu'], self::ISSUER]], $container->get('test.client_authentication_factory')->calls);
    }

    public function testBuildsTwoTypesWithOneFactory()
    {
        $container = self::compile([
            'clients' => ['app' => self::client()],
            'http_clients' => [
                'one.client' => ['base_uri' => 'https://one.example.com/', 'client' => 'app', 'grant' => 'acme_one'],
                'two.client' => ['base_uri' => 'https://two.example.com/', 'client' => 'app', 'grant' => ['acme_two' => ['audience' => 'two']]],
            ],
        ], self::registerFactoriesOfTheApplication(...));

        $one = self::read($container->get('security_oauth.token_provider.one.client'), 'grant');
        $two = self::read($container->get('security_oauth.token_provider.two.client'), 'grant');

        $this->assertSame([['acme_one', []], ['acme_two', ['audience' => 'two']]], $container->get('test.grant_factory')->calls);
        $this->assertSame([$one, $two], $container->get('test.grant_factory')->created);
        $this->assertSame(['scope' => 'acme_one'], $one->getParameters(self::TOKEN_ENDPOINT));
        $this->assertSame(['scope' => 'acme_two'], $two->getParameters(self::TOKEN_ENDPOINT));
    }

    public function testNamesAFactoryByTheTypeAttributeOfItsTag()
    {
        $container = self::compile([
            'clients' => ['app' => self::client(['token_type' => 'acme_token'])],
        ], static function (ContainerBuilder $container): void {
            $container->register('test.token_type_factory', AccessTokenTypeFactoryOfTheApplication::class)
                ->addTag('security_oauth.access_token_type_factory', ['type' => 'acme_token']);
        });

        $tokenEndpoint = $container->get('security_oauth.client.app');
        $tokenTypeFactory = $container->get('test.token_type_factory');

        $this->assertSame([['acme_token', []]], $tokenTypeFactory->calls);
        $this->assertSame($tokenTypeFactory->created[0], $tokenEndpoint->getAccessTokenType());
    }

    #[DataProvider('provideTypesWithoutFactory')]
    public function testRefusesATypeWithoutFactory(array $config, string $message)
    {
        $this->expectException(DependencyInjectionInvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        self::compile($config);
    }

    public static function provideTypesWithoutFactory(): iterable
    {
        yield 'a token type' => [['clients' => ['app' => self::client(['token_type' => ['acme_token' => []]])]], 'The "acme_token" type of the "security_oauth.clients.app.token_type" option has no factory tagged "security_oauth.access_token_type_factory". Known types are "bearer", "dpop".'];
        yield 'a client authentication' => [['clients' => ['app' => self::client(['client_authentication' => 'acme_auth'])]], 'The "acme_auth" type of the "security_oauth.clients.app.client_authentication" option has no factory tagged "security_oauth.client_authentication_factory". Known types are "client_secret_basic", "client_secret_jwt", "client_secret_post", "none", "private_key_jwt", "self_signed_tls_client_auth", "tls_client_auth".'];
        yield 'a grant' => [['clients' => ['app' => self::client()], 'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => 'token_exchange']]], 'The "token_exchange" type of the "security_oauth.http_clients.api.client.grant" option has no factory tagged "security_oauth.grant_factory". Known types are "client_credentials", "jwt_bearer".'];
    }

    public function testListsTheTypesOfTheApplicationWhenRefusingATypeWithoutFactory()
    {
        $this->expectException(DependencyInjectionInvalidArgumentException::class);
        $this->expectExceptionMessage('Known types are "acme_one", "acme_two", "client_credentials", "jwt_bearer".');

        self::compile([
            'clients' => ['app' => self::client()],
            'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => 'acme_three']],
        ], self::registerFactoriesOfTheApplication(...));
    }

    public function testRefusesTwoFactoriesOfTheSameType()
    {
        $this->expectException(DependencyInjectionInvalidArgumentException::class);
        $this->expectExceptionMessage('The "test.token_type_factory" and "security_oauth.factory.access_token_type" services are both tagged "security_oauth.access_token_type_factory" with the "dpop" type.');

        self::compile(['clients' => ['app' => self::client()]], static function (ContainerBuilder $container): void {
            $container->register('test.token_type_factory', AccessTokenTypeFactoryOfTheApplication::class)
                ->addTag('security_oauth.access_token_type_factory', ['type' => 'dpop']);
        });
    }

    public function testRefusesTwoFactoriesOfTheSameTypeThatNoTypeUses()
    {
        $this->expectException(DependencyInjectionInvalidArgumentException::class);
        $this->expectExceptionMessage('services are both tagged "security_oauth.grant_factory" with the "acme_one" type.');

        self::compile([], static function (ContainerBuilder $container): void {
            self::registerFactoriesOfTheApplication($container);
            $container->register('test.other_grant_factory', GrantFactoryOfTheApplication::class)->setAutoconfigured(true);
        });
    }

    public function testReadsTheTagsOfTheFactoriesThatNoTypeUses()
    {
        $tags = ['security_oauth.access_token_type_factory', 'security_oauth.client_authentication_factory', 'security_oauth.grant_factory'];

        $container = self::compile([], self::registerFactoriesOfTheApplication(...));

        $this->assertSame($tags, array_values(array_intersect($tags, $container->findTags())));
        $this->assertSame([], array_values(array_intersect($tags, $container->findUnusedTags())));
    }

    public function testReadsTheEnvVarsOfTheOptionsAtRuntime()
    {
        $container = self::compile([
            'clients' => [
                'app' => self::client(['client_authentication' => ['acme_auth' => ['secret' => '%env(OAUTH_ACME_SECRET)%']], 'http_client' => 'test.auth_http_client']),
                'shipped' => self::client(['client_authentication' => ['client_secret_basic' => '%env(OAUTH_CLIENT_SECRET)%'], 'token_type' => ['dpop' => '%env(OAUTH_DPOP_KEY)%'], 'http_client' => 'test.auth_http_client']),
            ],
        ], static function (ContainerBuilder $container): void {
            self::registerFactoriesOfTheApplication($container);
            $container->register('test.auth_http_client', HttpClientInterface::class)->setSynthetic(true);
        });

        $class = 'SecurityOAuthBundleTestContainer'.bin2hex(random_bytes(8));
        eval('?>'.(new PhpDumper($container))->dump(['class' => $class]));
        $dumped = new $class();
        $dumped->set('test.auth_http_client', new MockHttpClient());
        $_ENV['OAUTH_ACME_SECRET'] = 'secret-read-at-runtime';
        $_ENV['OAUTH_CLIENT_SECRET'] = 'client-secret-read-at-runtime';
        $_ENV['OAUTH_DPOP_KEY'] = json_encode(self::JWK);

        try {
            $dumped->get('security_oauth.client.app');
            $shipped = $dumped->get('security_oauth.client.shipped');
        } finally {
            unset($_ENV['OAUTH_ACME_SECRET'], $_ENV['OAUTH_CLIENT_SECRET'], $_ENV['OAUTH_DPOP_KEY']);
        }

        $this->assertSame([['acme_auth', ['secret' => 'secret-read-at-runtime'], null]], $dumped->get('test.client_authentication_factory')->calls);
        $this->assertSame('client:client-secret-read-at-runtime', self::read($shipped, 'clientAuthentication')->authenticate('client', self::TOKEN_ENDPOINT, [])['auth_basic']);
        $tokenType = $shipped->getAccessTokenType();
        $this->assertInstanceOf(DpopTokenType::class, $tokenType);
        $this->assertSame(['jkt' => (new JWK(self::JWK))->thumbprint('sha256')], $tokenType->getConfirmation());
    }

    #[RequiresPhpExtension('openssl')]
    public function testReadsAnEnvVarIssuerAtRuntime()
    {
        $container = self::compile([
            'clients' => [
                'app' => self::client(['client_authentication' => ['acme_auth' => []], 'issuer' => '%env(OAUTH_ISSUER)%', 'http_client' => 'test.auth_http_client']),
                'shipped' => self::client(['client_authentication' => ['private_key_jwt' => ['key' => json_encode(self::JWK), 'algorithm' => 'ES256']], 'issuer' => '%env(OAUTH_ISSUER)%', 'http_client' => 'test.auth_http_client']),
            ],
        ], static function (ContainerBuilder $container): void {
            self::registerFactoriesOfTheApplication($container);
            $container->register('test.auth_http_client', HttpClientInterface::class)->setSynthetic(true);
        });

        $dumped = self::dump($container);
        $dumped->set('test.auth_http_client', new MockHttpClient());
        $_ENV['OAUTH_ISSUER'] = 'https://tenant.example.com/realms/acme';

        try {
            $dumped->get('security_oauth.client.app');
            $assertion = $dumped->get('security_oauth.client_authentication.shipped')->authenticate('client', self::TOKEN_ENDPOINT, [])['body']['client_assertion'];
        } finally {
            unset($_ENV['OAUTH_ISSUER']);
        }

        $this->assertSame([['acme_auth', [], 'https://tenant.example.com/realms/acme']], $dumped->get('test.client_authentication_factory')->calls);
        $this->assertSame('https://tenant.example.com/realms/acme', self::decodeJwt($assertion, 1)['aud']);
    }

    /**
     * An env var is not a URL while the container compiles, so the issuer it gives is checked when the assertion is built.
     */
    #[DataProvider('provideEnvVarIssuersThatAreNotIssuerIdentifiers')]
    public function testRefusesAnEnvVarIssuerThatIsNotAnIssuerIdentifierAtRuntime(string $issuer, string $message)
    {
        $dumped = self::dump(self::compile(['clients' => ['app' => self::client(['client_authentication' => ['client_secret_jwt' => 'a-client-secret-of-thirty-two-by'], 'issuer' => '%env(OAUTH_ISSUER)%', 'http_client' => 'test.auth_http_client'])]], static function (ContainerBuilder $container): void {
            $container->register('test.auth_http_client', HttpClientInterface::class)->setSynthetic(true);
        }));
        $_ENV['OAUTH_ISSUER'] = $issuer;

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        try {
            $dumped->get('security_oauth.client_authentication.app');
        } finally {
            unset($_ENV['OAUTH_ISSUER']);
        }
    }

    public static function provideEnvVarIssuersThatAreNotIssuerIdentifiers(): iterable
    {
        yield 'empty' => ['', 'The OAuth issuer "" is not an issuer identifier, an HTTPS URL without query nor fragment (RFC 8414, Section 2).'];
        yield 'relative' => ['auth.example.com', 'The OAuth issuer "auth.example.com" is not an issuer identifier'];
        yield 'HTTP' => ['http://auth.example.com', 'The OAuth issuer "http://auth.example.com" is not an issuer identifier'];
        yield 'with a query' => ['https://auth.example.com/?tenant=acme', 'The OAuth issuer "https://auth.example.com/?tenant=acme" is not an issuer identifier'];
        yield 'with a fragment' => ['https://auth.example.com/#acme', 'The OAuth issuer "https://auth.example.com/#acme" is not an issuer identifier'];
    }

    #[RequiresPhpExtension('openssl')]
    public function testSharesTheTokenTypeOfAClientBetweenItsTokenEndpointAndItsHttpClients()
    {
        $container = self::compile([
            'clients' => ['app' => self::client(['token_type' => ['dpop' => ['key' => json_encode(self::JWK)]]])],
            'http_clients' => [
                'api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['client_credentials' => []]],
                'other.client' => ['base_uri' => 'https://other.example.com/', 'client' => 'app', 'grant' => ['client_credentials' => ['scopes' => ['read']]]],
            ],
        ]);

        $tokenEndpoint = $container->get('security_oauth.client.app');
        $tokenType = $tokenEndpoint->getAccessTokenType();

        $this->assertInstanceOf(DpopTokenType::class, $tokenType);
        $this->assertSame($tokenType, $container->get('security_oauth.token_type.app'));

        foreach (['api.client', 'other.client'] as $id) {
            $this->assertSame($tokenType, self::read($container->get($id), 'accessTokenType'));
            $this->assertSame($tokenEndpoint, self::read($container->get('security_oauth.token_provider.'.$id), 'tokenEndpoint'));
        }
    }

    public function testPresentsBearerTokensWithoutTokenType()
    {
        $container = self::compile([
            'clients' => ['app' => self::client()],
            'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['client_credentials' => []]]],
        ]);

        $this->assertInstanceOf(BearerTokenType::class, self::read($container->get('api.client'), 'accessTokenType'));
        $this->assertSame(self::read($container->get('api.client'), 'accessTokenType'), $container->get('security_oauth.client.app')->getAccessTokenType());
    }

    public function testKeepsTheTokensInTheCachePoolOfTheBundle()
    {
        $container = self::compile([
            'clients' => ['app' => self::client()],
            'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['client_credentials' => []]]],
        ]);

        $pool = $container->get('cache.oauth');

        $this->assertInstanceOf(ArrayAdapter::class, $pool);
        $this->assertNotSame($container->get('cache.app'), $pool);
        $this->assertSame($pool, self::read($container->get('security_oauth.token_provider.api.client'), 'pool'));
    }

    public function testKeepsTheTokensInTheConfiguredCachePool()
    {
        $container = self::compile([
            'clients' => ['app' => self::client()],
            'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['client_credentials' => []], 'pool' => 'app.pool']],
        ], static function (ContainerBuilder $container): void {
            $container->register('app.pool', ArrayAdapter::class);
        });

        $this->assertSame($container->get('app.pool'), self::read($container->get('security_oauth.token_provider.api.client'), 'pool'));
    }

    public function testLocksWithTheLockFactoryOfTheLockComponentByDefault()
    {
        $container = self::compile([
            'clients' => ['app' => self::client()],
            'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['client_credentials' => []]]],
        ], self::registerLockFactory(...));

        $this->assertSame($container->get('lock.factory'), self::read($container->get('security_oauth.token_provider.api.client'), 'lockFactory'));
    }

    public function testLocksWithNothingByDefaultWithoutTheLockComponent()
    {
        $container = self::compile([
            'clients' => ['app' => self::client()],
            'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['client_credentials' => []]]],
        ]);

        $this->assertNull(self::read($container->get('security_oauth.token_provider.api.client'), 'lockFactory'));
    }

    public function testLocksWithNothingWhenTheLockIsDisabled()
    {
        $container = self::compile([
            'clients' => ['app' => self::client()],
            'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['client_credentials' => []], 'lock_factory' => null]],
        ], self::registerLockFactory(...));

        $this->assertNull(self::read($container->get('security_oauth.token_provider.api.client'), 'lockFactory'));
    }

    public function testLocksWithTheConfiguredLockFactory()
    {
        $container = self::compile([
            'clients' => ['app' => self::client()],
            'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['client_credentials' => []], 'lock_factory' => 'app.lock_factory']],
        ], static function (ContainerBuilder $container): void {
            self::registerLockFactory($container);
            $container->register('app.lock_factory', LockFactory::class)->setArguments([new Definition(InMemoryStore::class)]);
        });

        $this->assertSame($container->get('app.lock_factory'), self::read($container->get('security_oauth.token_provider.api.client'), 'lockFactory'));
    }

    public function testAutowiresAnHttpClientByItsId()
    {
        $container = self::compile([
            'clients' => ['app' => self::client()],
            'http_clients' => ['invoices.client' => ['base_uri' => 'https://invoices.example.com/', 'client' => 'app', 'grant' => ['client_credentials' => []]]],
        ], static function (ContainerBuilder $container): void {
            $container->register('test.consumer', OAuthHttpClientConsumer::class)->setAutowired(true)->setPublic(true);
        });

        $this->assertSame($container->get('invoices.client'), $container->get('test.consumer')->client);
    }

    public function testLeavesAnEnvVarBaseUriToTheHttpClient()
    {
        $_ENV['OAUTH_TOKEN_ENDPOINT'] = self::TOKEN_ENDPOINT;
        $_ENV['OAUTH_BASE_URI'] = 'http://api.example.com/';
        $_ENV['OAUTH_API_HOST'] = 'api.example.com';

        try {
            $container = self::compile([
                'clients' => ['app' => self::client(['token_endpoint' => '%env(OAUTH_TOKEN_ENDPOINT)%'])],
                'http_clients' => [
                    'api.client' => ['base_uri' => '%env(OAUTH_BASE_URI)%', 'client' => 'app', 'grant' => ['client_credentials' => []]],
                    'other.client' => ['base_uri' => 'https://%env(OAUTH_API_HOST)%/v1/', 'client' => 'app', 'grant' => ['client_credentials' => []]],
                ],
            ], null, true);
        } finally {
            unset($_ENV['OAUTH_TOKEN_ENDPOINT'], $_ENV['OAUTH_BASE_URI'], $_ENV['OAUTH_API_HOST']);
        }

        $this->assertSame(self::TOKEN_ENDPOINT, $container->get('security_oauth.client.app')->getUrl());
        $this->assertSame('https://api.example.com/v1/', self::read($container->get('other.client'), 'baseUri'));

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The base URI "http://api.example.com/" of an "AccessTokenHttpClient" must use HTTPS');

        $container->get('api.client');
    }

    public function testRequestsATokenAndPresentsItUnderTheBaseUriOnly()
    {
        $container = self::compile([
            'clients' => ['billing' => self::client([
                'client_id' => 'billing-client',
                'client_authentication' => ['client_secret_basic' => 'secret'],
                'http_client' => 'test.auth_http_client',
            ])],
            'http_clients' => ['invoices.client' => [
                'base_uri' => 'https://invoices.example.com/v1/',
                'client' => 'billing',
                'grant' => ['client_credentials' => ['scopes' => ['invoices:read']]],
                'http_client' => 'test.api_http_client',
            ]],
        ], static function (ContainerBuilder $container): void {
            $container->register('test.auth_http_client', HttpClientInterface::class)->setSynthetic(true);
            $container->register('test.api_http_client', HttpClientInterface::class)->setSynthetic(true);
        });

        $tokenRequests = $apiRequests = [];
        $container->set('test.auth_http_client', new MockHttpClient(static function (string $method, string $url, array $options) use (&$tokenRequests): JsonMockResponse {
            $tokenRequests[] = [$method, $url, $options['normalized_headers']['authorization'] ?? null, $options['body']];

            return new JsonMockResponse(['access_token' => 'token-a', 'token_type' => 'Bearer', 'expires_in' => 3600]);
        }));
        $container->set('test.api_http_client', new MockHttpClient(static function (string $method, string $url, array $options) use (&$apiRequests): MockResponse {
            $apiRequests[] = [$method, $url, $options['normalized_headers']['authorization'] ?? null];

            return new MockResponse('ok');
        }));

        $client = $container->get('invoices.client');

        $this->assertSame('ok', $client->request('GET', 'invoices/42')->getContent());
        $this->assertSame('ok', $client->request('GET', 'https://invoices.example.com/v1/invoices/43')->getContent());
        $this->assertSame('ok', $client->request('GET', 'https://invoices.example.com/v2/invoices')->getContent());
        $this->assertSame('ok', $client->request('GET', 'https://evil.example.com/v1/invoices')->getContent());

        $this->assertSame([
            ['POST', self::TOKEN_ENDPOINT, ['Authorization: Basic '.base64_encode('billing-client:secret')], 'grant_type=client_credentials&client_id=billing-client&scope=invoices%3Aread'],
        ], $tokenRequests);
        $this->assertSame([
            ['GET', 'https://invoices.example.com/v1/invoices/42', ['Authorization: Bearer token-a']],
            ['GET', 'https://invoices.example.com/v1/invoices/43', ['Authorization: Bearer token-a']],
            ['GET', 'https://invoices.example.com/v2/invoices', null],
            ['GET', 'https://evil.example.com/v1/invoices', null],
        ], $apiRequests);
    }

    #[RequiresPhpExtension('openssl')]
    public function testRequestsADpopTokenAndPresentsItWithAProof()
    {
        $container = self::compile([
            'clients' => ['app' => self::client(['client_authentication' => 'none', 'token_type' => ['dpop' => json_encode(self::JWK)]])],
            'http_clients' => ['api.client' => ['base_uri' => 'https://api.example.com/', 'client' => 'app', 'grant' => ['client_credentials' => []]]],
        ]);

        $requests = [];
        $container->set('http_client', new MockHttpClient(static function (string $method, string $url, array $options) use (&$requests): MockResponse {
            $requests[] = [$url, $options['normalized_headers']['authorization'][0] ?? null, isset($options['normalized_headers']['dpop'])];

            return self::TOKEN_ENDPOINT === $url ? new JsonMockResponse(['access_token' => 'token-a', 'token_type' => 'DPoP', 'expires_in' => 3600]) : new MockResponse('ok');
        }));

        $this->assertSame('ok', $container->get('api.client')->request('GET', 'items')->getContent());
        $this->assertSame([
            [self::TOKEN_ENDPOINT, null, true],
            ['https://api.example.com/items', 'Authorization: DPoP token-a', true],
        ], $requests);
    }

    /**
     * @param array<string, mixed> ...$configs
     *
     * @return array<string, mixed>
     */
    private static function process(array ...$configs): array
    {
        $extension = (new SecurityOAuthBundle())->getContainerExtension();

        return (new Processor())->processConfiguration($extension->getConfiguration([], new ContainerBuilder()), $configs);
    }

    /**
     * @param array<string, mixed> $config
     */
    private static function load(array $config): ContainerBuilder
    {
        $container = new ContainerBuilder();
        $container->registerExtension((new SecurityOAuthBundle())->getContainerExtension());
        $container->loadFromExtension('security_oauth', $config);
        (new MergeExtensionConfigurationPass())->process($container);

        return $container;
    }

    /**
     * Compiles a bare container with every pass, in which "cache.app" is an array pool and "http_client" a mock.
     *
     * Every service is made public, so that the instances the bundle wires can be compared.
     *
     * @param array<string, mixed>              $config
     * @param ?\Closure(ContainerBuilder): void $configure
     * @param bool                              $resolveEnvPlaceholders Whether the env vars are read while the container compiles
     */
    private static function compile(array $config, ?\Closure $configure = null, bool $resolveEnvPlaceholders = false): ContainerBuilder
    {
        $container = new ContainerBuilder();
        $container->register('cache.app', ArrayAdapter::class);
        $container->register('http_client', HttpClientInterface::class)->setSynthetic(true);

        if ($configure) {
            $configure($container);
        }

        $bundle = new SecurityOAuthBundle();
        $container->registerExtension($bundle->getContainerExtension());
        $container->loadFromExtension('security_oauth', $config);
        $bundle->build($container);
        $container->addCompilerPass(new class implements CompilerPassInterface {
            public function process(ContainerBuilder $container): void
            {
                foreach ($container->getDefinitions() as $definition) {
                    $definition->setPublic(true);
                }

                foreach ($container->getAliases() as $alias) {
                    $alias->setPublic(true);
                }
            }
        }, PassConfig::TYPE_BEFORE_OPTIMIZATION);
        $container->compile($resolveEnvPlaceholders);
        $container->set('http_client', new MockHttpClient());

        return $container;
    }

    /**
     * Dumps a compiled container, so that its env vars are read when a service is built.
     */
    private static function dump(ContainerBuilder $container): ContainerInterface
    {
        $class = 'SecurityOAuthBundleTestContainer'.bin2hex(random_bytes(8));
        eval('?>'.(new PhpDumper($container))->dump(['class' => $class]));

        return new $class();
    }

    /**
     * @return array<string, mixed>
     */
    private static function decodeJwt(string $jwt, int $part): array
    {
        return json_decode(base64_decode(strtr(explode('.', $jwt)[$part], '-_', '+/')), true, 512, \JSON_THROW_ON_ERROR);
    }

    /**
     * An authorization server whose metadata announce its token endpoint, and whose token endpoint issues a bearer token.
     *
     * @param list<array{string, string, mixed}> $requests The method, the URL and the body of each request
     */
    private static function createAuthorizationServer(array &$requests, string $issuer = self::ISSUER): MockHttpClient
    {
        return new MockHttpClient(static function (string $method, string $url, array $options) use (&$requests, $issuer): MockResponse {
            $requests[] = [$method, $url, $options['body'] ?? null];

            return 'GET' === $method
                ? new JsonMockResponse(['issuer' => $issuer, 'token_endpoint' => self::ANNOUNCED_TOKEN_ENDPOINT])
                : new JsonMockResponse(['access_token' => 'token-a', 'token_type' => 'Bearer', 'expires_in' => 3600]);
        });
    }

    private static function registerFactoriesOfTheApplication(ContainerBuilder $container): void
    {
        $container->register('test.token_type_factory', AccessTokenTypeFactoryOfTheApplication::class)->setAutoconfigured(true);
        $container->register('test.client_authentication_factory', ClientAuthenticationFactoryOfTheApplication::class)->setAutoconfigured(true);
        $container->register('test.grant_factory', GrantFactoryOfTheApplication::class)->setAutoconfigured(true);
    }

    /**
     * @param list<mixed> $arguments
     */
    private static function assertType(ContainerBuilder $container, string $id, string $class, array $arguments, string $factoryTag, string $path): void
    {
        $definition = $container->getDefinition($id);

        self::assertSame($class, $definition->getClass());
        self::assertSame($arguments, $definition->getArguments());
        self::assertSame(['security_oauth.type' => [['factory_tag' => $factoryTag, 'path' => $path]]], $definition->getTags());
        self::assertNull($definition->getFactory());
    }

    private static function registerLockFactory(ContainerBuilder $container): void
    {
        $container->register('lock.factory', LockFactory::class)->setArguments([new Definition(InMemoryStore::class)]);
    }

    /**
     * @param array<string, mixed> $config
     *
     * @return array<string, mixed>
     */
    private static function client(array $config = []): array
    {
        return $config + ['token_endpoint' => self::TOKEN_ENDPOINT, 'client_id' => 'client', 'client_authentication' => ['client_secret_basic' => 'secret']];
    }

    private static function read(object $object, string $property): mixed
    {
        return (new \ReflectionProperty($object, $property))->getValue($object);
    }
}

class OAuthHttpClientConsumer
{
    public function __construct(
        #[Target('invoices.client')] public readonly HttpClientInterface $client,
    ) {
    }
}

#[AsTaggedItem('acme_token')]
class AccessTokenTypeFactoryOfTheApplication implements AccessTokenTypeFactoryInterface
{
    public array $calls = [];
    public array $created = [];

    public function create(string $name, array $options): AccessTokenTypeInterface
    {
        $this->calls[] = [$name, $options];

        return $this->created[] = new BearerTokenType();
    }
}

#[AsTaggedItem('acme_auth')]
class ClientAuthenticationFactoryOfTheApplication implements ClientAuthenticationFactoryInterface
{
    public array $calls = [];
    public array $created = [];

    public function create(string $name, array $options, ?string $issuer = null): ClientAuthenticationInterface
    {
        $this->calls[] = [$name, $options, $issuer];

        return $this->created[] = new ClientSecretPost('secret');
    }
}

#[AsTaggedItem('acme_one')]
#[AsTaggedItem('acme_two')]
class GrantFactoryOfTheApplication implements GrantFactoryInterface
{
    public array $calls = [];
    public array $created = [];

    public function create(string $name, array $options): GrantInterface
    {
        $this->calls[] = [$name, $options];

        return $this->created[] = new ClientCredentialsGrant([$name]);
    }
}

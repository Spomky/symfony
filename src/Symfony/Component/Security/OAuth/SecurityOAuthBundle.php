<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth;

use Jose\Component\Core\JWK;
use Symfony\Component\Config\Definition\Builder\ArrayNodeDefinition;
use Symfony\Component\Config\Definition\Builder\IntegerNodeDefinition;
use Symfony\Component\Config\Definition\Builder\ScalarNodeDefinition;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\Compiler\PassConfig;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Exception\InvalidArgumentException;
use Symfony\Component\DependencyInjection\Exception\LogicException;
use Symfony\Component\DependencyInjection\Kernel\AbstractBundle;
use Symfony\Component\DependencyInjection\Kernel\RequiredBundle;
use Symfony\Component\DependencyInjection\Kernel\ServicesBundle;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\HttpClient\AsyncDecoratorTrait;
use Symfony\Component\Security\OAuth\AccessTokenType\AccessTokenTypeFactory;
use Symfony\Component\Security\OAuth\AccessTokenType\AccessTokenTypeFactoryInterface;
use Symfony\Component\Security\OAuth\AccessTokenType\AccessTokenTypeInterface;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientAuthenticationFactory;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientAuthenticationFactoryInterface;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientAuthenticationInterface;
use Symfony\Component\Security\OAuth\DependencyInjection\RegisterTokenPoolPass;
use Symfony\Component\Security\OAuth\DependencyInjection\ResolveTypeFactoriesPass;
use Symfony\Component\Security\OAuth\Grant\GrantFactory;
use Symfony\Component\Security\OAuth\Grant\GrantFactoryInterface;
use Symfony\Component\Security\OAuth\Grant\GrantInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * Declares the OAuth clients of the application, and the HTTP clients that present their access tokens.
 *
 * The configuration of a client is authoritative. Its token endpoint, its authentication and its type of access token are used as given, and nothing read from the server changes them.
 * Without a token endpoint, the token endpoint is read from the metadata of the issuer (RFC 8414), and nothing else is.
 * Each type of access token, client authentication and grant is created by the factory tagged with its name, and the ones this package ships are tagged the same way.
 * The options of a type this package ships are checked by this configuration, those of a type of the application by its factory.
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 */
#[RequiredBundle(ServicesBundle::class)]
class SecurityOAuthBundle extends AbstractBundle
{
    /**
     * The pool the access tokens are kept in, unless an HTTP client names another one, and the metadata of the authorization servers.
     */
    private const POOL = RegisterTokenPoolPass::POOL;

    protected string $extensionAlias = 'security_oauth';

    public function getPath(): string
    {
        return $this->path ??= __DIR__;
    }

    public function build(ContainerBuilder $container): void
    {
        $container->addCompilerPass(new ResolveTypeFactoriesPass());
        $container->addCompilerPass(new RegisterTokenPoolPass(), PassConfig::TYPE_BEFORE_OPTIMIZATION, 64);
    }

    public function configure(DefinitionConfigurator $definition): void
    {
        $definition->rootNode()
            ->validate()
                ->always(static function (array $config): array {
                    foreach ($config['http_clients'] as $id => $httpClient) {
                        if (isset($httpClient['client']) && !isset($config['clients'][$httpClient['client']])) {
                            throw new InvalidArgumentException(\sprintf('The OAuth HTTP client "%s" names the "%s" client, which "security_oauth.clients" does not declare.', $id, $httpClient['client']));
                        }
                    }

                    return $config;
                })
            ->end()
            ->children()
                ->append(self::createClientsNode())
                ->append(self::createHttpClientsNode())
            ->end()
        ;
    }

    public function loadExtension(array $config, ContainerConfigurator $configurator, ContainerBuilder $container): void
    {
        $container->registerForAutoconfiguration(AccessTokenTypeFactoryInterface::class)
            ->addTag('security_oauth.access_token_type_factory');
        $container->registerForAutoconfiguration(ClientAuthenticationFactoryInterface::class)
            ->addTag('security_oauth.client_authentication_factory');
        $container->registerForAutoconfiguration(GrantFactoryInterface::class)
            ->addTag('security_oauth.grant_factory');

        if ($config['clients']) {
            self::registerFactories($container);
        }

        foreach ($config['clients'] as $name => $client) {
            self::registerClient($container, $name, $client);
        }

        if ($config['http_clients'] && !trait_exists(AsyncDecoratorTrait::class)) {
            throw new LogicException('You cannot use the "security_oauth.http_clients" option since the HttpClient component is not installed. Try running "composer require symfony/http-client".');
        }

        foreach ($config['http_clients'] as $id => $httpClient) {
            self::registerHttpClient($container, $id, $httpClient);
        }
    }

    private static function createClientsNode(): ArrayNodeDefinition
    {
        $node = new ArrayNodeDefinition('clients');
        $node
            ->info('The OAuth clients, by name.')
            ->useAttributeAsKey('name')
            ->normalizeKeys(false)
            ->arrayPrototype()
                ->validate()
                    ->always(static fn (array $v): array => $v + ['token_type' => ['bearer' => []]])
                ->end()
                ->validate()
                    ->ifTrue(static fn (array $v): bool => !isset($v['client_certificate'])
                        && (isset($v['client_authentication']['tls_client_auth']) || isset($v['client_authentication']['self_signed_tls_client_auth'])))
                    ->thenInvalid('The OAuth "tls_client_auth" and "self_signed_tls_client_auth" methods require the "client_certificate" option.')
                ->end()
                ->validate()
                    ->ifTrue(static fn (array $v): bool => !isset($v['issuer'])
                        && (isset($v['client_authentication']['client_secret_jwt']) || isset($v['client_authentication']['private_key_jwt'])))
                    ->thenInvalid('The OAuth "client_secret_jwt" and "private_key_jwt" methods require the "issuer" option.')
                ->end()
                ->validate()
                    ->ifTrue(static fn (array $v): bool => !isset($v['token_endpoint']) && !isset($v['issuer']))
                    ->thenInvalid('An OAuth client needs a "token_endpoint", or an "issuer" whose metadata announces it (RFC 8414).')
                ->end()
                ->children()
                    ->stringNode('token_endpoint')
                        ->defaultNull()
                        ->beforeNormalization()
                            ->ifNull()
                            ->thenUnset()
                        ->end()
                        ->validate()
                            ->ifTrue(static fn (?string $v): bool => null !== $v && self::isInsecureUrl($v, false))
                            ->thenInvalid('The OAuth "token_endpoint" must use HTTPS, got %s. The client authentication and the tokens are only confidential over TLS. Use HTTPS, or a loopback host (localhost, 127.0.0.1, ::1 or a name under localhost) for local development.')
                        ->end()
                        ->info('The URL of the token endpoint, used as given. Without it, the token endpoint is read from the metadata of "issuer" (RFC 8414).')
                    ->end()
                    ->scalarNode('client_id')
                        ->isRequired()
                        ->cannotBeEmpty()
                        ->info('The client identifier.')
                    ->end()
                    ->stringNode('issuer')
                        ->defaultNull()
                        ->beforeNormalization()
                            ->ifNull()
                            ->thenUnset()
                        ->end()
                        ->validate()
                            ->ifTrue(static fn (?string $v): bool => self::isInvalidIssuer($v))
                            ->thenInvalid('The OAuth "issuer" must be an issuer identifier, an HTTPS URL without query nor fragment (RFC 8414, Section 2), got %s. Use HTTPS, or a loopback host (localhost, 127.0.0.1, ::1 or a name under localhost) for local development.')
                        ->end()
                        ->info('The issuer identifier of the authorization server (RFC 8414), which client assertions name as their audience (RFC 10070). Required by "client_secret_jwt" and "private_key_jwt", and without "token_endpoint".')
                    ->end()
                    ->append(self::createClientAuthenticationNode())
                    ->append(self::createClientCertificateNode())
                    ->append(self::createTokenTypeNode())
                    ->scalarNode('http_client')
                        ->resolvesAtCompileTime()
                        ->defaultValue('http_client')
                        ->cannotBeEmpty()
                        ->info('The id of the HttpClient service the token requests are sent with.')
                    ->end()
                ->end()
            ->end()
        ;

        return $node;
    }

    private static function createClientAuthenticationNode(): ArrayNodeDefinition
    {
        $node = self::createTypeNode('client_authentication');
        $node
            ->isRequired()
            ->info('How the client authenticates at the token endpoint. Set exactly one method, among these or those of the factories tagged "security_oauth.client_authentication_factory".')
            ->example(['client_secret_basic' => '%env(OAUTH_CLIENT_SECRET)%'])
            ->children()
                ->append(self::createOptionsNode('client_secret_basic', 'Sends the client secret as HTTP Basic credentials (RFC 6749, Section 2.3.1).', 'secret')
                    ->children()
                        ->append(self::createSecretNode('The client secret.'))
                    ->end()
                )
                ->append(self::createOptionsNode('client_secret_post', 'Sends the client secret in the body of the token request (RFC 6749, Section 2.3.1).', 'secret')
                    ->children()
                        ->append(self::createSecretNode('The client secret.'))
                    ->end()
                )
                ->append(self::createOptionsNode('none', 'Declares a public client, which holds no secret.'))
                ->append(self::createOptionsNode('client_secret_jwt', 'A JWT assertion keyed with the client secret (OIDC Core 1.0, Section 9). The server holds the secret too, so prefer "private_key_jwt".', 'secret')
                    ->example(['secret' => '%env(OAUTH_CLIENT_SECRET)%', 'algorithm' => 'HS256'])
                    ->children()
                        ->append(self::createSecretNode('The client secret, at least as long as the digest of the algorithm.'))
                        ->enumNode('algorithm')
                            ->values(array_keys(JwsAlgorithms::MAC))
                            ->defaultValue('HS256')
                            ->info('The MAC algorithm the assertion is signed with.')
                        ->end()
                        ->append(self::createLifetimeNode())
                    ->end()
                )
                ->append(self::createOptionsNode('private_key_jwt', 'A JWT assertion signed with the private key of the client (OIDC Core 1.0, Section 9). The server only holds the public key.', 'key', true)
                    ->example(['key' => '%env(OAUTH_CLIENT_SIGNING_KEY)%', 'algorithm' => 'ES256'])
                    ->children()
                        ->append(self::createKeyNode('The private key the assertion is signed with, as a JSON-encoded JWK.'))
                        ->enumNode('algorithm')
                            ->values(array_keys(JwsAlgorithms::ASYMMETRIC))
                            ->defaultValue('RS256')
                            ->info('The signature algorithm the assertion is signed with.')
                        ->end()
                        ->append(self::createLifetimeNode())
                    ->end()
                )
                ->append(self::createOptionsNode('tls_client_auth', 'Authenticates with "client_certificate", issued by a certificate authority.'))
                ->append(self::createOptionsNode('self_signed_tls_client_auth', 'Authenticates with "client_certificate", self-signed.'))
            ->end()
        ;

        return $node;
    }

    /**
     * The certificate belongs to the client and not to its authentication method, since a client may present one only to have its tokens bound to it (RFC 8705, Section 4).
     */
    private static function createClientCertificateNode(): ArrayNodeDefinition
    {
        $node = new ArrayNodeDefinition('client_certificate');
        $node
            ->info('The TLS client certificate presented to the token endpoint.')
            ->example(['certificate' => '%kernel.project_dir%/config/oauth/client.pem', 'key' => '%kernel.project_dir%/config/oauth/client.key'])
            ->beforeNormalization()
                ->ifString()
                ->then(static fn (string $v): array => ['certificate' => $v])
            ->end()
            ->children()
                ->scalarNode('certificate')
                    ->isRequired()
                    ->cannotBeEmpty()
                    ->info('Path to the PEM file of the certificate.')
                ->end()
                ->scalarNode('key')
                    ->defaultNull()
                    ->cannotBeEmpty()
                    ->info('Path to the PEM file of the private key, when not in the certificate file.')
                ->end()
                ->scalarNode('passphrase')
                    ->defaultNull()
                    ->cannotBeEmpty()
                    ->info('Passphrase of the private key.')
                ->end()
            ->end()
        ;

        return $node;
    }

    private static function createTokenTypeNode(): ArrayNodeDefinition
    {
        $node = self::createTypeNode('token_type');
        $node
            ->info('The type of the access tokens, bearer by default. Set exactly one, among these or those of the factories tagged "security_oauth.access_token_type_factory". A token the server issued as another type is refused.')
            ->example(['dpop' => ['key' => '%env(OAUTH_DPOP_KEY)%', 'algorithm' => 'ES256']])
            ->children()
                ->append(self::createOptionsNode('bearer', 'Bearer tokens (RFC 6750), which whoever holds them can use.'))
                ->append(self::createOptionsNode('dpop', 'Tokens bound to a key the client holds (DPoP, RFC 9449). A token the server did not bind is refused.', 'key', true)
                    ->children()
                        ->append(self::createKeyNode('The private key the proofs are signed with, as a JSON-encoded JWK.'))
                        ->enumNode('algorithm')
                            ->values(array_keys(JwsAlgorithms::ASYMMETRIC))
                            ->defaultValue('ES256')
                            ->info('The algorithm the proofs are signed with.')
                        ->end()
                    ->end()
                )
            ->end()
        ;

        return $node;
    }

    private static function createHttpClientsNode(): ArrayNodeDefinition
    {
        $node = new ArrayNodeDefinition('http_clients');
        $node
            ->info('The HTTP clients that present an access token, by service id. Each one gets an autowiring alias named after its id, as a scoped client does.')
            ->useAttributeAsKey('name')
            ->normalizeKeys(false)
            ->arrayPrototype()
                ->validate()
                    ->ifTrue(static fn (array $v): bool => isset($v['client'], $v['token_provider']))
                    ->thenInvalid('An OAuth HTTP client takes a "client" with a "grant", or a "token_provider", not both.')
                ->end()
                ->validate()
                    ->ifTrue(static fn (array $v): bool => !isset($v['client']) && !isset($v['token_provider']))
                    ->thenInvalid('An OAuth HTTP client needs a "client" with a "grant", or a "token_provider".')
                ->end()
                ->validate()
                    ->ifTrue(static fn (array $v): bool => isset($v['grant']) && !isset($v['client']))
                    ->thenInvalid('The "grant" of an OAuth HTTP client needs a "client".')
                ->end()
                ->validate()
                    ->ifTrue(static fn (array $v): bool => isset($v['client']) && !isset($v['grant']))
                    ->thenInvalid('An OAuth HTTP client with a "client" needs a "grant".')
                ->end()
                ->validate()
                    ->ifTrue(static fn (array $v): bool => isset($v['token_type']) && !isset($v['token_provider']))
                    ->thenInvalid('The "token_type" option of an OAuth HTTP client only applies to "token_provider". The token type of a "client" is the "token_type" option of that client.')
                ->end()
                ->validate()
                    ->ifTrue(static fn (array $v): bool => isset($v['token_provider']) && (self::POOL !== $v['pool'] || 'auto' !== $v['lock_factory'] || 60 !== $v['margin'] || null !== $v['default_lifetime']))
                    ->thenInvalid('The "pool", "lock_factory", "margin" and "default_lifetime" options of an OAuth HTTP client configure the token provider built from its "client" and "grant", and do not apply to "token_provider".')
                ->end()
                ->children()
                    ->stringNode('base_uri')
                        ->isRequired()
                        ->validate()
                            ->ifTrue(static fn (string $v): bool => self::isInsecureUrl($v, true))
                            ->thenInvalid('The "base_uri" of an OAuth HTTP client must be an HTTPS URL without user information, query nor fragment, got %s. An access token is only sent over TLS. Use HTTPS, or a loopback host (localhost, 127.0.0.1, ::1 or a name under localhost) for local development.')
                        ->end()
                        ->info('The URI the access token is presented under, which relative URLs resolve against. A request to another URL is sent without the token.')
                    ->end()
                    ->scalarNode('client')
                        ->resolvesAtCompileTime()
                        ->cannotBeEmpty()
                        ->info('The name of the client the token is requested for, among "security_oauth.clients".')
                    ->end()
                    ->append(self::createGrantNode())
                    ->scalarNode('token_provider')
                        ->resolvesAtCompileTime()
                        ->cannotBeEmpty()
                        ->info('The id of a service implementing "Symfony\\Component\\Security\\OAuth\\TokenProviderInterface", in place of "client" and "grant".')
                    ->end()
                    ->scalarNode('token_type')
                        ->resolvesAtCompileTime()
                        ->cannotBeEmpty()
                        ->info('The id of a service implementing "Symfony\\Component\\Security\\OAuth\\AccessTokenType\\AccessTokenTypeInterface", for the tokens of "token_provider". Defaults to bearer tokens.')
                    ->end()
                    ->scalarNode('http_client')
                        ->resolvesAtCompileTime()
                        ->defaultValue('http_client')
                        ->cannotBeEmpty()
                        ->info('The id of the HttpClient service the requests are sent with, such as a scoped client.')
                    ->end()
                    ->scalarNode('pool')
                        ->resolvesAtCompileTime()
                        ->defaultValue(self::POOL)
                        ->cannotBeEmpty()
                        ->info('The cache pool the tokens of "client" are kept in. Every instance of the application must share it.')
                    ->end()
                    ->scalarNode('lock_factory')
                        ->resolvesAtCompileTime()
                        ->defaultValue('auto')
                        ->validate()
                            ->ifTrue(static fn ($v): bool => null !== $v && (!\is_string($v) || '' === $v))
                            ->thenInvalid('The "lock_factory" option of an OAuth HTTP client takes "auto", null, or the id of a lock factory, got %s.')
                        ->end()
                        ->info('The id of the lock factory that lets one instance request a token of "client" at a time. "auto" takes the one of the Lock component when it is enabled, null takes none.')
                    ->end()
                    ->integerNode('margin')
                        ->min(0)
                        ->defaultValue(60)
                        ->info('How long before its expiration a token of "client" stops being used, in seconds.')
                    ->end()
                    ->integerNode('default_lifetime')
                        ->min(1)
                        ->defaultNull()
                        ->info('How long a token of "client" without "expires_in" is kept, in seconds. Such a token is not kept by default.')
                    ->end()
                ->end()
            ->end()
        ;

        return $node;
    }

    private static function createGrantNode(): ArrayNodeDefinition
    {
        $node = self::createTypeNode('grant');
        $node
            ->info('How the token of "client" is requested. Set exactly one grant, among these or those of the factories tagged "security_oauth.grant_factory".')
            ->example(['client_credentials' => ['scopes' => ['invoices:read']]])
            ->children()
                ->append(self::createOptionsNode('client_credentials', 'The client credentials grant (RFC 6749, Section 4.4).')
                    ->children()
                        ->append(self::createScopesNode('The scopes of the token.'))
                        ->arrayNode('resources')
                            ->info('The absolute URIs of the resources the token is meant for (RFC 8707).')
                            ->scalarPrototype()->end()
                        ->end()
                        ->append(self::createParametersNode())
                    ->end()
                )
                ->append(self::createOptionsNode('jwt_bearer', 'The JWT authorization grant (RFC 7523), such as the one of a Google service account.', null, true)
                    ->children()
                        ->append(self::createKeyNode('The private key the assertion is signed with, as a JSON-encoded JWK.'))
                        ->scalarNode('issuer')
                            ->isRequired()
                            ->cannotBeEmpty()
                            ->info('The "iss" claim of the assertion, such as the e-mail of a Google service account.')
                        ->end()
                        ->scalarNode('subject')
                            ->defaultNull()
                            ->cannotBeEmpty()
                            ->info('The "sub" claim, the principal the token is requested for. None is sent by default.')
                        ->end()
                        ->append(self::createScopesNode('The scopes of the token, sent as the "scope" parameter. Google reads a "scope" claim instead, set with "claims".'))
                        ->arrayNode('claims')
                            ->info('Other claims of the assertion.')
                            ->useAttributeAsKey('name')
                            ->normalizeKeys(false)
                            ->variablePrototype()->end()
                        ->end()
                        ->append(self::createParametersNode())
                        ->enumNode('algorithm')
                            ->values(array_keys(JwsAlgorithms::ASYMMETRIC))
                            ->defaultValue('RS256')
                            ->info('The signature algorithm the assertion is signed with.')
                        ->end()
                        ->append(self::createLifetimeNode())
                        ->append(self::createAudienceNode())
                    ->end()
                )
            ->end()
        ;

        return $node;
    }

    /**
     * Creates a node that names one type and its options, which the factory tagged with that name receives.
     *
     * A string names a type without options. The options of a type of the application are kept as written, for its factory to check.
     * A later configuration replaces the type instead of merging into it.
     */
    private static function createTypeNode(string $name): ArrayNodeDefinition
    {
        $node = new ArrayNodeDefinition($name);
        $node
            ->normalizeKeys(false)
            ->ignoreExtraKeys(false)
            ->performNoDeepMerging()
            ->beforeNormalization()
                ->ifString()
                ->then(static fn (string $v): array => [$v => null])
            ->end()
            ->validate()
                ->always(static fn (array $v): array => self::normalizeType($v))
            ->end()
        ;

        return $node;
    }

    /**
     * Checks that a type node names exactly one type, and turns the options of a type of the application into an array.
     *
     * A message names the keys of the node, and never a value, which may be a secret.
     *
     * @param array<array-key, mixed> $value
     *
     * @return array<string, array<string, mixed>>
     */
    private static function normalizeType(array $value): array
    {
        if (1 !== \count($value)) {
            throw new \InvalidArgumentException($value ? \sprintf('Exactly one type must be set, got "%s".', implode('", "', array_keys($value))) : 'Exactly one type must be set, got none.');
        }

        $type = array_key_first($value);

        if (!\is_string($type)) {
            throw new \InvalidArgumentException('Expected the name of a type as a key, got a list.');
        }

        if (null !== $value[$type] && !\is_array($value[$type])) {
            throw new \InvalidArgumentException(\sprintf('The "%s" type takes an array of options, or nothing, got "%s".', $type, get_debug_type($value[$type])));
        }

        return [$type => $value[$type] ?? []];
    }

    /**
     * Creates the node of the options of a type this package ships.
     *
     * True is refused, as it switches on no type. A type with a main option also takes its value as a string.
     *
     * @param bool $readsAJwk Whether an option is a JWK, which web-token/jwt-library reads
     */
    private static function createOptionsNode(string $type, string $info, ?string $mainOption = null, bool $readsAJwk = false): ArrayNodeDefinition
    {
        $node = new ArrayNodeDefinition($type);
        $node
            ->info($info)
            ->treatTrueLike(true)
        ;

        if (null !== $mainOption) {
            $node
                ->beforeNormalization()
                    ->ifString()
                    ->then(static fn (string $v): array => [$mainOption => $v])
                ->end()
            ;
        }

        if ($readsAJwk) {
            $node
                ->validate()
                    ->ifTrue(static fn (): bool => !class_exists(JWK::class))
                    ->thenInvalid('The "key" option needs the "web-token/jwt-library" package. Try running "composer require web-token/jwt-library".')
                ->end()
            ;
        }

        return $node;
    }

    private static function createSecretNode(string $info): ScalarNodeDefinition
    {
        $node = new ScalarNodeDefinition('secret');
        $node
            ->isRequired()
            ->cannotBeEmpty()
            ->info($info)
        ;

        return $node;
    }

    private static function createKeyNode(string $info): ScalarNodeDefinition
    {
        $node = new ScalarNodeDefinition('key');
        $node
            ->isRequired()
            ->cannotBeEmpty()
            ->info($info)
        ;

        return $node;
    }

    private static function createScopesNode(string $info): ArrayNodeDefinition
    {
        $node = new ArrayNodeDefinition('scopes');
        $node
            ->info($info)
            ->scalarPrototype()->end()
        ;

        return $node;
    }

    private static function createParametersNode(): ArrayNodeDefinition
    {
        $node = new ArrayNodeDefinition('parameters');
        $node
            ->info('Other parameters of the token request, such as "audience". A list is sent as a repeated parameter.')
            ->useAttributeAsKey('name')
            ->normalizeKeys(false)
            ->variablePrototype()->end()
        ;

        return $node;
    }

    private static function createLifetimeNode(): IntegerNodeDefinition
    {
        $node = new IntegerNodeDefinition('lifetime');
        $node
            ->min(1)
            ->defaultValue(60)
            ->info('How long an assertion is valid, in seconds. It is built for one request, so keep it short.')
        ;

        return $node;
    }

    private static function createAudienceNode(): ScalarNodeDefinition
    {
        $node = new ScalarNodeDefinition('audience');
        $node
            ->defaultNull()
            ->cannotBeEmpty()
            ->info('The issuer identifier of the authorization server, which the assertion names as its audience. Without it, the assertion names the token endpoint.')
        ;

        return $node;
    }

    /**
     * Whether a URL is absolute and refused, so that an env var, which is not a URL yet, is left to the runtime.
     *
     * A URL must use HTTPS, or HTTP on a loopback host. A base URI must also carry no user information, query nor fragment.
     * Neither node is declared with cannotBeEmpty(), which would make the Config component refuse env vars next to a validator, so an empty URL is refused when the services are registered.
     */
    private static function isInsecureUrl(string $url, bool $isBaseUri): bool
    {
        $parts = parse_url($url);

        if (!\is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            return false;
        }

        if ($isBaseUri && (isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment']))) {
            return true;
        }

        return match (strtolower($parts['scheme'])) {
            'https' => false,
            'http' => !SecureUrl::isSecure($url),
            default => true,
        };
    }

    /**
     * Whether an issuer is absolute and not an issuer identifier, so that an env var, which is not a URL yet, is left to the runtime.
     *
     * The issuer is not declared with cannotBeEmpty() either, so an empty one is refused when the services are registered.
     * A null issuer is unset, as a string node turns it into an empty one before Symfony 8.3.
     */
    private static function isInvalidIssuer(?string $issuer): bool
    {
        if (null === $issuer) {
            return false;
        }

        $parts = parse_url($issuer);

        return \is_array($parts) && isset($parts['scheme'], $parts['host']) && !ConfiguredIssuer::isIssuerIdentifier($issuer);
    }

    /**
     * Registers the factories of the types this package ships, under the tags a factory of the application uses.
     */
    private static function registerFactories(ContainerBuilder $container): void
    {
        $container->register('security_oauth.factory.access_token_type', AccessTokenTypeFactory::class)
            ->setArguments([self::createClock()])
            ->addTag('security_oauth.access_token_type_factory', ['type' => 'bearer'])
            ->addTag('security_oauth.access_token_type_factory', ['type' => 'dpop']);

        $container->register('security_oauth.factory.client_authentication', ClientAuthenticationFactory::class)
            ->setArguments([self::createClock()])
            ->addTag('security_oauth.client_authentication_factory', ['type' => 'client_secret_basic'])
            ->addTag('security_oauth.client_authentication_factory', ['type' => 'client_secret_post'])
            ->addTag('security_oauth.client_authentication_factory', ['type' => 'none'])
            ->addTag('security_oauth.client_authentication_factory', ['type' => 'client_secret_jwt'])
            ->addTag('security_oauth.client_authentication_factory', ['type' => 'private_key_jwt'])
            ->addTag('security_oauth.client_authentication_factory', ['type' => 'tls_client_auth'])
            ->addTag('security_oauth.client_authentication_factory', ['type' => 'self_signed_tls_client_auth']);

        $container->register('security_oauth.factory.grant', GrantFactory::class)
            ->setArguments([self::createClock()])
            ->addTag('security_oauth.grant_factory', ['type' => 'client_credentials'])
            ->addTag('security_oauth.grant_factory', ['type' => 'jwt_bearer']);
    }

    /**
     * Registers the token endpoint of a client, and its access token type.
     *
     * The token endpoint and every HTTP client of the client get the same access token type, so that they share its DPoP nonces and cannot present the tokens as another type.
     * Without a token endpoint, it is read with the HTTP client of the client from the metadata of the issuer, which is kept in the pool of the bundle.
     */
    private static function registerClient(ContainerBuilder $container, string $name, array $config): void
    {
        if ('' === $config['token_endpoint']) {
            throw new InvalidArgumentException(\sprintf('The "security_oauth.clients.%s.token_endpoint" option cannot be empty.', $name));
        }

        if ('' === $config['issuer']) {
            throw new InvalidArgumentException(\sprintf('The "security_oauth.clients.%s.issuer" option cannot be empty.', $name));
        }

        $certificateOptions = [];

        if (isset($config['client_certificate'])) {
            $certificateOptions = [
                'local_cert' => $config['client_certificate']['certificate'],
                'local_pk' => $config['client_certificate']['key'],
                'passphrase' => $config['client_certificate']['passphrase'],
            ];
        }

        $container->register('security_oauth.client.'.$name, TokenEndpoint::class)
            ->setArguments([
                new Reference($config['http_client']),
                $config['token_endpoint'] ?? (new Definition(AuthorizationServerMetadata::class))->setArguments([new Reference($config['http_client']), new Reference(self::POOL), $config['issuer']]),
                $config['client_id'],
                self::registerType($container, 'security_oauth.client_authentication.'.$name, ClientAuthenticationInterface::class, 'security_oauth.client_authentication_factory', $config['client_authentication'], 'clients.'.$name.'.client_authentication', [$config['issuer']]),
                self::registerType($container, 'security_oauth.token_type.'.$name, AccessTokenTypeInterface::class, 'security_oauth.access_token_type_factory', $config['token_type'], 'clients.'.$name.'.token_type'),
                $certificateOptions,
                self::createClock(),
            ]);
    }

    /**
     * Registers an HTTP client presenting the tokens of a client or of a token provider, and its autowiring alias.
     *
     * The pool the tokens are kept in is registered by RegisterTokenPoolPass when a service references it.
     */
    private static function registerHttpClient(ContainerBuilder $container, string $id, array $config): void
    {
        if ('' === $config['base_uri']) {
            throw new InvalidArgumentException(\sprintf('The "security_oauth.http_clients.%s.base_uri" option cannot be empty.', $id));
        }

        if (isset($config['token_provider'])) {
            $tokenProvider = new Reference($config['token_provider']);
            $tokenType = isset($config['token_type']) ? new Reference($config['token_type']) : null;
        } else {
            $container->register($tokenProviderId = 'security_oauth.token_provider.'.$id, TokenProvider::class)
                ->setArguments([
                    new Reference('security_oauth.client.'.$config['client']),
                    self::registerType($container, 'security_oauth.grant.'.$id, GrantInterface::class, 'security_oauth.grant_factory', $config['grant'], 'http_clients.'.$id.'.grant'),
                    new Reference($config['pool']),
                    match ($config['lock_factory']) {
                        null => null,
                        'auto' => new Reference('lock.factory', ContainerInterface::NULL_ON_INVALID_REFERENCE),
                        default => new Reference($config['lock_factory']),
                    },
                    $config['margin'],
                    self::createClock(),
                    $config['default_lifetime'],
                ]);

            $tokenProvider = new Reference($tokenProviderId);
            $tokenType = new Reference('security_oauth.token_type.'.$config['client']);
        }

        $container->register($id, AccessTokenHttpClient::class)
            ->setArguments([new Reference($config['http_client']), $tokenProvider, $config['base_uri'], $tokenType]);

        $container->registerAliasForArgument($id, HttpClientInterface::class);
    }

    /**
     * Registers the service of a configured type, which ResolveTypeFactoriesPass builds with the factory tagged with its name.
     *
     * The name, the options and the given arguments are the arguments of create(), so that their env vars are read at runtime.
     *
     * @param array<string, array<string, mixed>> $config    The name of the type, and its options
     * @param string                              $path      The path of the option under "security_oauth", for the error message
     * @param list<mixed>                         $arguments The arguments of create() after the options
     */
    private static function registerType(ContainerBuilder $container, string $id, string $class, string $factoryTag, array $config, string $path, array $arguments = []): Reference
    {
        $type = (string) array_key_first($config);

        $container->register($id, $class)
            ->setArguments([$type, $config[$type], ...$arguments])
            ->addTag('security_oauth.type', ['factory_tag' => $factoryTag, 'path' => 'security_oauth.'.$path]);

        return new Reference($id);
    }

    private static function createClock(): Reference
    {
        return new Reference('clock', ContainerInterface::NULL_ON_INVALID_REFERENCE);
    }
}

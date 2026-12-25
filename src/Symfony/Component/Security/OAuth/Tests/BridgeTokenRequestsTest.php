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
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\JsonMockResponse;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientAuthenticationInterface;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientSecretBasic;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientSecretPost;
use Symfony\Component\Security\OAuth\ClientAuthentication\NoClientAuthentication;
use Symfony\Component\Security\OAuth\Grant\ClientCredentialsGrant;
use Symfony\Component\Security\OAuth\Grant\JwtBearerGrant;
use Symfony\Component\Security\OAuth\TokenEndpoint;

/**
 * Replays the token requests that the Google and MicrosoftGraph Mailer bridges, the GoogleCloudKms and AzureKeyVault KeyManagement bridges,
 * and the OrangeSms Notifier bridge built by hand before they used this package.
 *
 * The token endpoint sends the same requests, plus the "client_id", the "jti" of an assertion, "Accept: application/json", and it follows no redirect.
 */
#[RequiresPhpExtension('openssl')]
class BridgeTokenRequestsTest extends TestCase
{
    private static string $privateKeyPem;
    private static string $publicKeyPem;

    /**
     * @var list<array{method: string, url: string, options: array<string, mixed>}>
     */
    private array $requests = [];

    public static function setUpBeforeClass(): void
    {
        $key = openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        openssl_pkey_export($key, $privateKeyPem);
        self::$privateKeyPem = $privateKeyPem;
        self::$publicKeyPem = openssl_pkey_get_details($key)['key'];
    }

    public function testTheGoogleMailerRequest()
    {
        $clock = new MockClock('2026-12-24 10:00:00 UTC');
        $endpoint = new TokenEndpoint($this->createHttpClient(new JsonMockResponse(['access_token' => 'ya29.token', 'expires_in' => 3599, 'token_type' => 'Bearer'])), 'https://oauth2.googleapis.com/token', 'sa@project.iam.gserviceaccount.com', new NoClientAuthentication(), null, [], $clock);
        $grant = new JwtBearerGrant(self::createJwkFromPem(self::$privateKeyPem), 'sa@project.iam.gserviceaccount.com', 'user@example.com', [], ['scope' => 'https://www.googleapis.com/auth/gmail.send'], [], 'RS256', 3600, $clock);

        $token = $endpoint->requestToken($grant);

        $now = $clock->now()->getTimestamp();
        $this->assertRequest('POST', 'https://oauth2.googleapis.com/token', ['grant_type' => 'urn:ietf:params:oauth:grant-type:jwt-bearer'], ['client_id' => 'sa@project.iam.gserviceaccount.com'], ['assertion']);
        $this->assertAssertion(['alg' => 'RS256', 'typ' => 'JWT'], [
            'iss' => 'sa@project.iam.gserviceaccount.com',
            'sub' => 'user@example.com',
            'scope' => 'https://www.googleapis.com/auth/gmail.send',
            'aud' => 'https://oauth2.googleapis.com/token',
            'iat' => $now,
            'exp' => $now + 3600,
        ]);
        $this->assertSame('ya29.token', $token->getToken());
        $this->assertEquals($clock->now()->modify('+3599 seconds'), $token->getExpiresAt());
    }

    /**
     * The bridge dates its assertion 10 seconds in the past, which the clock of the grant does too.
     */
    public function testTheGoogleCloudKmsRequest()
    {
        $serviceAccount = ['client_email' => 'kms@project.iam.gserviceaccount.com', 'private_key' => self::$privateKeyPem, 'token_uri' => 'https://oauth2.example.googleapis.com/token'];
        $clock = new MockClock('2026-12-24 10:00:00 UTC');
        $endpoint = new TokenEndpoint($this->createHttpClient(new JsonMockResponse(['access_token' => 'ya29.kms', 'expires_in' => 3599])), $serviceAccount['token_uri'], $serviceAccount['client_email'], new NoClientAuthentication(), null, [], $clock);
        $grant = new JwtBearerGrant(self::createJwkFromPem($serviceAccount['private_key']), $serviceAccount['client_email'], null, [], ['scope' => 'https://www.googleapis.com/auth/cloudkms'], [], 'RS256', 3600, new MockClock($clock->now()->modify('-10 seconds')));

        $token = $endpoint->requestToken($grant);

        $issuedAt = $clock->now()->getTimestamp() - 10;
        $this->assertRequest('POST', 'https://oauth2.example.googleapis.com/token', ['grant_type' => 'urn:ietf:params:oauth:grant-type:jwt-bearer'], ['client_id' => 'kms@project.iam.gserviceaccount.com'], ['assertion']);
        $this->assertSame('application/x-www-form-urlencoded', $this->sentHeader('Content-Type'));
        $this->assertSame(0, $this->requests[0]['options']['max_redirects']);
        $this->assertAssertion(['alg' => 'RS256', 'typ' => 'JWT'], [
            'iss' => 'kms@project.iam.gserviceaccount.com',
            'scope' => 'https://www.googleapis.com/auth/cloudkms',
            'aud' => 'https://oauth2.example.googleapis.com/token',
            'iat' => $issuedAt,
            'exp' => $issuedAt + 3600,
        ]);
        $this->assertSame('ya29.kms', $token->getToken());
        $this->assertEquals($clock->now()->modify('+3599 seconds'), $token->getExpiresAt());
    }

    public function testTheMicrosoftGraphMailerRequest()
    {
        $clock = new MockClock('2026-12-24 10:00:00 UTC');
        $endpoint = new TokenEndpoint($this->createHttpClient(new JsonMockResponse(['token_type' => 'Bearer', 'expires_in' => 3599, 'ext_expires_in' => 3599, 'access_token' => 'eyJ0.graph'])), 'https://login.microsoftonline.com/tenant-id/oauth2/v2.0/token', 'app-id', new ClientSecretPost('app-secret'), null, [], $clock);

        $token = $endpoint->requestToken(new ClientCredentialsGrant(['https://graph.microsoft.com/.default']));

        $this->assertRequest('POST', 'https://login.microsoftonline.com/tenant-id/oauth2/v2.0/token', [
            'client_id' => 'app-id',
            'client_secret' => 'app-secret',
            'scope' => 'https://graph.microsoft.com/.default',
            'grant_type' => 'client_credentials',
        ]);
        $this->assertSame('eyJ0.graph', $token->getToken());
        $this->assertEquals($clock->now()->modify('+3599 seconds'), $token->getExpiresAt());
        $this->assertSame(['ext_expires_in' => 3599], $token->getExtraParameters());
    }

    public function testTheAzureKeyVaultRequest()
    {
        $url = \sprintf('%s/%s/oauth2/v2.0/token', rtrim('https://login.microsoftonline.us/', '/'), rawurlencode('tenant id'));
        $endpoint = new TokenEndpoint($this->createHttpClient(new JsonMockResponse(['token_type' => 'Bearer', 'expires_in' => 3599, 'access_token' => 'eyJ0.vault'])), $url, 'client-id', new ClientSecretPost('client-secret'));

        $token = $endpoint->requestToken(new ClientCredentialsGrant(['https://managedhsm.azure.net/.default']));

        $this->assertRequest('POST', 'https://login.microsoftonline.us/tenant%20id/oauth2/v2.0/token', [
            'grant_type' => 'client_credentials',
            'client_id' => 'client-id',
            'client_secret' => 'client-secret',
            'scope' => 'https://managedhsm.azure.net/.default',
        ]);
        $this->assertSame('application/x-www-form-urlencoded', $this->sentHeader('Content-Type'));
        $this->assertSame(0, $this->requests[0]['options']['max_redirects']);
        $this->assertSame('eyJ0.vault', $token->getToken());
    }

    /**
     * The bridge skips the encoding of RFC 6749, Section 2.3.1, which changes nothing for credentials without reserved characters.
     */
    public function testTheOrangeSmsRequest()
    {
        $endpoint = new TokenEndpoint($this->createHttpClient(new JsonMockResponse(['token_type' => 'Bearer', 'access_token' => 'orange-token', 'expires_in' => 3600])), 'https://api.orange.com/oauth/v3/token', 'clientID', new ClientSecretBasic('clientSecret'));

        $token = $endpoint->requestToken(new ClientCredentialsGrant());

        $this->assertRequest('POST', 'https://api.orange.com/oauth/v3/token', ['grant_type' => 'client_credentials'], ['client_id' => 'clientID']);
        $this->assertSame('Basic '.base64_encode('clientID:clientSecret'), $this->sentHeader('Authorization'));
        $this->assertSame('application/x-www-form-urlencoded', $this->sentHeader('Content-Type'));
        $this->assertSame('application/json', $this->sentHeader('Accept'));
        $this->assertSame('orange-token', $token->getToken());
    }

    public function testTheOrangeSmsRequestWithRawCredentials()
    {
        $rawBasic = new class implements ClientAuthenticationInterface {
            public function authenticate(string $clientId, string $tokenEndpoint, array $options): array
            {
                $options['auth_basic'] = [$clientId, 'secret:with%reserved'];

                return $options;
            }

            public function getMethod(): string
            {
                return 'client_secret_basic';
            }
        };
        $endpoint = new TokenEndpoint($this->createHttpClient(new JsonMockResponse(['access_token' => 'orange-token'])), 'https://api.orange.com/oauth/v3/token', 'client+id', $rawBasic);

        $endpoint->requestToken(new ClientCredentialsGrant());

        $this->assertSame('Basic '.base64_encode('client+id:secret:with%reserved'), $this->sentHeader('Authorization'));
    }

    private function assertRequest(string $method, string $url, array $bridgeBody, array $addedParameters = [], array $rebuiltParameters = []): void
    {
        $this->assertCount(1, $this->requests);
        $this->assertSame($method, $this->requests[0]['method']);
        $this->assertSame($url, $this->requests[0]['url']);

        parse_str($this->requests[0]['options']['body'], $body);
        $this->assertEqualsCanonicalizing(array_merge(array_keys($bridgeBody), array_keys($addedParameters), $rebuiltParameters), array_keys($body));
        $expected = $bridgeBody + $addedParameters;
        $sent = array_intersect_key($body, $expected);
        ksort($expected);
        ksort($sent);
        $this->assertSame($expected, $sent);
    }

    private function assertAssertion(array $bridgeHeader, array $bridgeClaims): void
    {
        parse_str($this->requests[0]['options']['body'], $body);
        [$header, $claims, $signature] = explode('.', $body['assertion']);

        $this->assertSame($bridgeHeader, json_decode(self::decodeBase64Url($header), true));
        $claims = json_decode(self::decodeBase64Url($claims), true);
        $this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $claims['jti']);
        unset($claims['jti']);
        ksort($claims);
        ksort($bridgeClaims);
        $this->assertSame($bridgeClaims, $claims);
        $this->assertSame(1, openssl_verify($header.'.'.explode('.', $body['assertion'])[1], self::decodeBase64Url($signature), self::$publicKeyPem, \OPENSSL_ALGO_SHA256));
    }

    private function createHttpClient(MockResponse $response): MockHttpClient
    {
        return new MockHttpClient(function (string $method, string $url, array $options) use ($response): MockResponse {
            $this->requests[] = ['method' => $method, 'url' => $url, 'options' => $options];

            return $response;
        });
    }

    private function sentHeader(string $name): ?string
    {
        $line = $this->requests[0]['options']['normalized_headers'][strtolower($name)][0] ?? null;

        return null === $line ? null : substr($line, \strlen($name) + 2);
    }

    private static function createJwkFromPem(string $pem): JWK
    {
        $rsa = openssl_pkey_get_details(openssl_pkey_get_private($pem))['rsa'];
        $encode = static fn (string $value): string => rtrim(strtr(base64_encode($value), '+/', '-_'), '=');

        return new JWK([
            'kty' => 'RSA',
            'n' => $encode($rsa['n']),
            'e' => $encode($rsa['e']),
            'd' => $encode($rsa['d']),
            'p' => $encode($rsa['p']),
            'q' => $encode($rsa['q']),
            'dp' => $encode($rsa['dmp1']),
            'dq' => $encode($rsa['dmq1']),
            'qi' => $encode($rsa['iqmp']),
        ]);
    }

    private static function decodeBase64Url(string $value): string
    {
        return base64_decode(strtr($value, '-_', '+/'), true);
    }
}

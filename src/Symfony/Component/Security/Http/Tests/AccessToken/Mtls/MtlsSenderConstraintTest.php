<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\Http\Tests\AccessToken\Mtls;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\Exception\BadCredentialsException;
use Symfony\Component\Security\Http\AccessToken\Mtls\MtlsSenderConstraint;

class MtlsSenderConstraintTest extends TestCase
{
    private const ACCESS_TOKEN = 'an.access.token';

    private const PROXY = '10.0.0.1';

    /**
     * A self-signed P-256 certificate made for these tests with the OpenSSL CLI, and its SHA-256 thumbprint as
     * OpenSSL computes it. The thumbprint holds a "-" and a "_", which tells base64url from base64.
     */
    private const CERTIFICATE = <<<'PEM'
        -----BEGIN CERTIFICATE-----
        MIIBiTCCAS+gAwIBAgIUelBb5c2RSR3uqiRENhb7h+AxvWgwCgYIKoZIzj0EAwIw
        GTEXMBUGA1UEAwwOY2xpZW50LmV4YW1wbGUwIBcNMjYxMjI2MTY1NDQ1WhgPMjEy
        NjEyMDIxNjU0NDVaMBkxFzAVBgNVBAMMDmNsaWVudC5leGFtcGxlMFkwEwYHKoZI
        zj0CAQYIKoZIzj0DAQcDQgAEPLYYRy2j7sSMU3HHxVPtpaQwFMGcY2qgWNyaIgii
        z/UCo/Fonp1AIlFZQaT5nXdxt93+bjaFDHtTfqqESrxviqNTMFEwHQYDVR0OBBYE
        FFicmR4US8pnpEyhFnw63fjR8v8mMB8GA1UdIwQYMBaAFFicmR4US8pnpEyhFnw6
        3fjR8v8mMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgPVUpv+yk
        ePSXTVmv/CqfGUetyu1y8m05e97RH1WBtegCIQCHC93YjeBTdY+95vFhyg+QB55y
        mvK6u/p//iP4ZKmhtg==
        -----END CERTIFICATE-----
        PEM;

    private const THUMBPRINT = 'RwfvvLZzAvzL6r_KZbqWmCC6l-KlYxGlfki0AdSQW_k';

    private const FOREIGN_CERTIFICATE = <<<'PEM'
        -----BEGIN CERTIFICATE-----
        MIIBmTCCAT+gAwIBAgIUPqUumyxO0gkiC45iiTok2uOR+kIwCgYIKoZIzj0EAwIw
        ITEfMB0GA1UEAwwWYW5vdGhlci1jbGllbnQuZXhhbXBsZTAgFw0yNjEyMjYxNjU0
        NDVaGA8yMTI2MTIwMjE2NTQ0NVowITEfMB0GA1UEAwwWYW5vdGhlci1jbGllbnQu
        ZXhhbXBsZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABIUnoIgNiA2WDr4DQwrU
        7/SY6abodID2BZylygAn1t75kkptzLfajktk1dAgk3jJb46740xI3Bv+c45eFqgI
        ZYKjUzBRMB0GA1UdDgQWBBQv/sAPHfTzrBv788JFwmrVa+2jHzAfBgNVHSMEGDAW
        gBQv/sAPHfTzrBv788JFwmrVa+2jHzAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49
        BAMCA0gAMEUCIHFaNq0vHnjGBmqne7+TCH4sjp6x0q1KBS9LLDQorp2DAiEA2Tw3
        V8HAm/7/O8wXCj0uxuwJSXzc5f6San14XwoSVwI=
        -----END CERTIFICATE-----
        PEM;

    private const FOREIGN_THUMBPRINT = 'udvcFCo2vltf6NVsT0-jCevW6_wG3dXfCg_MYhgPDtA';

    protected function setUp(): void
    {
        Request::setTrustedProxies([self::PROXY], Request::HEADER_X_FORWARDED_FOR);
    }

    protected function tearDown(): void
    {
        Request::setTrustedProxies([], -1);
    }

    #[DataProvider('provideCertificatesOfTheRequest')]
    public function testItAcceptsATokenBoundToTheCertificateOfTheRequest(string $source, array $server)
    {
        $this->createConstraint($source)->check(self::createRequest($server), self::ACCESS_TOKEN, ['cnf' => ['x5t#S256' => self::THUMBPRINT]]);

        $this->expectNotToPerformAssertions();
    }

    public static function provideCertificatesOfTheRequest(): iterable
    {
        yield 'the "Client-Cert" header of a trusted proxy' => ['header', ['REMOTE_ADDR' => self::PROXY, 'HTTP_CLIENT_CERT' => self::byteSequenceOf(self::derOf(self::CERTIFICATE))]];
        yield 'the "Client-Cert" header without padding' => ['header', ['REMOTE_ADDR' => self::PROXY, 'HTTP_CLIENT_CERT' => ':'.rtrim(base64_encode(self::derOf(self::CERTIFICATE)), '=').':']];
        yield 'the "Client-Cert" header surrounded by spaces and tabs' => ['header', ['REMOTE_ADDR' => self::PROXY, 'HTTP_CLIENT_CERT' => " \t".self::byteSequenceOf(self::derOf(self::CERTIFICATE))."\t "]];
        yield 'the PEM Apache sets' => ['server', ['SSL_CLIENT_CERT' => self::CERTIFICATE."\n"]];
        yield 'the URL-encoded PEM nginx sets' => ['server', ['SSL_CLIENT_CERT' => rawurlencode(self::CERTIFICATE."\n")]];
    }

    #[DataProvider('provideThumbprintsOfAnotherCertificate')]
    public function testItRefusesATokenBoundToAnotherCertificate(string $source, array $server, string $thumbprint)
    {
        $this->expectException(BadCredentialsException::class);
        $this->expectExceptionMessage('The access token is bound to another client certificate than the one of the request (RFC 8705, Section 3).');

        $this->createConstraint($source)->check(self::createRequest($server), self::ACCESS_TOKEN, ['cnf' => ['x5t#S256' => $thumbprint]]);
    }

    public static function provideThumbprintsOfAnotherCertificate(): iterable
    {
        $header = ['REMOTE_ADDR' => self::PROXY, 'HTTP_CLIENT_CERT' => self::byteSequenceOf(self::derOf(self::CERTIFICATE))];

        yield 'another certificate in the header' => ['header', ['REMOTE_ADDR' => self::PROXY, 'HTTP_CLIENT_CERT' => self::byteSequenceOf(self::derOf(self::FOREIGN_CERTIFICATE))], self::THUMBPRINT];
        yield 'another certificate in the server variable' => ['server', ['SSL_CLIENT_CERT' => self::FOREIGN_CERTIFICATE], self::THUMBPRINT];
        yield 'the thumbprint of another certificate' => ['header', $header, self::FOREIGN_THUMBPRINT];
        yield 'a thumbprint differing in its last character' => ['header', $header, substr(self::THUMBPRINT, 0, -1).'A'];
        yield 'a thumbprint differing in its first character' => ['header', $header, 'A'.substr(self::THUMBPRINT, 1)];
        yield 'the thumbprint in base64' => ['header', $header, strtr(self::THUMBPRINT, '-_', '+/').'='];
        yield 'the thumbprint in base64 without padding' => ['header', $header, strtr(self::THUMBPRINT, '-_', '+/')];
        yield 'the thumbprint of the PEM' => ['server', ['SSL_CLIENT_CERT' => self::CERTIFICATE], rtrim(strtr(base64_encode(hash('sha256', self::CERTIFICATE, true)), '+/', '-_'), '=')];
    }

    #[DataProvider('provideRequestsPresentingNoCertificate')]
    public function testItRefusesARequestPresentingNoCertificate(string $source, array $server)
    {
        $this->expectException(BadCredentialsException::class);
        $this->expectExceptionMessage('The request presents no client certificate (RFC 8705, Section 3).');

        $this->createConstraint($source)->check(self::createRequest($server), self::ACCESS_TOKEN, ['cnf' => ['x5t#S256' => self::THUMBPRINT]]);
    }

    public static function provideRequestsPresentingNoCertificate(): iterable
    {
        $byteSequence = self::byteSequenceOf(self::derOf(self::CERTIFICATE));

        yield 'no "Client-Cert" header' => ['header', ['REMOTE_ADDR' => self::PROXY]];
        yield 'a "Client-Cert" header from a client that is not a trusted proxy' => ['header', ['REMOTE_ADDR' => '192.0.2.1', 'HTTP_CLIENT_CERT' => $byteSequence]];
        yield 'the server variable, to a firewall reading the header' => ['header', ['REMOTE_ADDR' => self::PROXY, 'SSL_CLIENT_CERT' => self::CERTIFICATE]];
        yield 'no server variable' => ['server', []];
        yield 'an empty server variable' => ['server', ['SSL_CLIENT_CERT' => '']];
        yield 'the header of a trusted proxy, to a firewall reading the server variable' => ['server', ['REMOTE_ADDR' => self::PROXY, 'HTTP_CLIENT_CERT' => $byteSequence]];
    }

    #[DataProvider('provideCertificatesThatCannotBeRead')]
    public function testItRefusesACertificateItCannotRead(string $source, array $server)
    {
        $this->expectException(BadCredentialsException::class);
        $this->expectExceptionMessage('The client certificate of the request cannot be read.');

        $this->createConstraint($source)->check(self::createRequest($server), self::ACCESS_TOKEN, ['cnf' => ['x5t#S256' => self::THUMBPRINT]]);
    }

    public static function provideCertificatesThatCannotBeRead(): iterable
    {
        $der = self::derOf(self::CERTIFICATE);
        $header = static fn (string $value): array => ['header', ['REMOTE_ADDR' => self::PROXY, 'HTTP_CLIENT_CERT' => $value]];
        $server = static fn (string $value): array => ['server', ['SSL_CLIENT_CERT' => $value]];

        yield 'a header without colons' => $header(base64_encode($der));
        yield 'a header without its closing colon' => $header(':'.base64_encode($der));
        yield 'a header that is not base64' => $header(':not*base64:');
        yield 'a header in base64url' => $header(':'.strtr(base64_encode($der), '+/', '-_').':');
        yield 'a header with misplaced padding' => $header(':'.substr_replace(base64_encode($der), '=', 4, 0).':');
        yield 'a header holding a truncated certificate' => $header(self::byteSequenceOf(substr($der, 0, -16)));
        yield 'a header holding a certificate followed by other bytes' => $header(self::byteSequenceOf($der."\0"));
        yield 'a header holding bytes that are no DER sequence' => $header(self::byteSequenceOf('not a certificate'));
        yield 'a header holding a DER sequence of an indefinite length' => $header(self::byteSequenceOf("\x30\x80".substr($der, 4)));
        yield 'a server variable that is not PEM' => $server('not a certificate');
        yield 'a PEM cut before its end' => $server(substr(self::CERTIFICATE, 0, -10));
        yield 'a PEM whose body is not base64' => $server("-----BEGIN CERTIFICATE-----\nnot*base64\n-----END CERTIFICATE-----\n");
        yield 'a PEM holding a truncated certificate' => $server(self::pemOf(substr($der, 0, -16)));
        yield 'a PEM holding two certificates' => $server(self::CERTIFICATE."\n".self::FOREIGN_CERTIFICATE);
        yield 'a PEM holding something else than a certificate' => $server(str_replace('CERTIFICATE', 'PUBLIC KEY', self::CERTIFICATE));
    }

    public function testItRefusesTwoClientCertHeaders()
    {
        $request = self::createRequest(['REMOTE_ADDR' => self::PROXY]);
        $request->headers->set('Client-Cert', [self::byteSequenceOf(self::derOf(self::CERTIFICATE)), self::byteSequenceOf(self::derOf(self::FOREIGN_CERTIFICATE))]);

        $this->expectException(BadCredentialsException::class);
        $this->expectExceptionMessage('The client certificate of the request cannot be read.');

        $this->createConstraint('header')->check($request, self::ACCESS_TOKEN, ['cnf' => ['x5t#S256' => self::THUMBPRINT]]);
    }

    #[DataProvider('provideTokensNotBoundToACertificate')]
    public function testItRefusesATokenNotBoundToACertificate(array $claims)
    {
        $this->expectException(BadCredentialsException::class);
        $this->expectExceptionMessage('The access token is not bound to a client certificate (RFC 8705, Section 3.1).');

        $this->createConstraint('server')->check(self::createRequest(['SSL_CLIENT_CERT' => self::CERTIFICATE]), self::ACCESS_TOKEN, $claims);
    }

    public static function provideTokensNotBoundToACertificate(): iterable
    {
        yield 'no "cnf"' => [['sub' => 'dunglas']];
        yield 'a "cnf" that is not an object' => [['cnf' => self::THUMBPRINT]];
        yield 'a "cnf" without "x5t#S256"' => [['cnf' => ['x5t' => self::THUMBPRINT]]];
        yield 'an "x5t#S256" that is not a string' => [['cnf' => ['x5t#S256' => [self::THUMBPRINT]]]];
        yield 'an "x5t#S256" that is a number' => [['cnf' => ['x5t#S256' => 42]]];
        yield 'an empty "x5t#S256"' => [['cnf' => ['x5t#S256' => '']]];
    }

    public function testItRefusesATokenBoundToADpopKey()
    {
        $this->expectException(BadCredentialsException::class);
        $this->expectExceptionMessage('The access token is bound to a DPoP key, which this firewall does not check (RFC 9449, Section 7.2).');

        $this->createConstraint('server')->check(self::createRequest(['SSL_CLIENT_CERT' => self::CERTIFICATE]), self::ACCESS_TOKEN, ['cnf' => ['x5t#S256' => self::THUMBPRINT, 'jkt' => 'a-thumbprint']]);
    }

    public function testTheChallengeIsTheBearerOne()
    {
        $constraint = $this->createConstraint('header');

        $this->assertSame(['Bearer', []], $constraint->getChallenge(null));
        $this->assertSame(['Bearer', []], $constraint->getChallenge(new BadCredentialsException()));
    }

    public function testItRefusesAnUnknownCertificateSource()
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('must be "header" or "server", "env" given.');

        new MtlsSenderConstraint('env');
    }

    private function createConstraint(string $source): MtlsSenderConstraint
    {
        return new MtlsSenderConstraint($source);
    }

    private static function createRequest(array $server): Request
    {
        return Request::create('https://api.example.com/me', 'GET', [], [], [], $server);
    }

    private static function derOf(string $pem): string
    {
        return base64_decode(preg_replace('/-----[A-Z ]+-----|\s/', '', $pem), true);
    }

    private static function byteSequenceOf(string $der): string
    {
        return ':'.base64_encode($der).':';
    }

    private static function pemOf(string $der): string
    {
        return "-----BEGIN CERTIFICATE-----\n".chunk_split(base64_encode($der), 64, "\n")."-----END CERTIFICATE-----\n";
    }
}

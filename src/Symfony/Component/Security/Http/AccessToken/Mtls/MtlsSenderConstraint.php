<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\Http\AccessToken\Mtls;

use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\Exception\BadCredentialsException;
use Symfony\Component\Security\Http\AccessToken\SenderConstraintInterface;

/**
 * Checks that the access token is bound to the client certificate of the request (RFC 8705, Section 3).
 *
 * The certificate is the one the TLS terminator authenticated the client with. Only the binding is checked,
 * the chain and the validity of the certificate being left to the TLS terminator.
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 *
 * @see https://datatracker.ietf.org/doc/html/rfc8705#section-3
 */
final class MtlsSenderConstraint implements SenderConstraintInterface
{
    /**
     * The header a trusted proxy puts the client certificate in (RFC 9440, Section 2.2).
     */
    private const HEADER = 'Client-Cert';

    /**
     * The server variable Apache mod_ssl puts the client certificate in, in PEM.
     */
    private const SERVER_VARIABLE = 'SSL_CLIENT_CERT';

    /**
     * @param 'header'|'server' $certificateSource Where the client certificate is read: "header" for the "Client-Cert"
     *                                             header of RFC 9440, only from a trusted proxy, "server" for the
     *                                             "SSL_CLIENT_CERT" server variable, in PEM or URL-encoded PEM
     */
    public function __construct(
        private readonly string $certificateSource,
    ) {
        if ('header' !== $certificateSource && 'server' !== $certificateSource) {
            throw new \InvalidArgumentException(\sprintf('The "$certificateSource" argument of "%s()" must be "header" or "server", "%s" given.', __METHOD__, $certificateSource));
        }
    }

    public function check(Request $request, #[\SensitiveParameter] string $accessToken, array $claims): void
    {
        $confirmation = \is_array($claims['cnf'] ?? null) ? $claims['cnf'] : [];
        if (isset($confirmation['jkt'])) {
            throw new BadCredentialsException('The access token is bound to a DPoP key, which this firewall does not check (RFC 9449, Section 7.2).');
        }

        $bound = $confirmation['x5t#S256'] ?? null;
        if (!\is_string($bound) || '' === $bound) {
            throw new BadCredentialsException('The access token is not bound to a client certificate (RFC 8705, Section 3.1).');
        }

        $certificate = 'header' === $this->certificateSource ? self::readHeader($request) : self::readServerVariable($request);
        if (null === $certificate) {
            throw new BadCredentialsException('The request presents no client certificate (RFC 8705, Section 3).');
        }

        if (!self::isDerSequence($certificate)) {
            throw new BadCredentialsException('The client certificate of the request cannot be read.');
        }

        if (!hash_equals($bound, rtrim(strtr(base64_encode(hash('sha256', $certificate, true)), '+/', '-_'), '='))) {
            throw new BadCredentialsException('The access token is bound to another client certificate than the one of the request (RFC 8705, Section 3).');
        }
    }

    /**
     * RFC 8705 defines no scheme of its own, so a certificate-bound token is presented under "Bearer" and a refusal is an "invalid_token".
     */
    public function getChallenge(?AuthenticationException $exception): array
    {
        return ['Bearer', []];
    }

    /**
     * The DER certificate as a Byte Sequence of RFC 8941, Section 3.3.5, in a header that only means something when a trusted proxy set it (RFC 9440, Section 2).
     *
     * @return string|null The DER certificate, or null when the request carries none a trusted proxy set
     *
     * @throws BadCredentialsException When the header is not one Byte Sequence
     */
    private static function readHeader(Request $request): ?string
    {
        if (!$request->isFromTrustedProxy() || !$values = $request->headers->all(self::HEADER)) {
            return null;
        }

        if (1 !== \count($values) || !preg_match('/^:([A-Za-z0-9+\/]+={0,2}):$/D', trim($values[0] ?? '', " \t"), $matches) || false === $certificate = base64_decode($matches[1], true)) {
            throw new BadCredentialsException('The client certificate of the request cannot be read.');
        }

        return $certificate;
    }

    /**
     * The certificate in PEM, as Apache mod_ssl writes it, or URL-encoded, as nginx writes "$ssl_client_escaped_cert".
     *
     * @return string|null The DER certificate, or null when the server variable is not set
     *
     * @throws BadCredentialsException When the server variable is not one PEM certificate
     */
    private static function readServerVariable(Request $request): ?string
    {
        $value = $request->server->get(self::SERVER_VARIABLE);
        if (null === $value || '' === $value) {
            return null;
        }

        if (!\is_string($value) || !preg_match('/^\s*-----BEGIN CERTIFICATE-----([A-Za-z0-9+\/=\s]+)-----END CERTIFICATE-----\s*$/D', rawurldecode($value), $matches) || false === $certificate = base64_decode($matches[1], true)) {
            throw new BadCredentialsException('The client certificate of the request cannot be read.');
        }

        return $certificate;
    }

    /**
     * Tells whether the bytes are one DER SEQUENCE, the outer structure of an X.509 certificate (RFC 5280, Section 4.1), with nothing missing and nothing after it.
     */
    private static function isDerSequence(string $bytes): bool
    {
        if (!isset($bytes[1]) || "\x30" !== $bytes[0]) {
            return false;
        }

        $length = \ord($bytes[1]);
        $offset = 2;
        if ($length > 0x80 && $length < 0x85) {
            $offset += $length - 0x80;
            $length = hexdec(bin2hex(substr($bytes, 2, $length - 0x80)));
        } elseif ($length >= 0x80) {
            return false;
        }

        return $offset + $length === \strlen($bytes);
    }
}

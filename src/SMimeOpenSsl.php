<?php
/**
 * This file is part of the zbateson/mmp-crypt-smime project.
 *
 * @license http://opensource.org/licenses/bsd-license.php BSD
 */

namespace ZBateson\MmpCryptSmime;

use GuzzleHttp\Psr7\Utils;
use OpenSSLAsymmetricKey;
use OpenSSLCertificate;
use Psr\Http\Message\StreamInterface;
use ZBateson\MmpCrypt\AbstractMimeCrypt;

/**
 * Implementation of IMimeCrypt using PHP's OpenSSL extension for S/MIME.
 *
 * Supports encryption/decryption via openssl_pkcs7_encrypt/decrypt and
 * signing/verification via openssl_pkcs7_sign/verify.
 *
 * Multiple certificate/key pairs can be provided for decryption — the first
 * pair that successfully decrypts the message is used. This allows handling
 * messages encrypted to different recipients.
 *
 * @author Zaahid Bateson
 */
class SMimeOpenSsl extends AbstractMimeCrypt
{
    /**
     * @param OpenSSLCertificate|string|array<OpenSSLCertificate|string> $recipientCerts
     *        Certificate(s) for encryption (public key of recipient)
     * @param array<array{cert: OpenSSLCertificate|string, key: OpenSSLAsymmetricKey|string}> $decryptionCredentials
     *        Array of cert/key pairs to try for decryption. Each entry should
     *        have 'cert' and 'key' keys. The first pair that works is used.
     * @param OpenSSLCertificate|string|null $signerCert
     *        Certificate for signing (public cert of signer)
     * @param OpenSSLAsymmetricKey|string|null $signerKey
     *        Private key for signing
     * @param array<OpenSSLCertificate|string> $extraCerts
     *        Extra CA certificates for verification
     * @param int $cipher Cipher constant (default OPENSSL_CIPHER_AES_256_CBC)
     */
    public function __construct(
        private readonly OpenSSLCertificate|string|array $recipientCerts = [],
        private readonly array $decryptionCredentials = [],
        private readonly OpenSSLCertificate|string|null $signerCert = null,
        private readonly OpenSSLAsymmetricKey|string|null $signerKey = null,
        private readonly array $extraCerts = [],
        private readonly int $cipher = OPENSSL_CIPHER_AES_256_CBC,
    ) {
    }

    protected function encryptStream(StreamInterface $in) : StreamInterface|false
    {
        $inFile = $this->writeTempFile($in->getContents());
        $outFile = \tempnam(\sys_get_temp_dir(), 'smime-enc-');

        $result = \openssl_pkcs7_encrypt(
            $inFile,
            $outFile,
            $this->recipientCerts,
            [],
            0,
            $this->cipher
        );
        \unlink($inFile);

        if ($result === false) {
            \unlink($outFile);
            return false;
        }

        // openssl_pkcs7_encrypt writes a full MIME message with headers.
        // Extract just the body (after the blank line separator).
        $content = \file_get_contents($outFile);
        \unlink($outFile);

        $bodyStart = \strpos($content, "\n\n");
        if ($bodyStart !== false) {
            $content = \substr($content, $bodyStart + 2);
        }

        return Utils::streamFor($content);
    }

    protected function decryptStream(StreamInterface $in) : StreamInterface|false
    {
        if (empty($this->decryptionCredentials)) {
            return false;
        }

        // openssl_pkcs7_decrypt expects a full MIME message, so we wrap the
        // raw PKCS7 content with minimal S/MIME headers.
        $wrapped = "MIME-Version: 1.0\n"
            . "Content-Type: application/pkcs7-mime; smime-type=enveloped-data\n"
            . "Content-Transfer-Encoding: base64\n"
            . "\n"
            . $in->getContents();

        $inFile = $this->writeTempFile($wrapped);
        $outFile = \tempnam(\sys_get_temp_dir(), 'smime-dec-');

        // Try each credential pair until one succeeds
        foreach ($this->decryptionCredentials as $credential) {
            $result = \openssl_pkcs7_decrypt(
                $inFile,
                $outFile,
                $credential['cert'],
                $credential['key']
            );
            if ($result === true) {
                \unlink($inFile);
                $decrypted = \file_get_contents($outFile);
                \unlink($outFile);
                return Utils::streamFor($decrypted);
            }
        }

        \unlink($inFile);
        \unlink($outFile);
        return false;
    }

    protected function signStream(StreamInterface $in) : string|false
    {
        if ($this->signerCert === null || $this->signerKey === null) {
            return false;
        }

        $inFile = $this->writeTempFile($in->getContents());
        $outFile = \tempnam(\sys_get_temp_dir(), 'smime-sig-');

        $result = \openssl_pkcs7_sign(
            $inFile,
            $outFile,
            $this->signerCert,
            $this->signerKey,
            [],
            PKCS7_DETACHED
        );
        \unlink($inFile);

        if ($result === false) {
            \unlink($outFile);
            return false;
        }

        // Extract the signature from the signed MIME output.
        // The output is a multipart/signed message; the signature is the
        // last MIME part (base64-encoded PKCS7).
        $content = \file_get_contents($outFile);
        \unlink($outFile);

        if (\preg_match('/boundary="([^"]+)"/', $content, $m)) {
            $boundary = $m[1];
            $parts = \explode("--{$boundary}", $content);
            // Last real part (before closing boundary) contains the signature
            $sigPart = $parts[\count($parts) - 2] ?? '';
            // Strip headers from the signature part
            $bodyStart = \strpos($sigPart, "\n\n");
            if ($bodyStart !== false) {
                return \trim(\substr($sigPart, $bodyStart + 2));
            }
        }

        return false;
    }

    protected function verifyStream(StreamInterface $in, string $signature) : bool
    {
        $content = $in->getContents();
        $boundary = \bin2hex(\random_bytes(16));

        $message = "MIME-Version: 1.0\n"
            . "Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=\"{$boundary}\"\n"
            . "\n"
            . "--{$boundary}\n"
            . $content . "\n"
            . "--{$boundary}\n"
            . "Content-Type: application/pkcs7-signature; name=smime.p7s\n"
            . "Content-Transfer-Encoding: base64\n"
            . "\n"
            . $signature . "\n"
            . "--{$boundary}--\n";

        $msgFile = $this->writeTempFile($message);

        $result = \openssl_pkcs7_verify(
            $msgFile,
            PKCS7_NOVERIFY,
            '/dev/null',
            $this->extraCerts
        );
        \unlink($msgFile);

        return $result === true;
    }

    public function isSupported(string $mimeType, ?string $version = null) : bool
    {
        $mimeType = \strtolower($mimeType);
        return (bool) \preg_match(
            '~^application/(x-)?(pkcs7-mime|pkcs7-signature)$~',
            $mimeType
        );
    }

    private function writeTempFile(string $content) : string
    {
        $path = \tempnam(\sys_get_temp_dir(), 'smime-');
        \file_put_contents($path, $content);
        return $path;
    }
}

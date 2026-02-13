<?php
/**
 * This file is part of the zbateson/mmp-crypt-smime project.
 *
 * @license http://opensource.org/licenses/bsd-license.php BSD
 */

namespace ZBateson\MmpCryptSmime;

use GuzzleHttp\Psr7\Utils;
use ZBateson\MailMimeParser\IMessage;
use ZBateson\MailMimeParser\Message\IMimePart;
use ZBateson\MmpCrypt\AbstractCryptMessage;
use ZBateson\MmpCrypt\IMimeCrypt;

/**
 * Composes S/MIME encrypted and signed messages.
 *
 * Takes a composed IMessage or IMimePart and wraps it in the appropriate
 * S/MIME structure.
 *
 * Accepts an IMimeCrypt instance (typically SMimeOpenSsl) preconfigured with
 * the appropriate certificates and keys.
 *
 * @author Zaahid Bateson
 */
class SMimeMessage extends AbstractCryptMessage
{
    /**
     * Encrypts the given part and returns a new MimePart with
     * application/pkcs7-mime content type.
     *
     * Accepts an IMessage or IMimePart (e.g. a signed message from sign()).
     * The part is serialized, encrypted, and placed as the content of the
     * returned part. Envelope headers (From, To, Date, etc.) are copied
     * from the original. Subject defaults to "..." on the outer envelope.
     *
     * @param IMimeCrypt $crypt Preconfigured IMimeCrypt instance (e.g. SMimeOpenSsl)
     * @param string|null $outerSubject Subject value for the outer envelope.
     *        Defaults to "..." to hide the real subject per the Protected
     *        Headers spec. Pass null to include the real subject.
     */
    public static function encrypt(
        IMimePart $message,
        IMimeCrypt $crypt,
        ?string $outerSubject = '...',
    ) : IMimePart {
        $plaintext = (string) $message;
        $encrypted = $crypt->encrypt($plaintext);
        if ($encrypted === false) {
            throw new \RuntimeException('S/MIME encryption failed: ' . \openssl_error_string());
        }

        $partFactory = static::getPartFactory();

        $envelope = $partFactory->newInstance();
        static::copyEnvelopeHeaders($message, $envelope, $outerSubject);
        $envelope->setRawHeader(
            'Content-Type',
            'application/pkcs7-mime; name="smime.p7m"; smime-type=enveloped-data'
        );
        $envelope->setRawHeader('Content-Transfer-Encoding', 'base64');
        $envelope->setRawHeader('Content-Disposition', 'attachment; filename="smime.p7m"');
        $envelope->attachContentStream(Utils::streamFor($encrypted));

        return $envelope;
    }

    /**
     * Signs the given message and returns a new multipart/signed MimePart.
     *
     * The returned part has two children: the original message content
     * and the detached PKCS7 signature. The signature is computed over the
     * exact serialized bytes of the content part.
     *
     * @param IMimeCrypt $crypt Preconfigured IMimeCrypt instance (e.g. SMimeOpenSsl)
     */
    public static function sign(
        IMessage $message,
        IMimeCrypt $crypt,
    ) : IMimePart {
        $partFactory = static::getPartFactory();
        $contentPart = static::buildContentPart($message);

        // Sign the exact serialized bytes of the content part
        $contentBytes = (string) $contentPart;
        $signature = $crypt->sign($contentBytes);
        if ($signature === false) {
            throw new \RuntimeException('S/MIME signing failed: ' . \openssl_error_string());
        }

        // Build the multipart/signed envelope
        $boundary = \bin2hex(\random_bytes(16));
        $envelope = $partFactory->newInstance();
        static::copyEnvelopeHeaders($message, $envelope);
        $envelope->setRawHeader(
            'Content-Type',
            'multipart/signed; protocol="application/pkcs7-signature";'
                . ' micalg=sha-256; boundary="' . $boundary . '"'
        );

        $envelope->addChild($contentPart);

        // Second child: the detached signature
        $sigPart = $partFactory->newInstance($envelope);
        $sigPart->setRawHeader('Content-Type', 'application/pkcs7-signature; name="smime.p7s"');
        $sigPart->setRawHeader('Content-Transfer-Encoding', 'base64');
        $sigPart->setRawHeader('Content-Disposition', 'attachment; filename="smime.p7s"');
        $sigPart->attachContentStream(Utils::streamFor($signature));
        $envelope->addChild($sigPart);

        return $envelope;
    }
}

<?php

namespace ZBateson\MmpCryptSmime;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\TestCase;
use ZBateson\MailMimeParser\Message;

#[CoversClass(SMimeMessage::class)]
#[Group('SMimeMessage')]
class SMimeMessageTest extends TestCase
{
    private string $cert;

    private string $key;

    private SMimeOpenSsl $encryptCrypt;

    private SMimeOpenSsl $signCrypt;

    private SMimeOpenSsl $decryptCrypt;

    protected function setUp() : void
    {
        if (!\extension_loaded('openssl')) {
            $this->markTestSkipped('openssl extension not installed');
        }
        $this->cert = \file_get_contents(__DIR__ . '/_data/cert.pem');
        $this->key = \file_get_contents(__DIR__ . '/_data/key.pem');
        $this->encryptCrypt = new SMimeOpenSsl(recipientCerts: $this->cert);
        $this->signCrypt = new SMimeOpenSsl(signerCert: $this->cert, signerKey: $this->key);
        $this->decryptCrypt = new SMimeOpenSsl(
            decryptionCredentials: [['cert' => $this->cert, 'key' => $this->key]],
        );
    }

    private function createTestMessage() : Message
    {
        $raw = "From: sender@example.com\r\n"
            . "To: recipient@example.com\r\n"
            . "Subject: Test Message\r\n"
            . "Date: Thu, 12 Feb 2026 10:00:00 +0000\r\n"
            . "MIME-Version: 1.0\r\n"
            . "Content-Type: text/plain; charset=utf-8\r\n"
            . "\r\n"
            . "Hello, this is a test message.\r\n";
        return Message::from($raw, false);
    }

    public function testEncryptProducesSmimePart() : void
    {
        $message = $this->createTestMessage();
        $encrypted = SMimeMessage::encrypt($message, $this->encryptCrypt);

        $this->assertEquals('application/pkcs7-mime', $encrypted->getContentType());
        $this->assertEquals('enveloped-data', $encrypted->getHeaderParameter('Content-Type', 'smime-type'));
    }

    public function testEncryptCopiesEnvelopeHeaders() : void
    {
        $message = $this->createTestMessage();
        $encrypted = SMimeMessage::encrypt($message, $this->encryptCrypt);

        $this->assertEquals('sender@example.com', $encrypted->getHeaderValue('From'));
        $this->assertEquals('recipient@example.com', $encrypted->getHeaderValue('To'));
        $this->assertEquals('1.0', $encrypted->getHeaderValue('MIME-Version'));
    }

    public function testEncryptDefaultSubjectIsPlaceholder() : void
    {
        $message = $this->createTestMessage();
        $encrypted = SMimeMessage::encrypt($message, $this->encryptCrypt);

        $this->assertEquals('...', $encrypted->getHeaderValue('Subject'));
    }

    public function testEncryptCustomOuterSubject() : void
    {
        $message = $this->createTestMessage();
        $encrypted = SMimeMessage::encrypt($message, $this->encryptCrypt, outerSubject: 'Encrypted');

        $this->assertEquals('Encrypted', $encrypted->getHeaderValue('Subject'));
    }

    public function testEncryptNullOuterSubjectKeepsRealSubject() : void
    {
        $message = $this->createTestMessage();
        $encrypted = SMimeMessage::encrypt($message, $this->encryptCrypt, outerSubject: null);

        $this->assertEquals('Test Message', $encrypted->getHeaderValue('Subject'));
    }

    public function testEncryptedContentIsDecryptable() : void
    {
        $message = $this->createTestMessage();
        $encrypted = SMimeMessage::encrypt($message, $this->encryptCrypt);

        $encryptedContent = $encrypted->getContentStream();
        $this->assertNotNull($encryptedContent);
        $decrypted = $this->decryptCrypt->decrypt($encryptedContent);
        $this->assertNotFalse($decrypted);
        $this->assertStringContainsString('Hello, this is a test message.', $decrypted->getContents());
    }

    public function testEncryptRoundTrip() : void
    {
        $message = $this->createTestMessage();
        $encrypted = SMimeMessage::encrypt($message, $this->encryptCrypt);

        // Serialize and re-parse the encrypted message
        $serialized = (string) $encrypted;
        $parsed = Message::from($serialized, false);

        $this->assertEquals('application/pkcs7-mime', $parsed->getContentType());
        $this->assertEquals('sender@example.com', $parsed->getHeaderValue('From'));
    }

    public function testSignProducesMultipartSigned() : void
    {
        $message = $this->createTestMessage();
        $signed = SMimeMessage::sign($message, $this->signCrypt);

        $this->assertEquals('multipart/signed', $signed->getContentType());
        $this->assertEquals('application/pkcs7-signature', $signed->getHeaderParameter('Content-Type', 'protocol'));
    }

    public function testSignCopiesEnvelopeHeaders() : void
    {
        $message = $this->createTestMessage();
        $signed = SMimeMessage::sign($message, $this->signCrypt);

        $this->assertEquals('sender@example.com', $signed->getHeaderValue('From'));
        $this->assertEquals('recipient@example.com', $signed->getHeaderValue('To'));
        $this->assertEquals('Test Message', $signed->getHeaderValue('Subject'));
    }

    public function testSignHasTwoChildren() : void
    {
        $message = $this->createTestMessage();
        $signed = SMimeMessage::sign($message, $this->signCrypt);

        $this->assertEquals(2, $signed->getChildCount());

        // First child should have the original content headers
        $contentPart = $signed->getChild(0);
        $this->assertNotNull($contentPart);

        // Second child should be the signature
        $sigPart = $signed->getChild(1);
        $this->assertNotNull($sigPart);
        $this->assertEquals('application/pkcs7-signature', $sigPart->getContentType());
    }

    public function testSignatureIsVerifiable() : void
    {
        $message = $this->createTestMessage();
        $signed = SMimeMessage::sign($message, $this->signCrypt);

        $contentPart = $signed->getChild(0);
        $sigPart = $signed->getChild(1);
        $this->assertNotNull($contentPart);
        $this->assertNotNull($sigPart);

        $verifyCrypt = new SMimeOpenSsl(extraCerts: [$this->cert]);
        $signature = $sigPart->getContent();
        $this->assertNotNull($signature);
        $this->assertTrue($verifyCrypt->verify($contentPart->getStream(), $signature));
    }

    public function testEncryptWithInvalidCertThrows() : void
    {
        $message = $this->createTestMessage();
        $invalidCrypt = new SMimeOpenSsl(recipientCerts: 'not-a-valid-cert');
        $this->expectException(\RuntimeException::class);
        SMimeMessage::encrypt($message, $invalidCrypt);
    }

    public function testSignWithInvalidKeyThrows() : void
    {
        $message = $this->createTestMessage();
        $invalidCrypt = new SMimeOpenSsl(signerCert: $this->cert, signerKey: 'not-a-valid-key');
        $this->expectException(\RuntimeException::class);
        SMimeMessage::sign($message, $invalidCrypt);
    }

    public function testEncryptSignedMessage() : void
    {
        $message = $this->createTestMessage();
        $signed = SMimeMessage::sign($message, $this->signCrypt);
        $encrypted = SMimeMessage::encrypt($signed, $this->encryptCrypt);

        $this->assertEquals('application/pkcs7-mime', $encrypted->getContentType());
        $this->assertEquals('...', $encrypted->getHeaderValue('Subject'));
        $this->assertEquals('sender@example.com', $encrypted->getHeaderValue('From'));

        // Verify we can decrypt it
        $decrypted = $this->decryptCrypt->decrypt($encrypted->getContentStream());
        $this->assertNotFalse($decrypted);
        $this->assertStringContainsString('multipart/signed', $decrypted->getContents());
    }

    public function testSignAndEncrypt() : void
    {
        $message = $this->createTestMessage();
        // signAndEncrypt needs a crypt that can both sign and encrypt
        $crypt = new SMimeOpenSsl(
            recipientCerts: $this->cert,
            signerCert: $this->cert,
            signerKey: $this->key,
        );
        $result = SMimeMessage::signAndEncrypt($message, $crypt);

        $this->assertEquals('application/pkcs7-mime', $result->getContentType());
        $this->assertEquals('...', $result->getHeaderValue('Subject'));

        // Decrypt and verify signed content inside
        $decrypted = $this->decryptCrypt->decrypt($result->getContentStream());
        $this->assertNotFalse($decrypted);
        $decryptedContent = $decrypted->getContents();
        $this->assertStringContainsString('multipart/signed', $decryptedContent);
    }

    public function testSignAndEncryptCustomSubject() : void
    {
        $message = $this->createTestMessage();
        $crypt = new SMimeOpenSsl(
            recipientCerts: $this->cert,
            signerCert: $this->cert,
            signerKey: $this->key,
        );
        $result = SMimeMessage::signAndEncrypt($message, $crypt, outerSubject: 'Secured');

        $this->assertEquals('Secured', $result->getHeaderValue('Subject'));
    }
}

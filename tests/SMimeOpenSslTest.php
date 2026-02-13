<?php

namespace ZBateson\MmpCryptSmime;

use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;

#[CoversClass(SMimeOpenSsl::class)]
#[Group('SMimeOpenSsl')]
class SMimeOpenSslTest extends TestCase
{
    private string $certFile;

    private string $keyFile;

    private SMimeOpenSsl $smime;

    protected function setUp() : void
    {
        if (!\extension_loaded('openssl')) {
            $this->markTestSkipped('openssl extension not installed');
        }
        $this->certFile = __DIR__ . '/_data/cert.pem';
        $this->keyFile = __DIR__ . '/_data/key.pem';
        $this->smime = new SMimeOpenSsl(
            recipientCerts: \file_get_contents($this->certFile),
            decryptionCredentials: [
                ['cert' => \file_get_contents($this->certFile), 'key' => \file_get_contents($this->keyFile)],
            ],
            signerCert: \file_get_contents($this->certFile),
            signerKey: \file_get_contents($this->keyFile),
        );
    }

    public function testEncryptDecrypt() : void
    {
        $data = 'This is a secret S/MIME message';
        $encrypted = $this->smime->encrypt($data);
        $this->assertNotFalse($encrypted);
        $decrypted = $this->smime->decrypt($encrypted);
        $this->assertNotFalse($decrypted);
        $this->assertEquals($data, $decrypted->getContents());
    }

    public function testDecryptFail() : void
    {
        $this->assertFalse($this->smime->decrypt('not-encrypted-data'));
    }

    public function testDecryptWithoutKeyReturnsFalse() : void
    {
        $noKey = new SMimeOpenSsl(
            recipientCerts: \file_get_contents($this->certFile),
        );
        $this->assertFalse($noKey->decrypt('anything'));
    }

    public function testSignVerify() : void
    {
        $data = 'This message is signed';
        $signature = $this->smime->sign($data);
        $this->assertNotFalse($signature);
        $this->assertNotEmpty($signature);
        $this->assertTrue($this->smime->verify($data, $signature));
    }

    public function testSignWithoutCertReturnsFalse() : void
    {
        $noCert = new SMimeOpenSsl();
        $this->assertFalse($noCert->sign('anything'));
    }

    public function testVerifyInvalid() : void
    {
        $this->assertFalse($this->smime->verify('Test', 'not-a-valid-signature'));
    }

    public function testVerifyTamperedContent() : void
    {
        $data = 'Original message';
        $signature = $this->smime->sign($data);
        $this->assertNotFalse($signature);
        $this->assertFalse($this->smime->verify('Tampered message', $signature));
    }

    public function testPkcs7MimeSupported() : void
    {
        $this->assertTrue($this->smime->isSupported('application/pkcs7-mime'));
    }

    public function testXPkcs7MimeSupported() : void
    {
        $this->assertTrue($this->smime->isSupported('application/x-pkcs7-mime'));
    }

    public function testPkcs7SignatureSupported() : void
    {
        $this->assertTrue($this->smime->isSupported('application/pkcs7-signature'));
    }

    public function testXPkcs7SignatureSupported() : void
    {
        $this->assertTrue($this->smime->isSupported('application/x-pkcs7-signature'));
    }

    public function testPgpNotSupported() : void
    {
        $this->assertFalse($this->smime->isSupported('application/pgp-encrypted'));
    }

    public function testUnknownMimeTypeNotSupported() : void
    {
        $this->assertFalse($this->smime->isSupported('application/not-supported'));
    }
}

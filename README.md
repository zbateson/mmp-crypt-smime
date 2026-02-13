# zbateson/mmp-crypt-smime

S/MIME encryption, decryption, signing, and verification for [zbateson/mail-mime-parser](https://github.com/zbateson/mail-mime-parser) using PHP's OpenSSL extension.

[![Total Downloads](https://poser.pugx.org/zbateson/mmp-crypt-smime/downloads)](//packagist.org/packages/zbateson/mmp-crypt-smime)
[![Latest Stable Version](https://poser.pugx.org/zbateson/mmp-crypt-smime/v)](//packagist.org/packages/zbateson/mmp-crypt-smime)

```
composer require zbateson/mmp-crypt-smime
```

## Sponsors

[![SecuMailer](https://mail-mime-parser.org/sponsors/logo-secumailer.png)](https://secumailer.com)

A huge thank you to [all my sponsors](https://github.com/sponsors/zbateson). <3

If this project's helped you, please consider [sponsoring me](https://github.com/sponsors/zbateson).

## Requirements

PHP 8.1 or newer with the `openssl` extension, and [zbateson/mail-mime-parser](https://github.com/zbateson/mail-mime-parser) 4.x.

## Description

This package provides an S/MIME implementation of [zbateson/mmp-crypt](https://github.com/zbateson/mmp-crypt) using `openssl_pkcs7_*` functions. It supports:

* Encrypting and decrypting `application/pkcs7-mime` messages
* Signing and verifying detached `application/pkcs7-signature` signatures
* Composing S/MIME messages via the `SMimeMessage` static API (encrypt, sign, sign-then-encrypt)

## Usage

### Composing an encrypted message

```php
use ZBateson\MailMimeParser\Message;
use ZBateson\MmpCryptSmime\SMimeMessage;

$message = Message::from($rawEmail, false);
$cert = file_get_contents('/path/to/recipient-cert.pem');

// Encrypt -- returns a new IMimePart with application/pkcs7-mime content
$encrypted = SMimeMessage::encrypt($message, $cert);

// The outer Subject defaults to "..." to hide the real subject
echo (string) $encrypted;
```

### Composing a signed message

```php
$cert = file_get_contents('/path/to/signer-cert.pem');
$key = file_get_contents('/path/to/signer-key.pem');

$signed = SMimeMessage::sign($message, $cert, $key);
```

### Sign-then-encrypt

```php
$result = SMimeMessage::signAndEncrypt(
    $message,
    $signerCert,
    $signerKey,
    $recipientCert,
);
```

### Decrypting a parsed message

```php
use ZBateson\MmpCryptSmime\SMimeOpenSsl;

// Configure the decryption credentials
$crypt = new SMimeOpenSsl(
    decryptionCredentials: [
        ['cert' => $cert, 'key' => $key],
    ],
);

// Decrypt the content stream from a parsed encrypted part
$decrypted = $crypt->decrypt($encryptedPart->getContentStream());
```

## License

BSD licensed - please see [license agreement](https://github.com/zbateson/mmp-crypt-smime/blob/master/LICENSE).

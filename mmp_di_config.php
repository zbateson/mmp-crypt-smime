<?php
/**
 * This file is part of the zbateson/mmp-crypt-smime project.
 *
 * PHP-DI configuration for auto-discovery by mail-mime-parser.
 * Registers the SMimeOpenSsl implementation with EncryptedParserService.
 *
 * Note: Unlike GPG which can auto-register without configuration, S/MIME
 * requires certificates and keys. This config registers a default (unconfigured)
 * instance that supports isSupported() detection. Users should configure the
 * instance via the DI container with their certificates for actual
 * encryption/decryption.
 *
 * @license http://opensource.org/licenses/bsd-license.php BSD
 */

use ZBateson\MmpCrypt\EncryptedParserService;
use ZBateson\MmpCryptSmime\SMimeOpenSsl;

use function DI\decorate;

return [
    EncryptedParserService::class => decorate(function (EncryptedParserService $service, \Psr\Container\ContainerInterface $c) {
        if (\extension_loaded('openssl')) {
            $service->addCryptImplementation($c->get(SMimeOpenSsl::class));
        }
        return $service;
    }),
];

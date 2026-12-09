<?php

declare(strict_types=1);

namespace Ksfraser\Encryption;

use Ksfraser\Encryption\Exception\EncryptionException;
use Ksfraser\Encryption\Exception\KeyNotFoundException;

/**
 * OpenSSL-backed key management — pure cryptographic transforms.
 *
 * No database, no framework. Used identically under FrontAccounting and
 * WordPress; the platform layer supplies key lookup/persistence separately.
 *
 * - Symmetric data: AES-256-CBC (random IV per record)
 * - Key wrapping: RSA-OAEP (2048-bit) public/private key pairs
 *
 * @since 1.0.0
 */
class OpenSSLKeyManagement implements KeyManagementInterface
{
    /** @var int */
    private $keyBits = 2048;

    /**
     * {@inheritdoc}
     */
    public function getPublicKey(string $recipientId): ?string
    {
        throw new EncryptionException(
            'OpenSSLKeyManagement::getPublicKey() is a crypto transform only; '
            . 'use a UserKeyRepository to look up stored keys.'
        );
    }

    /**
     * {@inheritdoc}
     */
    public function getPrivateKey(string $userId): ?string
    {
        throw new EncryptionException(
            'OpenSSLKeyManagement::getPrivateKey() is a crypto transform only; '
            . 'the platform layer must supply the decrypted private key.'
        );
    }

    /**
     * {@inheritdoc}
     */
    public function encryptKey(string $plainKey, string $publicKeyPem): string
    {
        $res = openssl_pkey_get_public($publicKeyPem);
        if ($res === false) {
            throw new EncryptionException('Invalid public key for key wrapping.');
        }
        $ok = openssl_public_encrypt($plainKey, $wrapped, $publicKeyPem, OPENSSL_PKCS1_OAEP_PADDING);
        openssl_free_key($res);
        if (!$ok) {
            throw new EncryptionException('Failed to wrap symmetric key with public key.');
        }
        return base64_encode($wrapped);
    }

    /**
     * {@inheritdoc}
     */
    public function decryptKey(string $wrappedKey, string $privateKeyPem): string
    {
        $res = openssl_pkey_get_private($privateKeyPem);
        if ($res === false) {
            throw new EncryptionException('Invalid private key for key unwrapping.');
        }
        $wrapped = base64_decode($wrappedKey);
        $ok = openssl_private_decrypt($wrapped, $unwrapped, $privateKeyPem, OPENSSL_PKCS1_OAEP_PADDING);
        openssl_free_key($res);
        if (!$ok) {
            throw new EncryptionException('Failed to unwrap symmetric key with private key.');
        }
        return $unwrapped;
    }

    /**
     * {@inheritdoc}
     */
    public function generateKeyPair(): array
    {
        $config = [
            'private_key_bits' => $this->keyBits,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ];
        $res = openssl_pkey_new($config);
        if ($res === false) {
            throw new EncryptionException('Failed to generate RSA key pair.');
        }
        $privDetail = null;
        $ok = openssl_pkey_export($res, $privDetail, null, $config);
        if (!$ok || !is_string($privDetail)) {
            throw new EncryptionException('Failed to export private key.');
        }
        $details = openssl_pkey_get_details($res);
        openssl_free_key($res);
        if (!is_array($details) || empty($details['key'])) {
            throw new EncryptionException('Failed to extract public key.');
        }
        return ['public' => $details['key'], 'private' => $privDetail];
    }

    /**
     * {@inheritdoc}
     */
    public function encryptData(string $plaintext, string $key): string
    {
        $iv = random_bytes(16);
        $cipher = openssl_encrypt($plaintext, 'aes-256-cbc', $key, OPENSSL_RAW_DATA, $iv);
        if ($cipher === false) {
            throw new EncryptionException('AES-256-CBC encryption failed.');
        }
        return base64_encode($iv . $cipher);
    }

    /**
     * {@inheritdoc}
     */
    public function decryptData(string $payload, string $key): string
    {
        $raw = base64_decode($payload, true);
        if ($raw === false || strlen($raw) < 16) {
            throw new EncryptionException('Invalid encrypted payload.');
        }
        $iv = substr($raw, 0, 16);
        $cipher = substr($raw, 16);
        $plain = openssl_decrypt($cipher, 'aes-256-cbc', $key, OPENSSL_RAW_DATA, $iv);
        if ($plain === false) {
            throw new EncryptionException('AES-256-CBC decryption failed.');
        }
        return $plain;
    }

    /**
     * {@inheritdoc}
     */
    public function generateDataKey(): string
    {
        return random_bytes(32);
    }

    /**
     * {@inheritdoc}
     */
    public function storeUserKey(string $userId, string $publicKey, string $encryptedPrivateKey): void
    {
        throw new EncryptionException(
            'OpenSSLKeyManagement::storeUserKey() is not a crypto transform; '
            . 'use a UserKeyRepository to persist keys.'
        );
    }

    /**
     * {@inheritdoc}
     */
    public function hasPublicKey(string $recipientId): bool
    {
        throw new EncryptionException(
            'OpenSSLKeyManagement::hasPublicKey() is not a crypto transform; '
            . 'use a UserKeyRepository to check for stored keys.'
        );
    }
}

<?php

declare(strict_types=1);

namespace Ksfraser\Encryption;

/**
 * Pluggable key-management contract.
 *
 * Pure cryptographic transforms — no database, no framework. Platforms (FA via
 * GPG, WP via native OpenSSL) implement this and inject it into the business
 * logic layer.
 *
 * @since 1.0.0
 */
interface KeyManagementInterface
{
    /**
     * Return the public key (PEM) for a recipient, or null if none.
     *
     * @param string $recipientId user id, team id, or 'master'
     * @return string|null
     * @since 1.0.0
     */
    public function getPublicKey(string $recipientId): ?string;

    /**
     * Return the usable (decrypted) private key (PEM) for a user, or null if none.
     * The platform layer is responsible for decrypting the at-rest private key
     * from current session credentials.
     *
     * @param string $userId
     * @return string|null
     * @since 1.0.0
     */
    public function getPrivateKey(string $userId): ?string;

    /**
     * Wrap (encrypt) a symmetric data key with a recipient's public key.
     *
     * @param string $plainKey raw symmetric key bytes
     * @param string $publicKey PEM public key
     * @return string base64-encoded wrapped key
     * @throws KeyNotFoundException
     * @since 1.0.0
     */
    public function encryptKey(string $plainKey, string $publicKey): string;

    /**
     * Unwrap (decrypt) a wrapped symmetric data key with a user's private key.
     *
     * @param string $wrappedKey base64-encoded wrapped key
     * @param string $privateKey PEM private key
     * @return string raw symmetric key bytes
     * @throws KeyNotFoundException
     * @since 1.0.0
     */
    public function decryptKey(string $wrappedKey, string $privateKey): string;

    /**
     * Generate a fresh RSA key pair (PEM).
     *
     * @return array{public: string, private: string}
     * @throws EncryptionException
     * @since 1.0.0
     */
    public function generateKeyPair(): array;

    /**
     * Encrypt data with a symmetric key (AES-256-CBC, random IV).
     *
     * @param string $plaintext
     * @param string $key raw 32-byte key
     * @return string base64(iv . ciphertext)
     * @throws EncryptionException
     * @since 1.0.0
     */
    public function encryptData(string $plaintext, string $key): string;

    /**
     * Decrypt data with a symmetric key.
     *
     * @param string $payload base64(iv . ciphertext)
     * @param string $key raw 32-byte key
     * @return string
     * @throws EncryptionException
     * @since 1.0.0
     */
    public function decryptData(string $payload, string $key): string;

    /**
     * Generate a random 256-bit symmetric data key.
     *
     * @return string raw 32 bytes
     * @since 1.0.0
     */
    public function generateDataKey(): string;

    /**
     * @since 1.0.0
     */
    public function hasPublicKey(string $recipientId): bool;
}

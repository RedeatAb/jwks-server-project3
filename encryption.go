package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"os"
)

// getEncryptionKey retrieves the secret from the environment.
func getEncryptionKey() ([]byte, error) {
	secret := os.Getenv("NOT_MY_KEY")

	if secret == "" {
		return nil, errors.New("NOT_MY_KEY environment variable is not set")
	}

	// Derive a 32-byte key for AES-256.
	key := sha256.Sum256([]byte(secret))
	return key[:], nil
}

// encryptData encrypts private key data using AES-256-GCM.
func encryptData(data []byte) ([]byte, error) {
	key, err := getEncryptionKey()
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())

	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	encrypted := gcm.Seal(nonce, nonce, data, nil)

	return encrypted, nil
}

// decryptData decrypts AES-256-GCM encrypted private keys.
func decryptData(data []byte) ([]byte, error) {
	key, err := getEncryptionKey()
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()

	if len(data) < nonceSize+gcm.Overhead() {
		return nil, errors.New("invalid encrypted data")
	}

	nonce := data[:nonceSize]
	ciphertext := data[nonceSize:]

	return gcm.Open(nil, nonce, ciphertext, nil)
}

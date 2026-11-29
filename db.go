package main

import (
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"time"
)

const dbFileName = "totally_not_my_privateKeys.db"

// Keys table
const createTableSQL = `CREATE TABLE IF NOT EXISTS keys(
    kid INTEGER PRIMARY KEY AUTOINCREMENT,
    key BLOB NOT NULL,
    exp INTEGER NOT NULL
)`

// Users table
const createUsersTableSQL = `CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    email TEXT UNIQUE,
    date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP
)`

const createAuthLogsTableSQL = `CREATE TABLE IF NOT EXISTS auth_logs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_ip TEXT NOT NULL,
    request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    user_id INTEGER,
    FOREIGN KEY(user_id) REFERENCES users(id)
)`

var db *sql.DB

func openDB(path string) (*sql.DB, error) {
	conn, err := sql.Open(driverName, path)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	conn.SetMaxOpenConns(1)

	if _, err := conn.Exec(createTableSQL); err != nil {
		conn.Close()
		return nil, fmt.Errorf("failed to create keys table: %w", err)
	}

	if _, err := conn.Exec(createUsersTableSQL); err != nil {
		conn.Close()
		return nil, fmt.Errorf("failed to create users table: %w", err)
	}

	if _, err := conn.Exec(createAuthLogsTableSQL); err != nil {
		conn.Close()
		return nil, fmt.Errorf("failed to create auth_logs table: %w", err)
	}

	return conn, nil
}

// encodePrivateKey serializes an RSA private key to PKCS1 PEM so it can be
// stored in the BLOB column.
func encodePrivateKey(key *rsa.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
}

// decodePrivateKey turns PKCS1 PEM bytes read from the database back into
// an RSA private key.
func decodePrivateKey(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("invalid PEM data")
	}

	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

// saveKey stores a private key and its expiry, returning the new kid.
// The "?" placeholders keep values out of the SQL text (no SQL injection).

func saveKey(conn *sql.DB, key *rsa.PrivateKey, expiresAt time.Time) (int64, error) {
	encryptedKey, err := encryptData(encodePrivateKey(key))
	if err != nil {
		return 0, fmt.Errorf("failed to encrypt key: %w", err)
	}

	result, err := conn.Exec(
		"INSERT INTO keys (key, exp) VALUES (?, ?)",
		encryptedKey,
		expiresAt.Unix(),
	)
	if err != nil {
		return 0, fmt.Errorf("failed to save key: %w", err)
	}

	return result.LastInsertId()
}

// rowToKeyPair converts a database row into a KeyPair.

func rowToKeyPair(kid int64, encryptedData []byte, exp int64) (*KeyPair, error) {
	pemData, err := decryptData(encryptedData)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt key %d: %w", kid, err)
	}

	privateKey, err := decodePrivateKey(pemData)
	if err != nil {
		return nil, fmt.Errorf("failed to decode key %d: %w", kid, err)
	}

	return &KeyPair{
		PrivateKey: privateKey,
		Kid:        strconv.FormatInt(kid, 10),
		ExpiresAt:  time.Unix(exp, 0),
	}, nil
}

// getKey reads one key from the database. When expired is true it returns
// an expired key, otherwise an unexpired one. It returns sql.ErrNoRows when
// no matching key exists.
func getKey(conn *sql.DB, expired bool) (*KeyPair, error) {
	query := "SELECT kid, key, exp FROM keys WHERE exp > ? ORDER BY kid DESC LIMIT 1"
	if expired {
		query = "SELECT kid, key, exp FROM keys WHERE exp <= ? ORDER BY kid DESC LIMIT 1"
	}

	var (
		kid     int64
		pemData []byte
		exp     int64
	)

	err := conn.QueryRow(query, time.Now().Unix()).Scan(&kid, &pemData, &exp)
	if err != nil {
		return nil, err
	}

	return rowToKeyPair(kid, pemData, exp)
}

// getValidKeys reads every unexpired key from the database.
func getValidKeys(conn *sql.DB) ([]*KeyPair, error) {
	rows, err := conn.Query(
		"SELECT kid, key, exp FROM keys WHERE exp > ? ORDER BY kid",
		time.Now().Unix(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to query keys: %w", err)
	}
	defer rows.Close()

	keys := []*KeyPair{}

	for rows.Next() {
		var (
			kid     int64
			pemData []byte
			exp     int64
		)

		if err := rows.Scan(&kid, &pemData, &exp); err != nil {
			return nil, err
		}

		keyPair, err := rowToKeyPair(kid, pemData, exp)
		if err != nil {
			return nil, err
		}

		keys = append(keys, keyPair)
	}

	return keys, rows.Err()
}

// ensureKey stores a freshly generated key with the given expiry unless a
// key of that kind (expired / unexpired) is already in the database.
func ensureKey(conn *sql.DB, expired bool, expiresAt time.Time) error {
	_, err := getKey(conn, expired)
	if err == nil {
		return nil // already have one
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	keyPair, err := generateKeyPair("", expiresAt)
	if err != nil {
		return err
	}

	_, err = saveKey(conn, keyPair.PrivateKey, expiresAt)
	return err
}

// seedKeys makes sure the database holds at least one key that has already
// expired and one key that is valid for at least another hour.
func seedKeys(conn *sql.DB) error {
	if err := ensureKey(conn, true, time.Now().Add(-time.Hour)); err != nil {
		return err
	}

	return ensureKey(conn, false, time.Now().Add(time.Hour))
}

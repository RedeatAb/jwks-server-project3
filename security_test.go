package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Test AES encryption and decryption.
func TestEncryptionRoundTrip(t *testing.T) {
	t.Setenv("NOT_MY_KEY", "unit-test-key")

	original := []byte("test private key data")

	encrypted, err := encryptData(original)
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Equal(original, encrypted) {
		t.Fatal("Data was not encrypted")
	}

	decrypted, err := decryptData(encrypted)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(original, decrypted) {
		t.Fatal("Decrypted data does not match original")
	}
}

// Test missing encryption key.
func TestMissingEncryptionKey(t *testing.T) {
	t.Setenv("NOT_MY_KEY", "")

	if _, err := encryptData([]byte("test")); err == nil {
		t.Error("Expected missing encryption key error")
	}

	if _, err := decryptData([]byte("test")); err == nil {
		t.Error("Expected decryption error")
	}
}

// Test invalid encrypted data.
func TestInvalidEncryptedData(t *testing.T) {
	t.Setenv("NOT_MY_KEY", "unit-test-key")

	if _, err := decryptData([]byte("invalid")); err == nil {
		t.Error("Expected invalid encrypted data error")
	}
}

// Verify private keys are encrypted in SQLite.
func TestPrivateKeysEncrypted(t *testing.T) {
	setupTestDB(t)

	var storedKey []byte

	err := db.QueryRow(
		"SELECT key FROM keys LIMIT 1",
	).Scan(&storedKey)

	if err != nil {
		t.Fatal(err)
	}

	if bytes.Contains(storedKey, []byte("PRIVATE KEY")) {
		t.Fatal("Private key is stored as plaintext")
	}

	decrypted, err := decryptData(storedKey)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := decodePrivateKey(decrypted); err != nil {
		t.Fatal("Decrypted data is not a valid private key")
	}
}

// Helper for registration requests.
func sendRegistration(body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(
		http.MethodPost,
		"/register",
		strings.NewReader(body),
	)

	req.Header.Set("Content-Type", "application/json")

	recorder := httptest.NewRecorder()
	registerHandler(recorder, req)

	return recorder
}

// Test successful registration and stored password hash.
func TestUserRegistration(t *testing.T) {
	setupTestDB(t)

	recorder := sendRegistration(
		`{"username":"testuser","email":"test@example.com"}`,
	)

	if recorder.Code != http.StatusCreated {
		t.Fatalf("Expected 201, got %d", recorder.Code)
	}

	var response RegisterResponse

	if err := json.Unmarshal(
		recorder.Body.Bytes(), &response,
	); err != nil {
		t.Fatal(err)
	}

	id, err := uuid.Parse(response.Password)
	if err != nil || id.Version() != 4 {
		t.Fatal("Password is not a valid UUIDv4")
	}

	var passwordHash string

	err = db.QueryRow(
		"SELECT password_hash FROM users WHERE username = ?",
		"testuser",
	).Scan(&passwordHash)

	if err != nil {
		t.Fatal(err)
	}

	if passwordHash == response.Password {
		t.Fatal("Password was stored as plaintext")
	}

	if !strings.HasPrefix(passwordHash, "$argon2id$") {
		t.Fatal("Expected Argon2id password hash")
	}
}

// Test duplicate registration.
func TestDuplicateRegistration(t *testing.T) {
	setupTestDB(t)

	body := `{"username":"duplicate","email":"duplicate@example.com"}`

	first := sendRegistration(body)
	if first.Code != http.StatusCreated {
		t.Fatalf("Expected 201, got %d", first.Code)
	}

	second := sendRegistration(body)
	if second.Code != http.StatusConflict {
		t.Errorf("Expected 409, got %d", second.Code)
	}
}

// Test invalid registration requests.
func TestInvalidRegistration(t *testing.T) {
	setupTestDB(t)

	inputs := []string{
		`invalid json`,
		`{"username":"","email":"test@example.com"}`,
		`{"username":"test","email":""}`,
	}

	for _, input := range inputs {
		recorder := sendRegistration(input)

		if recorder.Code != http.StatusBadRequest {
			t.Errorf("Expected 400, got %d", recorder.Code)
		}
	}
}

// Test incorrect registration HTTP method.
func TestRegisterWrongMethod(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/register", nil)
	recorder := httptest.NewRecorder()

	registerHandler(recorder, req)

	if recorder.Code != http.StatusMethodNotAllowed {
		t.Errorf("Expected 405, got %d", recorder.Code)
	}
}

// Test authentication logging for a registered user.
func TestAuthenticationLogging(t *testing.T) {
	setupTestDB(t)

	registration := sendRegistration(
		`{"username":"loguser","email":"log@example.com"}`,
	)

	if registration.Code != http.StatusCreated {
		t.Fatal("Registration failed")
	}

	req := httptest.NewRequest(
		http.MethodPost,
		"/auth",
		strings.NewReader(`{"username":"loguser"}`),
	)

	req.RemoteAddr = "127.0.0.1:12345"

	recorder := httptest.NewRecorder()
	authHandler(recorder, req)

	if recorder.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d", recorder.Code)
	}

	var ip string
	var userID sql.NullInt64
	var timestamp string

	err := db.QueryRow(
		`SELECT request_ip, user_id, request_timestamp
		 FROM auth_logs ORDER BY id DESC LIMIT 1`,
	).Scan(&ip, &userID, &timestamp)

	if err != nil {
		t.Fatal(err)
	}

	if ip != "127.0.0.1" {
		t.Errorf("Unexpected IP: %s", ip)
	}

	var expectedID int64
	err = db.QueryRow(
		"SELECT id FROM users WHERE username = ?",
		"loguser",
	).Scan(&expectedID)

	if err != nil {
		t.Fatal(err)
	}

	if !userID.Valid || userID.Int64 != expectedID {
		t.Error("Expected matching registered user ID")
	}

	if timestamp == "" {
		t.Error("Expected authentication timestamp")
	}
}

// Test the rate limiter.
func TestRateLimiter(t *testing.T) {
	limiter := &RateLimiter{}

	for i := 0; i < 10; i++ {
		if !limiter.Allow() {
			t.Fatalf("Request %d should be allowed", i+1)
		}
	}

	if limiter.Allow() {
		t.Error("Request 11 should be rejected")
	}

	time.Sleep(1100 * time.Millisecond)

	if !limiter.Allow() {
		t.Error("Request should be allowed after one second")
	}
}

// Test HTTP 429 and ensure rejected requests are not logged.
func TestAuthRateLimit(t *testing.T) {
	setupTestDB(t)

	now := time.Now()

	for i := 0; i < 10; i++ {
		authRateLimiter.requests = append(
			authRateLimiter.requests, now,
		)
	}

	recorder := postAuth("/auth")

	if recorder.Code != http.StatusTooManyRequests {
		t.Errorf("Expected 429, got %d", recorder.Code)
	}

	var count int

	err := db.QueryRow(
		"SELECT COUNT(*) FROM auth_logs",
	).Scan(&count)

	if err != nil {
		t.Fatal(err)
	}

	if count != 0 {
		t.Error("Rate-limited requests should not be logged")
	}
}

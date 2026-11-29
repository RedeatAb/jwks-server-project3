package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"golang.org/x/crypto/argon2"
)

// Registration request body.
type RegisterRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
}

// Registration response body.
type RegisterResponse struct {
	Password string `json:"password"`
}

// hashPassword securely hashes a password using Argon2id.
func hashPassword(password string) (string, error) {
	const (
		memory      = 64 * 1024
		iterations  = 3
		parallelism = 2
		keyLength   = 32
		saltLength  = 16
	)

	salt := make([]byte, saltLength)

	if _, err := rand.Read(salt); err != nil {
		return "", err
	}

	hash := argon2.IDKey(
		[]byte(password),
		salt,
		iterations,
		memory,
		parallelism,
		keyLength,
	)

	encodedSalt := base64.RawStdEncoding.EncodeToString(salt)
	encodedHash := base64.RawStdEncoding.EncodeToString(hash)

	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		memory,
		iterations,
		parallelism,
		encodedSalt,
		encodedHash,
	), nil
}

// registerHandler handles POST /register requests.
func registerHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)

	var request RegisterRequest

	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, "Invalid JSON request", http.StatusBadRequest)
		return
	}

	request.Username = strings.TrimSpace(request.Username)
	request.Email = strings.TrimSpace(request.Email)

	if request.Username == "" || request.Email == "" {
		http.Error(w, "Username and email are required", http.StatusBadRequest)
		return
	}

	// Generate a secure UUIDv4 password.
	id, err := uuid.NewRandom()
	if err != nil {
		http.Error(w, "Password generation failed", http.StatusInternalServerError)
		return
	}

	password := id.String()

	// Hash the password before storing it.
	passwordHash, err := hashPassword(password)
	if err != nil {
		http.Error(w, "Password hashing failed", http.StatusInternalServerError)
		return
	}

	// Store the user in SQLite.
	result, err := db.Exec(
		`INSERT INTO users (username, password_hash, email)
		 VALUES (?, ?, ?)
		 ON CONFLICT DO NOTHING`,
		request.Username,
		passwordHash,
		request.Email,
	)

	if err != nil {
		http.Error(w, "Registration failed", http.StatusInternalServerError)
		return
	}

	rows, err := result.RowsAffected()
	if err != nil {
		http.Error(w, "Registration failed", http.StatusInternalServerError)
		return
	}

	if rows == 0 {
		http.Error(w, "Username or email already exists", http.StatusConflict)
		return
	}

	// Return the generated password to the user.
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusCreated)

	json.NewEncoder(w).Encode(RegisterResponse{
		Password: password,
	})
}

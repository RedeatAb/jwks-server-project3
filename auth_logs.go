package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
)

// getRequestIP extracts the client's IP address.
func getRequestIP(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}

	return ip
}

// getUsername extracts the username from Basic Auth or JSON.
func getUsername(r *http.Request) string {
	username, _, ok := r.BasicAuth()
	if ok {
		return strings.TrimSpace(username)
	}

	var request struct {
		Username string `json:"username"`
	}

	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&request); err == nil {
			return strings.TrimSpace(request.Username)
		}
	}

	return ""
}

// logAuthRequest records a successful authentication request.
func logAuthRequest(r *http.Request) error {
	username := getUsername(r)
	ip := getRequestIP(r)

	var userID sql.NullInt64

	if username != "" {
		err := db.QueryRow(
			"SELECT id FROM users WHERE username = ?",
			username,
		).Scan(&userID)

		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}

	_, err := db.Exec(
		`INSERT INTO auth_logs (request_ip, user_id)
		 VALUES (?, ?)`,
		ip,
		userID,
	)

	return err
}

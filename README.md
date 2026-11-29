# JWKS Server – Project 3

## Overview

An enhanced JSON Web Key Set (JWKS) server implemented in Go with SQLite database storage, AES encryption, user registration, authentication logging, and rate limiting.

## Features

- AES-256-GCM encryption of RSA private keys
- Random nonce for each encryption
- Environment-based encryption key using `NOT_MY_KEY`
- SQLite database storage
- User registration with UUIDv4 password generation
- Secure Argon2id password hashing
- Authentication request logging
- Thread-safe rate limiter allowing 10 requests per second
- HTTP 429 responses for excessive requests
- 88.2% unit test coverage

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | / | Server status |
| GET | /.well-known/jwks.json | Retrieve valid public keys |
| POST | /auth | Generate a signed JWT |
| POST | /auth?expired=true | Generate an expired JWT |
| POST | /register | Register a new user |

## Database Tables

- `keys`: Stores encrypted RSA private keys and expiration timestamps.
- `users`: Stores usernames, email addresses, hashed passwords, and registration timestamps.
- `auth_logs`: Stores authentication request IP addresses, timestamps, and associated user IDs.

## Installation

Install project dependencies:

```bash
go mod tidy
```

Configure an encryption key for a new database:

```bash
export NOT_MY_KEY="$(openssl rand -hex 32)"
```

Securely retain this key and reuse it when accessing the same database. Never commit encryption secrets.

Start the server:

```bash
go run .
```

The server runs at `http://localhost:8080`.

## User Registration

```bash
curl -X POST http://localhost:8080/register \
-H "Content-Type: application/json" \
-d '{"username":"testuser","email":"test@example.com"}'
```

The server returns a randomly generated UUIDv4 password and stores its Argon2id hash in the database.

## Authentication

```bash
curl -X POST http://localhost:8080/auth \
-H "Content-Type: application/json" \
-d '{"username":"testuser"}'
```

Successful requests generate a signed JWT and are recorded in the authentication logs.

Authentication remains mocked for assignment compatibility and does not perform password verification.

## Testing

Run all unit tests:

```bash
go test -v -cover
```

Generate a coverage report:

```bash
go test -coverprofile=coverage.out
go tool cover -html=coverage.out
```

## Test Results

- All unit tests passed.
- Statement coverage: 88.2%.

## Extra Credit

Implemented a thread-safe sliding-window rate limiter that allows a maximum of 10 authentication requests per second. Excessive requests receive HTTP 429 and are not recorded in the authentication logs.

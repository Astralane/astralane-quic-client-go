// Package astralane provides a QUIC client for sending Solana transactions
// to Astralane's TPU endpoint.
//
// The client authenticates using a self-signed TLS certificate with the API key
// as the Common Name (CN). Transactions are sent as fire-and-forget over QUIC
// unidirectional streams — one stream per transaction.
package astralane

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// ALPN protocol identifier for Astralane TPU.
const alpnAstralaneTPU = "astralane-tpu"

// MaxTransactionSize is the maximum Solana transaction size in bytes.
const MaxTransactionSize = 1232

// QUIC application error codes returned by the server.
const (
	ErrorCodeOK             = 0
	ErrorCodeUnknownAPIKey  = 1
	ErrorCodeConnectionLimit = 2
)

// maxReconnectAttempts is the maximum number of client-level reconnect attempts
// for recoverable errors (UNKNOWN_API_KEY, CONNECTION_LIMIT) before giving up.
const maxReconnectAttempts = 3

// reconnectDelay is the delay before each reconnect attempt for recoverable errors.
const reconnectDelay = 30 * time.Second

// reconnectVerifyDelay is the delay after reconnecting to verify the server
// accepted the connection (server's post-handshake close frame may be in flight).
const reconnectVerifyDelay = 500 * time.Millisecond

// DescribeErrorCode returns a human-readable description for a server error code.
func DescribeErrorCode(code uint64) string {
	switch code {
	case ErrorCodeOK:
		return "OK"
	case ErrorCodeUnknownAPIKey:
		return "Unknown API key"
	case ErrorCodeConnectionLimit:
		return "Connection limit exceeded"
	default:
		return "Unknown error"
	}
}

// AstralaneQuicClient is a QUIC client for sending transactions to Astralane's TPU endpoint.
type AstralaneQuicClient struct {
	conn       quic.Connection
	mu         sync.Mutex
	serverAddr string
	apiKey     string
	tlsConf    *tls.Config
	quicConf   *quic.Config

	// Client-level counter for reconnect attempts on error codes 1/2.
	// Shared across all SendTransaction calls. Resets on verified success.
	reconnectAttempts atomic.Int32
}

// Connect establishes a QUIC connection to an Astralane server.
//
// Generates a self-signed TLS certificate with the API key as the Common Name (CN).
// The server uses this CN to authenticate the client.
//
// serverAddr can be "host:port" (e.g., "fra.astralane.io:9000") or "ip:port".
func Connect(serverAddr, apiKey string) (*AstralaneQuicClient, error) {
	// Resolve address
	addr, err := net.ResolveUDPAddr("udp", serverAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid server address %q: %w", serverAddr, err)
	}

	slog.Info("[CLIENT] Building TLS config with api_key as CN", "api_key", apiKey)
	tlsConf, err := buildTLSConfig(apiKey)
	if err != nil {
		return nil, fmt.Errorf("failed to build TLS config: %w", err)
	}

	quicConf := &quic.Config{
		MaxIdleTimeout:  30 * time.Second,
		KeepAlivePeriod: 25 * time.Second,
	}

	slog.Info("[CLIENT] Connecting...", "addr", addr.String())
	conn, err := quic.DialAddr(context.Background(), addr.String(), tlsConf, quicConf)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to Astralane QUIC server at %s: %w", addr, err)
	}

	slog.Info("[CLIENT] Connected to Astralane QUIC server", "addr", addr.String(), "api_key", apiKey)

	return &AstralaneQuicClient{
		conn:       conn,
		serverAddr: addr.String(),
		apiKey:     apiKey,
		tlsConf:    tlsConf,
		quicConf:   quicConf,
	}, nil
}

// SendTransaction sends a single bincode-serialized VersionedTransaction.
//
// This is fire-and-forget: returns nil when the bytes are written to the stream.
// There is no server response. Automatically reconnects if the connection is dead.
func (c *AstralaneQuicClient) SendTransaction(transactionBytes []byte) error {
	if len(transactionBytes) > MaxTransactionSize {
		return fmt.Errorf("transaction too large: %d bytes (max %d)", len(transactionBytes), MaxTransactionSize)
	}

	c.mu.Lock()
	conn, err := c.getOrReconnectLocked()
	c.mu.Unlock()
	if err != nil {
		return err
	}

	slog.Info("[CLIENT] Opening uni stream", "size", len(transactionBytes))
	stream, err := conn.OpenUniStream()
	if err != nil {
		return fmt.Errorf("failed to open unidirectional stream: %w", err)
	}

	if _, err := stream.Write(transactionBytes); err != nil {
		return fmt.Errorf("failed to write transaction data: %w", err)
	}

	if err := stream.Close(); err != nil {
		return fmt.Errorf("failed to finish stream: %w", err)
	}

	slog.Info("[CLIENT] Transaction sent", "size", len(transactionBytes))
	return nil
}

// getOrReconnectLocked checks the connection and reconnects if dead.
// Must be called with c.mu held.
func (c *AstralaneQuicClient) getOrReconnectLocked() (quic.Connection, error) {
	// Check if connection is still alive
	ctx := c.conn.Context()
	if ctx.Err() == nil {
		return c.conn, nil
	}

	// Connection is dead — check why
	appErr, isAppErr := c.connectionAppError()
	if isAppErr && (appErr.ErrorCode == ErrorCodeUnknownAPIKey || appErr.ErrorCode == ErrorCodeConnectionLimit) {
		return c.reconnectRecoverableLocked(appErr.ErrorCode)
	}

	// Error code 0 or non-application error: reconnect immediately
	slog.Warn("[CLIENT] Connection dead, reconnecting...", "addr", c.serverAddr)
	conn, err := quic.DialAddr(context.Background(), c.serverAddr, c.tlsConf, c.quicConf)
	if err != nil {
		return nil, fmt.Errorf("failed to reconnect to Astralane QUIC server: %w", err)
	}
	c.conn = conn
	slog.Info("[CLIENT] Reconnected", "addr", c.serverAddr)
	return c.conn, nil
}

// reconnectRecoverableLocked handles reconnection for error codes 1 and 2
// with client-level retry counter. Must be called with c.mu held.
func (c *AstralaneQuicClient) reconnectRecoverableLocked(code quic.ApplicationErrorCode) (quic.Connection, error) {
	attempts := c.reconnectAttempts.Load()
	if attempts >= maxReconnectAttempts {
		return nil, fmt.Errorf(
			"server closed connection: %s (code %d). All %d reconnect attempts exhausted",
			DescribeErrorCode(uint64(code)), code, maxReconnectAttempts,
		)
	}

	slog.Warn("[CLIENT] Server closed connection, reconnecting...",
		"error", DescribeErrorCode(uint64(code)),
		"code", code,
		"attempt", fmt.Sprintf("%d/%d", attempts+1, maxReconnectAttempts),
		"delay", reconnectDelay,
	)

	time.Sleep(reconnectDelay)

	conn, err := quic.DialAddr(context.Background(), c.serverAddr, c.tlsConf, c.quicConf)
	if err != nil {
		return nil, fmt.Errorf("failed to reconnect to Astralane QUIC server: %w", err)
	}
	c.conn = conn

	// Wait briefly for server's post-handshake close frame to arrive
	time.Sleep(reconnectVerifyDelay)

	if c.conn.Context().Err() != nil {
		// Server rejected again — increment counter
		attempt := c.reconnectAttempts.Add(1)
		return nil, fmt.Errorf(
			"server closed connection again after reconnect attempt %d/%d: %s (code %d)",
			attempt, maxReconnectAttempts, DescribeErrorCode(uint64(code)), code,
		)
	}

	// Reconnect verified — reset counter
	c.reconnectAttempts.Store(0)
	slog.Info("[CLIENT] Reconnected (verified alive)",
		"addr", c.serverAddr,
		"attempt", fmt.Sprintf("%d/%d", attempts+1, maxReconnectAttempts),
	)
	return c.conn, nil
}

// connectionAppError extracts the application error code if the connection was
// closed by the server with an ApplicationError.
func (c *AstralaneQuicClient) connectionAppError() (*quic.ApplicationError, bool) {
	ctx := c.conn.Context()
	if ctx.Err() == nil {
		return nil, false
	}
	closeErr := context.Cause(ctx)
	if closeErr == nil {
		return nil, false
	}
	var qAppErr *quic.ApplicationError
	if ok := isApplicationError(closeErr, &qAppErr); ok {
		return qAppErr, true
	}
	return nil, false
}

// isApplicationError checks if err (or its chain) is a *quic.ApplicationError.
func isApplicationError(err error, target **quic.ApplicationError) bool {
	for err != nil {
		if ae, ok := err.(*quic.ApplicationError); ok {
			*target = ae
			return true
		}
		unwrapper, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = unwrapper.Unwrap()
	}
	return false
}

// Reconnect manually reconnects to the server if the connection was closed.
//
// Note: SendTransaction automatically reconnects, so you typically
// don't need to call this manually.
func (c *AstralaneQuicClient) Reconnect() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn.Context().Err() == nil {
		return nil // still alive
	}

	slog.Info("[CLIENT] Reconnecting to Astralane QUIC server", "addr", c.serverAddr)
	conn, err := quic.DialAddr(context.Background(), c.serverAddr, c.tlsConf, c.quicConf)
	if err != nil {
		return fmt.Errorf("failed to reconnect to Astralane QUIC server: %w", err)
	}
	c.conn = conn
	c.reconnectAttempts.Store(0)
	slog.Info("[CLIENT] Reconnected", "addr", c.serverAddr)
	return nil
}

// IsConnected returns true if the connection is still alive.
func (c *AstralaneQuicClient) IsConnected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn.Context().Err() == nil
}

// Close gracefully closes the connection.
func (c *AstralaneQuicClient) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.conn.CloseWithError(quic.ApplicationErrorCode(ErrorCodeOK), "client closing")
}

// buildTLSConfig creates a TLS client config with a self-signed certificate
// where the Common Name (CN) is set to the API key.
func buildTLSConfig(apiKey string) (*tls.Config, error) {
	// Generate EC P-256 key pair
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate key pair: %w", err)
	}

	// Create self-signed certificate with API key as CN
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: apiKey,
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate: %w", err)
	}

	tlsCert := tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  privateKey,
	}

	return &tls.Config{
		Certificates:       []tls.Certificate{tlsCert},
		NextProtos:         []string{alpnAstralaneTPU},
		InsecureSkipVerify: true, // Server uses self-signed certs
	}, nil
}

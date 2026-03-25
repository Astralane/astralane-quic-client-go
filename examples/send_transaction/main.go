// Example: Send a real Solana transaction via Astralane QUIC.
//
// Required env vars:
//
//	API_KEY       - Your Astralane API key
//	SERVER_ADDR   - QUIC server address (e.g., "ny.gateway.astralane.io:7000")
//	KEYPAIR_PATH  - Path to Solana keypair JSON file
//
// Optional:
//
//	RPC_URL       - Solana RPC URL (default: https://api.mainnet-beta.solana.com)
//	TIP_ADDRESS   - Tip recipient pubkey (default: astrazznxsGUhWShqgNtAdfrzP2G83DzcWVJDxwV9bF)
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"time"

	astralane "github.com/astralane/astralane-quic-client-go"
)

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))

	apiKey := mustEnv("API_KEY")
	serverAddr := mustEnv("SERVER_ADDR")
	rpcURL := envOrDefault("RPC_URL", "https://api.mainnet-beta.solana.com")
	keypairPath := mustEnv("KEYPAIR_PATH")
	tipAddress := envOrDefault("TIP_ADDRESS", "astrazznxsGUhWShqgNtAdfrzP2G83DzcWVJDxwV9bF")

	// Load keypair
	payer, err := loadKeypair(keypairPath)
	if err != nil {
		slog.Error("Failed to load keypair", "error", err)
		os.Exit(1)
	}
	pubkey := payer.Public().(ed25519.PublicKey)
	slog.Info("Payer pubkey", "pubkey", encodeBase58(pubkey))

	// Fetch recent blockhash
	slog.Info("Fetching recent blockhash", "rpc", rpcURL)
	blockhash, err := fetchRecentBlockhash(rpcURL)
	if err != nil {
		slog.Error("Failed to fetch blockhash", "error", err)
		os.Exit(1)
	}
	slog.Info("Recent blockhash", "blockhash", encodeBase58(blockhash))

	// Connect
	slog.Info("Connecting", "server", serverAddr, "api_key", apiKey)
	client, err := astralane.Connect(serverAddr, apiKey)
	if err != nil {
		slog.Error("Failed to connect", "error", err)
		os.Exit(1)
	}
	defer client.Close()
	slog.Info("Connected!")

	// Build transaction
	tipPubkey, err := decodeBase58(tipAddress)
	if err != nil {
		slog.Error("Invalid tip address", "error", err)
		os.Exit(1)
	}

	txBytes, sig, err := buildAndSignTransaction(payer, pubkey, tipPubkey, blockhash, 100_000)
	if err != nil {
		slog.Error("Failed to build transaction", "error", err)
		os.Exit(1)
	}

	slog.Info("[CLIENT] Sending transaction", "sig", encodeBase58(sig), "size", len(txBytes))
	if err := client.SendTransaction(txBytes); err != nil {
		slog.Error("[CLIENT] Failed to send transaction", "error", err)
		os.Exit(1)
	}
	slog.Info("[CLIENT] Transaction sent successfully!", "sig", encodeBase58(sig))

	// Allow server to finish reading the stream before closing
	time.Sleep(100 * time.Millisecond)
	slog.Info("Done!")
}

// fetchRecentBlockhash fetches the latest blockhash from a Solana RPC endpoint.
func fetchRecentBlockhash(rpcURL string) ([]byte, error) {
	reqBody := `{"jsonrpc":"2.0","id":1,"method":"getLatestBlockhash","params":[{"commitment":"finalized"}]}`
	resp, err := http.Post(rpcURL, "application/json", bytes.NewBufferString(reqBody))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var result struct {
		Result struct {
			Value struct {
				Blockhash string `json:"blockhash"`
			} `json:"value"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}

	return decodeBase58(result.Result.Value.Blockhash)
}

// buildAndSignTransaction builds a Solana transaction with compute budget + transfer instructions.
// Returns (serialized tx bytes, signature, error).
func buildAndSignTransaction(payer ed25519.PrivateKey, payerPub, tipPub, blockhash []byte, lamports uint64) ([]byte, []byte, error) {
	// Compute Budget Program ID
	computeBudgetProgram, _ := decodeBase58("ComputeBudget111111111111111111111111111111")
	// System Program ID
	systemProgram := make([]byte, 32) // all zeros

	// Instruction 1: SetComputeUnitLimit (instruction index 2, u32 limit)
	setCULimit := buildComputeBudgetIx(2, uint32(20_000))
	// Instruction 2: SetComputeUnitPrice (instruction index 3, u64 price)
	setCUPrice := buildComputeBudgetIxU64(3, 10_000)
	// Instruction 3: SystemProgram::Transfer (instruction index 2, u64 lamports)
	transferData := make([]byte, 12)
	binary.LittleEndian.PutUint32(transferData[0:4], 2) // Transfer instruction index
	binary.LittleEndian.PutUint64(transferData[4:12], lamports)

	// Account keys: [payer, tip_recipient, compute_budget_program, system_program]
	accountKeys := [][]byte{payerPub, tipPub, computeBudgetProgram, systemProgram}

	// Build message
	var msg bytes.Buffer

	// Header: num_required_signatures, num_readonly_signed, num_readonly_unsigned
	msg.WriteByte(1) // 1 signer (payer)
	msg.WriteByte(0) // 0 readonly signed
	msg.WriteByte(2) // 2 readonly unsigned (compute_budget_program, system_program)

	// Account keys
	msg.WriteByte(byte(len(accountKeys))) // compact-u16 (fits in 1 byte)
	for _, key := range accountKeys {
		msg.Write(key)
	}

	// Recent blockhash
	msg.Write(blockhash)

	// Instructions
	msg.WriteByte(3) // 3 instructions

	// Instruction 1: SetComputeUnitLimit
	msg.WriteByte(2) // program_id_index (compute_budget_program)
	msg.WriteByte(0) // 0 accounts
	writeCompactU16(&msg, len(setCULimit))
	msg.Write(setCULimit)

	// Instruction 2: SetComputeUnitPrice
	msg.WriteByte(2) // program_id_index (compute_budget_program)
	msg.WriteByte(0) // 0 accounts
	writeCompactU16(&msg, len(setCUPrice))
	msg.Write(setCUPrice)

	// Instruction 3: Transfer
	msg.WriteByte(3) // program_id_index (system_program)
	msg.WriteByte(2) // 2 accounts
	msg.WriteByte(0) // payer (writable, signer)
	msg.WriteByte(1) // tip_recipient (writable)
	writeCompactU16(&msg, len(transferData))
	msg.Write(transferData)

	// Sign the message
	msgBytes := msg.Bytes()
	signature := ed25519.Sign(payer, msgBytes)

	// Build the full transaction: [num_signatures, signature, message]
	var tx bytes.Buffer
	tx.WriteByte(1) // 1 signature (compact-u16)
	tx.Write(signature)
	tx.Write(msgBytes)

	return tx.Bytes(), signature, nil
}

func buildComputeBudgetIx(index byte, value uint32) []byte {
	data := make([]byte, 5)
	data[0] = index
	binary.LittleEndian.PutUint32(data[1:5], value)
	return data
}

func buildComputeBudgetIxU64(index byte, value uint64) []byte {
	data := make([]byte, 9)
	data[0] = index
	binary.LittleEndian.PutUint64(data[1:9], value)
	return data
}

func writeCompactU16(buf *bytes.Buffer, n int) {
	if n < 0x80 {
		buf.WriteByte(byte(n))
	} else if n < 0x4000 {
		buf.WriteByte(byte(n&0x7f) | 0x80)
		buf.WriteByte(byte(n >> 7))
	} else {
		buf.WriteByte(byte(n&0x7f) | 0x80)
		buf.WriteByte(byte((n>>7)&0x7f) | 0x80)
		buf.WriteByte(byte(n >> 14))
	}
}

func loadKeypair(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var keyBytes []byte
	if err := json.Unmarshal(data, &keyBytes); err != nil {
		return nil, fmt.Errorf("keypair file is not a JSON byte array: %w", err)
	}
	if len(keyBytes) != 64 {
		return nil, fmt.Errorf("expected 64 bytes, got %d", len(keyBytes))
	}
	return ed25519.PrivateKey(keyBytes), nil
}

// Base58 encode/decode (minimal implementation for Solana pubkeys/signatures)
const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

func encodeBase58(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	// Count leading zeros
	zeros := 0
	for _, b := range data {
		if b != 0 {
			break
		}
		zeros++
	}
	// Convert to big-endian base58
	size := len(data)*138/100 + 1
	buf := make([]byte, size)
	for _, b := range data {
		carry := int(b)
		for i := size - 1; i >= 0; i-- {
			carry += 256 * int(buf[i])
			buf[i] = byte(carry % 58)
			carry /= 58
		}
	}
	// Skip leading zeros in buf
	i := 0
	for i < len(buf) && buf[i] == 0 {
		i++
	}
	result := make([]byte, zeros+len(buf)-i)
	for j := 0; j < zeros; j++ {
		result[j] = '1'
	}
	for j := zeros; i < len(buf); i++ {
		result[j] = base58Alphabet[buf[i]]
		j++
	}
	return string(result)
}

func decodeBase58(s string) ([]byte, error) {
	if len(s) == 0 {
		return []byte{}, nil
	}
	zeros := 0
	for _, c := range s {
		if c != '1' {
			break
		}
		zeros++
	}
	size := len(s)*733/1000 + 1
	buf := make([]byte, size)
	for _, c := range s {
		idx := bytes.IndexByte([]byte(base58Alphabet), byte(c))
		if idx < 0 {
			return nil, fmt.Errorf("invalid base58 character: %c", c)
		}
		carry := idx
		for i := size - 1; i >= 0; i-- {
			carry += 58 * int(buf[i])
			buf[i] = byte(carry % 256)
			carry /= 256
		}
	}
	i := 0
	for i < len(buf) && buf[i] == 0 {
		i++
	}
	result := make([]byte, zeros+len(buf)-i)
	copy(result[zeros:], buf[i:])
	return result, nil
}

func mustEnv(key string) string {
	val := os.Getenv(key)
	if val == "" {
		fmt.Fprintf(os.Stderr, "%s env var required\n", key)
		os.Exit(1)
	}
	return val
}

func envOrDefault(key, def string) string {
	val := os.Getenv(key)
	if val == "" {
		return def
	}
	return val
}

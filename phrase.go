// Shyfield phrase verifier. Build this file alone for manual, offline I/O.
// Include transport.go only if this process should contact the public relay.
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

var (
	online  func(string, []byte) ([]byte, error) // nil in the manual build
	input   = bufio.NewScanner(os.Stdin)
	raw     = base64.RawURLEncoding.Strict()
	token   = regexp.MustCompile("^tok_relay_[0-9a-f]{32}$")
	invalid = errors.New("unexpected input or relay response")
	choices = []string{
		"quiet happy brave lucky fuzzy sleepy tiny sunny swift silly cozy clever",
		"coral blue red gold green pink teal purple orange silver yellow mint",
		"fox whale otter panda owl frog tiger cat turtle rabbit duck bear",
	}
)

const lifetime = 5 * time.Minute

func hash(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func label(key string, expires int64) []byte {
	// Compact JSON with a lower-case hex key ID and integer milliseconds.
	return []byte(fmt.Sprintf(`["shyfield.device.phrase.v1","%s",%d]`, key, expires))
}

func valid(words string) bool {
	parts := strings.Split(words, " ")
	if len(parts) != 3 {
		return false
	}
	for i, w := range parts {
		if w == "" || !strings.Contains(" "+choices[i]+" ", " "+w+" ") {
			return false
		}
	}
	return true
}

func line(prompt string) (string, error) {
	fmt.Fprintln(os.Stderr, prompt)
	if !input.Scan() {
		return "", errors.New("input closed or too long")
	}
	return input.Text(), nil
}

func readHash(prompt string) (string, error) {
	s, err := line(prompt)
	if err != nil {
		return "", err
	}
	s = strings.TrimSpace(s)
	if _, err = hex.DecodeString(s); err != nil || len(s) != 64 {
		return "", errors.New("expected a full 64-character SHA-256 value")
	}
	return strings.ToLower(s), nil
}

// Decode exactly one canonical response. Reject extra fields, duplicate
// names, reordered keys and unexpected encodings. Never print server text.
func decode(data []byte, dest any) error {
	if len(data) > 1536 || json.Unmarshal(data, dest) != nil {
		return invalid
	}
	encoded, err := json.Marshal(dest)
	if err != nil || !bytes.Equal(encoded, data) {
		return invalid
	}
	return nil
}

func exchange(op string, request, result any) error {
	data, err := json.Marshal(request)
	if err != nil || len(data) > 1024 {
		return invalid
	}
	var response []byte
	if online != nil {
		response, err = online(op, data)
	} else {
		fmt.Printf("REQUEST %s %s\n", op, data)
		var s string
		s, err = line("Relay just the JSON after the operation name. Paste the single-line JSON response here.")
		response = []byte(s)
	}
	if err != nil {
		return err
	}
	return decode(response, result)
}

func receive() error {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	pub, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	if err != nil {
		return err
	}
	secret := make([]byte, 32)
	if _, err = rand.Read(secret); err != nil {
		return err
	}
	id := hash(pub)
	expires := time.Now().Add(lifetime).UnixMilli()
	registration := struct {
		ID        string `json:"keyId"`
		Public    string `json:"publicKey"`
		ClaimHash string `json:"claimHash"`
		Expires   int64  `json:"expiresAt"`
	}{id, raw.EncodeToString(pub), hash(secret), expires}
	var paired struct {
		ID      string `json:"keyId"`
		Expires int64  `json:"expiresAt"`
	}
	if err = exchange("pair", registration, &paired); err != nil {
		return err
	}
	if paired.ID != id || paired.Expires != expires {
		return invalid
	}
	fmt.Println("KEY", id)
	fmt.Fprintln(os.Stderr, "Give this full public fingerprint to the sender over a trusted channel. Keep this terminal open.")
	claim := struct {
		ID    string `json:"keyId"`
		Claim string `json:"claim"`
	}{id, raw.EncodeToString(secret)}
	for {
		if _, err = line("After the sender reports SENT, press Enter to collect the encrypted phrase."); err != nil {
			return err
		}
		if time.Now().UnixMilli() >= expires {
			return errors.New("pairing expired")
		}
		var packet struct {
			Status  string `json:"status"`
			Token   string `json:"token,omitempty"`
			ID      string `json:"keyId,omitempty"`
			Expires int64  `json:"expiresAt,omitempty"`
			Cipher  string `json:"ciphertext,omitempty"`
		}
		if err = exchange("claim", claim, &packet); err != nil {
			return err
		}
		if packet.Status == "waiting" && packet.ID == "" && packet.Token == "" && packet.Cipher == "" && packet.Expires == 0 {
			fmt.Fprintln(os.Stderr, "No phrase yet.")
			continue
		}
		if packet.Status != "opened" || packet.ID != id || packet.Expires != expires || !token.MatchString(packet.Token) {
			return invalid
		}
		ciphertext, err := raw.DecodeString(packet.Cipher)
		if err != nil || len(ciphertext) != 256 || raw.EncodeToString(ciphertext) != packet.Cipher {
			return invalid
		}
		// No further communication after collection. Get the digest directly
		// from the sender before using the private key, never from the relay.
		fmt.Println("COMPARE")
		digest, err := readHash("You can go offline now. Enter the full SENT digest from the sender.")
		if err != nil {
			return err
		}
		if hash(ciphertext) != digest {
			return errors.New("transfer digest mismatch; stopped before decryption")
		}
		plaintext, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, private, ciphertext, label(id, expires))
		if err != nil || !valid(string(plaintext)) {
			return errors.New("unable to open a demo phrase")
		}
		fmt.Println("OPENED", string(plaintext))
		return nil
	}
}

func send() error {
	id, err := readHash("Enter the full public KEY fingerprint directly from the receiver.")
	if err != nil {
		return err
	}
	var peer struct {
		ID      string `json:"keyId"`
		Public  string `json:"publicKey"`
		Expires int64  `json:"expiresAt"`
	}
	if err = exchange("lookup", struct {
		Code string `json:"code"`
	}{id[:12]}, &peer); err != nil {
		return err
	}
	pub, err := raw.DecodeString(peer.Public)
	if err != nil || len(pub) != 294 || raw.EncodeToString(pub) != peer.Public || peer.ID != id || hash(pub) != id {
		return errors.New("receiver fingerprint mismatch; nothing sent")
	}
	parsed, err := x509.ParsePKIXPublicKey(pub)
	key, ok := parsed.(*rsa.PublicKey)
	if err != nil || !ok || key.N.BitLen() != 2048 || key.E != 65537 {
		return invalid
	}
	now := time.Now()
	if peer.Expires <= now.UnixMilli() || peer.Expires > now.Add(lifetime+30*time.Second).UnixMilli() {
		return invalid
	}
	fmt.Fprintln(os.Stderr, "Public key matched. Pick one word from each row.")
	for _, row := range choices {
		fmt.Fprintln(os.Stderr, row)
	}
	phrase, err := line("Enter your three demo words, for example quiet coral fox.")
	if err != nil {
		return err
	}
	if !valid(phrase) {
		return errors.New("use three space-separated words from the lists")
	}
	if time.Now().UnixMilli() >= peer.Expires {
		return errors.New("pairing expired")
	}
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, key, []byte(phrase), label(id, peer.Expires))
	if err != nil {
		return err
	}
	deposit := struct {
		ID      string `json:"keyId"`
		Expires int64  `json:"expiresAt"`
		Cipher  string `json:"ciphertext"`
	}{id, peer.Expires, raw.EncodeToString(ciphertext)}
	var stored struct {
		Token   string `json:"token"`
		ID      string `json:"keyId"`
		Digest  string `json:"digest"`
		Expires int64  `json:"expiresAt"`
	}
	if err = exchange("deposit", deposit, &stored); err != nil {
		return err
	}
	digest := hash(ciphertext)
	if !token.MatchString(stored.Token) || stored.ID != id || stored.Digest != digest || stored.Expires != peer.Expires {
		return invalid
	}
	fmt.Println("SENT", digest)
	fmt.Fprintln(os.Stderr, "Give the receiver this full digest using the same trusted channel. Storage is not proof of receipt.")
	return nil
}

func main() {
	input.Buffer(make([]byte, 2048), 2048)
	if len(os.Args) != 2 || (os.Args[1] != "receive" && os.Args[1] != "send") {
		fmt.Fprintln(os.Stderr, "Usage: phrase receive | phrase send")
		os.Exit(2)
	}
	if online == nil {
		fmt.Fprintln(os.Stderr, "Manual mode. Only REQUEST lines go to the relay. Keep the claim private.")
	} else {
		fmt.Fprintln(os.Stderr, "Connected mode. Using the Shyfield demo relay.")
	}
	var err error
	if os.Args[1] == "receive" {
		err = receive()
	} else {
		err = send()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Stopped.", err)
		os.Exit(1)
	}
}

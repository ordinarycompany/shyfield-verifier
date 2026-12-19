# Shyfield phrase verifier

Send three sample words through the public Shyfield vault and open them in another terminal. Both endpoints use Go’s standard library. No browser, JavaScript, account, SDK, package downloads or prebuilt binaries are required.

This is a demo. Use only the built-in word lists. The terminal displays your words. Keep both terminals open and use a trusted channel outside the relay to exchange two full hashes.

## Review and build

1. Download a specific revision of [ordinarycompany/shyfield-verifier](https://github.com/ordinarycompany/shyfield-verifier) into a clean directory. Review `phrase.go` and, for direct connections, `transport.go`. Use a copy or commit ID you independently trust.
2. Run `shasum -a 256 -c SHA256SUMS` on macOS or `sha256sum -c SHA256SUMS` on Linux. This checks the source bytes against the manifest. Someone able to replace both can make that check pass. Compare your revision or hashes through another trusted channel.
3. With a trusted, installed Go toolchain (1.22 or later), build locally. These examples use a POSIX shell. No module file is needed.

```sh
export GOTOOLCHAIN=local GO111MODULE=off GOPROXY=off CGO_ENABLED=0 GOENV=off
go build -trimpath -buildvcs=false -ldflags=-buildid= -o phrase phrase.go transport.go
```

To compare builds, keep the Go version, target, environment and flags identical. The flags trim filesystem paths, omit repository metadata and clear the Go build ID, which can otherwise vary by directory. Compare the binaries with `cmp`. The published checksums cover the source files only.

## Try a transfer

Use separate machines or two terminals in the build directory. Complete the download within five minutes of pairing. A successful collection spends the transfer. If you close the receiver, start again with a fresh key.

1. **Receiver** — run `./phrase receive`. It creates a fresh RSA key in process memory. Give the sender the 64 hex characters after `KEY`. This is the public key fingerprint. Keep the process open.
2. **Sender** — run `./phrase send`. Paste that full fingerprint, then choose one word from each row, for example `quiet coral fox`. The program checks the entire fingerprint of the public key before it asks for words. Give the receiver the 64 characters after `SENT`. This is a digest of the encrypted packet. Storage alone cannot establish delivery.
3. **Receiver** — press Enter to claim the packet. At `COMPARE`, you can disconnect. Enter the sender’s full digest. The verifier compares it to the downloaded bytes before attempting local decryption. A match should produce `OPENED quiet coral fox` for the example.

Exchange both hashes directly between the terminals or through an authenticated channel you trust. A relay that can also alter that conversation can substitute data. To test a rejection, change the last hex character in a fresh transfer. A wrong public fingerprint stops the sender. A wrong packet digest stops the receiver before decryption. A claimed packet cannot be collected again.

## Run without the network transport

Build with just the file that handles keys and messages. Run it on an isolated machine for a stronger check.

```sh
go build -trimpath -buildvcs=false -ldflags=-buildid= -o manual phrase.go
```

Use `./manual receive` and `./manual send` in the same order as above. At each `REQUEST` prompt, move only the JSON object following the operation name to a separate online terminal. Bring back the exact single-line response. Keep keys and plaintext on the endpoints. The claim request carries a one-use download secret, so keep it out of shared logs, public pastes and shell history.

This optional helper runs in the **online** terminal. Read it first. Run `relay pair`, `relay lookup`, `relay deposit` or `relay claim`, then paste the corresponding JSON as input. The online machine only needs curl and a shell.

```sh
relay() {
  case "$1" in pair|lookup|deposit|claim) ;; *) return 1 ;; esac
  IFS= read -r body || return 1
  printf '%s' "$body" | curl -q --silent --show-error --fail --max-time 12 \
    --header 'Origin: https://shyfield.com' --header 'Content-Type: application/json' \
    --header 'X-Shyfield-Run: 1' --header 'X-Shyfield-Scenario: encrypted-email' \
    --header "X-Shyfield-Operation: $1" --data-binary @- https://shyfield.com/api/relay
  unset body
  printf '\n'
}
```

The historical scenario header selects the demo relay. These operations send no email. The endpoint is rate-limited. If a transfer fails after collection, use a new pairing.

## Wire format for another implementation

Use HTTPS POST with the headers above. Each body is a compact UTF-8 JSON object with the keys in the order listed. Binary fields use unpadded base64url. Identifiers and SHA-256 hashes use lower-case hexadecimal. Times are Unix milliseconds.

| Operation | Request keys | Success response keys |
| --- | --- | --- |
| `pair` | `keyId, publicKey, claimHash, expiresAt` | `keyId, expiresAt` |
| `lookup` | `code` | `keyId, publicKey, expiresAt` |
| `deposit` | `keyId, expiresAt, ciphertext` | `token, keyId, digest, expiresAt` |
| `claim` | `keyId, claim` | `status, token, keyId, expiresAt, ciphertext` |

- Use a fresh RSA-2048 key with public exponent 65537. `publicKey` contains DER SubjectPublicKeyInfo. `keyId` is SHA-256 of the DER bytes. `code` is its first 12 hex characters. Check all 64 against the receiver’s copy.
- Generate an independent 32-byte random `claim`. `claimHash` is SHA-256 of those raw bytes. It authorizes retrieval and has no role in decryption. Use a deadline five minutes from registration.
- Use RSA-OAEP with SHA-256 and MGF1-SHA-256. The label is the UTF-8 encoding of the compact JSON array `["shyfield.device.phrase.v1",keyId,expiresAt]` with the key ID as a quoted string and expiry as a decimal integer. The plaintext is exactly three lower-case words separated by single ASCII spaces, without a trailing newline. The ordered lists appear in `phrase.go`.
- `digest` is SHA-256 of the 256 raw ciphertext bytes. `token` has the prefix `tok_relay_` followed by 32 lower-case hex characters. A pending claim returns only `{"status":"waiting"}`. The successful status `opened` means the vault released the ciphertext. Decryption happens later on the receiving endpoint.
- A repeated collection returns HTTP 409. An expired pairing returns 410. HTTP 429 means the current rate limit was reached.

## What this checks

You can inspect every request and reproduce the transfer using a different implementation. In the manual build the application makes no network requests. The online relay sees public keys, timing, ciphertext, identifiers and the claim on collection. It can still delay, drop, retain or replay traffic. A working transfer does not prove server deletion, a hardware enclave, who operated the endpoints or the behavior of a different browser session.

You still trust your reviewed source, Go toolchain, operating system, devices and the independent channel used to compare hashes. The private key lives in ordinary process memory. This demo makes no promise of secure erasure. If you use the browser demo on either end, that end still depends on the delivered browser code.

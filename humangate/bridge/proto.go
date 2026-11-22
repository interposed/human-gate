// Package bridge is the pure-Go wire protocol between the main humangate binary
// and the humangate-fido-bridge helper. The helper owns the cgo/libfido2
// dependency and USB CTAP2 access; the main binary stays pure-Go and talks to
// it over a Unix-domain socket. One JSON object per line, request then response.
package bridge

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
)

// Op is a bridge operation.
type Op string

const (
	OpPing     Op = "ping"
	OpList     Op = "list"     // list connected FIDO2 devices
	OpRegister Op = "register" // make a resident credential
	OpAssert   Op = "assert"   // sign a challenge (the tap)
	OpHas      Op = "has"      // silently (up=false) check if the plugged key already holds one of the given credentials
)

// COSE algorithm identifiers.
const (
	AlgEdDSA = -8 // Ed25519 (preferred: pure-Go verification)
	AlgES256 = -7 // ECDSA P-256
)

// Request is sent from humangate to the bridge.
type Request struct {
	Op           Op     `json:"op"`
	RPID         string `json:"rp_id,omitempty"`
	RPName       string `json:"rp_name,omitempty"`
	UserName     string `json:"user_name,omitempty"`
	PIN          string `json:"pin,omitempty"`
	Alg          int    `json:"alg,omitempty"`            // register: preferred COSE alg
	Challenge     []byte   `json:"challenge,omitempty"`      // 32-byte clientDataHash
	CredentialID  []byte   `json:"credential_id,omitempty"`  // assert: which credential
	CredentialIDs [][]byte `json:"credential_ids,omitempty"` // has: credentials to check for
	HMACSalt      []byte   `json:"hmac_salt,omitempty"`      // assert: derive an hmac-secret KEK bound to this salt
	HMAC          bool     `json:"hmac,omitempty"`           // register: enable the hmac-secret extension on the credential
}

// Response is returned by the bridge.
type Response struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`

	Devices []string `json:"devices,omitempty"` // OpList
	Has     bool     `json:"has,omitempty"`     // OpHas: the plugged key already holds one of the credentials

	// OpRegister
	CredentialID []byte `json:"credential_id,omitempty"`
	PubKey       []byte `json:"pub_key,omitempty"`
	Alg          int    `json:"alg,omitempty"`

	// OpAssert
	AuthData   []byte `json:"auth_data,omitempty"` // raw authenticator data (CBOR unwrapped)
	Sig        []byte `json:"sig,omitempty"`
	HMACSecret []byte `json:"hmac_secret,omitempty"` // hmac-secret output for the requested salt (a stable per-credential KEK)
}

// WriteMsg writes one JSON message followed by a newline.
func WriteMsg(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}

// ReadMsg reads one newline-delimited JSON message.
func ReadMsg(r *bufio.Reader, v any) error {
	line, err := r.ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return err
	}
	return json.Unmarshal(line, v)
}

// DefaultSocketPath is where the bridge listens by default.
func DefaultSocketPath() string {
	if x := os.Getenv("HUMANGATE_BRIDGE_SOCK"); x != "" {
		return x
	}
	if x := os.Getenv("XDG_RUNTIME_DIR"); x != "" {
		return filepath.Join(x, "humangate-fido-bridge.sock")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "humangate", "bridge.sock")
}

package bridge

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"errors"
	"math/big"
)

// ErrBadSignature means an assertion signature did not verify.
var ErrBadSignature = errors.New("bridge: assertion signature invalid")

// VerifyAssertion checks a CTAP2 assertion signature the bridge returned. Per the
// FIDO2 spec the key signs authenticatorData || clientDataHash, so a valid
// signature binds the tap to that exact challenge. EdDSA (Ed25519) is the primary
// pure-Go path; ES256 (ECDSA P-256) is supported too. Callers (the operator's
// native authority factor, reusing the bridge) use this to confirm a real tap.
func VerifyAssertion(alg int, pub, authData, clientHash, sig []byte) error {
	msg := make([]byte, 0, len(authData)+len(clientHash))
	msg = append(msg, authData...)
	msg = append(msg, clientHash...)

	switch alg {
	case AlgEdDSA:
		if len(pub) != ed25519.PublicKeySize {
			return errors.New("bridge: bad Ed25519 public key")
		}
		if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
			return ErrBadSignature
		}
		return nil
	case AlgES256:
		x, y := parseP256(pub)
		if x == nil {
			return errors.New("bridge: bad P-256 public key")
		}
		h := sha256.Sum256(msg)
		if !ecdsa.VerifyASN1(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, h[:], sig) {
			return ErrBadSignature
		}
		return nil
	default:
		return errors.New("bridge: unsupported credential algorithm")
	}
}

func parseP256(b []byte) (x, y *big.Int) {
	if len(b) == 65 && b[0] == 0x04 {
		b = b[1:]
	}
	if len(b) != 64 {
		return nil, nil
	}
	return new(big.Int).SetBytes(b[:32]), new(big.Int).SetBytes(b[32:])
}

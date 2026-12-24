// Package passkeytest provides a minimal software-emulated ECDSA P-256
// WebAuthn authenticator shared by unit and E2E passkey tests.
package passkeytest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/charleshuang3/caddypaw/pkg/authn/models"
)

// Authenticator is a minimal software-emulated ECDSA P-256 WebAuthn
// authenticator for tests.
type Authenticator struct {
	privateKey   *ecdsa.PrivateKey
	CredentialID []byte
	UserHandle   []byte
	rpID         string
	origin       string
	signCount    uint32
}

// NewAuthenticator creates a new software-emulated authenticator bound to the
// given WebAuthn Relying Party ID and origin.
func NewAuthenticator(rpID, origin string) *Authenticator {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}

	credID := make([]byte, 32)
	if _, err := rand.Read(credID); err != nil {
		panic(err)
	}

	return &Authenticator{
		privateKey:   priv,
		CredentialID: credID,
		rpID:         rpID,
		origin:       origin,
	}
}

// COSEPublicKey encodes the authenticator's P-256 public key in canonical CBOR
// COSE_Key format.
func (a *Authenticator) COSEPublicKey() []byte {
	uncompressed, err := a.privateKey.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	x := uncompressed[1:33]
	y := uncompressed[33:65]

	// Canonical CBOR map {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
	buf := make([]byte, 0, 77)
	buf = append(buf, 0xa5)
	buf = append(buf, 0x01, 0x02)
	buf = append(buf, 0x03, 0x26)
	buf = append(buf, 0x20, 0x01)
	buf = append(buf, 0x21, 0x58, 0x20)
	buf = append(buf, x...)
	buf = append(buf, 0x22, 0x58, 0x20)
	buf = append(buf, y...)
	return buf
}

// CredentialModel builds a models.PasskeyCredential row for seeding tests.
func (a *Authenticator) CredentialModel(userID uint, name string) *models.PasskeyCredential {
	return &models.PasskeyCredential{
		UserID:          userID,
		CredentialID:    base64.RawURLEncoding.EncodeToString(a.CredentialID),
		PublicKey:       a.COSEPublicKey(),
		AttestationType: "none",
		SignCount:       a.signCount,
		BackupEligible:  true,
		BackupState:     true,
		Name:            name,
	}
}

// CreateAttestation builds a WebAuthn registration attestation payload using
// the "none" attestation format for the given base64url challenge.
func (a *Authenticator) CreateAttestation(t testing.TB, challengeB64 string) json.RawMessage {
	t.Helper()

	clientData, err := json.Marshal(map[string]any{
		"type":      "webauthn.create",
		"challenge": challengeB64,
		"origin":    a.origin,
	})
	require.NoError(t, err)

	rpIDHash := sha256.Sum256([]byte(a.rpID))
	// Flags: UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) | AT (0x40)
	flags := byte(0x01 | 0x04 | 0x08 | 0x10 | 0x40)
	coseKey := a.COSEPublicKey()

	authData := make([]byte, 0, 32+1+4+16+2+len(a.CredentialID)+len(coseKey))
	authData = append(authData, rpIDHash[:]...)
	authData = append(authData, flags)
	var signCountBytes [4]byte
	binary.BigEndian.PutUint32(signCountBytes[:], a.signCount)
	authData = append(authData, signCountBytes[:]...)
	authData = append(authData, make([]byte, 16)...) // zero AAGUID
	var credIDLenBytes [2]byte
	binary.BigEndian.PutUint16(credIDLenBytes[:], uint16(len(a.CredentialID)))
	authData = append(authData, credIDLenBytes[:]...)
	authData = append(authData, a.CredentialID...)
	authData = append(authData, coseKey...)

	// CBOR map {"fmt": "none", "attStmt": {}, "authData": <bytes>}
	attObj := make([]byte, 0, 32+len(authData))
	attObj = append(attObj, 0xa3)
	attObj = append(attObj, 0x63)
	attObj = append(attObj, "fmt"...)
	attObj = append(attObj, 0x64)
	attObj = append(attObj, "none"...)
	attObj = append(attObj, 0x67)
	attObj = append(attObj, "attStmt"...)
	attObj = append(attObj, 0xa0)
	attObj = append(attObj, 0x68)
	attObj = append(attObj, "authData"...)
	if len(authData) < 256 {
		attObj = append(attObj, 0x58, byte(len(authData)))
	} else {
		attObj = append(attObj, 0x59, byte(len(authData)>>8), byte(len(authData)))
	}
	attObj = append(attObj, authData...)

	credIDB64 := base64.RawURLEncoding.EncodeToString(a.CredentialID)
	payload, err := json.Marshal(map[string]any{
		"id":    credIDB64,
		"rawId": credIDB64,
		"type":  "public-key",
		"response": map[string]any{
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
		},
	})
	require.NoError(t, err)
	return payload
}

// SignAssertion builds a signed WebAuthn authentication assertion payload for
// the given base64url challenge.
func (a *Authenticator) SignAssertion(t testing.TB, challengeB64 string, incrementSignCount bool) json.RawMessage {
	t.Helper()

	if incrementSignCount {
		a.signCount++
	}

	clientData, err := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": challengeB64,
		"origin":    a.origin,
	})
	require.NoError(t, err)

	rpIDHash := sha256.Sum256([]byte(a.rpID))
	// Flags: UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10)
	flags := byte(0x01 | 0x04 | 0x08 | 0x10)
	authData := make([]byte, 37)
	copy(authData[:32], rpIDHash[:])
	authData[32] = flags
	binary.BigEndian.PutUint32(authData[33:37], a.signCount)

	clientDataHash := sha256.Sum256(clientData)
	signed := make([]byte, 0, len(authData)+len(clientDataHash))
	signed = append(signed, authData...)
	signed = append(signed, clientDataHash[:]...)
	digest := sha256.Sum256(signed)

	sig, err := ecdsa.SignASN1(rand.Reader, a.privateKey, digest[:])
	require.NoError(t, err)

	credIDB64 := base64.RawURLEncoding.EncodeToString(a.CredentialID)
	payload, err := json.Marshal(map[string]any{
		"id":    credIDB64,
		"rawId": credIDB64,
		"type":  "public-key",
		"response": map[string]any{
			"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
			"userHandle":        base64.RawURLEncoding.EncodeToString(a.UserHandle),
		},
	})
	require.NoError(t, err)
	return payload
}

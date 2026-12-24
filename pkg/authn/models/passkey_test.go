package models

import (
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPasskeyCredentialRoundTrip(t *testing.T) {
	aaguid := uuid.MustParse("12345678-1234-5678-1234-567812345678")
	orig := &webauthn.Credential{
		ID:              []byte{0xfb, 0xff, 0x01, 0x02, 0x03},
		PublicKey:       []byte("fake-cose-public-key-bytes"),
		AttestationType: "none",
		Transport: []protocol.AuthenticatorTransport{
			protocol.Internal,
			protocol.Hybrid,
		},
		Flags: webauthn.CredentialFlags{
			BackupEligible: true,
			BackupState:    true,
		},
		Authenticator: webauthn.Authenticator{
			AAGUID:       aaguid[:],
			SignCount:    42,
			CloneWarning: true,
		},
	}

	model := NewPasskeyCredential(7, "MacBook Touch ID", orig)
	assert.Equal(t, uint(7), model.UserID)
	assert.Equal(t, "MacBook Touch ID", model.Name)
	assert.Equal(t, aaguid.String(), model.AAGUID)
	assert.Equal(t, "internal,hybrid", model.Transports)
	assert.NotContains(t, model.CredentialID, "=")

	got, err := model.ToWebAuthnCredential()
	require.NoError(t, err)
	assert.Equal(t, orig.ID, got.ID)
	assert.Equal(t, orig.PublicKey, got.PublicKey)
	assert.Equal(t, orig.AttestationType, got.AttestationType)
	assert.Equal(t, orig.Transport, got.Transport)
	assert.Equal(t, orig.Flags.BackupEligible, got.Flags.BackupEligible)
	assert.Equal(t, orig.Flags.BackupState, got.Flags.BackupState)
	assert.Equal(t, aaguid[:], got.Authenticator.AAGUID)
	assert.Equal(t, orig.Authenticator.SignCount, got.Authenticator.SignCount)
	assert.Equal(t, orig.Authenticator.CloneWarning, got.Authenticator.CloneWarning)
}

func TestPasskeyCredentialInvalidBase64URL(t *testing.T) {
	model := &PasskeyCredential{
		CredentialID: "!!!not-base64url!!!",
	}
	_, err := model.ToWebAuthnCredential()
	require.Error(t, err)
}

func TestPasskeyCredentialEmptyAndZeroAAGUID(t *testing.T) {
	zeroUUID := uuid.Nil
	for _, tc := range []struct {
		name   string
		aaguid []byte
	}{
		{name: "nil", aaguid: nil},
		{name: "zero", aaguid: zeroUUID[:]},
		{name: "short", aaguid: []byte{1, 2, 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cred := &webauthn.Credential{
				ID:        []byte{1, 2, 3},
				PublicKey: []byte{4, 5, 6},
				Authenticator: webauthn.Authenticator{
					AAGUID: tc.aaguid,
				},
			}
			model := NewPasskeyCredential(1, "key", cred)
			assert.Empty(t, model.AAGUID)

			got, err := model.ToWebAuthnCredential()
			require.NoError(t, err)
			assert.Empty(t, got.Authenticator.AAGUID)
		})
	}
}

func TestPasskeyCredentialTransportsHandling(t *testing.T) {
	cred := &webauthn.Credential{
		ID:        []byte{1, 2, 3},
		PublicKey: []byte{4, 5, 6},
		Transport: []protocol.AuthenticatorTransport{
			"",
			protocol.USB,
			"",
			protocol.NFC,
		},
	}
	model := NewPasskeyCredential(1, "key", cred)
	assert.Equal(t, "usb,nfc", model.Transports)

	// Extra/empty entries when reading back should be skipped.
	model.Transports = ",usb,,nfc,"
	got, err := model.ToWebAuthnCredential()
	require.NoError(t, err)
	assert.Equal(t, []protocol.AuthenticatorTransport{protocol.USB, protocol.NFC}, got.Transport)

	model.Transports = ""
	got, err = model.ToWebAuthnCredential()
	require.NoError(t, err)
	assert.Empty(t, got.Transport)
}

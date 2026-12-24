package models

import (
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
)

// PasskeyCredential stores a WebAuthn passkey credential for a user.
// It intentionally persists only the fields needed for passkey authentication
// and management, omitting attestation-verification and U2F-AppID fields
// (Attestation, AttestationFormat, Flags.UserVerified/UserPresent,
// Authenticator.Attachment, and Extensions).
type PasskeyCredential struct {
	ID              uint `gorm:"primarykey"`
	CreatedAt       time.Time
	UpdatedAt       time.Time
	UserID          uint   `gorm:"index;not null"`
	CredentialID    string `gorm:"uniqueIndex;not null"` // unpadded Base64URL (base64.RawURLEncoding)
	PublicKey       []byte `gorm:"not null"`             // raw COSE bytes (unbounded BLOB/BYTEA for PQC ML-DSA readiness)
	AttestationType string
	AAGUID          string // UUID string
	SignCount       uint32
	CloneWarning    bool
	BackupEligible  bool
	BackupState     bool
	Transports      string // comma-separated protocol.AuthenticatorTransport values
	Name            string
	LastUsedAt      *time.Time
}

// NewPasskeyCredential converts a go-webauthn credential into a database model.
func NewPasskeyCredential(userID uint, name string, cred *webauthn.Credential) *PasskeyCredential {
	var aaguid string
	if len(cred.Authenticator.AAGUID) == 16 {
		if id, err := uuid.FromBytes(cred.Authenticator.AAGUID); err == nil && id != uuid.Nil {
			aaguid = id.String()
		}
	}

	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		if s := string(t); s != "" {
			transports = append(transports, s)
		}
	}

	return &PasskeyCredential{
		UserID:          userID,
		CredentialID:    base64.RawURLEncoding.EncodeToString(cred.ID),
		PublicKey:       cred.PublicKey,
		AttestationType: cred.AttestationType,
		AAGUID:          aaguid,
		SignCount:       cred.Authenticator.SignCount,
		CloneWarning:    cred.Authenticator.CloneWarning,
		BackupEligible:  cred.Flags.BackupEligible,
		BackupState:     cred.Flags.BackupState,
		Transports:      strings.Join(transports, ","),
		Name:            name,
	}
}

// ToWebAuthnCredential converts the stored model back into a go-webauthn credential.
func (p *PasskeyCredential) ToWebAuthnCredential() (webauthn.Credential, error) {
	rawID, err := base64.RawURLEncoding.DecodeString(p.CredentialID)
	if err != nil {
		return webauthn.Credential{}, fmt.Errorf("decode credential ID: %w", err)
	}

	var aaguid []byte
	if p.AAGUID != "" {
		parsed, err := uuid.Parse(p.AAGUID)
		if err != nil {
			return webauthn.Credential{}, fmt.Errorf("parse AAGUID: %w", err)
		}
		aaguid = parsed[:]
	}

	var transports []protocol.AuthenticatorTransport
	if p.Transports != "" {
		for _, part := range strings.Split(p.Transports, ",") {
			if part != "" {
				transports = append(transports, protocol.AuthenticatorTransport(part))
			}
		}
	}

	var flags protocol.AuthenticatorFlags
	if p.BackupEligible {
		flags |= protocol.FlagBackupEligible
	}
	if p.BackupState {
		flags |= protocol.FlagBackupState
	}

	return webauthn.Credential{
		ID:              rawID,
		PublicKey:       p.PublicKey,
		AttestationType: p.AttestationType,
		Transport:       transports,
		Flags:           webauthn.NewCredentialFlags(flags),
		Authenticator: webauthn.Authenticator{
			AAGUID:       aaguid,
			SignCount:    p.SignCount,
			CloneWarning: p.CloneWarning,
		},
	}, nil
}

package storage

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/charleshuang3/caddypaw/pkg/authn/models"
)

func TestPasskeyCredentialCRUD(t *testing.T) {
	db := openTestDB(t)

	now := time.Now().UTC().Truncate(time.Second)
	cred := &models.PasskeyCredential{
		UserID:          1,
		CredentialID:    "cred-id-1",
		PublicKey:       []byte("pk-bytes"),
		AttestationType: "none",
		SignCount:       1,
		Name:            "Laptop",
	}
	require.NoError(t, CreatePasskeyCredential(db, cred))
	assert.NotZero(t, cred.ID)

	got, err := GetPasskeyCredentialByID(db, "cred-id-1")
	require.NoError(t, err)
	assert.Equal(t, uint(1), got.UserID)
	assert.Equal(t, "Laptop", got.Name)
	assert.Equal(t, []byte("pk-bytes"), got.PublicKey)

	cred2 := &models.PasskeyCredential{
		UserID:       1,
		CredentialID: "cred-id-2",
		PublicKey:    []byte("pk-bytes-2"),
		Name:         "Phone",
	}
	require.NoError(t, CreatePasskeyCredential(db, cred2))

	otherUserCred := &models.PasskeyCredential{
		UserID:       2,
		CredentialID: "cred-id-3",
		PublicKey:    []byte("pk-bytes-3"),
		Name:         "Other",
	}
	require.NoError(t, CreatePasskeyCredential(db, otherUserCred))

	list, err := ListPasskeyCredentialsByUserID(db, 1)
	require.NoError(t, err)
	require.Len(t, list, 2)
	assert.Equal(t, "cred-id-1", list[0].CredentialID)
	assert.Equal(t, "cred-id-2", list[1].CredentialID)

	// Update
	got.SignCount = 5
	got.CloneWarning = true
	got.BackupEligible = true
	got.BackupState = true
	got.LastUsedAt = &now
	require.NoError(t, UpdatePasskeyCredential(db, got))

	updated, err := GetPasskeyCredentialByID(db, "cred-id-1")
	require.NoError(t, err)
	assert.Equal(t, uint32(5), updated.SignCount)
	assert.True(t, updated.CloneWarning)
	assert.True(t, updated.BackupEligible)
	assert.True(t, updated.BackupState)
	require.NotNil(t, updated.LastUsedAt)
	assert.True(t, now.Equal(*updated.LastUsedAt))

	// Update omits immutable fields (user_id, credential_id) and persists zero-value mutable fields
	origCreatedAt := updated.CreatedAt
	updated.UserID = 999
	updated.CredentialID = "tampered-cred-id"
	updated.SignCount = 0
	updated.CloneWarning = false
	updated.BackupEligible = false
	updated.BackupState = false
	updated.Name = ""
	require.NoError(t, UpdatePasskeyCredential(db, updated))

	reloadedAfterZero, err := GetPasskeyCredentialByID(db, "cred-id-1")
	require.NoError(t, err)
	assert.Equal(t, uint(1), reloadedAfterZero.UserID)
	assert.Equal(t, "cred-id-1", reloadedAfterZero.CredentialID)
	assert.True(t, origCreatedAt.Equal(reloadedAfterZero.CreatedAt))
	assert.Equal(t, uint32(0), reloadedAfterZero.SignCount)
	assert.False(t, reloadedAfterZero.CloneWarning)
	assert.False(t, reloadedAfterZero.BackupEligible)
	assert.False(t, reloadedAfterZero.BackupState)
	assert.Equal(t, "", reloadedAfterZero.Name)

	// Cross-user delete must fail with ErrRecordNotFound
	err = DeletePasskeyCredential(db, 2, "cred-id-1")
	assert.ErrorIs(t, err, gorm.ErrRecordNotFound)

	// Original credential must still exist
	_, err = GetPasskeyCredentialByID(db, "cred-id-1")
	require.NoError(t, err)

	// Delete by owner succeeds
	require.NoError(t, DeletePasskeyCredential(db, 1, "cred-id-1"))
	_, err = GetPasskeyCredentialByID(db, "cred-id-1")
	assert.ErrorIs(t, err, gorm.ErrRecordNotFound)

	// Deleting again returns ErrRecordNotFound
	err = DeletePasskeyCredential(db, 1, "cred-id-1")
	assert.ErrorIs(t, err, gorm.ErrRecordNotFound)

	// Duplicate CredentialID is rejected by uniqueIndex
	dup := &models.PasskeyCredential{
		UserID:       2,
		CredentialID: "cred-id-2",
		PublicKey:    []byte("dup-pk"),
		Name:         "Dup",
	}
	err = CreatePasskeyCredential(db, dup)
	assert.Error(t, err)

	// UpdatePasskeyCredential on ID == 0 returns ErrRecordNotFound
	zeroCred := &models.PasskeyCredential{
		UserID:       1,
		CredentialID: "zero-id",
		PublicKey:    []byte("pk"),
	}
	err = UpdatePasskeyCredential(db, zeroCred)
	assert.ErrorIs(t, err, gorm.ErrRecordNotFound)
	_, err = GetPasskeyCredentialByID(db, "zero-id")
	assert.ErrorIs(t, err, gorm.ErrRecordNotFound)

	// UpdatePasskeyCredential on a missing row returns ErrRecordNotFound and does not insert it
	missingCred := &models.PasskeyCredential{
		ID:           99999,
		UserID:       1,
		CredentialID: "missing-id",
		PublicKey:    []byte("pk"),
	}
	err = UpdatePasskeyCredential(db, missingCred)
	assert.ErrorIs(t, err, gorm.ErrRecordNotFound)
	_, err = GetPasskeyCredentialByID(db, "missing-id")
	assert.ErrorIs(t, err, gorm.ErrRecordNotFound)
}

func TestEnsureUserPasskeyID(t *testing.T) {
	db := openTestDB(t)

	user := &models.User{
		Username: "alice",
		Email:    "alice@example.com",
	}
	require.NoError(t, CreateUser(db, user))
	assert.Empty(t, user.PasskeyUserID)

	id1, err := EnsureUserPasskeyID(db, user)
	require.NoError(t, err)
	assert.NotEmpty(t, id1)
	assert.Equal(t, id1, user.PasskeyUserID)

	raw, err := base64.RawURLEncoding.DecodeString(id1)
	require.NoError(t, err)
	assert.Len(t, raw, 32)

	// Calling again is idempotent
	id2, err := EnsureUserPasskeyID(db, user)
	require.NoError(t, err)
	assert.Equal(t, id1, id2)

	// Reloaded from DB matches
	reloaded, err := GetUserByID(db, user.ID)
	require.NoError(t, err)
	assert.Equal(t, id1, reloaded.PasskeyUserID)

	// Simulate losing the race: caller has empty PasskeyUserID while DB already has one
	staleUser := *user
	staleUser.PasskeyUserID = ""
	id3, err := EnsureUserPasskeyID(db, &staleUser)
	require.NoError(t, err)
	assert.Equal(t, id1, id3)
	assert.Equal(t, id1, staleUser.PasskeyUserID)

	// Pre-existing user with NULL passkey_user_id gets populated
	nullUser := &models.User{
		Username: "bob",
		Email:    "bob@example.com",
	}
	require.NoError(t, CreateUser(db, nullUser))
	require.NoError(t, db.Exec("UPDATE users SET passkey_user_id = NULL WHERE id = ?", nullUser.ID).Error)
	nullUser.PasskeyUserID = ""

	bobID, err := EnsureUserPasskeyID(db, nullUser)
	require.NoError(t, err)
	assert.NotEmpty(t, bobID)
	assert.Equal(t, bobID, nullUser.PasskeyUserID)

	reloadedBob, err := GetUserByID(db, nullUser.ID)
	require.NoError(t, err)
	assert.Equal(t, bobID, reloadedBob.PasskeyUserID)

	// Unpersisted user (ID == 0) returns an error
	_, err = EnsureUserPasskeyID(db, &models.User{Username: "ghost"})
	assert.Error(t, err)
}

func TestPasskeySessionStorage(t *testing.T) {
	s := NewPasskeySessionStorage()

	_, ok := s.Get("missing")
	assert.False(t, ok)

	sess := &PasskeySession{
		SessionData: &webauthn.SessionData{
			Challenge: "abc123",
			UserID:    []byte{1, 2, 3},
		},
		State:   "state-1",
		UserID:  9,
		Purpose: AuthStatePurposeManagePasskeys,
	}
	s.Set("key-1", sess)

	got, ok := s.Get("key-1")
	require.True(t, ok)
	assert.Equal(t, "state-1", got.State)
	assert.Equal(t, uint(9), got.UserID)
	assert.Equal(t, AuthStatePurposeManagePasskeys, got.Purpose)
	assert.Equal(t, "abc123", got.SessionData.Challenge)

	s.Delete("key-1")
	_, ok = s.Get("key-1")
	assert.False(t, ok)
}

func TestManageSessionStorage(t *testing.T) {
	s := NewManageSessionStorage()

	_, ok := s.Get("missing")
	assert.False(t, ok)

	sess := &ManageSession{
		UserID:    42,
		CSRFToken: "csrf-token-xyz",
	}
	s.Set("sess-1", sess)

	got, ok := s.Get("sess-1")
	require.True(t, ok)
	assert.Equal(t, uint(42), got.UserID)
	assert.Equal(t, "csrf-token-xyz", got.CSRFToken)

	s.Delete("sess-1")
	_, ok = s.Get("sess-1")
	assert.False(t, ok)
}

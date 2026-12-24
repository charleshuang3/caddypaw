package oidc

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"gorm.io/gorm"

	"github.com/charleshuang3/caddypaw/pkg/authn/gormw"
	"github.com/charleshuang3/caddypaw/pkg/authn/models"
	"github.com/charleshuang3/caddypaw/pkg/authn/storage"
)

const passkeySessionPurposeOIDCLogin = "oidc_login"

// webAuthnUser adapts models.User and its stored PasskeyCredential records to
// the webauthn.User interface.
type webAuthnUser struct {
	user        *models.User
	credentials []webauthn.Credential
}

func (u *webAuthnUser) WebAuthnID() []byte {
	id, err := base64.RawURLEncoding.DecodeString(u.user.PasskeyUserID)
	if err != nil {
		return nil
	}
	return id
}

func (u *webAuthnUser) WebAuthnName() string {
	return u.user.Username
}

func (u *webAuthnUser) WebAuthnDisplayName() string {
	if u.user.Name != "" {
		return u.user.Name
	}
	return u.user.Username
}

func (u *webAuthnUser) WebAuthnCredentials() []webauthn.Credential {
	return u.credentials
}

func loadWebAuthnUser(db *gormw.DB, user *models.User) (*webAuthnUser, error) {
	records, err := storage.ListPasskeyCredentialsByUserID(db, user.ID)
	if err != nil {
		return nil, err
	}
	creds := make([]webauthn.Credential, 0, len(records))
	for _, rec := range records {
		cred, err := rec.ToWebAuthnCredential()
		if err != nil {
			logger.Warn().
				Err(err).
				Uint("user_id", user.ID).
				Str("credential_id", rec.CredentialID).
				Msg("Skipping corrupt passkey credential record")
			continue
		}
		creds = append(creds, cred)
	}
	return &webAuthnUser{
		user:        user,
		credentials: creds,
	}, nil
}

func applyPasskeyLoginResult(rec *models.PasskeyCredential, updated *webauthn.Credential, now time.Time) {
	rec.SignCount = updated.Authenticator.SignCount
	rec.CloneWarning = updated.Authenticator.CloneWarning
	rec.BackupEligible = updated.Flags.BackupEligible
	rec.BackupState = updated.Flags.BackupState
	t := now
	rec.LastUsedAt = &t
}

type passkeyLoginBeginRequest struct {
	State string `json:"state" binding:"required"`
}

func (o *OpenIDProvider) handlePasskeyLoginBegin(c *gin.Context) {
	if o.webAuthn == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "passkey login is not enabled"})
		return
	}

	var req passkeyLoginBeginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		logMayHack(c, "Missing required parameters for passkey login begin")
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}

	authState, ok := o.authStateStorage.Get(req.State)
	if !ok {
		logMayHack(c, "Invalid state")
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid state"})
		return
	}
	if authState.Purpose != "" {
		logMayHack(c, "Invalid state purpose for passkey login begin")
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid state"})
		return
	}

	client, err := storage.GetClientByID(o.db, authState.ClientID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			logMayHack(c, "Client not found")
			c.JSON(http.StatusNotFound, gin.H{"error": "client not found"})
			return
		}
		logger.Error().Err(err).Msg("Database error loading client for passkey login begin")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
		return
	}

	if !client.AllowPasskeyLogin {
		c.JSON(http.StatusForbidden, gin.H{"error": "passkey login is not allowed for this client"})
		return
	}

	options, session, err := o.webAuthn.BeginDiscoverableLogin(
		webauthn.WithUserVerification(protocol.VerificationPreferred),
	)
	if err != nil {
		logger.Error().Err(err).Msg("Failed to begin discoverable passkey login")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to begin passkey login"})
		return
	}

	sessionID := uuid.New().String()
	o.passkeySessionStorage.Set(sessionID, &storage.PasskeySession{
		SessionData: session,
		State:       req.State,
		Purpose:     passkeySessionPurposeOIDCLogin,
	})

	c.JSON(http.StatusOK, gin.H{
		"session_id": sessionID,
		"publicKey":  options.Response,
	})
}

type passkeyLoginFinishRequest struct {
	SessionID  string          `json:"session_id" binding:"required"`
	State      string          `json:"state" binding:"required"`
	Credential json.RawMessage `json:"credential" binding:"required"`
}

func (o *OpenIDProvider) handlePasskeyLoginFinish(c *gin.Context) {
	if o.webAuthn == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "passkey login is not enabled"})
		return
	}

	var req passkeyLoginFinishRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		logMayHack(c, "Missing required parameters for passkey login finish")
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}

	pkSession, ok := o.passkeySessionStorage.Get(req.SessionID)
	if !ok {
		logMayHack(c, "Invalid passkey session")
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session"})
		return
	}
	// Delete immediately to prevent replay attacks.
	o.passkeySessionStorage.Delete(req.SessionID)

	if pkSession.Purpose != passkeySessionPurposeOIDCLogin || pkSession.State != req.State {
		logMayHack(c, "Passkey session mismatch")
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session"})
		return
	}

	authState, ok := o.authStateStorage.Get(req.State)
	if !ok {
		logMayHack(c, "Invalid state")
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid state"})
		return
	}
	if authState.Purpose != "" {
		logMayHack(c, "Invalid state purpose for passkey login finish")
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid state"})
		return
	}

	client, err := storage.GetClientByID(o.db, authState.ClientID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			logMayHack(c, "Client not found")
			c.JSON(http.StatusNotFound, gin.H{"error": "client not found"})
			return
		}
		logger.Error().Err(err).Msg("Database error loading client for passkey login finish")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
		return
	}

	if !client.AllowPasskeyLogin {
		c.JSON(http.StatusForbidden, gin.H{"error": "passkey login is not allowed for this client"})
		return
	}

	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(req.Credential))
	if err != nil {
		logMayHack(c, "Failed to parse passkey assertion: "+err.Error())
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid credential response"})
		return
	}

	credRecord, err := storage.GetPasskeyCredentialByID(o.db, parsed.ID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			logMayHack(c, "Unknown passkey credential")
			c.JSON(http.StatusNotFound, gin.H{"error": "credential not found"})
			return
		}
		logger.Error().Err(err).Msg("Database error loading passkey credential")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
		return
	}

	user, err := storage.GetUserByID(o.db, credRecord.UserID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			logMayHack(c, "User not found for passkey credential")
			c.JSON(http.StatusNotFound, gin.H{"error": "credential not found"})
			return
		}
		logger.Error().Err(err).Msg("Database error loading user for passkey login")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
		return
	}

	expectedUserID, err := base64.RawURLEncoding.DecodeString(user.PasskeyUserID)
	if err != nil || len(expectedUserID) == 0 {
		logMayHack(c, "Invalid stored passkey user ID")
		c.JSON(http.StatusUnauthorized, gin.H{"error": "passkey verification failed"})
		return
	}

	updatedCred, err := o.webAuthn.ValidateDiscoverableLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
		if base64.RawURLEncoding.EncodeToString(rawID) != credRecord.CredentialID {
			return nil, errors.New("credential ID mismatch")
		}
		if !bytes.Equal(userHandle, expectedUserID) {
			return nil, errors.New("user handle mismatch")
		}
		return loadWebAuthnUser(o.db, user)
	}, *pkSession.SessionData, parsed)
	if err != nil {
		logMayHack(c, "Invalid passkey assertion: "+err.Error())
		c.JSON(http.StatusUnauthorized, gin.H{"error": "passkey verification failed"})
		return
	}

	if updatedCred.Authenticator.CloneWarning {
		logger.Warn().
			Uint("user_id", user.ID).
			Str("credential_id", credRecord.CredentialID).
			Msg("Passkey clone warning detected during login")
	}

	applyPasskeyLoginResult(credRecord, updatedCred, time.Now().UTC())
	if err := storage.UpdatePasskeyCredential(o.db, credRecord); err != nil {
		logger.Error().Err(err).Msg("Failed to update passkey credential after login")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
		return
	}

	// Remove state after use to prevent replay attacks.
	o.authStateStorage.Delete(req.State)

	redirectURL := o.issueAuthCodeRedirectURL(req.State, authState, user)
	c.JSON(http.StatusOK, gin.H{"redirect_url": redirectURL})
}

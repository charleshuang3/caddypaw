package oidc

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"gorm.io/gorm"

	"github.com/charleshuang3/caddypaw/pkg/authn/models"
	"github.com/charleshuang3/caddypaw/pkg/authn/storage"
)

const (
	manageSessionCookieName = "paw_manage_session"
	manageSessionPath       = "/user/passkeys"
	manageSessionMaxAge     = 900 // 15 minutes
	manageCSRFTokenBytes    = 32
	maxPasskeyNameRunes     = 64

	passkeySessionPurposeManageLogin    = "manage_login"
	passkeySessionPurposeManageRegister = "manage_register"
)

//go:embed templates/passkeys_page.html
var passkeysPageTemplateFile string

var passkeysPageTemplate = template.Must(template.New("passkeysPage").Parse(passkeysPageTemplateFile))

type passkeysPageData struct {
	Title            string
	Authenticated    bool
	Username         string
	DisplayName      string
	CSRFToken        string
	GoogleLoginURL   string
	AllowGoogleLogin bool
}

type passkeyCredentialDTO struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	AAGUID         string     `json:"aaguid"`
	BackupEligible bool       `json:"backup_eligible"`
	BackupState    bool       `json:"backup_state"`
	CreatedAt      time.Time  `json:"created_at"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
}

func toPasskeyCredentialDTO(rec *models.PasskeyCredential) passkeyCredentialDTO {
	return passkeyCredentialDTO{
		ID:             rec.CredentialID,
		Name:           rec.Name,
		AAGUID:         rec.AAGUID,
		BackupEligible: rec.BackupEligible,
		BackupState:    rec.BackupState,
		CreatedAt:      rec.CreatedAt,
		LastUsedAt:     rec.LastUsedAt,
	}
}

func (o *OpenIDProvider) isSecureCookie(c *gin.Context) bool {
	return strings.HasPrefix(strings.ToLower(o.config.Issuer), "https://") || c.Request.TLS != nil
}

func (o *OpenIDProvider) setManageSessionCookie(c *gin.Context, sessionID string, maxAge int) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     manageSessionCookieName,
		Value:    sessionID,
		Path:     manageSessionPath,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   o.isSecureCookie(c),
		SameSite: http.SameSiteLaxMode,
	})
}

func (o *OpenIDProvider) createManageSession(c *gin.Context, userID uint) (string, error) {
	csrfBytes := make([]byte, manageCSRFTokenBytes)
	if _, err := rand.Read(csrfBytes); err != nil {
		return "", fmt.Errorf("generate CSRF token: %w", err)
	}
	csrfToken := base64.RawURLEncoding.EncodeToString(csrfBytes)
	sessionID := uuid.New().String()

	o.manageSessionStorage.Set(sessionID, &storage.ManageSession{
		UserID:    userID,
		CSRFToken: csrfToken,
	})
	o.setManageSessionCookie(c, sessionID, manageSessionMaxAge)
	return sessionID, nil
}

func (o *OpenIDProvider) getManageSession(c *gin.Context) (string, *storage.ManageSession, *models.User, bool) {
	sessionID, err := c.Cookie(manageSessionCookieName)
	if err != nil || sessionID == "" {
		return "", nil, nil, false
	}

	session, ok := o.manageSessionStorage.Get(sessionID)
	if !ok || session == nil {
		return "", nil, nil, false
	}

	user, err := storage.GetUserByID(o.db, session.UserID)
	if err != nil {
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			logger.Error().Err(err).Msg("Database error loading user for manage session")
		}
		return "", nil, nil, false
	}

	return sessionID, session, user, true
}

func (o *OpenIDProvider) requireManageSession(c *gin.Context, checkCSRF bool) (string, *storage.ManageSession, *models.User, bool) {
	if o.webAuthn == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "passkey support is not enabled"})
		return "", nil, nil, false
	}

	sessionID, session, user, ok := o.getManageSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return "", nil, nil, false
	}

	if checkCSRF {
		provided := c.GetHeader("X-CSRF-Token")
		if len(provided) == 0 || subtle.ConstantTimeCompare([]byte(provided), []byte(session.CSRFToken)) != 1 {
			c.JSON(http.StatusForbidden, gin.H{"error": "invalid csrf token"})
			return "", nil, nil, false
		}
	}

	return sessionID, session, user, true
}

func (o *OpenIDProvider) renderPasskeysPage(w http.ResponseWriter, data *passkeysPageData) error {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	return passkeysPageTemplate.Execute(w, data)
}

func isDuplicateKeyError(err error) bool {
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint") || strings.Contains(msg, "duplicate key")
}

func (o *OpenIDProvider) handlePasskeysPage(c *gin.Context) {
	if o.webAuthn == nil {
		c.String(http.StatusNotFound, "Passkey support is not enabled.")
		return
	}

	if _, session, user, ok := o.getManageSession(c); ok {
		displayName := user.Name
		if displayName == "" {
			displayName = user.Username
		}
		if err := o.renderPasskeysPage(c.Writer, &passkeysPageData{
			Title:         o.config.Title,
			Authenticated: true,
			Username:      user.Username,
			DisplayName:   displayName,
			CSRFToken:     session.CSRFToken,
		}); err != nil {
			logger.Error().Err(err).Msg("Failed to render passkeys management page")
			c.String(http.StatusInternalServerError, "Failed to render page")
		}
		return
	}

	var googleLoginURL string
	allowGoogle := o.config.SSO.Google.ClientID != ""
	if allowGoogle {
		state := uuid.New().String()
		o.authStateStorage.Set(state, &storage.AuthState{
			Purpose: storage.AuthStatePurposeManagePasskeys,
		})
		googleLoginURL = o.config.SSO.Google.oauth2Config().AuthCodeURL(state)
	}

	if err := o.renderPasskeysPage(c.Writer, &passkeysPageData{
		Title:            o.config.Title,
		Authenticated:    false,
		GoogleLoginURL:   googleLoginURL,
		AllowGoogleLogin: allowGoogle,
	}); err != nil {
		logger.Error().Err(err).Msg("Failed to render passkeys sign-in page")
		c.String(http.StatusInternalServerError, "Failed to render page")
	}
}

type passkeysPasswordLoginParams struct {
	Username string `form:"username" binding:"required"`
	Password string `form:"password" binding:"required"`
}

func (o *OpenIDProvider) handlePasskeysPasswordLogin(c *gin.Context) {
	if o.webAuthn == nil {
		c.String(http.StatusNotFound, "Passkey support is not enabled.")
		return
	}

	var params passkeysPasswordLoginParams
	if err := c.ShouldBind(&params); err != nil {
		responseErrorAndLogMaybeHack(c, http.StatusBadRequest, "Missing required parameters")
		return
	}

	user, err := storage.GetUserByUsernameOrEmail(o.db, params.Username)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			logMayHack(c, "User not found")
			o.render401(c, "Invalid username or password")
			return
		}
		logger.Error().Err(err).Msg("Database error during passkey management login")
		c.String(http.StatusInternalServerError, "Database error")
		return
	}

	if !user.CheckPassword(params.Password) {
		logMayHack(c, "Invalid password")
		o.render401(c, "Invalid username or password")
		return
	}

	if _, err := o.createManageSession(c, user.ID); err != nil {
		logger.Error().Err(err).Msg("Failed to create passkey management session")
		c.String(http.StatusInternalServerError, "Failed to create session")
		return
	}

	c.Redirect(http.StatusFound, manageSessionPath)
}

func (o *OpenIDProvider) handlePasskeysLogout(c *gin.Context) {
	sessionID, err := c.Cookie(manageSessionCookieName)
	if err == nil && sessionID != "" {
		if session, ok := o.manageSessionStorage.Get(sessionID); ok && session != nil {
			csrfToken := c.PostForm("csrf_token")
			if csrfToken == "" {
				csrfToken = c.GetHeader("X-CSRF-Token")
			}
			if len(csrfToken) == 0 || subtle.ConstantTimeCompare([]byte(csrfToken), []byte(session.CSRFToken)) != 1 {
				c.JSON(http.StatusForbidden, gin.H{"error": "invalid csrf token"})
				return
			}
			o.manageSessionStorage.Delete(sessionID)
		}
	}

	o.setManageSessionCookie(c, "", -1)
	c.Redirect(http.StatusFound, manageSessionPath)
}

func (o *OpenIDProvider) handlePasskeysAuthBegin(c *gin.Context) {
	if o.webAuthn == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "passkey support is not enabled"})
		return
	}

	options, session, err := o.webAuthn.BeginDiscoverableLogin(
		webauthn.WithUserVerification(protocol.VerificationPreferred),
	)
	if err != nil {
		logger.Error().Err(err).Msg("Failed to begin passkey management login")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to begin passkey sign-in"})
		return
	}

	sessionID := uuid.New().String()
	o.passkeySessionStorage.Set(sessionID, &storage.PasskeySession{
		SessionData: session,
		Purpose:     passkeySessionPurposeManageLogin,
	})

	c.JSON(http.StatusOK, gin.H{
		"session_id": sessionID,
		"publicKey":  options.Response,
	})
}

type passkeysAuthFinishRequest struct {
	SessionID  string          `json:"session_id" binding:"required"`
	Credential json.RawMessage `json:"credential" binding:"required"`
}

func (o *OpenIDProvider) handlePasskeysAuthFinish(c *gin.Context) {
	if o.webAuthn == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "passkey support is not enabled"})
		return
	}

	var req passkeysAuthFinishRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		logMayHack(c, "Missing required parameters for passkey management auth finish")
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}

	pkSession, ok := o.passkeySessionStorage.Get(req.SessionID)
	if !ok {
		logMayHack(c, "Invalid passkey session")
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session"})
		return
	}
	o.passkeySessionStorage.Delete(req.SessionID)

	if pkSession.Purpose != passkeySessionPurposeManageLogin {
		logMayHack(c, "Passkey session purpose mismatch")
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session"})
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
		logger.Error().Err(err).Msg("Database error loading user for passkey management login")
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
			Msg("Passkey clone warning detected during management login")
	}

	applyPasskeyLoginResult(credRecord, updatedCred, time.Now().UTC())
	if err := storage.UpdatePasskeyCredential(o.db, credRecord); err != nil {
		logger.Error().Err(err).Msg("Failed to update passkey credential after management login")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
		return
	}

	if _, err := o.createManageSession(c, user.ID); err != nil {
		logger.Error().Err(err).Msg("Failed to create passkey management session")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create session"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"redirect_url": manageSessionPath})
}

func (o *OpenIDProvider) handlePasskeysList(c *gin.Context) {
	_, _, user, ok := o.requireManageSession(c, false)
	if !ok {
		return
	}

	userID, err := storage.EnsureUserPasskeyID(o.db, user)
	if err != nil {
		logger.Error().Err(err).Msg("Failed to ensure passkey user ID")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
		return
	}

	records, err := storage.ListPasskeyCredentialsByUserID(o.db, user.ID)
	if err != nil {
		logger.Error().Err(err).Msg("Failed to list passkey credentials")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
		return
	}

	items := make([]passkeyCredentialDTO, 0, len(records))
	for _, rec := range records {
		items = append(items, toPasskeyCredentialDTO(rec))
	}

	c.JSON(http.StatusOK, gin.H{
		"rpId":        o.webAuthn.Config.RPID,
		"userId":      userID,
		"credentials": items,
	})
}

func (o *OpenIDProvider) handlePasskeysRegisterBegin(c *gin.Context) {
	_, _, user, ok := o.requireManageSession(c, true)
	if !ok {
		return
	}

	if _, err := storage.EnsureUserPasskeyID(o.db, user); err != nil {
		logger.Error().Err(err).Msg("Failed to ensure passkey user ID")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
		return
	}

	waUser, err := loadWebAuthnUser(o.db, user)
	if err != nil {
		logger.Error().Err(err).Msg("Failed to load WebAuthn user for registration")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
		return
	}

	exclusions := make([]protocol.CredentialDescriptor, 0, len(waUser.credentials))
	for _, cred := range waUser.credentials {
		exclusions = append(exclusions, protocol.CredentialDescriptor{
			Type:         protocol.PublicKeyCredentialType,
			CredentialID: cred.ID,
			Transport:    cred.Transport,
		})
	}

	options, session, err := o.webAuthn.BeginRegistration(
		waUser,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationPreferred,
		}),
		webauthn.WithExclusions(exclusions),
	)
	if err != nil {
		logger.Error().Err(err).Msg("Failed to begin passkey registration")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to begin passkey registration"})
		return
	}

	sessionID := uuid.New().String()
	o.passkeySessionStorage.Set(sessionID, &storage.PasskeySession{
		SessionData: session,
		UserID:      user.ID,
		Purpose:     passkeySessionPurposeManageRegister,
	})

	c.JSON(http.StatusOK, gin.H{
		"session_id": sessionID,
		"publicKey":  options.Response,
	})
}

type passkeysRegisterFinishRequest struct {
	SessionID  string          `json:"session_id" binding:"required"`
	Name       string          `json:"name"`
	Credential json.RawMessage `json:"credential" binding:"required"`
}

func (o *OpenIDProvider) handlePasskeysRegisterFinish(c *gin.Context) {
	_, _, user, ok := o.requireManageSession(c, true)
	if !ok {
		return
	}

	var req passkeysRegisterFinishRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		logMayHack(c, "Missing required parameters for passkey registration finish")
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}

	name := strings.TrimSpace(req.Name)
	if utf8.RuneCountInString(name) > maxPasskeyNameRunes {
		c.JSON(http.StatusBadRequest, gin.H{"error": "passkey name is too long (max 64 characters)"})
		return
	}
	if name == "" {
		name = "Passkey"
	}

	pkSession, ok := o.passkeySessionStorage.Get(req.SessionID)
	if !ok {
		logMayHack(c, "Invalid passkey registration session")
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session"})
		return
	}
	o.passkeySessionStorage.Delete(req.SessionID)

	if pkSession.Purpose != passkeySessionPurposeManageRegister || pkSession.UserID != user.ID {
		logMayHack(c, "Passkey registration session mismatch")
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session"})
		return
	}

	parsed, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(req.Credential))
	if err != nil {
		logMayHack(c, "Failed to parse passkey creation response: "+err.Error())
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid credential response"})
		return
	}

	waUser, err := loadWebAuthnUser(o.db, user)
	if err != nil {
		logger.Error().Err(err).Msg("Failed to load WebAuthn user for registration finish")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
		return
	}

	cred, err := o.webAuthn.CreateCredential(waUser, *pkSession.SessionData, parsed)
	if err != nil {
		logMayHack(c, "Failed to verify passkey registration: "+err.Error())
		c.JSON(http.StatusBadRequest, gin.H{"error": "passkey verification failed"})
		return
	}

	rec := models.NewPasskeyCredential(user.ID, name, cred)
	if err := storage.CreatePasskeyCredential(o.db, rec); err != nil {
		if isDuplicateKeyError(err) {
			c.JSON(http.StatusConflict, gin.H{"error": "passkey is already registered"})
			return
		}
		logger.Error().Err(err).Msg("Failed to store passkey credential")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
		return
	}

	c.JSON(http.StatusCreated, toPasskeyCredentialDTO(rec))
}

type passkeysRenameRequest struct {
	Name string `json:"name"`
}

func (o *OpenIDProvider) handlePasskeysRename(c *gin.Context) {
	_, _, user, ok := o.requireManageSession(c, true)
	if !ok {
		return
	}

	id := c.Param("id")
	var req passkeysRenameRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "passkey name is required"})
		return
	}
	if utf8.RuneCountInString(name) > maxPasskeyNameRunes {
		c.JSON(http.StatusBadRequest, gin.H{"error": "passkey name is too long (max 64 characters)"})
		return
	}

	rec, err := storage.GetPasskeyCredentialByID(o.db, id)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "credential not found"})
			return
		}
		logger.Error().Err(err).Msg("Database error loading passkey credential for rename")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
		return
	}

	if rec.UserID != user.ID {
		c.JSON(http.StatusNotFound, gin.H{"error": "credential not found"})
		return
	}

	rec.Name = name
	if err := storage.UpdatePasskeyCredential(o.db, rec); err != nil {
		logger.Error().Err(err).Msg("Failed to rename passkey credential")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
		return
	}

	c.JSON(http.StatusOK, toPasskeyCredentialDTO(rec))
}

func (o *OpenIDProvider) handlePasskeysDelete(c *gin.Context) {
	_, _, user, ok := o.requireManageSession(c, true)
	if !ok {
		return
	}

	id := c.Param("id")
	if err := storage.DeletePasskeyCredential(o.db, user.ID, id); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "credential not found"})
			return
		}
		logger.Error().Err(err).Msg("Failed to delete passkey credential")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"success": true})
}

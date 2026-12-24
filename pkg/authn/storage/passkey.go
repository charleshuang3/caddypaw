package storage

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/dgraph-io/ristretto/v2"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"

	"github.com/charleshuang3/caddypaw/pkg/authn/gormw"
	"github.com/charleshuang3/caddypaw/pkg/authn/models"
)

const (
	passkeySessionTTL  = 10 * time.Minute
	maxPasskeySessions = 10000

	manageSessionTTL  = 15 * time.Minute
	maxManageSessions = 10000

	passkeyUserIDBytes = 32
)

func CreatePasskeyCredential(db *gormw.DB, cred *models.PasskeyCredential) error {
	return db.Create(cred).Error
}

func GetPasskeyCredentialByID(db *gormw.DB, credentialID string) (*models.PasskeyCredential, error) {
	var cred models.PasskeyCredential
	if err := db.Where("credential_id = ?", credentialID).First(&cred).Error; err != nil {
		return nil, err
	}
	return &cred, nil
}

func ListPasskeyCredentialsByUserID(db *gormw.DB, userID uint) ([]*models.PasskeyCredential, error) {
	var creds []*models.PasskeyCredential
	if err := db.Where("user_id = ?", userID).Order("created_at ASC, id ASC").Find(&creds).Error; err != nil {
		return nil, err
	}
	return creds, nil
}

func UpdatePasskeyCredential(db *gormw.DB, cred *models.PasskeyCredential) error {
	if cred.ID == 0 {
		return gorm.ErrRecordNotFound
	}
	res := db.Model(cred).Select("*").Omit("user_id", "credential_id", "created_at").Updates(cred)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	return nil
}

func DeletePasskeyCredential(db *gormw.DB, userID uint, credentialID string) error {
	res := db.Where("user_id = ? AND credential_id = ?", userID, credentialID).Delete(&models.PasskeyCredential{})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	return nil
}

// EnsureUserPasskeyID returns user.PasskeyUserID, generating and persisting a new
// 32-byte random Base64URL identifier if it is currently empty.
// user.ID must be persisted (non-zero).
func EnsureUserPasskeyID(db *gormw.DB, user *models.User) (string, error) {
	if user.ID == 0 {
		return "", fmt.Errorf("user ID must be non-zero")
	}
	if user.PasskeyUserID != "" {
		return user.PasskeyUserID, nil
	}

	buf := make([]byte, passkeyUserIDBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate passkey user ID: %w", err)
	}
	id := base64.RawURLEncoding.EncodeToString(buf)

	res := db.Model(&models.User{}).
		Where("id = ? AND (passkey_user_id = '' OR passkey_user_id IS NULL)", user.ID).
		Update("passkey_user_id", id)
	if res.Error != nil {
		return "", res.Error
	}
	if res.RowsAffected == 0 {
		reloaded, err := GetUserByID(db, user.ID)
		if err != nil {
			return "", err
		}
		if reloaded.PasskeyUserID == "" {
			return "", fmt.Errorf("failed to populate passkey_user_id for user %d", user.ID)
		}
		user.PasskeyUserID = reloaded.PasskeyUserID
		return user.PasskeyUserID, nil
	}
	user.PasskeyUserID = id
	return id, nil
}

type PasskeySession struct {
	SessionData *webauthn.SessionData
	State       string
	UserID      uint
	Purpose     string
}

type PasskeySessionStorage struct {
	cache *ristretto.Cache[string, *PasskeySession]
}

func NewPasskeySessionStorage() *PasskeySessionStorage {
	c, err := ristretto.NewCache(&ristretto.Config[string, *PasskeySession]{
		NumCounters: maxPasskeySessions,
		MaxCost:     maxPasskeySessions,
		BufferItems: 64,
	})
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to create passkey session storage")
	}

	return &PasskeySessionStorage{
		cache: c,
	}
}

func (s *PasskeySessionStorage) Get(key string) (*PasskeySession, bool) {
	return s.cache.Get(key)
}

func (s *PasskeySessionStorage) Set(key string, value *PasskeySession) {
	s.cache.SetWithTTL(key, value, 1, passkeySessionTTL)
	s.cache.Wait()
}

func (s *PasskeySessionStorage) Delete(key string) {
	s.cache.Del(key)
	s.cache.Wait()
}

type ManageSession struct {
	UserID    uint
	CSRFToken string
}

type ManageSessionStorage struct {
	cache *ristretto.Cache[string, *ManageSession]
}

func NewManageSessionStorage() *ManageSessionStorage {
	c, err := ristretto.NewCache(&ristretto.Config[string, *ManageSession]{
		NumCounters: maxManageSessions,
		MaxCost:     maxManageSessions,
		BufferItems: 64,
	})
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to create manage session storage")
	}

	return &ManageSessionStorage{
		cache: c,
	}
}

func (s *ManageSessionStorage) Get(key string) (*ManageSession, bool) {
	return s.cache.Get(key)
}

func (s *ManageSessionStorage) Set(key string, value *ManageSession) {
	s.cache.SetWithTTL(key, value, 1, manageSessionTTL)
	s.cache.Wait()
}

func (s *ManageSessionStorage) Delete(key string) {
	s.cache.Del(key)
	s.cache.Wait()
}

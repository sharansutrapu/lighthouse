package main

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"lighthouse/db"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// FeatureSetting is a key/value row features use for their own configuration,
// so none of them has to add columns to the shared Setting struct (and
// conflict with every other feature doing the same). Name keys
// "<feature>.<setting>", e.g. "scheduler.default_timezone".
type FeatureSetting struct {
	Key       string    `gorm:"column:setting_key;primaryKey" json:"key"`
	Value     string    `gorm:"type:text" json:"value"`
	Secret    bool      `json:"secret"`
	UpdatedAt time.Time `json:"updated_at"`
}

func init() {
	db.RegisterModels(&FeatureSetting{})
}

// secretSealer protects secret values before they are stored and opens them on
// read. The default stores them as-is; the secrets-vault feature replaces these
// with authenticated encryption, and every secret written through
// SetFeatureSecret benefits without further changes.
var (
	sealSecret = func(plain string) (string, error) { return plain, nil }
	openSecret = func(stored string) (string, error) { return stored, nil }
)

// GetFeatureSetting returns the stored value, or def when unset.
func GetFeatureSetting(key, def string) string {
	var s FeatureSetting
	if err := db.GormDB.Where("setting_key = ? AND secret = ?", key, false).First(&s).Error; err != nil {
		return def
	}
	return s.Value
}

// SetFeatureSetting stores a plain (non-secret) value.
func SetFeatureSetting(key, value string) error {
	return upsertFeatureSetting(FeatureSetting{Key: key, Value: value})
}

// GetFeatureSettingBool parses a stored boolean, falling back to def.
func GetFeatureSettingBool(key string, def bool) bool {
	v := strings.ToLower(strings.TrimSpace(GetFeatureSetting(key, "")))
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}

// GetFeatureSettingInt parses a stored integer, falling back to def.
func GetFeatureSettingInt(key string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(GetFeatureSetting(key, "")))
	if err != nil {
		return def
	}
	return n
}

// GetFeatureSettingJSON decodes a stored JSON document into out and reports
// whether a valid value was found.
func GetFeatureSettingJSON(key string, out interface{}) bool {
	raw := GetFeatureSetting(key, "")
	if raw == "" {
		return false
	}
	return json.Unmarshal([]byte(raw), out) == nil
}

// SetFeatureSettingJSON stores v as JSON.
func SetFeatureSettingJSON(key string, v interface{}) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return SetFeatureSetting(key, string(b))
}

// SetFeatureSecret stores a credential (API key, webhook URL with a token,
// password). Never put secrets in SetFeatureSetting: those rows are readable
// by anything that lists settings, and secret rows are what get encrypted.
func SetFeatureSecret(key, value string) error {
	sealed, err := sealSecret(value)
	if err != nil {
		return err
	}
	return upsertFeatureSetting(FeatureSetting{Key: key, Value: sealed, Secret: true})
}

// GetFeatureSecret returns a stored credential, or "" when unset.
func GetFeatureSecret(key string) string {
	var s FeatureSetting
	if err := db.GormDB.Where("setting_key = ? AND secret = ?", key, true).First(&s).Error; err != nil {
		return ""
	}
	plain, err := openSecret(s.Value)
	if err != nil {
		return ""
	}
	return plain
}

// HasFeatureSecret reports whether a credential is stored, without reading it.
// Use it for "token configured" indicators; never send the value to a client.
func HasFeatureSecret(key string) bool {
	var n int64
	db.GormDB.Model(&FeatureSetting{}).Where("setting_key = ? AND secret = ?", key, true).Count(&n)
	return n > 0
}

func upsertFeatureSetting(s FeatureSetting) error {
	if strings.TrimSpace(s.Key) == "" {
		return errors.New("setting key is required")
	}
	s.UpdatedAt = time.Now()
	return db.GormDB.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "setting_key"}},
		DoUpdates: clause.AssignmentColumns([]string{"value", "secret", "updated_at"}),
	}).Create(&s).Error
}

// DeleteFeatureSetting removes a setting or secret.
func DeleteFeatureSetting(key string) error {
	err := db.GormDB.Where("setting_key = ?", key).Delete(&FeatureSetting{}).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil
	}
	return err
}

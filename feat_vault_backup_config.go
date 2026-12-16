package main

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"lighthouse/backup"
)

// defaultBeforeChangeWindowMinutes is how long after a safety backup another
// request for one is answered with "already protected".
const defaultBeforeChangeWindowMinutes = 10

// backupURLPattern finds URLs inside an error message.
var backupURLPattern = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.\-]*://[^\s"'<>]+`)

// Feature settings behind backup & restore v2. They live in the feature
// settings table, not in db.Setting, so the shared model stays untouched.
const (
	backupSettingEncrypt            = "backup.encrypt"
	backupSettingKeepLast           = "backup.keep_last"
	backupSettingKeepDaily          = "backup.keep_daily"
	backupSettingKeepWeekly         = "backup.keep_weekly"
	backupSettingKeepMonthly        = "backup.keep_monthly"
	backupSettingPreChangeKeep      = "backup.prechange_keep"
	backupSettingVerifyEnabled      = "backup.verify_enabled"
	backupSettingVerifyHours        = "backup.verify_interval_hours"
	backupSettingBeforeChange       = "backup.before_change_enabled"
	backupSettingBeforeChangeWindow = "backup.before_change_debounce_minutes"
)

func init() {
	backup.AppVersion = Version
	backup.ConfigSource = backupV2Config
}

// backupV2Config reads the current backup settings, falling back to the
// defaults for anything never set.
func backupV2Config() backup.Config {
	def := backup.DefaultConfig()
	def.Encrypt = GetFeatureSettingBool(backupSettingEncrypt, false)
	def.Retention = backup.Policy{
		KeepLast:    GetFeatureSettingInt(backupSettingKeepLast, def.Retention.KeepLast),
		KeepDaily:   GetFeatureSettingInt(backupSettingKeepDaily, 0),
		KeepWeekly:  GetFeatureSettingInt(backupSettingKeepWeekly, 0),
		KeepMonthly: GetFeatureSettingInt(backupSettingKeepMonthly, 0),
	}
	def.PreChangeKeep = GetFeatureSettingInt(backupSettingPreChangeKeep, def.PreChangeKeep)
	def.VerifyEnabled = GetFeatureSettingBool(backupSettingVerifyEnabled, def.VerifyEnabled)
	if hours := GetFeatureSettingInt(backupSettingVerifyHours, int(def.VerifyInterval/time.Hour)); hours > 0 {
		def.VerifyInterval = time.Duration(hours) * time.Hour
	}
	return def
}

// backupConfigView is the API shape of the settings.
type backupConfigView struct {
	Encrypt                 bool `json:"encrypt"`
	KeepLast                int  `json:"keep_last"`
	KeepDaily               int  `json:"keep_daily"`
	KeepWeekly              int  `json:"keep_weekly"`
	KeepMonthly             int  `json:"keep_monthly"`
	PreChangeKeep           int  `json:"prechange_keep"`
	VerifyEnabled           bool `json:"verify_enabled"`
	VerifyIntervalHours     int  `json:"verify_interval_hours"`
	BeforeChangeEnabled     bool `json:"before_change_enabled"`
	BeforeChangeDebounceMin int  `json:"before_change_debounce_minutes"`
}

func currentBackupConfigView() backupConfigView {
	cfg := backupV2Config()
	return backupConfigView{
		Encrypt:                 cfg.Encrypt,
		KeepLast:                cfg.Retention.KeepLast,
		KeepDaily:               cfg.Retention.KeepDaily,
		KeepWeekly:              cfg.Retention.KeepWeekly,
		KeepMonthly:             cfg.Retention.KeepMonthly,
		PreChangeKeep:           cfg.PreChangeKeep,
		VerifyEnabled:           cfg.VerifyEnabled,
		VerifyIntervalHours:     int(cfg.VerifyInterval / time.Hour),
		BeforeChangeEnabled:     GetFeatureSettingBool(backupSettingBeforeChange, true),
		BeforeChangeDebounceMin: GetFeatureSettingInt(backupSettingBeforeChangeWindow, defaultBeforeChangeWindowMinutes),
	}
}

// validate rejects values that would silently disable or flood the feature.
func (v backupConfigView) validate() error {
	check := func(name string, n, min, max int) error {
		if n < min || n > max {
			return fmt.Errorf("%s must be between %d and %d", name, min, max)
		}
		return nil
	}
	for _, c := range []struct {
		name     string
		n        int
		min, max int
	}{
		{"keep_last", v.KeepLast, 0, 10000},
		{"keep_daily", v.KeepDaily, 0, 3650},
		{"keep_weekly", v.KeepWeekly, 0, 520},
		{"keep_monthly", v.KeepMonthly, 0, 120},
		{"prechange_keep", v.PreChangeKeep, 1, 100},
		{"verify_interval_hours", v.VerifyIntervalHours, 1, 24 * 365},
		{"before_change_debounce_minutes", v.BeforeChangeDebounceMin, 0, 24 * 60},
	} {
		if err := check(c.name, c.n, c.min, c.max); err != nil {
			return err
		}
	}
	return nil
}

func (v backupConfigView) save() error {
	for key, val := range map[string]string{
		backupSettingEncrypt:            boolString(v.Encrypt),
		backupSettingKeepLast:           fmt.Sprint(v.KeepLast),
		backupSettingKeepDaily:          fmt.Sprint(v.KeepDaily),
		backupSettingKeepWeekly:         fmt.Sprint(v.KeepWeekly),
		backupSettingKeepMonthly:        fmt.Sprint(v.KeepMonthly),
		backupSettingPreChangeKeep:      fmt.Sprint(v.PreChangeKeep),
		backupSettingVerifyEnabled:      boolString(v.VerifyEnabled),
		backupSettingVerifyHours:        fmt.Sprint(v.VerifyIntervalHours),
		backupSettingBeforeChange:       boolString(v.BeforeChangeEnabled),
		backupSettingBeforeChangeWindow: fmt.Sprint(v.BeforeChangeDebounceMin),
	} {
		if err := SetFeatureSetting(key, val); err != nil {
			return err
		}
	}
	return nil
}

func boolString(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// backupSafeError turns an error from a storage provider into text that is safe
// to show an administrator and to log: URLs lose their credentials, path and
// query (SDK errors embed the request URL), and the length is bounded.
func backupSafeError(err error) string {
	if err == nil {
		return ""
	}
	msg := backupURLPattern.ReplaceAllStringFunc(err.Error(), func(raw string) string {
		scheme, rest, _ := strings.Cut(raw, "://")
		host := rest
		if i := strings.IndexAny(host, "/?#"); i >= 0 {
			host = host[:i]
		}
		if i := strings.LastIndex(host, "@"); i >= 0 {
			host = host[i+1:]
		}
		return scheme + "://" + host
	})
	msg = strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\t' {
			return ' '
		}
		return r
	}, msg)
	if len(msg) > 400 {
		msg = msg[:400] + "…"
	}
	return msg
}

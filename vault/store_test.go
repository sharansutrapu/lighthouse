package vault

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"lighthouse/db"
)

// openTestDB opens a fresh in-memory database with no cipher installed, so the
// first rows written look like data from before the vault existed.
func openTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	require.NoError(t, db.InitDB(":memory:"))
	Activate(nil)
	t.Cleanup(func() { Activate(nil) })
	return db.GormDB
}

// secretMarker is the plaintext stored in a protected column by seedSecrets.
func secretMarker(col db.ProtectedColumn) string {
	return "PLAINTEXT-SECRET-" + col.AAD()
}

// seedSecrets writes a plaintext marker into every protected column, going
// through the struct API so that an active cipher seals them.
func seedSecrets(t *testing.T, g *gorm.DB) {
	t.Helper()
	m := func(table, column string) string {
		return secretMarker(db.ProtectedColumn{Table: table, Column: column})
	}

	require.NoError(t, g.Model(&db.Setting{}).Where("id = ?", 1).Updates(&db.Setting{
		SmtpPass:           m("settings", "smtp_pass"),
		GoogleClientSecret: m("settings", "google_client_secret"),
		SlackWebhookUrl:    m("settings", "slack_webhook_url"),
		MSTeamsWebhookUrl:  m("settings", "ms_teams_webhook_url"),
		GChatWebhookUrl:    m("settings", "g_chat_webhook_url"),
		GenericWebhookUrl:  m("settings", "generic_webhook_url"),
		BackupAuth1:        m("settings", "backup_auth1"),
		BackupAuth2:        m("settings", "backup_auth2"),
		ArchivalAuth1:      m("settings", "archival_auth1"),
		ArchivalAuth2:      m("settings", "archival_auth2"),
	}).Error)
	require.NoError(t, g.Create(&db.Team{
		Name:              "ops",
		SlackWebhookUrl:   m("teams", "slack_webhook_url"),
		MSTeamsWebhookUrl: m("teams", "ms_teams_webhook_url"),
		GChatWebhookUrl:   m("teams", "g_chat_webhook_url"),
		GenericWebhookUrl: m("teams", "generic_webhook_url"),
	}).Error)
	require.NoError(t, g.Create(&db.Registry{Name: "hub", URL: "registry.example", Username: "u", Password: m("registries", "password")}).Error)
	require.NoError(t, g.Create(&db.GitProject{Name: "app", SourceType: "git", AuthToken: m("git_projects", "auth_token")}).Error)
	require.NoError(t, g.Create(&db.Stack{Name: "web", ComposeContent: "services: {}", EnvContent: m("stacks", "env_content")}).Error)
}

func rawColumn(t *testing.T, g *gorm.DB, col db.ProtectedColumn) []string {
	t.Helper()
	var values []string
	require.NoError(t, g.Raw(fmt.Sprintf(`SELECT %s FROM %s`, col.Column, col.Table)).Scan(&values).Error)
	return values
}

func TestRawSQLShowsNoPlaintextInAnyProtectedColumn(t *testing.T) {
	g := openTestDB(t)
	v := testVault(t)
	Activate(v)
	seedSecrets(t, g)

	cols := db.ProtectedColumns()
	require.Len(t, cols, 17)
	for _, col := range cols {
		values := rawColumn(t, g, col)
		require.NotEmpty(t, values, col.AAD())
		var sealed int
		for _, raw := range values {
			assert.NotContains(t, raw, "PLAINTEXT-SECRET", "%s stores a secret in the clear", col.AAD())
			if raw != "" {
				assert.True(t, IsSealed(raw), "%s: %q is not an envelope", col.AAD(), raw)
				sealed++
			}
		}
		assert.Equal(t, 1, sealed, "%s should hold exactly the seeded secret", col.AAD())
	}

	// And the application still reads everything back.
	var s db.Setting
	require.NoError(t, g.First(&s, 1).Error)
	assert.Equal(t, secretMarker(db.ProtectedColumn{Table: "settings", Column: "smtp_pass"}), s.SmtpPass)
	assert.Equal(t, secretMarker(db.ProtectedColumn{Table: "settings", Column: "archival_auth2"}), s.ArchivalAuth2)
	var stack db.Stack
	require.NoError(t, g.First(&stack).Error)
	assert.Equal(t, secretMarker(db.ProtectedColumn{Table: "stacks", Column: "env_content"}), stack.EnvContent)
}

func TestMigrate_EncryptsLegacyPlaintextAndIsIdempotent(t *testing.T) {
	g := openTestDB(t)
	seedSecrets(t, g) // no cipher yet: plaintext on disk, like a database from before the vault
	cols := db.ProtectedColumns()

	for _, col := range cols {
		for _, raw := range rawColumn(t, g, col) {
			if raw != "" {
				require.Equal(t, secretMarker(col), raw, "precondition: %s is plaintext", col.AAD())
			}
		}
	}

	v := testVault(t)
	first, err := Migrate(context.Background(), g, v, cols)
	require.NoError(t, err)
	assert.Equal(t, 17, first.Sealed)
	assert.Zero(t, first.Resealed)

	snapshot := map[string][]string{}
	for _, col := range cols {
		for _, raw := range rawColumn(t, g, col) {
			assert.NotContains(t, raw, "PLAINTEXT-SECRET")
		}
		snapshot[col.AAD()] = rawColumn(t, g, col)
	}

	second, err := Migrate(context.Background(), g, v, cols)
	require.NoError(t, err)
	assert.Zero(t, second.Sealed, "a second run finds nothing to do")
	assert.Equal(t, 17, second.Current)
	for _, col := range cols {
		assert.Equal(t, snapshot[col.AAD()], rawColumn(t, g, col), "%s must be byte-for-byte unchanged", col.AAD())
	}

	Activate(v)
	var reg db.Registry
	require.NoError(t, g.First(&reg).Error)
	assert.Equal(t, secretMarker(db.ProtectedColumn{Table: "registries", Column: "password"}), reg.Password)
}

func TestMigrate_PlaintextWrittenWhileTheVaultWasOffIsSealedLater(t *testing.T) {
	g := openTestDB(t)
	v := testVault(t)
	Activate(v)
	require.NoError(t, g.Create(&db.Registry{Name: "sealed", URL: "u", Password: "pw1"}).Error)

	Activate(nil)
	require.NoError(t, g.Create(&db.Registry{Name: "plain", URL: "u", Password: "pw2"}).Error)

	report, err := Migrate(context.Background(), g, v, db.ProtectedColumns())
	require.NoError(t, err)
	assert.Equal(t, 1, report.Sealed)
	assert.Equal(t, 1, report.Current)

	Activate(v)
	var regs []db.Registry
	require.NoError(t, g.Order("name").Find(&regs).Error)
	require.Len(t, regs, 2)
	assert.Equal(t, "pw2", regs[0].Password)
	assert.Equal(t, "pw1", regs[1].Password)
}

func TestMigrate_WorksAcrossBatches(t *testing.T) {
	g := openTestDB(t)
	for i := 0; i < batchSize*2+37; i++ {
		require.NoError(t, g.Create(&db.Registry{Name: fmt.Sprintf("r%04d", i), URL: "u", Password: fmt.Sprintf("pw-%d", i)}).Error)
	}
	v := testVault(t)
	report, err := Migrate(context.Background(), g, v, db.ProtectedColumns())
	require.NoError(t, err)
	assert.Equal(t, batchSize*2+37, report.Sealed)

	var plain int64
	require.NoError(t, g.Model(&db.Registry{}).Where("password NOT LIKE ?", "enc:v1:%").Count(&plain).Error)
	assert.Zero(t, plain)
}

func TestRotate_ReencryptsEverythingUnderTheNewKey(t *testing.T) {
	g := openTestDB(t)
	k1, k2 := testKey(t), testKey(t)
	old := testVault(t, k1)
	Activate(old)
	seedSecrets(t, g)
	cols := db.ProtectedColumns()

	before, err := Inspect(context.Background(), g, old, cols)
	require.NoError(t, err)
	assert.Equal(t, map[string]int{KeyID(k1): 17}, before.ByKey)

	rotated := testVault(t, k2, k1)
	report, err := Rotate(context.Background(), g, rotated, cols)
	require.NoError(t, err)
	assert.Equal(t, 17, report.Resealed)
	assert.Empty(t, report.Unreadable)

	after, err := Inspect(context.Background(), g, testVault(t, k2), cols)
	require.NoError(t, err)
	assert.Equal(t, map[string]int{KeyID(k2): 17}, after.ByKey, "the new key alone can read everything")
	assert.Empty(t, after.MissingKeys)

	Activate(testVault(t, k2))
	var s db.Setting
	require.NoError(t, g.First(&s, 1).Error)
	assert.Equal(t, secretMarker(db.ProtectedColumn{Table: "settings", Column: "backup_auth1"}), s.BackupAuth1)

	again, err := Rotate(context.Background(), g, rotated, cols)
	require.NoError(t, err)
	assert.Zero(t, again.Resealed+again.Sealed, "rotation is idempotent")
}

func TestRotate_ResumesAnInterruptedRotation(t *testing.T) {
	g := openTestDB(t)
	k1, k2 := testKey(t), testKey(t)
	oldV, newV, ring := testVault(t, k1), testVault(t, k2), testVault(t, k2, k1)

	// The state an interrupted rotation leaves: some rows already under the new
	// key, some still under the old one, one never encrypted.
	for i := 0; i < 10; i++ {
		plain := fmt.Sprintf("pw-%d", i)
		var stored string
		var err error
		switch {
		case i < 4:
			stored, err = newV.Seal(plain, "registries.password")
		case i < 9:
			stored, err = oldV.Seal(plain, "registries.password")
		default:
			stored = plain
		}
		require.NoError(t, err)
		require.NoError(t, g.Exec("INSERT INTO registries (name, url, password) VALUES (?, 'u', ?)", fmt.Sprintf("r%d", i), stored).Error)
	}

	report, err := Rotate(context.Background(), g, ring, db.ProtectedColumns())
	require.NoError(t, err)
	assert.Equal(t, 5, report.Resealed)
	assert.Equal(t, 1, report.Sealed)
	assert.Equal(t, 4, report.Current)

	st, err := Inspect(context.Background(), g, newV, db.ProtectedColumns())
	require.NoError(t, err)
	assert.Equal(t, map[string]int{KeyID(k2): 10}, st.ByKey)
	assert.Zero(t, st.Plain)
}

func TestRotate_LeavesUnreadableValuesUntouchedAndSaysSo(t *testing.T) {
	g := openTestDB(t)
	k1, k2, lost := testKey(t), testKey(t), testKey(t)
	require.NoError(t, g.Exec("INSERT INTO registries (name, url, password) VALUES ('ok', 'u', ?)", mustSeal(t, testVault(t, k1), "good", "registries.password")).Error)
	orphan := mustSeal(t, testVault(t, lost), "orphan", "registries.password")
	require.NoError(t, g.Exec("INSERT INTO registries (name, url, password) VALUES ('orphan', 'u', ?)", orphan).Error)

	report, err := Rotate(context.Background(), g, testVault(t, k2, k1), db.ProtectedColumns())
	require.NoError(t, err)
	assert.Equal(t, 1, report.Resealed)
	require.Len(t, report.Unreadable, 1)
	assert.Contains(t, report.Unreadable[0], "registries.password")
	assert.NotContains(t, report.Unreadable[0], "orphan")

	var stored string
	require.NoError(t, g.Raw("SELECT password FROM registries WHERE name = 'orphan'").Row().Scan(&stored))
	assert.Equal(t, orphan, stored)
}

func mustSeal(t *testing.T, v *Vault, plain, aad string) string {
	t.Helper()
	s, err := v.Seal(plain, aad)
	require.NoError(t, err)
	return s
}

func TestInspect_CountsAndFlagsProblemsWithoutRevealingSecrets(t *testing.T) {
	g := openTestDB(t)
	k1, other := testKey(t), testKey(t)
	v := testVault(t, k1)

	require.NoError(t, g.Exec("INSERT INTO registries (name, url, password) VALUES ('sealed', 'u', ?)", mustSeal(t, v, "pw-sealed", "registries.password")).Error)
	require.NoError(t, g.Exec("INSERT INTO registries (name, url, password) VALUES ('plain', 'u', 'pw-plain')").Error)
	require.NoError(t, g.Exec("INSERT INTO registries (name, url, password) VALUES ('empty', 'u', '')").Error)
	require.NoError(t, g.Exec("INSERT INTO registries (name, url, password) VALUES ('foreign', 'u', ?)", mustSeal(t, testVault(t, other), "x", "registries.password")).Error)
	require.NoError(t, g.Exec("INSERT INTO registries (name, url, password) VALUES ('moved', 'u', ?)", mustSeal(t, v, "x", "teams.slack_webhook_url")).Error)

	st, err := Inspect(context.Background(), g, v, db.ProtectedColumns())
	require.NoError(t, err)
	assert.Equal(t, 3, st.Sealed)
	assert.Equal(t, 1, st.Plain)
	assert.GreaterOrEqual(t, st.Empty, 1)
	assert.Equal(t, []string{KeyID(other)}, st.MissingKeys)
	assert.Equal(t, 1, st.Unreadable, "the value sealed for another column")

	noVault, err := Inspect(context.Background(), g, nil, db.ProtectedColumns())
	require.NoError(t, err)
	assert.Empty(t, noVault.MissingKeys, "without a vault nothing is judged unreadable")
}

func TestCountSealed_NeedsNoKeyAndSkipsMissingTables(t *testing.T) {
	g := openTestDB(t)
	v := testVault(t)
	require.NoError(t, g.Exec("INSERT INTO registries (name, url, password) VALUES ('a', 'u', ?)", mustSeal(t, v, "pw", "registries.password")).Error)
	require.NoError(t, g.Exec("INSERT INTO registries (name, url, password) VALUES ('b', 'u', 'plain')").Error)

	cols := append(db.ProtectedColumns(), db.ProtectedColumn{Table: "no_such_table", Column: "x", PrimaryKey: "id"})
	n, err := CountSealed(context.Background(), g, cols)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
}

func TestProtectedColumnWithAFilterOnlyTouchesMatchingRows(t *testing.T) {
	g := openTestDB(t)
	require.NoError(t, g.Exec("CREATE TABLE mixed (k TEXT PRIMARY KEY, value TEXT, secret BOOLEAN)").Error)
	require.NoError(t, g.Exec("INSERT INTO mixed VALUES ('plain-setting', 'visible', ?), ('api-key', 'hunter2', ?)", false, true).Error)
	col := db.ProtectedColumn{Table: "mixed", Column: "value", PrimaryKey: "k", Filter: "secret = ?", FilterArgs: []interface{}{true}}

	v := testVault(t)
	report, err := Migrate(context.Background(), g, v, []db.ProtectedColumn{col})
	require.NoError(t, err)
	assert.Equal(t, 1, report.Sealed)

	var plainRow, secretRow string
	require.NoError(t, g.Raw("SELECT value FROM mixed WHERE k = 'plain-setting'").Row().Scan(&plainRow))
	require.NoError(t, g.Raw("SELECT value FROM mixed WHERE k = 'api-key'").Row().Scan(&secretRow))
	assert.Equal(t, "visible", plainRow)
	assert.True(t, strings.HasPrefix(secretRow, "enc:v1:"))
	got, err := v.Open(secretRow, col.AAD())
	require.NoError(t, err)
	assert.Equal(t, "hunter2", got)
}

func TestRewrite_RejectsAnUnsafeIdentifier(t *testing.T) {
	g := openTestDB(t)
	_, err := Migrate(context.Background(), g, testVault(t), []db.ProtectedColumn{{Table: "settings; DROP TABLE users", Column: "x", PrimaryKey: "id"}})
	assert.NoError(t, err, "a table that does not exist is skipped before any SQL is built")

	require.NoError(t, g.Exec("CREATE TABLE ok_table (id INTEGER PRIMARY KEY, v TEXT)").Error)
	_, err = Migrate(context.Background(), g, testVault(t), []db.ProtectedColumn{{Table: "ok_table", Column: "v", PrimaryKey: "id; DROP TABLE users"}})
	require.Error(t, err)
	var n int64
	require.NoError(t, g.Model(&db.User{}).Count(&n).Error)
}

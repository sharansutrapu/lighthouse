package db

import (
	"context"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

// SealedPrefix starts every value the secrets vault has encrypted
// ("enc:v1:<keyid>:<base64>", see package vault).
const SealedPrefix = "enc:v1:"

// Cipher encrypts and decrypts the value of one secret column. aad is
// "table.column" and binds a ciphertext to the field it is stored in. Open must
// return legacy plaintext (anything without SealedPrefix) unchanged, so rows
// written before the vault existed keep working until they are migrated.
type Cipher interface {
	Seal(plaintext, aad string) (string, error)
	Open(stored, aad string) (string, error)
}

type cipherBox struct{ c Cipher }

var activeCipher atomic.Pointer[cipherBox]

// SetCipher installs the cipher behind every column tagged `serializer:vault`.
// Passing nil switches encryption off, so values are stored and read as given;
// that is the state of tests and of CLI commands that never touch secrets.
func SetCipher(c Cipher) {
	if c == nil {
		activeCipher.Store(nil)
		return
	}
	activeCipher.Store(&cipherBox{c: c})
}

func currentCipher() Cipher {
	if box := activeCipher.Load(); box != nil {
		return box.c
	}
	return nil
}

func init() {
	schema.RegisterSerializer("vault", vaultSerializer{})
}

// vaultSerializer is the GORM serializer behind `gorm:"serializer:vault"`.
// Writes through a struct (Create, Save, Updates(struct)) seal the value and
// reads through a struct open it; sealUpdateMaps covers map-based writes.
type vaultSerializer struct{}

func columnAAD(field *schema.Field) string {
	return field.Schema.Table + "." + field.DBName
}

func serializerString(v interface{}) (string, error) {
	switch s := v.(type) {
	case nil:
		return "", nil
	case string:
		return s, nil
	case *string:
		if s == nil {
			return "", nil
		}
		return *s, nil
	case []byte:
		return string(s), nil
	}
	return "", fmt.Errorf("vault: expected text but got %T", v)
}

// Scan opens a stored value. A sealed value that cannot be opened is an error
// rather than an empty string: handing ciphertext (or nothing) to code that is
// about to use it as a password would be worse than failing the read.
func (vaultSerializer) Scan(ctx context.Context, field *schema.Field, dst reflect.Value, dbValue interface{}) error {
	stored, err := serializerString(dbValue)
	if err != nil {
		return err
	}
	plain := stored
	if c := currentCipher(); c != nil {
		if plain, err = c.Open(stored, columnAAD(field)); err != nil {
			return fmt.Errorf("opening %s: %w", columnAAD(field), err)
		}
	} else if strings.HasPrefix(stored, SealedPrefix) {
		return fmt.Errorf("%s holds an encrypted value but the secrets vault is not initialised", columnAAD(field))
	}
	return field.Set(ctx, dst, plain)
}

// Value seals a value for storage. Empty stays empty so "has a secret" is
// simply "column is not empty".
func (vaultSerializer) Value(ctx context.Context, field *schema.Field, dst reflect.Value, fieldValue interface{}) (interface{}, error) {
	plain, err := serializerString(fieldValue)
	if err != nil || plain == "" {
		return "", err
	}
	c := currentCipher()
	if c == nil {
		return plain, nil
	}
	return c.Seal(plain, columnAAD(field))
}

// vaultPlugin seals values written through map-based updates and creates
// (Update("col", v), Updates(map[string]interface{}{...})). GORM hands those
// to SQL without consulting the field serializer, so without this a map update
// would quietly store a secret in plaintext.
type vaultPlugin struct{}

func (vaultPlugin) Name() string { return "lighthouse:vault" }

func (vaultPlugin) Initialize(g *gorm.DB) error {
	if err := g.Callback().Update().Before("gorm:update").Register("lighthouse:vault_seal_update", sealMapWrites); err != nil {
		return err
	}
	return g.Callback().Create().Before("gorm:create").Register("lighthouse:vault_seal_create", sealMapWrites)
}

func sealMapWrites(tx *gorm.DB) {
	c := currentCipher()
	if c == nil || tx.Error != nil || tx.Statement.Schema == nil {
		return
	}
	switch dest := tx.Statement.Dest.(type) {
	case map[string]interface{}:
		sealed, err := sealMap(tx.Statement.Schema, c, dest)
		if err != nil {
			_ = tx.AddError(err)
			return
		}
		tx.Statement.Dest = sealed
	case []map[string]interface{}:
		rows := make([]map[string]interface{}, len(dest))
		for i, row := range dest {
			sealed, err := sealMap(tx.Statement.Schema, c, row)
			if err != nil {
				_ = tx.AddError(err)
				return
			}
			rows[i] = sealed
		}
		tx.Statement.Dest = rows
	}
}

// sealMap returns m with its vault-tagged string values sealed. The caller's
// map is never modified.
func sealMap(s *schema.Schema, c Cipher, m map[string]interface{}) (map[string]interface{}, error) {
	var out map[string]interface{}
	for key, value := range m {
		field := s.LookUpField(key)
		if field == nil {
			continue
		}
		if _, ok := field.Serializer.(vaultSerializer); !ok {
			continue
		}
		plain, ok := value.(string)
		if !ok || plain == "" {
			continue
		}
		sealed, err := c.Seal(plain, columnAAD(field))
		if err != nil {
			return nil, err
		}
		if out == nil {
			out = make(map[string]interface{}, len(m))
			for k, v := range m {
				out[k] = v
			}
		}
		out[key] = sealed
	}
	if out == nil {
		return m, nil
	}
	return out, nil
}

// ProtectedColumn is one database column whose values are sealed by the vault.
// Migration, rotation and status work on rows of these columns.
type ProtectedColumn struct {
	Table      string
	Column     string
	PrimaryKey string
	// Filter, when set, limits the column to rows that hold secrets (a table
	// that mixes secret and plain values in one column).
	Filter     string
	FilterArgs []interface{}
}

// AAD is the associated data a value in this column is sealed with.
func (p ProtectedColumn) AAD() string { return p.Table + "." + p.Column }

var (
	protectedMu    sync.Mutex
	extraProtected []ProtectedColumn
)

// RegisterProtectedColumn declares a column the vault must cover although it is
// not a tagged struct field, for example a value sealed by hand through
// Cipher.Seal. Call it from init().
func RegisterProtectedColumn(p ProtectedColumn) {
	protectedMu.Lock()
	defer protectedMu.Unlock()
	extraProtected = append(extraProtected, p)
}

// ProtectedColumns lists every column the vault covers: each field tagged
// `serializer:vault` in the built-in and registered models, plus columns added
// with RegisterProtectedColumn.
func ProtectedColumns() []ProtectedColumn {
	models := append([]interface{}{&Setting{}, &Team{}, &Registry{}, &GitProject{}, &Stack{}}, registeredModels()...)
	cache := &sync.Map{}
	var cols []ProtectedColumn
	for _, m := range models {
		s, err := schema.Parse(m, cache, schema.NamingStrategy{})
		if err != nil || s.PrioritizedPrimaryField == nil {
			continue
		}
		for _, f := range s.Fields {
			if _, ok := f.Serializer.(vaultSerializer); ok && f.DBName != "" {
				cols = append(cols, ProtectedColumn{Table: s.Table, Column: f.DBName, PrimaryKey: s.PrioritizedPrimaryField.DBName})
			}
		}
	}
	protectedMu.Lock()
	cols = append(cols, extraProtected...)
	protectedMu.Unlock()
	sort.Slice(cols, func(i, j int) bool {
		if cols[i].Table != cols[j].Table {
			return cols[i].Table < cols[j].Table
		}
		return cols[i].Column < cols[j].Column
	})
	return cols
}

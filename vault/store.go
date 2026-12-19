package vault

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gorm.io/gorm"

	"lighthouse/db"
)

// batchSize bounds how many rows are read, and rewritten in one transaction,
// at a time.
const batchSize = 200

var identifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func quote(ident string) (string, error) {
	if !identifier.MatchString(ident) {
		return "", fmt.Errorf("invalid SQL identifier %q", ident)
	}
	return `"` + ident + `"`, nil
}

type rowRecord struct {
	pk    interface{}
	value sql.NullString
}

// present reports whether the column exists; a registered column whose table
// was never migrated (or an old database) simply has nothing to protect.
func present(g *gorm.DB, col db.ProtectedColumn) bool {
	m := g.Migrator()
	return m.HasTable(col.Table) && m.HasColumn(col.Table, col.Column)
}

// forEachBatch walks a column in primary-key order. The result set is closed
// before fn runs, because SQLite serves everything over one connection and fn
// writes.
func forEachBatch(ctx context.Context, g *gorm.DB, col db.ProtectedColumn, fn func([]rowRecord) error) error {
	table, err := quote(col.Table)
	if err != nil {
		return err
	}
	column, err := quote(col.Column)
	if err != nil {
		return err
	}
	pk, err := quote(col.PrimaryKey)
	if err != nil {
		return err
	}

	var after interface{}
	for {
		var conds []string
		var args []interface{}
		if col.Filter != "" {
			conds = append(conds, "("+col.Filter+")")
			args = append(args, col.FilterArgs...)
		}
		if after != nil {
			conds = append(conds, pk+" > ?")
			args = append(args, after)
		}
		query := "SELECT " + pk + ", " + column + " FROM " + table
		if len(conds) > 0 {
			query += " WHERE " + strings.Join(conds, " AND ")
		}
		query += fmt.Sprintf(" ORDER BY %s LIMIT %d", pk, batchSize)

		rows, err := g.WithContext(ctx).Raw(query, args...).Rows()
		if err != nil {
			return err
		}
		var batch []rowRecord
		for rows.Next() {
			var r rowRecord
			if err := rows.Scan(&r.pk, &r.value); err != nil {
				_ = rows.Close()
				return err
			}
			batch = append(batch, r)
		}
		rowsErr := rows.Err()
		_ = rows.Close()
		if rowsErr != nil {
			return rowsErr
		}
		if len(batch) == 0 {
			return nil
		}
		if err := fn(batch); err != nil {
			return err
		}
		if len(batch) < batchSize {
			return nil
		}
		after = batch[len(batch)-1].pk
	}
}

// ColumnStatus counts the values of one protected column.
type ColumnStatus struct {
	Table  string `json:"table"`
	Column string `json:"column"`
	Sealed int    `json:"sealed"`
	Plain  int    `json:"plain"`
	Empty  int    `json:"empty"`
}

// Status is a census of every protected column. It never contains a secret.
type Status struct {
	Columns []ColumnStatus `json:"columns"`
	Sealed  int            `json:"sealed"`
	Plain   int            `json:"plain"`
	Empty   int            `json:"empty"`
	// ByKey counts sealed values per key id.
	ByKey map[string]int `json:"by_key"`
	// MissingKeys lists key ids that sealed values use but the ring lacks.
	MissingKeys []string `json:"missing_keys"`
	// Unreadable counts sealed values that fail to open although their key is
	// in the ring: altered, corrupt, or moved between columns.
	Unreadable int `json:"unreadable"`
}

// Inspect counts sealed, plaintext and empty values. With a vault it also tries
// to open every sealed value and reports what it cannot.
func Inspect(ctx context.Context, g *gorm.DB, v *Vault, cols []db.ProtectedColumn) (*Status, error) {
	st := &Status{ByKey: map[string]int{}}
	missing := map[string]bool{}
	for _, col := range cols {
		if !present(g, col) {
			continue
		}
		cs := ColumnStatus{Table: col.Table, Column: col.Column}
		err := forEachBatch(ctx, g, col, func(batch []rowRecord) error {
			for _, r := range batch {
				switch {
				case !r.value.Valid || r.value.String == "":
					cs.Empty++
				case IsSealed(r.value.String):
					cs.Sealed++
					id, ok := SealedKeyID(r.value.String)
					if !ok {
						st.Unreadable++
						continue
					}
					st.ByKey[id]++
					if v == nil {
						continue
					}
					if _, err := v.Open(r.value.String, col.AAD()); err != nil {
						if errors.Is(err, ErrUnknownKey) {
							missing[id] = true
						} else {
							st.Unreadable++
						}
					}
				default:
					cs.Plain++
				}
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", col.AAD(), err)
		}
		st.Columns = append(st.Columns, cs)
		st.Sealed += cs.Sealed
		st.Plain += cs.Plain
		st.Empty += cs.Empty
	}
	for id := range missing {
		st.MissingKeys = append(st.MissingKeys, id)
	}
	sort.Strings(st.MissingKeys)
	return st, nil
}

// CountSealed returns how many values in the protected columns are sealed. It
// needs no key, so it can decide whether generating one would be safe.
func CountSealed(ctx context.Context, g *gorm.DB, cols []db.ProtectedColumn) (int, error) {
	total := 0
	for _, col := range cols {
		if !present(g, col) {
			continue
		}
		table, err := quote(col.Table)
		if err != nil {
			return 0, err
		}
		column, err := quote(col.Column)
		if err != nil {
			return 0, err
		}
		query := "SELECT COUNT(*) FROM " + table + " WHERE substr(" + column + ", 1, ?) = ?"
		args := []interface{}{len(envelopePrefix), envelopePrefix}
		if col.Filter != "" {
			query += " AND (" + col.Filter + ")"
			args = append(args, col.FilterArgs...)
		}
		var n int
		if err := g.WithContext(ctx).Raw(query, args...).Row().Scan(&n); err != nil {
			return 0, fmt.Errorf("%s: %w", col.AAD(), err)
		}
		total += n
	}
	return total, nil
}

// MigrateReport says what a Migrate or Rotate pass did.
type MigrateReport struct {
	// Sealed is the number of plaintext values that were encrypted.
	Sealed int `json:"sealed"`
	// Resealed is the number of values moved from an older key to the current one.
	Resealed int `json:"resealed"`
	// Current is the number of values already sealed with the current key.
	Current int `json:"current"`
	// Unreadable lists the values that could not be opened and were left untouched.
	Unreadable []string `json:"unreadable,omitempty"`
}

// Migrate encrypts every legacy plaintext value in the protected columns. It
// is idempotent: sealed and empty values are left alone, so it is safe to run
// at every start and to resume after an interruption.
func Migrate(ctx context.Context, g *gorm.DB, v *Vault, cols []db.ProtectedColumn) (MigrateReport, error) {
	return rewrite(ctx, g, v, cols, false)
}

// Rotate re-encrypts every value that is not sealed with the current key (older
// keys and legacy plaintext alike). Each batch commits on its own, so an
// interrupted rotation resumes where it stopped, and a value changed while the
// rotation runs is simply picked up by the next pass.
func Rotate(ctx context.Context, g *gorm.DB, v *Vault, cols []db.ProtectedColumn) (MigrateReport, error) {
	return rewrite(ctx, g, v, cols, true)
}

func rewrite(ctx context.Context, g *gorm.DB, v *Vault, cols []db.ProtectedColumn, rotate bool) (MigrateReport, error) {
	var total MigrateReport
	currentID := v.KeyID()

	for _, col := range cols {
		if !present(g, col) {
			continue
		}
		table, err := quote(col.Table)
		if err != nil {
			return total, err
		}
		column, err := quote(col.Column)
		if err != nil {
			return total, err
		}
		pk, err := quote(col.PrimaryKey)
		if err != nil {
			return total, err
		}
		update := "UPDATE " + table + " SET " + column + " = ? WHERE " + pk + " = ? AND " + column + " = ?"

		// A value rewritten by someone else between our read and write makes the
		// compare-and-swap miss; another pass picks it up.
		for pass := 0; pass < 3; pass++ {
			var report MigrateReport
			conflicts := 0
			err := forEachBatch(ctx, g, col, func(batch []rowRecord) error {
				type change struct {
					pk       interface{}
					old, new string
					resealed bool
				}
				var changes []change
				for _, r := range batch {
					if !r.value.Valid || r.value.String == "" {
						continue
					}
					stored := r.value.String
					if IsSealed(stored) {
						id, _ := SealedKeyID(stored)
						if !rotate || id == currentID {
							report.Current++
							continue
						}
						plain, err := v.Open(stored, col.AAD())
						if err != nil {
							report.Unreadable = append(report.Unreadable, fmt.Sprintf("%s (key %s): %v", col.AAD(), id, err))
							continue
						}
						sealed, err := v.Seal(plain, col.AAD())
						if err != nil {
							return err
						}
						changes = append(changes, change{r.pk, stored, sealed, true})
						continue
					}
					sealed, err := v.Seal(stored, col.AAD())
					if err != nil {
						return err
					}
					changes = append(changes, change{r.pk, stored, sealed, false})
				}
				if len(changes) == 0 {
					return nil
				}
				return g.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
					for _, c := range changes {
						res := tx.Exec(update, c.new, c.pk, c.old)
						if res.Error != nil {
							return res.Error
						}
						if res.RowsAffected == 0 {
							conflicts++
							continue
						}
						if c.resealed {
							report.Resealed++
						} else {
							report.Sealed++
						}
					}
					return nil
				})
			})
			if err != nil {
				return total, fmt.Errorf("%s: %w", col.AAD(), err)
			}
			total.Sealed += report.Sealed
			total.Resealed += report.Resealed
			if pass == 0 {
				total.Current += report.Current
				total.Unreadable = append(total.Unreadable, report.Unreadable...)
			}
			if conflicts == 0 {
				break
			}
		}
	}
	return total, nil
}

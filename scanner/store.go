package scanner

import (
	"encoding/json"
	"errors"
	"log"
	"time"

	"gorm.io/gorm"
	"lighthouse/db"
)

// Scan history bounds: at most historyPerDigest results per image digest, none
// older than historyMaxAge, except that the newest result of every image
// reference stays for latestKeepAge so a rarely scanned image never silently
// loses its status.
const (
	historyPerDigest = 10
	historyMaxAge    = 90 * 24 * time.Hour
	latestKeepAge    = 365 * 24 * time.Hour
	pruneChunk       = 400
)

// recordScan stores one scan outcome as a new history row and trims the
// history it belongs to.
func recordScan(imageName, result string, digest string, dbUpdated *time.Time) (*db.ImageScanResult, error) {
	rec := &db.ImageScanResult{Image: imageName, Result: result, ImageDigest: digest, DBUpdatedAt: dbUpdated}
	if err := db.GormDB.Create(rec).Error; err != nil {
		return nil, err
	}
	pruneAfterSave(rec)
	return rec, nil
}

// recordFailure stores a failure marker so the UI can show "scan failed"
// instead of something indistinguishable from "never scanned".
func recordFailure(imageName, digest string, scanErr error) {
	b, _ := json.Marshal(map[string]string{"Error": scanErr.Error()})
	if _, err := recordScan(imageName, string(b), digest, nil); err != nil {
		log.Printf("[Scanner] Failed to save scan error record for %s: %v", imageName, err)
	}
}

// LatestScan returns the newest stored result for an image reference.
func LatestScan(image string) (*db.ImageScanResult, error) {
	var rec db.ImageScanResult
	err := db.GormDB.Where("image IN ?", RefVariants(image)).Order("created_at desc, id desc").First(&rec).Error
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

// ScanHistory lists the stored results of an image reference, newest first,
// without their (large) report bodies.
func ScanHistory(image string, limit int) ([]db.ImageScanResult, error) {
	var rows []db.ImageScanResult
	err := db.GormDB.Select("id", "image", "image_digest", "db_updated_at", "created_at").
		Where("image IN ?", RefVariants(image)).
		Order("created_at desc, id desc").Limit(limit).Find(&rows).Error
	return rows, err
}

// ErrNotFound is returned when a stored result does not exist.
var ErrNotFound = errors.New("scan not found")

// ScanByID returns one stored result.
func ScanByID(id uint) (*db.ImageScanResult, error) {
	var rec db.ImageScanResult
	if err := db.GormDB.Where("id = ?", id).First(&rec).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &rec, nil
}

func pruneAfterSave(rec *db.ImageScanResult) {
	q := db.GormDB.Model(&db.ImageScanResult{})
	if rec.ImageDigest != "" {
		q = q.Where("image_digest = ?", rec.ImageDigest)
	} else {
		q = q.Where("image = ? AND (image_digest IS NULL OR image_digest = '')", rec.Image)
	}
	var n int64
	if err := q.Count(&n).Error; err != nil || n <= historyPerDigest {
		return
	}
	if _, err := PruneScanHistory(time.Now()); err != nil {
		log.Printf("[Scanner] Failed to prune scan history: %v", err)
	}
}

// PruneScanHistory enforces the history bounds and returns how many results it
// removed.
func PruneScanHistory(now time.Time) (int64, error) {
	var rows []db.ImageScanResult
	if err := db.GormDB.Select("id", "image", "image_digest", "created_at").
		Order("created_at desc, id desc").Find(&rows).Error; err != nil {
		return 0, err
	}

	perGroup := map[string]int{}
	seenRef := map[string]bool{}
	var doomed []int
	for _, r := range rows {
		ref := CanonicalRef(r.Image)
		group := r.ImageDigest
		if group == "" {
			group = "ref:" + ref
		}
		perGroup[group]++

		protected := false
		if !seenRef[ref] {
			seenRef[ref] = true
			protected = now.Sub(r.CreatedAt) < latestKeepAge
		}
		if protected {
			continue
		}
		if perGroup[group] > historyPerDigest || now.Sub(r.CreatedAt) > historyMaxAge {
			doomed = append(doomed, r.ID)
		}
	}

	var removed int64
	for start := 0; start < len(doomed); start += pruneChunk {
		end := min(start+pruneChunk, len(doomed))
		res := db.GormDB.Where("id IN ?", doomed[start:end]).Delete(&db.ImageScanResult{})
		if res.Error != nil {
			return removed, res.Error
		}
		removed += res.RowsAffected
	}
	return removed, nil
}

// freshScanFor returns the newest successful result for the digest that was
// produced with a vulnerability database at least as new as dbInfo, i.e. a scan
// that cannot have missed anything the current database knows. It returns nil
// when there is none or when the database version is unknown.
func freshScanFor(digest string, dbInfo *TrivyDBInfo) *db.ImageScanResult {
	if digest == "" || dbInfo == nil || dbInfo.UpdatedAt.IsZero() {
		return nil
	}
	var rows []db.ImageScanResult
	if err := db.GormDB.Select("id", "image", "image_digest", "db_updated_at", "created_at").
		Where("image_digest = ?", digest).
		Order("created_at desc, id desc").Limit(historyPerDigest).Find(&rows).Error; err != nil {
		return nil
	}
	for i := range rows {
		if rows[i].DBUpdatedAt != nil && !rows[i].DBUpdatedAt.Before(dbInfo.UpdatedAt) {
			return &rows[i]
		}
	}
	return nil
}

// ensureAlias makes the result of src visible under another reference of the
// same image, so a lookup by tag finds it even though the scan ran for a
// different tag. It copies the stored report; nothing is scanned.
func ensureAlias(imageName string, src *db.ImageScanResult) {
	if src == nil || SameImage(src.Image, imageName) {
		return
	}
	var existing db.ImageScanResult
	err := db.GormDB.Select("id", "created_at").
		Where("image IN ? AND image_digest = ?", RefVariants(imageName), src.ImageDigest).
		Order("created_at desc, id desc").First(&existing).Error
	if err == nil && !existing.CreatedAt.Before(src.CreatedAt) {
		return
	}
	var full db.ImageScanResult
	if err := db.GormDB.Where("id = ?", src.ID).First(&full).Error; err != nil {
		return
	}
	alias := db.ImageScanResult{
		Image:       imageName,
		Result:      full.Result,
		ImageDigest: full.ImageDigest,
		DBUpdatedAt: full.DBUpdatedAt,
		CreatedAt:   full.CreatedAt,
	}
	if err := db.GormDB.Create(&alias).Error; err != nil {
		log.Printf("[Scanner] Failed to record the shared scan for %s: %v", imageName, err)
		return
	}
	pruneAfterSave(&alias)
}

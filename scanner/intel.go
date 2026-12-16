package scanner

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm/clause"
	"lighthouse/db"
)

// ─── prioritisation ──────────────────────────────────────────────────────────

// Priority scores a finding from 0 (ignore for now) to 100 (fix first). The
// weights are deliberately simple so the score can be explained:
//
//	severity   CRITICAL 40, HIGH 30, MEDIUM 15, LOW 5, UNKNOWN 5
//	KEV        +40  CISA lists it as exploited in the wild, which outweighs any
//	                severity rating
//	EPSS       +round(30 x score)  the modelled probability of exploitation in
//	                the next 30 days, so 0.97 adds 29
//	fix        +10  an update exists, so acting is cheap
//
// The sum is capped at 100.
func Priority(severity string, kev bool, epss float64, fixAvailable bool) int {
	p := 0
	switch NormalizeSeverity(severity) {
	case "CRITICAL":
		p = 40
	case "HIGH":
		p = 30
	case "MEDIUM":
		p = 15
	default:
		p = 5
	}
	if kev {
		p += 40
	}
	if epss > 0 {
		p += int(math.Round(math.Min(epss, 1) * 30))
	}
	if fixAvailable {
		p += 10
	}
	return min(p, 100)
}

// PriorityBand names a priority: urgent from 70, high from 50, medium from 25.
func PriorityBand(priority int) string {
	switch {
	case priority >= 70:
		return "urgent"
	case priority >= 50:
		return "high"
	case priority >= 25:
		return "medium"
	}
	return "low"
}

// ─── feeds ───────────────────────────────────────────────────────────────────

// The public feeds. Operators running behind a mirror can point SUPPLY_EPSS_URL
// and SUPPLY_KEV_URL elsewhere; only https URLs are accepted.
const (
	DefaultEPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
	DefaultKEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

	maxEPSSDownload  = int64(32) << 20
	maxEPSSLine      = 4096
	maxKEVBytes      = int64(16) << 20
	feedTimeout      = 90 * time.Second
	intelBatch       = 200
	maxFeedRedirects = 3
)

// Feed size limits. They are variables only so tests can lower them.
var (
	maxEPSSDecompressed = int64(160) << 20
	maxEPSSRows         = 2_000_000
	maxKEVEntries       = 50_000
)

var (
	cveRe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

	errFeedTooLarge = errors.New("feed exceeds the size limit")
)

func epssURL() string { return feedURL("SUPPLY_EPSS_URL", DefaultEPSSURL) }
func kevURL() string  { return feedURL("SUPPLY_KEV_URL", DefaultKEVURL) }

func feedURL(env, def string) string {
	if v := strings.TrimSpace(os.Getenv(env)); v != "" {
		if checkFeedURL(v) == nil {
			return v
		}
		log.Printf("Ignoring invalid %s: it must be an https URL without credentials", env)
	}
	return def
}

func checkFeedURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return errors.New("feed URL must be an https URL without credentials")
	}
	return nil
}

// feedHTTPClient is the client for feed downloads. Its dialer refuses
// non-public destinations at connect time and it follows redirects only within
// the original host, so a feed URL can never be turned against the internal
// network. Tests replace it.
var feedHTTPClient = &http.Client{
	Timeout: feedTimeout,
	Transport: &http.Transport{
		DialContext:           safeFeedDial,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	},
	CheckRedirect: sameHostRedirect,
}

func sameHostRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > maxFeedRedirects {
		return errors.New("too many redirects")
	}
	if req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
		return errors.New("redirect to another host refused")
	}
	return nil
}

var (
	lookupFeedHost = net.DefaultResolver.LookupIPAddr
	feedDialer     = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
)

// safeFeedDial resolves the host, refuses it unless every address is public,
// and dials the checked address itself so a second lookup cannot differ.
func safeFeedDial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		addrs, err := lookupFeedHost(ctx, host)
		if err != nil || len(addrs) == 0 {
			return nil, fmt.Errorf("could not resolve %s", host)
		}
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
	}
	for _, ip := range ips {
		if !isPublicIP(ip) {
			return nil, fmt.Errorf("refusing to connect to a non-public address for %s", host)
		}
	}
	return feedDialer(ctx, network, net.JoinHostPort(ips[0].String(), port))
}

var nonPublicNets = func() []*net.IPNet {
	var nets []*net.IPNet
	for _, cidr := range []string{"100.64.0.0/10", "198.18.0.0/15", "192.0.0.0/24", "0.0.0.0/8", "240.0.0.0/4"} {
		if _, n, err := net.ParseCIDR(cidr); err == nil {
			nets = append(nets, n)
		}
	}
	return nets
}()

func isPublicIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, n := range nonPublicNets {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

// boundedReader fails with errFeedTooLarge once more than left bytes are read.
type boundedReader struct {
	r    io.Reader
	left int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.left < 0 {
		return 0, errFeedTooLarge
	}
	if int64(len(p)) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.r.Read(p)
	b.left -= int64(n)
	if b.left < 0 {
		return n, errFeedTooLarge
	}
	return n, err
}

// withFeed downloads rawURL (at most maxBytes) and hands the body to fn.
func withFeed(ctx context.Context, client *http.Client, rawURL string, maxBytes int64, fn func(io.Reader) error) error {
	if err := checkFeedURL(rawURL); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "LightHouse-Supply/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download failed: HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > maxBytes {
		return errFeedTooLarge
	}
	return fn(&boundedReader{r: resp.Body, left: maxBytes})
}

// EPSSScore is one row of the EPSS feed.
type EPSSScore struct {
	EPSS       float64
	Percentile float64
}

// EPSSFeed is a parsed EPSS file.
type EPSSFeed struct {
	Scores       map[string]EPSSScore
	ModelVersion string
	ScoreDate    time.Time
	// Rows is how many data rows the file had; Skipped how many were malformed.
	Rows    int
	Skipped int
}

// ParseEPSS reads FIRST's daily EPSS file (CSV, usually gzip-compressed, with
// a "#model_version:...,score_date:..." comment line and a "cve,epss,percentile"
// header). Only CVEs in wanted are kept when it is non-nil, so the cache stays
// small. A few malformed rows are skipped; a file that is mostly malformed, not
// EPSS at all, or larger than the limits is rejected.
func ParseEPSS(r io.Reader, wanted map[string]struct{}) (*EPSSFeed, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	var src io.Reader = br
	if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("unreadable EPSS file: %w", err)
		}
		defer zr.Close()
		src = &boundedReader{r: zr, left: maxEPSSDecompressed}
	}

	feed := &EPSSFeed{Scores: map[string]EPSSScore{}}
	sc := bufio.NewScanner(src)
	sc.Buffer(make([]byte, 0, 4096), maxEPSSLine)
	sawHeader := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "":
			continue
		case strings.HasPrefix(line, "#"):
			parseEPSSComment(line, feed)
			continue
		case !sawHeader:
			if !strings.EqualFold(line, "cve,epss,percentile") {
				return nil, errors.New("not an EPSS file: unexpected header")
			}
			sawHeader = true
			continue
		}

		feed.Rows++
		if feed.Rows > maxEPSSRows {
			return nil, errFeedTooLarge
		}
		fields := strings.Split(line, ",")
		if len(fields) != 3 {
			feed.Skipped++
			continue
		}
		cve := strings.ToUpper(strings.TrimSpace(fields[0]))
		if !cveRe.MatchString(cve) {
			feed.Skipped++
			continue
		}
		if wanted != nil {
			if _, ok := wanted[cve]; !ok {
				continue
			}
		}
		score, err1 := strconv.ParseFloat(strings.TrimSpace(fields[1]), 64)
		pct, err2 := strconv.ParseFloat(strings.TrimSpace(fields[2]), 64)
		if err1 != nil || err2 != nil || !inUnit(score) || !inUnit(pct) {
			feed.Skipped++
			continue
		}
		feed.Scores[cve] = EPSSScore{EPSS: score, Percentile: pct}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("unreadable EPSS file: %w", err)
	}
	if !sawHeader {
		return nil, errors.New("not an EPSS file: no header")
	}
	if feed.Rows == 0 {
		return nil, errors.New("EPSS file has no rows")
	}
	if feed.Skipped*10 > feed.Rows {
		return nil, fmt.Errorf("EPSS file is corrupt: %d of %d rows are malformed", feed.Skipped, feed.Rows)
	}
	return feed, nil
}

func inUnit(f float64) bool { return !math.IsNaN(f) && f >= 0 && f <= 1 }

func parseEPSSComment(line string, feed *EPSSFeed) {
	for _, part := range strings.Split(strings.TrimPrefix(line, "#"), ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), ":")
		if !ok {
			continue
		}
		switch k {
		case "model_version":
			feed.ModelVersion = v
		case "score_date":
			if t, err := time.Parse(time.RFC3339, v); err == nil {
				feed.ScoreDate = t.UTC()
			}
		}
	}
}

// KEVFeed is the parsed CISA Known Exploited Vulnerabilities catalog.
type KEVFeed struct {
	CVEs    map[string]struct{}
	Version string
}

// ParseKEV reads the CISA KEV catalog JSON. Entries that are not CVE IDs are
// ignored; a document without any is rejected.
func ParseKEV(r io.Reader) (*KEVFeed, error) {
	var doc struct {
		CatalogVersion  string `json:"catalogVersion"`
		Vulnerabilities []struct {
			CveID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		if errors.Is(err, errFeedTooLarge) {
			return nil, err
		}
		return nil, fmt.Errorf("unreadable KEV catalog: %w", err)
	}
	if len(doc.Vulnerabilities) > maxKEVEntries {
		return nil, errFeedTooLarge
	}
	feed := &KEVFeed{CVEs: map[string]struct{}{}, Version: doc.CatalogVersion}
	for _, v := range doc.Vulnerabilities {
		if id := strings.ToUpper(strings.TrimSpace(v.CveID)); cveRe.MatchString(id) {
			feed.CVEs[id] = struct{}{}
		}
	}
	if len(feed.CVEs) == 0 {
		return nil, errors.New("KEV catalog lists no vulnerabilities")
	}
	return feed, nil
}

// ─── storage ─────────────────────────────────────────────────────────────────

// LoadIntel returns the cached intel for the given CVE IDs.
func LoadIntel(cves []string) (map[string]Intel, error) {
	out := make(map[string]Intel, len(cves))
	for start := 0; start < len(cves); start += intelBatch {
		end := min(start+intelBatch, len(cves))
		var rows []VulnIntel
		if err := db.GormDB.Where("cve IN ?", cves[start:end]).Find(&rows).Error; err != nil {
			return nil, err
		}
		for _, r := range rows {
			out[r.CVE] = Intel{EPSS: r.EPSS, Percentile: r.Percentile, KEV: r.KEV}
		}
	}
	return out, nil
}

// CVEsOf lists the distinct CVE IDs among findings (other advisory ID schemes
// have no EPSS or KEV data).
func CVEsOf(findings []Finding) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, f := range findings {
		id := strings.ToUpper(strings.TrimSpace(f.VulnerabilityID))
		if _, dup := seen[id]; dup || !cveRe.MatchString(id) {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// WantedCVEs collects the CVE IDs found in the newest stored result of every
// image: the only ones worth caching EPSS scores for.
func WantedCVEs() (map[string]struct{}, error) {
	var heads []struct{ ID int }
	if err := db.GormDB.Model(&db.ImageScanResult{}).
		Select("MAX(id) AS id").Group("image").Scan(&heads).Error; err != nil {
		return nil, err
	}
	wanted := map[string]struct{}{}
	for _, h := range heads {
		var rec db.ImageScanResult
		if err := db.GormDB.Select("id", "result").Where("id = ?", h.ID).First(&rec).Error; err != nil {
			continue
		}
		rep, err := ParseReport(rec.Result)
		if err != nil {
			continue
		}
		for _, id := range CVEsOf(rep.Findings) {
			wanted[id] = struct{}{}
		}
	}
	return wanted, nil
}

func storeEPSS(scores map[string]EPSSScore, now time.Time) error {
	rows := make([]VulnIntel, 0, len(scores))
	for cve, s := range scores {
		rows = append(rows, VulnIntel{CVE: cve, EPSS: s.EPSS, Percentile: s.Percentile, UpdatedAt: now})
	}
	if len(rows) == 0 {
		return nil
	}
	return db.GormDB.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "cve"}},
		DoUpdates: clause.AssignmentColumns([]string{"epss", "percentile", "updated_at"}),
	}).CreateInBatches(rows, intelBatch).Error
}

// storeKEV marks the catalog's CVEs as known exploited and clears the flag on
// CVEs that have left the catalog. EPSS values already cached are kept.
func storeKEV(cves map[string]struct{}, now time.Time) error {
	rows := make([]VulnIntel, 0, len(cves))
	for cve := range cves {
		rows = append(rows, VulnIntel{CVE: cve, KEV: true, UpdatedAt: now})
	}
	if len(rows) > 0 {
		if err := db.GormDB.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "cve"}},
			DoUpdates: clause.AssignmentColumns([]string{"kev", "updated_at"}),
		}).CreateInBatches(rows, intelBatch).Error; err != nil {
			return err
		}
	}
	var flagged []string
	if err := db.GormDB.Model(&VulnIntel{}).Where("kev = ?", true).Pluck("cve", &flagged).Error; err != nil {
		return err
	}
	var stale []string
	for _, c := range flagged {
		if _, ok := cves[c]; !ok {
			stale = append(stale, c)
		}
	}
	for start := 0; start < len(stale); start += intelBatch {
		end := min(start+intelBatch, len(stale))
		if err := db.GormDB.Model(&VulnIntel{}).Where("cve IN ?", stale[start:end]).
			Update("kev", false).Error; err != nil {
			return err
		}
	}
	return nil
}

// pruneIntel removes cached intel for CVEs that no stored result mentions,
// keeping the table bounded; known-exploited CVEs are always kept.
func pruneIntel(keep map[string]struct{}) (int64, error) {
	var rows []VulnIntel
	if err := db.GormDB.Select("cve", "kev").Find(&rows).Error; err != nil {
		return 0, err
	}
	var doomed []string
	for _, r := range rows {
		if _, ok := keep[r.CVE]; !ok && !r.KEV {
			doomed = append(doomed, r.CVE)
		}
	}
	var removed int64
	for start := 0; start < len(doomed); start += intelBatch {
		end := min(start+intelBatch, len(doomed))
		res := db.GormDB.Where("cve IN ?", doomed[start:end]).Delete(&VulnIntel{})
		if res.Error != nil {
			return removed, res.Error
		}
		removed += res.RowsAffected
	}
	return removed, nil
}

// FeedResult is the outcome of refreshing one feed.
type FeedResult struct {
	OK    bool   `json:"ok"`
	Count int    `json:"count"`
	Error string `json:"error,omitempty"`
}

// IntelRefresh is the outcome of RefreshIntel.
type IntelRefresh struct {
	EPSS FeedResult `json:"epss"`
	KEV  FeedResult `json:"kev"`
}

var (
	intelMu       sync.Mutex
	intelAttempt  time.Time
	intelLastFail string
)

// RefreshIntelFunc is what the worker and the refresh endpoint call; tests
// replace it so no test reaches the network.
var RefreshIntelFunc = RefreshIntel

// RefreshIntel downloads both feeds and stores what the stored scan results
// need. A failing feed leaves the cached data untouched and does not stop the
// other one: scoring just keeps using the last good data.
func RefreshIntel(ctx context.Context) IntelRefresh {
	var out IntelRefresh
	now := time.Now().UTC()

	wanted, err := WantedCVEs()
	if err != nil {
		msg := "could not read the stored scan results: " + err.Error()
		out.EPSS, out.KEV = FeedResult{Error: msg}, FeedResult{Error: msg}
		recordIntelAttempt(out)
		return out
	}

	var kev *KEVFeed
	err = withFeed(ctx, feedHTTPClient, kevURL(), maxKEVBytes, func(r io.Reader) error {
		var perr error
		kev, perr = ParseKEV(r)
		return perr
	})
	if err == nil {
		err = storeKEV(kev.CVEs, now)
	}
	if err != nil {
		out.KEV = FeedResult{Error: err.Error()}
	} else {
		out.KEV = FeedResult{OK: true, Count: len(kev.CVEs)}
		for c := range kev.CVEs {
			wanted[c] = struct{}{}
		}
	}

	var epss *EPSSFeed
	err = withFeed(ctx, feedHTTPClient, epssURL(), maxEPSSDownload, func(r io.Reader) error {
		var perr error
		epss, perr = ParseEPSS(r, wanted)
		return perr
	})
	if err == nil {
		err = storeEPSS(epss.Scores, now)
	}
	if err != nil {
		out.EPSS = FeedResult{Error: err.Error()}
	} else {
		out.EPSS = FeedResult{OK: true, Count: len(epss.Scores)}
	}

	if out.EPSS.OK {
		if _, err := pruneIntel(wanted); err != nil {
			log.Printf("[Supply] Failed to prune cached intel: %v", err)
		}
	}
	recordIntelAttempt(out)
	return out
}

func recordIntelAttempt(r IntelRefresh) {
	intelMu.Lock()
	defer intelMu.Unlock()
	intelAttempt = time.Now()
	intelLastFail = ""
	for _, e := range []string{r.EPSS.Error, r.KEV.Error} {
		if e != "" {
			intelLastFail = strings.TrimSpace(intelLastFail + " " + e)
		}
	}
}

// IntelState describes the cached intel for the status endpoint.
type IntelState struct {
	Entries     int       `json:"entries"`
	KEVEntries  int       `json:"kev_entries"`
	UpdatedAt   time.Time `json:"updated_at"`
	LastAttempt time.Time `json:"last_attempt"`
	LastError   string    `json:"last_error,omitempty"`
}

// CurrentIntelState reports what is cached and how the last refresh went.
func CurrentIntelState() (IntelState, error) {
	var st IntelState
	var n, kev int64
	if err := db.GormDB.Model(&VulnIntel{}).Count(&n).Error; err != nil {
		return st, err
	}
	if err := db.GormDB.Model(&VulnIntel{}).Where("kev = ?", true).Count(&kev).Error; err != nil {
		return st, err
	}
	st.Entries, st.KEVEntries = int(n), int(kev)
	var newest VulnIntel
	if err := db.GormDB.Select("updated_at").Order("updated_at desc").Limit(1).Find(&newest).Error; err == nil {
		st.UpdatedAt = newest.UpdatedAt
	}
	intelMu.Lock()
	st.LastAttempt, st.LastError = intelAttempt, intelLastFail
	intelMu.Unlock()
	return st, nil
}

package scanner

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"lighthouse/db"
)

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, err := w.Write([]byte(s))
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return buf.Bytes()
}

// ─── priority ────────────────────────────────────────────────────────────────

func TestPriority_Formula(t *testing.T) {
	tests := []struct {
		name     string
		severity string
		kev      bool
		epss     float64
		fix      bool
		want     int
		band     string
	}{
		{"critical, nothing else", "CRITICAL", false, 0, false, 40, "medium"},
		{"critical with a fix", "CRITICAL", false, 0, true, 50, "high"},
		{"high with a fix", "HIGH", false, 0, true, 40, "medium"},
		{"medium", "MEDIUM", false, 0, false, 15, "low"},
		{"medium with a fix", "MEDIUM", false, 0, true, 25, "medium"},
		{"low", "LOW", false, 0, false, 5, "low"},
		{"unknown severity counts as low", "UNKNOWN", false, 0, false, 5, "low"},
		{"garbage severity is unknown", "weird", false, 0, false, 5, "low"},
		{"lower-case severity", "critical", false, 0, false, 40, "medium"},
		{"KEV outweighs severity", "LOW", true, 0, true, 55, "high"},
		{"KEV on a medium without a fix", "MEDIUM", true, 0, false, 55, "high"},
		{"EPSS adds up to 30", "HIGH", false, 0.5, false, 45, "medium"},
		{"EPSS rounds", "HIGH", false, 0.016, false, 30, "medium"},
		{"EPSS 0.97", "HIGH", false, 0.97, true, 69, "high"},
		{"everything is capped at 100", "CRITICAL", true, 0.97565, true, 100, "urgent"},
		{"urgent threshold", "HIGH", true, 0, false, 70, "urgent"},
		{"EPSS above 1 is clamped", "LOW", false, 5, false, 35, "medium"},
		{"negative EPSS is ignored", "LOW", false, -1, false, 5, "low"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Priority(tc.severity, tc.kev, tc.epss, tc.fix)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.band, PriorityBand(got))
		})
	}
	assert.Equal(t, 5, Priority("LOW", false, nan(), false), "NaN EPSS is ignored")
	assert.Equal(t, "low", PriorityBand(24))
	assert.Equal(t, "medium", PriorityBand(25))
	assert.Equal(t, "high", PriorityBand(50))
	assert.Equal(t, "urgent", PriorityBand(70))
}

func nan() float64 { var z float64; return z / z }

// ─── EPSS parsing ────────────────────────────────────────────────────────────

func TestParseEPSS_Fixture(t *testing.T) {
	csv := loadFixture(t, "epss_sample.csv")

	for name, body := range map[string][]byte{"plain": []byte(csv), "gzip": gz(t, csv)} {
		t.Run(name, func(t *testing.T) {
			feed, err := ParseEPSS(bytes.NewReader(body), nil)
			require.NoError(t, err)
			assert.Len(t, feed.Scores, 6)
			assert.Equal(t, 6, feed.Rows)
			assert.Zero(t, feed.Skipped)
			assert.Equal(t, "v2026.06.15", feed.ModelVersion)
			assert.True(t, feed.ScoreDate.Equal(time.Date(2026, 12, 6, 12, 3, 3, 0, time.UTC)))
			assert.InDelta(t, 0.97565, feed.Scores["CVE-2021-44228"].EPSS, 1e-9)
			assert.InDelta(t, 1.0, feed.Scores["CVE-2021-44228"].Percentile, 1e-9)
		})
	}

	t.Run("only wanted CVEs are kept", func(t *testing.T) {
		feed, err := ParseEPSS(strings.NewReader(csv), map[string]struct{}{"CVE-2023-4911": {}, "CVE-2000-0000": {}})
		require.NoError(t, err)
		assert.Len(t, feed.Scores, 1)
		assert.Contains(t, feed.Scores, "CVE-2023-4911")
		assert.Equal(t, 6, feed.Rows)
	})
}

func TestParseEPSS_MalformedInput(t *testing.T) {
	header := "cve,epss,percentile\n"
	good := "CVE-2023-4911,0.84123,0.99012\n"
	tests := []struct {
		name    string
		in      string
		wantErr string
	}{
		{"not csv at all", "<html>blocked by a proxy</html>", "unexpected header"},
		{"wrong header", "id,score\nCVE-2023-4911,0.5\n", "unexpected header"},
		{"empty", "", "no header"},
		{"only a comment", "#model_version:v1\n", "no header"},
		{"header but no rows", header, "no rows"},
		{"mostly malformed rows", header + strings.Repeat("junk\n", 5) + good, "corrupt"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseEPSS(strings.NewReader(tc.in), nil)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}

	t.Run("a few bad rows are skipped", func(t *testing.T) {
		in := header + strings.Repeat(good, 3) + "CVE-2023-0001,notanumber,0.5\nCVE-2023-0002,1.5,0.5\nCVE-2023-0003,0.5\nnot-a-cve,0.1,0.1\n"
		in += strings.Repeat("CVE-2020-1234,0.1,0.2\n", 40)
		feed, err := ParseEPSS(strings.NewReader(in), nil)
		require.NoError(t, err)
		assert.Equal(t, 4, feed.Skipped)
		assert.Len(t, feed.Scores, 2)
	})
	t.Run("out of range values are rejected, not clamped", func(t *testing.T) {
		in := header + strings.Repeat("CVE-2020-1234,0.1,0.2\n", 40) + "CVE-2023-9999,-0.1,0.5\nCVE-2023-9998,NaN,0.5\n"
		feed, err := ParseEPSS(strings.NewReader(in), nil)
		require.NoError(t, err)
		assert.NotContains(t, feed.Scores, "CVE-2023-9999")
		assert.NotContains(t, feed.Scores, "CVE-2023-9998")
	})
	t.Run("truncated gzip stream", func(t *testing.T) {
		b := gz(t, header+strings.Repeat(good, 100))
		_, err := ParseEPSS(bytes.NewReader(b[:len(b)/2]), nil)
		require.Error(t, err)
	})
	t.Run("corrupt gzip", func(t *testing.T) {
		b := gz(t, header+good)
		b[len(b)/2] ^= 0xff
		b[len(b)/2+1] ^= 0xff
		_, err := ParseEPSS(bytes.NewReader(b), nil)
		require.Error(t, err)
	})
	t.Run("absurdly long line", func(t *testing.T) {
		_, err := ParseEPSS(strings.NewReader(header+strings.Repeat("A", 100000)+"\n"), nil)
		require.Error(t, err)
	})
}

func TestParseEPSS_OversizedInput(t *testing.T) {
	header := "cve,epss,percentile\n"
	row := "CVE-2023-4911,0.84123,0.99012\n"

	t.Run("a decompression bomb is cut off", func(t *testing.T) {
		old := maxEPSSDecompressed
		maxEPSSDecompressed = 1024
		t.Cleanup(func() { maxEPSSDecompressed = old })
		_, err := ParseEPSS(bytes.NewReader(gz(t, header+strings.Repeat(row, 1000))), nil)
		require.Error(t, err)
		assert.ErrorIs(t, err, errFeedTooLarge)
	})
	t.Run("too many rows", func(t *testing.T) {
		old := maxEPSSRows
		maxEPSSRows = 5
		t.Cleanup(func() { maxEPSSRows = old })
		_, err := ParseEPSS(strings.NewReader(header+strings.Repeat(row, 6)), nil)
		assert.ErrorIs(t, err, errFeedTooLarge)
	})
}

// ─── KEV parsing ─────────────────────────────────────────────────────────────

func TestParseKEV(t *testing.T) {
	t.Run("fixture", func(t *testing.T) {
		feed, err := ParseKEV(strings.NewReader(loadFixture(t, "kev_sample.json")))
		require.NoError(t, err)
		assert.Equal(t, "2026.12.04", feed.Version)
		assert.Len(t, feed.CVEs, 3, "an entry that is not a CVE ID is ignored")
		assert.Contains(t, feed.CVEs, "CVE-2021-44228")
		assert.Contains(t, feed.CVEs, "CVE-2023-4911", "IDs are upper-cased")
		assert.Contains(t, feed.CVEs, "CVE-2026-139934")
	})
	for name, in := range map[string]string{
		"not json":          "<html>",
		"wrong shape":       `{"vulnerabilities":"none"}`,
		"no entries":        `{"vulnerabilities":[]}`,
		"only junk entries": `{"vulnerabilities":[{"cveID":"x"},{"cveID":"../../etc/passwd"}]}`,
		"empty":             ``,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseKEV(strings.NewReader(in))
			assert.Error(t, err)
		})
	}
	t.Run("too many entries", func(t *testing.T) {
		old := maxKEVEntries
		maxKEVEntries = 2
		t.Cleanup(func() { maxKEVEntries = old })
		_, err := ParseKEV(strings.NewReader(loadFixture(t, "kev_sample.json")))
		assert.ErrorIs(t, err, errFeedTooLarge)
	})
	t.Run("oversized document", func(t *testing.T) {
		body := `{"vulnerabilities":[` + strings.Repeat(`{"cveID":"CVE-2021-44228"},`, 200) + `{"cveID":"CVE-2021-44229"}]}`
		_, err := ParseKEV(&boundedReader{r: strings.NewReader(body), left: 100})
		assert.ErrorIs(t, err, errFeedTooLarge)
	})
}

// ─── downloading ─────────────────────────────────────────────────────────────

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func respond(status int, body []byte, headers ...string) *http.Response {
	h := http.Header{}
	for i := 0; i+1 < len(headers); i += 2 {
		h.Set(headers[i], headers[i+1])
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body))}
}

func fakeFeeds(t *testing.T, serve func(*http.Request) (*http.Response, error)) {
	t.Helper()
	orig := feedHTTPClient
	t.Cleanup(func() { feedHTTPClient = orig })
	feedHTTPClient = &http.Client{Transport: roundTripFunc(serve), CheckRedirect: sameHostRedirect}
}

func TestWithFeed(t *testing.T) {
	ctx := context.Background()
	read := func(r io.Reader) error { _, err := io.ReadAll(r); return err }

	t.Run("success and the request identifies itself", func(t *testing.T) {
		var ua string
		fakeFeeds(t, func(r *http.Request) (*http.Response, error) {
			ua = r.Header.Get("User-Agent")
			return respond(200, []byte("data")), nil
		})
		var got string
		err := withFeed(ctx, feedHTTPClient, "https://feeds.test/x", 100, func(r io.Reader) error {
			b, err := io.ReadAll(r)
			got = string(b)
			return err
		})
		require.NoError(t, err)
		assert.Equal(t, "data", got)
		assert.Contains(t, ua, "LightHouse")
	})
	t.Run("non-200", func(t *testing.T) {
		fakeFeeds(t, func(*http.Request) (*http.Response, error) { return respond(503, nil), nil })
		err := withFeed(ctx, feedHTTPClient, "https://feeds.test/x", 100, read)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "HTTP 503")
	})
	t.Run("declared size above the limit is refused before reading", func(t *testing.T) {
		fakeFeeds(t, func(*http.Request) (*http.Response, error) { return respond(200, make([]byte, 500)), nil })
		called := false
		err := withFeed(ctx, feedHTTPClient, "https://feeds.test/x", 100, func(io.Reader) error { called = true; return nil })
		assert.ErrorIs(t, err, errFeedTooLarge)
		assert.False(t, called)
	})
	t.Run("undeclared size above the limit is cut off while reading", func(t *testing.T) {
		fakeFeeds(t, func(*http.Request) (*http.Response, error) {
			r := respond(200, make([]byte, 500))
			r.ContentLength = -1
			return r, nil
		})
		err := withFeed(ctx, feedHTTPClient, "https://feeds.test/x", 100, read)
		assert.ErrorIs(t, err, errFeedTooLarge)
	})
	t.Run("a body of exactly the limit is accepted", func(t *testing.T) {
		fakeFeeds(t, func(*http.Request) (*http.Response, error) {
			r := respond(200, make([]byte, 100))
			r.ContentLength = -1
			return r, nil
		})
		assert.NoError(t, withFeed(ctx, feedHTTPClient, "https://feeds.test/x", 100, read))
	})
	t.Run("network errors are reported", func(t *testing.T) {
		fakeFeeds(t, func(*http.Request) (*http.Response, error) { return nil, errors.New("connection refused") })
		err := withFeed(ctx, feedHTTPClient, "https://feeds.test/x", 100, read)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "download failed")
	})
	t.Run("unsafe URLs never reach the network", func(t *testing.T) {
		fakeFeeds(t, func(*http.Request) (*http.Response, error) {
			t.Fatal("a request was made")
			return nil, nil
		})
		for _, u := range []string{"http://feeds.test/x", "ftp://feeds.test/x", "https://user:pass@feeds.test/x", "https:///x", "file:///etc/passwd", "://bad", ""} {
			assert.Error(t, withFeed(ctx, feedHTTPClient, u, 100, read), u)
		}
	})
	t.Run("a cancelled context stops the download", func(t *testing.T) {
		fakeFeeds(t, func(r *http.Request) (*http.Response, error) { return nil, r.Context().Err() })
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		assert.Error(t, withFeed(cctx, feedHTTPClient, "https://feeds.test/x", 100, read))
	})
}

func TestFeedRedirects(t *testing.T) {
	ctx := context.Background()
	t.Run("a relative redirect on the same host is followed (EPSS publishes its latest file this way)", func(t *testing.T) {
		fakeFeeds(t, func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/epss_scores-current.csv.gz" {
				return respond(302, nil, "Location", "epss_scores-2026-12-06.csv.gz"), nil
			}
			assert.Equal(t, "/epss_scores-2026-12-06.csv.gz", r.URL.Path)
			return respond(200, []byte("ok")), nil
		})
		err := withFeed(ctx, feedHTTPClient, "https://feeds.test/epss_scores-current.csv.gz", 100, func(r io.Reader) error {
			_, err := io.ReadAll(r)
			return err
		})
		assert.NoError(t, err)
	})
	for name, location := range map[string]string{
		"another host":      "https://evil.test/x",
		"plain http":        "http://feeds.test/x",
		"the metadata host": "https://169.254.169.254/latest/meta-data",
	} {
		t.Run("refused: "+name, func(t *testing.T) {
			fakeFeeds(t, func(r *http.Request) (*http.Response, error) {
				if r.URL.Host != "feeds.test" {
					t.Errorf("the redirect target %s was contacted", r.URL.Host)
				}
				return respond(302, nil, "Location", location), nil
			})
			err := withFeed(ctx, feedHTTPClient, "https://feeds.test/x", 100, func(io.Reader) error { return nil })
			require.Error(t, err)
			assert.Contains(t, err.Error(), "redirect")
		})
	}
	t.Run("redirect loops end", func(t *testing.T) {
		fakeFeeds(t, func(r *http.Request) (*http.Response, error) {
			return respond(302, nil, "Location", "/again"), nil
		})
		err := withFeed(ctx, feedHTTPClient, "https://feeds.test/x", 100, func(io.Reader) error { return nil })
		require.Error(t, err)
	})
}

func TestSafeFeedDial_RefusesNonPublicDestinations(t *testing.T) {
	origLookup, origDial := lookupFeedHost, feedDialer
	t.Cleanup(func() { lookupFeedHost, feedDialer = origLookup, origDial })
	var dialed string
	feedDialer = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = addr
		return nil, errors.New("stop here")
	}
	resolve := func(ips ...string) {
		lookupFeedHost = func(context.Context, string) ([]net.IPAddr, error) {
			var out []net.IPAddr
			for _, s := range ips {
				out = append(out, net.IPAddr{IP: net.ParseIP(s)})
			}
			return out, nil
		}
	}
	ctx := context.Background()

	t.Run("a public address is dialled by IP, not by name", func(t *testing.T) {
		resolve("93.184.216.34")
		dialed = ""
		_, err := safeFeedDial(ctx, "tcp", "feeds.test:443")
		assert.EqualError(t, err, "stop here")
		assert.Equal(t, "93.184.216.34:443", dialed)
	})
	for name, ips := range map[string][]string{
		"loopback":                   {"127.0.0.1"},
		"private":                    {"10.1.2.3"},
		"link-local metadata":        {"169.254.169.254"},
		"carrier-grade NAT":          {"100.64.1.1"},
		"IPv6 loopback":              {"::1"},
		"IPv6 unique local":          {"fd00::1"},
		"one bad address among good": {"93.184.216.34", "192.168.0.10"},
	} {
		t.Run("refused: "+name, func(t *testing.T) {
			resolve(ips...)
			dialed = ""
			_, err := safeFeedDial(ctx, "tcp", "feeds.test:443")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "non-public")
			assert.Empty(t, dialed)
		})
	}
	t.Run("IP literals are checked too", func(t *testing.T) {
		_, err := safeFeedDial(ctx, "tcp", "10.0.0.1:443")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "non-public")
		_, err = safeFeedDial(ctx, "tcp", "[::1]:443")
		require.Error(t, err)
	})
	t.Run("resolution failure and malformed addresses", func(t *testing.T) {
		lookupFeedHost = func(context.Context, string) ([]net.IPAddr, error) { return nil, errors.New("nxdomain") }
		_, err := safeFeedDial(ctx, "tcp", "feeds.test:443")
		assert.Error(t, err)
		_, err = safeFeedDial(ctx, "tcp", "no-port")
		assert.Error(t, err)
	})
}

func TestFeedURLFromEnvironment(t *testing.T) {
	t.Setenv("SUPPLY_EPSS_URL", "")
	assert.Equal(t, DefaultEPSSURL, epssURL())
	t.Setenv("SUPPLY_EPSS_URL", "https://mirror.internal.example/epss.csv.gz")
	assert.Equal(t, "https://mirror.internal.example/epss.csv.gz", epssURL())
	for _, bad := range []string{"http://mirror/epss", "https://u:p@mirror/epss", "file:///etc/passwd", "javascript:alert(1)", "mirror/epss"} {
		t.Setenv("SUPPLY_EPSS_URL", bad)
		assert.Equal(t, DefaultEPSSURL, epssURL(), bad)
	}
	t.Setenv("SUPPLY_KEV_URL", "https://mirror.internal.example/kev.json")
	assert.Equal(t, "https://mirror.internal.example/kev.json", kevURL())
	t.Setenv("SUPPLY_KEV_URL", "")
	assert.Equal(t, DefaultKEVURL, kevURL())
}

func TestIsPublicIP(t *testing.T) {
	for _, s := range []string{"8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"} {
		assert.True(t, isPublicIP(net.ParseIP(s)), s)
	}
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "198.18.0.1",
		"0.0.0.0", "224.0.0.1", "240.0.0.1", "::1", "fe80::1", "fc00::1", "::"} {
		assert.False(t, isPublicIP(net.ParseIP(s)), s)
	}
	assert.False(t, isPublicIP(nil))
}

// ─── storage and refresh ─────────────────────────────────────────────────────

func seedScanWithCVEs(t *testing.T, image string, cves ...string) {
	t.Helper()
	var vulns []string
	for _, c := range cves {
		vulns = append(vulns, fmt.Sprintf(`{"VulnerabilityID":%q,"PkgName":"p","InstalledVersion":"1","Severity":"HIGH"}`, c))
	}
	row := db.ImageScanResult{Image: image, Result: `{"Results":[{"Target":"t","Vulnerabilities":[` + strings.Join(vulns, ",") + `]}]}`}
	require.NoError(t, db.GormDB.Create(&row).Error)
}

func TestIntelStorage(t *testing.T) {
	setupTestDB(t)
	now := time.Now().UTC()
	require.NoError(t, storeEPSS(map[string]EPSSScore{
		"CVE-2023-4911":  {EPSS: 0.84, Percentile: 0.99},
		"CVE-2021-44228": {EPSS: 0.97, Percentile: 1},
		"CVE-2020-0001":  {EPSS: 0.01, Percentile: 0.1},
	}, now))
	require.NoError(t, storeKEV(map[string]struct{}{"CVE-2021-44228": {}, "CVE-2026-139934": {}}, now))

	got, err := LoadIntel([]string{"CVE-2023-4911", "CVE-2021-44228", "CVE-2026-139934", "CVE-9999-0000"})
	require.NoError(t, err)
	assert.Equal(t, Intel{EPSS: 0.84, Percentile: 0.99}, got["CVE-2023-4911"])
	assert.Equal(t, Intel{EPSS: 0.97, Percentile: 1, KEV: true}, got["CVE-2021-44228"], "KEV does not disturb the EPSS score")
	assert.Equal(t, Intel{KEV: true}, got["CVE-2026-139934"], "a KEV entry without an EPSS row is still flagged")
	assert.NotContains(t, got, "CVE-9999-0000")

	t.Run("a CVE that leaves the catalog loses the flag", func(t *testing.T) {
		require.NoError(t, storeKEV(map[string]struct{}{"CVE-2026-139934": {}}, now))
		got, err := LoadIntel([]string{"CVE-2021-44228", "CVE-2026-139934"})
		require.NoError(t, err)
		assert.False(t, got["CVE-2021-44228"].KEV)
		assert.InDelta(t, 0.97, got["CVE-2021-44228"].EPSS, 1e-9)
		assert.True(t, got["CVE-2026-139934"].KEV)
	})
	t.Run("EPSS updates do not clear KEV", func(t *testing.T) {
		require.NoError(t, storeEPSS(map[string]EPSSScore{"CVE-2026-139934": {EPSS: 0.2, Percentile: 0.5}}, now))
		got, _ := LoadIntel([]string{"CVE-2026-139934"})
		assert.True(t, got["CVE-2026-139934"].KEV)
		assert.InDelta(t, 0.2, got["CVE-2026-139934"].EPSS, 1e-9)
	})
	t.Run("pruning keeps what is wanted and everything on the KEV list", func(t *testing.T) {
		removed, err := pruneIntel(map[string]struct{}{"CVE-2023-4911": {}})
		require.NoError(t, err)
		assert.EqualValues(t, 2, removed, "CVE-2021-44228 and CVE-2020-0001 are neither wanted nor flagged")
		left, _ := LoadIntel([]string{"CVE-2023-4911", "CVE-2021-44228", "CVE-2020-0001", "CVE-2026-139934"})
		assert.Len(t, left, 2)
		assert.Contains(t, left, "CVE-2023-4911")
		assert.Contains(t, left, "CVE-2026-139934")
	})
	t.Run("large lookups are batched", func(t *testing.T) {
		var ids []string
		for i := 0; i < 450; i++ {
			ids = append(ids, fmt.Sprintf("CVE-2024-%05d", i))
		}
		_, err := LoadIntel(ids)
		assert.NoError(t, err)
	})
}

func TestWantedCVEsComesFromTheNewestResultOfEachImage(t *testing.T) {
	setupTestDB(t)
	seedScanWithCVEs(t, "a:1", "CVE-2020-0001", "CVE-2020-0002")
	seedScanWithCVEs(t, "a:1", "CVE-2020-0002", "CVE-2020-0003") // newer result of the same image
	seedScanWithCVEs(t, "b:1", "CVE-2021-0001", "GHSA-xxxx-yyyy-zzzz", "GO-2026-5932")
	require.NoError(t, db.GormDB.Create(&db.ImageScanResult{Image: "c:1", Result: `{"Error":"boom"}`}).Error)

	wanted, err := WantedCVEs()
	require.NoError(t, err)
	assert.Len(t, wanted, 3)
	for _, c := range []string{"CVE-2020-0002", "CVE-2020-0003", "CVE-2021-0001"} {
		assert.Contains(t, wanted, c)
	}
	assert.NotContains(t, wanted, "CVE-2020-0001", "fixed in the newer scan, no longer interesting")
}

func TestCVEsOf(t *testing.T) {
	got := CVEsOf([]Finding{
		{VulnerabilityID: "cve-2023-1111"}, {VulnerabilityID: "CVE-2023-1111"}, {VulnerabilityID: "GHSA-aaaa-bbbb-cccc"},
		{VulnerabilityID: "CVE-2022-0002"}, {VulnerabilityID: "nonsense"}, {VulnerabilityID: ""},
	})
	assert.Equal(t, []string{"CVE-2022-0002", "CVE-2023-1111"}, got)
}

func serveFeeds(epss, kev func() (*http.Response, error)) func(*http.Request) (*http.Response, error) {
	return func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/epss":
			return epss()
		case "/kev":
			return kev()
		}
		return respond(404, nil), nil
	}
}

func TestRefreshIntel(t *testing.T) {
	t.Setenv("SUPPLY_EPSS_URL", "https://feeds.test/epss")
	t.Setenv("SUPPLY_KEV_URL", "https://feeds.test/kev")
	epssBody := gz(t, loadFixture(t, "epss_sample.csv"))
	kevBody := []byte(loadFixture(t, "kev_sample.json"))
	okEPSS := func() (*http.Response, error) { return respond(200, epssBody), nil }
	okKEV := func() (*http.Response, error) { return respond(200, kevBody), nil }
	fail := func() (*http.Response, error) { return respond(500, nil), nil }

	t.Run("both feeds, only what the stored scans need", func(t *testing.T) {
		setupTestDB(t)
		seedScanWithCVEs(t, "a:1", "CVE-2023-4911", "CVE-2024-0727")
		fakeFeeds(t, serveFeeds(okEPSS, okKEV))

		res := RefreshIntel(context.Background())
		assert.True(t, res.KEV.OK)
		assert.Equal(t, 3, res.KEV.Count)
		assert.True(t, res.EPSS.OK)
		assert.Equal(t, 3, res.EPSS.Count, "the two CVEs the scans mention plus the KEV one that the file lists")

		got, err := LoadIntel([]string{"CVE-2023-4911", "CVE-2024-0727", "CVE-2021-44228", "CVE-1999-0001", "CVE-2024-4068"})
		require.NoError(t, err)
		assert.True(t, got["CVE-2023-4911"].KEV)
		assert.InDelta(t, 0.84123, got["CVE-2023-4911"].EPSS, 1e-9)
		assert.False(t, got["CVE-2024-0727"].KEV)
		assert.True(t, got["CVE-2021-44228"].KEV)
		assert.NotContains(t, got, "CVE-1999-0001", "nobody has it, so it is not cached")
		assert.NotContains(t, got, "CVE-2024-4068")

		st, err := CurrentIntelState()
		require.NoError(t, err)
		assert.Equal(t, 4, st.Entries, "the KEV entry without an EPSS row is cached too")
		assert.Equal(t, 3, st.KEVEntries)
		assert.False(t, st.UpdatedAt.IsZero())
		assert.False(t, st.LastAttempt.IsZero())
		assert.Empty(t, st.LastError)
	})

	t.Run("a failing EPSS feed leaves the cache and still applies KEV", func(t *testing.T) {
		setupTestDB(t)
		seedScanWithCVEs(t, "a:1", "CVE-2023-4911")
		fakeFeeds(t, serveFeeds(okEPSS, okKEV))
		require.True(t, RefreshIntel(context.Background()).EPSS.OK)

		fakeFeeds(t, serveFeeds(fail, okKEV))
		res := RefreshIntel(context.Background())
		assert.False(t, res.EPSS.OK)
		assert.Contains(t, res.EPSS.Error, "HTTP 500")
		assert.True(t, res.KEV.OK)
		got, _ := LoadIntel([]string{"CVE-2023-4911"})
		assert.InDelta(t, 0.84123, got["CVE-2023-4911"].EPSS, 1e-9, "the last good score is still there")

		st, _ := CurrentIntelState()
		assert.Contains(t, st.LastError, "HTTP 500")
	})

	t.Run("a failing KEV feed does not stop EPSS", func(t *testing.T) {
		setupTestDB(t)
		seedScanWithCVEs(t, "a:1", "CVE-2023-4911")
		fakeFeeds(t, serveFeeds(okEPSS, fail))
		res := RefreshIntel(context.Background())
		assert.False(t, res.KEV.OK)
		assert.True(t, res.EPSS.OK)
		got, _ := LoadIntel([]string{"CVE-2023-4911"})
		assert.False(t, got["CVE-2023-4911"].KEV)
		assert.InDelta(t, 0.84123, got["CVE-2023-4911"].EPSS, 1e-9)
	})

	t.Run("garbage feeds change nothing", func(t *testing.T) {
		setupTestDB(t)
		seedScanWithCVEs(t, "a:1", "CVE-2023-4911")
		fakeFeeds(t, serveFeeds(
			func() (*http.Response, error) { return respond(200, []byte("<html>captive portal</html>")), nil },
			func() (*http.Response, error) { return respond(200, []byte("<html>captive portal</html>")), nil },
		))
		res := RefreshIntel(context.Background())
		assert.False(t, res.EPSS.OK)
		assert.False(t, res.KEV.OK)
		st, _ := CurrentIntelState()
		assert.Zero(t, st.Entries)
	})

	t.Run("a stale KEV flag is dropped when the catalog no longer lists the CVE", func(t *testing.T) {
		setupTestDB(t)
		seedScanWithCVEs(t, "a:1", "CVE-2023-4911")
		fakeFeeds(t, serveFeeds(okEPSS, okKEV))
		RefreshIntel(context.Background())
		smaller := []byte(`{"catalogVersion":"2","vulnerabilities":[{"cveID":"CVE-2026-139934"}]}`)
		fakeFeeds(t, serveFeeds(okEPSS, func() (*http.Response, error) { return respond(200, smaller), nil }))
		RefreshIntel(context.Background())
		got, _ := LoadIntel([]string{"CVE-2023-4911"})
		assert.False(t, got["CVE-2023-4911"].KEV)
	})

	t.Run("a database error is reported, not hidden", func(t *testing.T) {
		setupTestDB(t)
		require.NoError(t, db.GormDB.Migrator().DropTable(&db.ImageScanResult{}))
		fakeFeeds(t, serveFeeds(okEPSS, okKEV))
		res := RefreshIntel(context.Background())
		assert.False(t, res.EPSS.OK)
		assert.False(t, res.KEV.OK)
		assert.Contains(t, res.EPSS.Error, "could not read the stored scan results")
	})
}

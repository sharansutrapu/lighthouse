package backup

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/api/option"

	"lighthouse/db"
)

type covObj struct {
	data []byte
	mod  time.Time
}

// covBlobServer is a tiny in-memory object server speaking just enough of the
// S3, GCS and Azure Blob wire protocols for the provider adapters.
type covBlobServer struct {
	mu      sync.Mutex
	objects map[string]covObj // "bucket/key"
	fail    int               // status returned for every request when non-zero
	srv     *httptest.Server
	proto   string
}

func covNewBlobServer(t *testing.T, proto string) *covBlobServer {
	t.Helper()
	b := &covBlobServer{objects: map[string]covObj{}, proto: proto}
	b.srv = httptest.NewServer(http.HandlerFunc(b.serve))
	t.Cleanup(b.srv.Close)
	return b
}

func (b *covBlobServer) put(bucket, key string, data []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.objects[bucket+"/"+key] = covObj{data: append([]byte(nil), data...), mod: time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)}
}

func (b *covBlobServer) get(bucket, key string) ([]byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	o, ok := b.objects[bucket+"/"+key]
	return o.data, ok
}

func (b *covBlobServer) keys(bucket, prefix string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for k := range b.objects {
		if rest, ok := strings.CutPrefix(k, bucket+"/"); ok && strings.HasPrefix(rest, prefix) {
			out = append(out, rest)
		}
	}
	sort.Strings(out)
	return out
}

func (b *covBlobServer) errorBody(w http.ResponseWriter, status int, code string) {
	switch b.proto {
	case "s3":
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(status)
		fmt.Fprintf(w, `<?xml version="1.0"?><Error><Code>%s</Code><Message>%s</Message><Resource>/</Resource><RequestId>1</RequestId></Error>`, code, code)
	case "azure":
		w.Header().Set("Content-Type", "application/xml")
		w.Header().Set("x-ms-error-code", code)
		w.WriteHeader(status)
		fmt.Fprintf(w, `<?xml version="1.0"?><Error><Code>%s</Code><Message>%s</Message></Error>`, code, code)
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"error":{"code":%d,"message":"%s"}}`, status, code)
	}
}

func (b *covBlobServer) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if b.fail != 0 {
		b.errorBody(w, b.fail, "AccessDenied")
		return
	}
	switch b.proto {
	case "s3":
		b.serveS3(w, r, body)
	case "gcs":
		b.serveGCS(w, r, body)
	default:
		b.serveAzure(w, r, body)
	}
}

func (b *covBlobServer) lastModified(o covObj) string { return o.mod.Format(http.TimeFormat) }

// covDecodeAWSChunked strips the aws-chunked framing minio uses for signed
// streaming uploads over plain HTTP.
func covDecodeAWSChunked(body []byte) []byte {
	var out []byte
	for len(body) > 0 {
		line, rest, ok := strings.Cut(string(body), "\r\n")
		if !ok {
			break
		}
		sizeHex, _, _ := strings.Cut(line, ";")
		var n int
		if _, err := fmt.Sscanf(sizeHex, "%x", &n); err != nil || n == 0 {
			break
		}
		out = append(out, rest[:n]...)
		body = []byte(rest[n+2:])
	}
	return out
}

func (b *covBlobServer) serveS3(w http.ResponseWriter, r *http.Request, body []byte) {
	path := strings.TrimPrefix(r.URL.Path, "/")
	bucket, key, _ := strings.Cut(path, "/")
	switch {
	case r.Method == http.MethodGet && key == "":
		type content struct {
			Key          string
			LastModified string
			ETag         string
			Size         int
		}
		var res struct {
			XMLName     xml.Name `xml:"ListBucketResult"`
			Name        string
			IsTruncated bool
			Contents    []content
		}
		res.Name = bucket
		for _, k := range b.keys(bucket, r.URL.Query().Get("prefix")) {
			d, _ := b.get(bucket, k)
			res.Contents = append(res.Contents, content{Key: k, LastModified: "2026-03-04T05:06:07.000Z", ETag: `"x"`, Size: len(d)})
		}
		w.Header().Set("Content-Type", "application/xml")
		_ = xml.NewEncoder(w).Encode(res)
	case r.Method == http.MethodPut:
		if strings.HasPrefix(r.Header.Get("X-Amz-Content-Sha256"), "STREAMING-") {
			body = covDecodeAWSChunked(body)
		}
		b.put(bucket, key, body)
		w.Header().Set("ETag", `"fixture"`)
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		d, ok := b.get(bucket, key)
		if !ok {
			b.errorBody(w, http.StatusNotFound, "NoSuchKey")
			return
		}
		w.Header().Set("ETag", `"fixture"`)
		w.Header().Set("Last-Modified", b.lastModified(covObj{mod: time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)}))
		w.Header().Set("Content-Length", fmt.Sprint(len(d)))
		if r.Method == http.MethodGet {
			_, _ = w.Write(d)
		}
	case r.Method == http.MethodDelete:
		b.mu.Lock()
		delete(b.objects, bucket+"/"+key)
		b.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		b.errorBody(w, http.StatusBadRequest, "BadRequest")
	}
}

func (b *covBlobServer) serveAzure(w http.ResponseWriter, r *http.Request, body []byte) {
	path := strings.TrimPrefix(r.URL.Path, "/")
	container, blob, _ := strings.Cut(path, "/")
	q := r.URL.Query()
	switch {
	case r.Method == http.MethodGet && q.Get("comp") == "list":
		var sb strings.Builder
		sb.WriteString(`<?xml version="1.0" encoding="utf-8"?><EnumerationResults ServiceEndpoint="http://x/" ContainerName="` + container + `"><Blobs>`)
		for _, k := range b.keys(container, q.Get("prefix")) {
			d, _ := b.get(container, k)
			fmt.Fprintf(&sb, `<Blob><Name>%s</Name><Properties><Last-Modified>Wed, 04 Mar 2026 05:06:07 GMT</Last-Modified><Content-Length>%d</Content-Length></Properties></Blob>`, k, len(d))
		}
		sb.WriteString(`</Blobs><NextMarker /></EnumerationResults>`)
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, sb.String())
	case r.Method == http.MethodPut:
		b.put(container, blob, body)
		w.Header().Set("ETag", `"0x1"`)
		w.Header().Set("Last-Modified", "Wed, 04 Mar 2026 05:06:07 GMT")
		w.WriteHeader(http.StatusCreated)
	case r.Method == http.MethodGet:
		d, ok := b.get(container, blob)
		if !ok {
			b.errorBody(w, http.StatusNotFound, "BlobNotFound")
			return
		}
		w.Header().Set("ETag", `"0x1"`)
		w.Header().Set("Last-Modified", "Wed, 04 Mar 2026 05:06:07 GMT")
		w.Header().Set("x-ms-blob-type", "BlockBlob")
		w.Header().Set("Content-Length", fmt.Sprint(len(d)))
		_, _ = w.Write(d)
	case r.Method == http.MethodDelete:
		if _, ok := b.get(container, blob); !ok {
			b.errorBody(w, http.StatusNotFound, "BlobNotFound")
			return
		}
		b.mu.Lock()
		delete(b.objects, container+"/"+blob)
		b.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	default:
		b.errorBody(w, http.StatusBadRequest, "BadRequest")
	}
}

func (b *covBlobServer) serveGCS(w http.ResponseWriter, r *http.Request, body []byte) {
	p := r.URL.Path
	switch {
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/upload/storage/v1/b/"):
		bucket := strings.Split(strings.TrimPrefix(p, "/upload/storage/v1/b/"), "/")[0]
		_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil {
			b.errorBody(w, http.StatusBadRequest, "bad content type")
			return
		}
		mr := multipart.NewReader(strings.NewReader(string(body)), params["boundary"])
		var meta struct{ Name string }
		var data []byte
		for i := 0; ; i++ {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			chunk, _ := io.ReadAll(part)
			if i == 0 {
				_ = json.Unmarshal(chunk, &meta)
			} else {
				data = chunk
			}
		}
		b.put(bucket, meta.Name, data)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"name": meta.Name, "bucket": bucket, "size": fmt.Sprint(len(data))})
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/storage/v1/b/") && strings.HasSuffix(strings.TrimSuffix(p, "/"), "/o"):
		bucket := strings.Split(strings.TrimPrefix(p, "/storage/v1/b/"), "/")[0]
		var items []map[string]interface{}
		for _, k := range b.keys(bucket, r.URL.Query().Get("prefix")) {
			d, _ := b.get(bucket, k)
			items = append(items, map[string]interface{}{"name": k, "size": fmt.Sprint(len(d)), "updated": "2026-03-04T05:06:07Z"})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"items": items})
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/storage/v1/b/"):
		rest := strings.TrimPrefix(p, "/storage/v1/b/")
		bucket, key, _ := strings.Cut(rest, "/o/")
		key, _ = url.PathUnescape(key)
		if _, ok := b.get(bucket, key); !ok {
			b.errorBody(w, http.StatusNotFound, "not found")
			return
		}
		b.mu.Lock()
		delete(b.objects, bucket+"/"+key)
		b.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet:
		// Object download: /<bucket>/<object> (XML API) or the JSON media link.
		rest := strings.TrimPrefix(p, "/")
		if strings.HasPrefix(rest, "storage/v1/b/") {
			rest = strings.TrimPrefix(rest, "storage/v1/b/")
			rest = strings.Replace(rest, "/o/", "/", 1)
		}
		bucket, key, _ := strings.Cut(rest, "/")
		key, _ = url.PathUnescape(key)
		d, ok := b.get(bucket, key)
		if !ok {
			b.errorBody(w, http.StatusNotFound, "not found")
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(d)))
		_, _ = w.Write(d)
	default:
		b.errorBody(w, http.StatusBadRequest, "bad request")
	}
}

func covWriteFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "payload.bin")
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	return p
}

// covObjectStoreRoundTrip drives one provider through upload, list, download
// and delete against a covBlobServer.
func covObjectStoreRoundTrip(t *testing.T, store ObjectStore, srv *covBlobServer, bucket string) {
	t.Helper()
	c := context.Background()
	require.NoError(t, store.Upload(c, bucket, "lighthouse_backup_one.tar.gz", covWriteFile(t, "payload-one")))
	require.NoError(t, store.Upload(c, bucket, "other/two.txt", covWriteFile(t, "two")))
	got, ok := srv.get(bucket, "lighthouse_backup_one.tar.gz")
	require.True(t, ok)
	assert.Equal(t, "payload-one", string(got))

	listed, err := store.List(c, bucket, "lighthouse_")
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, "lighthouse_backup_one.tar.gz", listed[0].Key)
	assert.EqualValues(t, len("payload-one"), listed[0].Size)
	assert.False(t, listed[0].ModTime.IsZero())

	all, err := store.List(c, bucket, "")
	require.NoError(t, err)
	assert.Len(t, all, 2)

	dst := filepath.Join(t.TempDir(), "dl")
	require.NoError(t, store.Download(c, bucket, "lighthouse_backup_one.tar.gz", dst))
	data, err := os.ReadFile(dst)
	require.NoError(t, err)
	assert.Equal(t, "payload-one", string(data))

	missing := filepath.Join(t.TempDir(), "missing")
	assert.Error(t, store.Download(c, bucket, "lighthouse_backup_nope.tar.gz", missing))
	_, statErr := os.Stat(missing)
	assert.True(t, os.IsNotExist(statErr), "a failed download leaves no file behind")

	require.NoError(t, store.Delete(c, bucket, "other/two.txt"))
	assert.Equal(t, []string{"lighthouse_backup_one.tar.gz"}, srv.keys(bucket, ""))

	// Failing server: every operation reports the error instead of pretending.
	srv.fail = http.StatusForbidden
	defer func() { srv.fail = 0 }()
	assert.Error(t, store.Upload(c, bucket, "lighthouse_backup_x.tar.gz", covWriteFile(t, "x")))
	_, err = store.List(c, bucket, "")
	assert.Error(t, err)
	assert.Error(t, store.Download(c, bucket, "lighthouse_backup_one.tar.gz", filepath.Join(t.TempDir(), "dl2")))
	assert.Error(t, store.Delete(c, bucket, "lighthouse_backup_one.tar.gz"))
}

func TestCovS3Provider_AgainstFakeServer(t *testing.T) {
	srv := covNewBlobServer(t, "s3")
	p, err := NewS3Provider(srv.srv.URL, "AKIAFAKE", "secretfake", "us-east-1")
	require.NoError(t, err)
	covObjectStoreRoundTrip(t, p, srv, "bkt")
	assert.Error(t, p.Upload(context.Background(), "bkt", "k", filepath.Join(t.TempDir(), "absent")))
}

func TestCovS3Provider_ListStopsAtTheObjectCap(t *testing.T) {
	srv := covNewBlobServer(t, "s3")
	for i := 0; i < 5; i++ {
		srv.put("bkt", fmt.Sprintf("lighthouse_backup_%d", i), []byte("x"))
	}
	p, err := NewS3Provider(srv.srv.URL, "a", "b", "us-east-1")
	require.NoError(t, err)
	got, err := p.List(context.Background(), "bkt", "lighthouse_")
	require.NoError(t, err)
	assert.Len(t, got, 5)
}

func TestCovGCSProvider_AgainstFakeServer(t *testing.T) {
	srv := covNewBlobServer(t, "gcs")
	t.Setenv("STORAGE_EMULATOR_HOST", strings.TrimPrefix(srv.srv.URL, "http://"))
	prev := gcsTestOptions
	gcsTestOptions = func() []option.ClientOption { return []option.ClientOption{option.WithoutAuthentication()} }
	t.Cleanup(func() { gcsTestOptions = prev })

	p, err := NewGCSProvider(context.Background(), "ignored in tests")
	require.NoError(t, err)
	covObjectStoreRoundTrip(t, p, srv, "bkt")
	assert.Error(t, p.Upload(context.Background(), "bkt", "k", filepath.Join(t.TempDir(), "absent")))
}

func TestCovAzureProvider_AgainstFakeServer(t *testing.T) {
	srv := covNewBlobServer(t, "azure")
	client, err := azblob.NewClientWithNoCredential(srv.srv.URL+"/", nil)
	require.NoError(t, err)
	covObjectStoreRoundTrip(t, &AzureProvider{client: client}, srv, "ctr")
}

func TestCovAzureProvider_ValidCredentialsBuildAClientWithoutNetwork(t *testing.T) {
	p, err := NewAzureProvider(" mystorage01 ", "dGVzdC1rZXk=")
	require.NoError(t, err)
	require.NotNil(t, p.client)
	for _, bad := range []string{"", "AB", "has-dash", strings.Repeat("a", 25), "UPPER"} {
		_, err := NewAzureProvider(bad, "dGVzdC1rZXk=")
		assert.Error(t, err, bad)
	}
}

func TestCovS3Provider_RejectsMalformedEndpoints(t *testing.T) {
	_, err := NewS3Provider("https://host.example/with/path", "a", "b", "r")
	assert.Error(t, err)
	_, _, err = StoreFromSettings(context.Background(), db.Setting{BackupProvider: "s3", BackupEndpoint: "https://host.example/with/path"}, "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to initialize provider s3")
}

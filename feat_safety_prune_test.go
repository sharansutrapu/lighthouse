package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/api/types/image"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const pruneMB = 1_000_000

// pruneEnv sets up a daemon with one of everything a clean-up cares about:
// stopped, kept, running and platform containers; used, young, kept and
// unused images, volumes and build cache.
func pruneEnv(t *testing.T) *safetyDocker {
	t.Helper()
	opsTestEnv(t)
	prevKey, prevClock := SECRET_KEY, pruneClock
	SECRET_KEY = []byte("0123456789abcdef0123456789abcdef")
	t.Cleanup(func() { SECRET_KEY, pruneClock = prevKey, prevClock })

	now := time.Now()
	ago := func(h int) string { return now.Add(-time.Duration(h) * time.Hour).UTC().Format(time.RFC3339) }
	unix := func(h int) int64 { return now.Add(-time.Duration(h) * time.Hour).Unix() }

	d := newSafetyDocker(t)
	d.Containers = []map[string]interface{}{
		fakeContainer("c-run", "api", "api:1", "running", map[string]interface{}{
			"ImageID": "sha256:img-api", "Created": unix(100),
			"Mounts": []map[string]interface{}{{"Type": "volume", "Name": "vol-used", "Destination": "/data"}, {"Type": "bind", "Source": "/srv", "Destination": "/srv"}}}),
		fakeContainer("c-old", "old-job", "job:1", "exited", map[string]interface{}{
			"ImageID": "sha256:img-job", "SizeRw": 5 * pruneMB, "Created": unix(200), "Status": "Exited (0) 3 days ago",
			"Labels": map[string]string{"com.docker.compose.project": "jobs", "lighthouse.owner": "ops-team"}}),
		fakeContainer("c-web", "web", "nginx", "exited", map[string]interface{}{"ImageID": "sha256:img-nginx", "SizeRw": 1 * pruneMB, "Created": unix(50)}),
		fakeContainer("c-keep", "keepme", "nginx", "exited", map[string]interface{}{"ImageID": "sha256:img-nginx", "SizeRw": 9 * pruneMB, "Labels": map[string]string{"lighthouse.keep": "true"}}),
		fakeContainer("c-self", "lighthouse", "lighthouse:latest", "exited", map[string]interface{}{"ImageID": "sha256:img-lh", "SizeRw": 2 * pruneMB}),
		fakeContainer("c-new", "never-started", "nginx", "created", map[string]interface{}{"ImageID": "sha256:img-nginx"}),
	}
	d.Images = []map[string]interface{}{
		{"Id": "sha256:img-api", "ParentId": "", "RepoTags": []string{"api:1"}, "RepoDigests": []string{}, "Created": unix(100), "Size": 80 * pruneMB, "SharedSize": -1, "Containers": 1},
		{"Id": "sha256:img-job", "ParentId": "", "RepoTags": []string{"job:1"}, "RepoDigests": []string{}, "Created": unix(200), "Size": 70 * pruneMB, "SharedSize": -1, "Containers": -1},
		{"Id": "sha256:dangling-old", "ParentId": "", "RepoTags": []string{"<none>:<none>"}, "RepoDigests": []string{}, "Created": unix(72), "Size": 100 * pruneMB, "SharedSize": -1, "Containers": 0},
		{"Id": "sha256:dangling-new", "ParentId": "", "RepoTags": []string{}, "RepoDigests": []string{}, "Created": unix(1), "Size": 60 * pruneMB, "SharedSize": -1, "Containers": 0},
		{"Id": "sha256:unused-tagged", "ParentId": "", "RepoTags": []string{"old:1", "old:latest"}, "RepoDigests": []string{}, "Created": unix(240), "Size": 50 * pruneMB, "SharedSize": -1, "Containers": 0},
		{"Id": "sha256:keep-img", "ParentId": "", "RepoTags": []string{}, "RepoDigests": []string{}, "Created": unix(300), "Size": 40 * pruneMB, "SharedSize": -1, "Containers": 0, "Labels": map[string]string{"lighthouse.keep": "true"}},
	}
	vol := func(name, created string, size int, labels map[string]string, refs int) map[string]interface{} {
		return map[string]interface{}{"Name": name, "Driver": "local", "Mountpoint": "/var/lib/docker/volumes/" + name, "CreatedAt": created, "Labels": labels, "Scope": "local",
			"UsageData": map[string]interface{}{"RefCount": refs, "Size": size}}
	}
	d.Volumes = []map[string]interface{}{
		vol("vol-used", ago(500), 10*pruneMB, nil, 1),
		vol("vol-old", ago(240), 20*pruneMB, map[string]string{"com.docker.compose.project": "legacy"}, 0),
		vol("vol-old2", ago(48), 1*pruneMB, nil, 0),
		vol("vol-new", ago(1), 5*pruneMB, nil, 0),
		vol("vol-keep", ago(900), 7*pruneMB, map[string]string{"lighthouse.keep": "true"}, 0),
		vol("vol-stack", ago(900), 8*pruneMB, map[string]string{"com.docker.compose.project": "shop"}, 0),
		vol("vol-badtime", "", 3*pruneMB, nil, 0),
	}
	d.BuildCache = []map[string]interface{}{
		{"ID": "bc1", "Type": "regular", "Description": "RUN make all", "InUse": false, "Shared": false, "Size": 30 * pruneMB, "CreatedAt": ago(100), "LastUsedAt": ago(90), "UsageCount": 3},
		{"ID": "bc2", "Type": "regular", "Description": "COPY . .", "InUse": true, "Shared": false, "Size": 4 * pruneMB, "CreatedAt": ago(2), "UsageCount": 1},
	}
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "shop", ComposeContent: "services: {}"}).Error)
	return d
}

func pruneIDs(items []pruneItem, protected bool) []string {
	var out []string
	for _, it := range items {
		if it.Protected == protected {
			out = append(out, it.ID)
		}
	}
	return out
}

func previewAs(t *testing.T, d *safetyDocker, who *UserClaims, query string) (int, prunePreview, []byte) {
	t.Helper()
	code, body := safetyREST(t, handleGETPrunePreview(d.Client), http.MethodGet, "/system/prune/preview?"+query, "", who, nil)
	var p prunePreview
	if code == http.StatusOK {
		require.NoError(t, json.Unmarshal(body, &p), string(body))
	}
	return code, p, body
}

const everything = "containers=1&images=1&all=1&volumes=1&build_cache=1"

func TestPrunePreview_ListsExactlyWhatWouldGoAndWhatIsProtected(t *testing.T) {
	d := pruneEnv(t)
	code, p, body := previewAs(t, d, adminViewer(), everything)
	require.Equal(t, http.StatusOK, code, string(body))

	t.Run("stopped containers", func(t *testing.T) {
		c := p.Containers
		require.NotNil(t, c)
		assert.True(t, c.Selected)
		assert.True(t, c.Exact, "containers are deleted exactly as listed")
		assert.Equal(t, []string{"c-old", "c-web", "c-new"}, pruneIDs(c.Items, false), "largest first; the running container is not listed at all")
		assert.ElementsMatch(t, []string{"c-keep", "c-self"}, pruneIDs(c.Items, true))
		assert.Equal(t, 3, c.Count)
		assert.EqualValues(t, 6*pruneMB, c.SizeBytes)
		assert.Equal(t, 2, c.ProtectedCount)
		assert.EqualValues(t, 11*pruneMB, c.ProtectedBytes)

		old := c.Items[0]
		assert.Equal(t, "old-job", old.Name)
		assert.Equal(t, "jobs", old.Project)
		assert.Equal(t, "ops-team", old.Owner)
		assert.Contains(t, old.Detail, "Exited (0) 3 days ago")
		assert.Greater(t, old.AgeSeconds, int64(190*3600), "age comes from the creation time")
		reasons := map[string][]string{}
		for _, it := range c.Items {
			reasons[it.Name] = it.Reasons
		}
		assert.Equal(t, []string{protectKeepLabel}, reasons["keepme"])
		assert.Equal(t, []string{protectPlatform}, reasons["lighthouse"], "never the platform container, even for an administrator")
	})

	t.Run("images", func(t *testing.T) {
		c := p.Images
		require.NotNil(t, c)
		assert.False(t, c.Exact, "Docker's own prune does the work, so this is an estimate")
		assert.Equal(t, []string{"sha256:dangling-old", "sha256:unused-tagged"}, pruneIDs(c.Items, false))
		assert.EqualValues(t, 150*pruneMB, c.SizeBytes)
		reasons := map[string][]string{}
		for _, it := range c.Items {
			reasons[it.ID] = it.Reasons
		}
		assert.Equal(t, []string{protectInUse}, reasons["sha256:img-api"], "used by a running container")
		assert.Equal(t, []string{protectInUse}, reasons["sha256:img-job"], "used by a stopped container")
		assert.Equal(t, []string{protectYoung}, reasons["sha256:dangling-new"])
		assert.Equal(t, []string{protectKeepLabel}, reasons["sha256:keep-img"])
		var tagged pruneItem
		for _, it := range c.Items {
			if it.ID == "sha256:unused-tagged" {
				tagged = it
			}
		}
		assert.Equal(t, "old:1", tagged.Name)
		assert.Equal(t, "2 tags", tagged.Detail)
	})

	t.Run("volumes", func(t *testing.T) {
		c := p.Volumes
		require.NotNil(t, c)
		assert.True(t, c.Exact)
		assert.Equal(t, []string{"vol-old", "vol-old2"}, pruneIDs(c.Items, false))
		assert.EqualValues(t, 21*pruneMB, c.SizeBytes)
		reasons := map[string][]string{}
		projects := map[string]string{}
		for _, it := range c.Items {
			reasons[it.ID] = it.Reasons
			projects[it.ID] = it.Project
		}
		assert.Equal(t, []string{protectInUse}, reasons["vol-used"], "mounted by a container")
		assert.Equal(t, []string{protectYoung}, reasons["vol-new"])
		assert.Equal(t, []string{protectKeepLabel}, reasons["vol-keep"])
		assert.Equal(t, []string{protectStackVolume}, reasons["vol-stack"], "the volumes of a stack that is only stopped are kept")
		assert.Equal(t, []string{protectAgeUnknown}, reasons["vol-badtime"], "an age that cannot be told is not old enough")
		assert.Equal(t, "legacy", projects["vol-old"])
	})

	t.Run("build cache", func(t *testing.T) {
		c := p.BuildCache
		require.NotNil(t, c)
		assert.Equal(t, []string{"bc1"}, pruneIDs(c.Items, false))
		assert.Equal(t, []string{"bc2"}, pruneIDs(c.Items, true))
		assert.NotNil(t, c.Items[0].LastUsedAt)
	})

	assert.Equal(t, 3+2+2+1, p.TotalCount)
	assert.EqualValues(t, 6*pruneMB+150*pruneMB+21*pruneMB+30*pruneMB, p.TotalBytes)
	assert.NotEmpty(t, p.Token)
	assert.WithinDuration(t, time.Now().Add(pruneTokenTTL), p.ExpiresAt, 5*time.Second)
	assert.NotEmpty(t, p.Notes)

	t.Run("without all, only untagged images are candidates", func(t *testing.T) {
		_, p, _ := previewAs(t, d, adminViewer(), "images=1")
		assert.Equal(t, []string{"sha256:dangling-old"}, pruneIDs(p.Images.Items, false))
		assert.Nil(t, p.Containers)
		assert.Nil(t, p.Volumes)
		assert.False(t, p.AllImages)
	})

	t.Run("a category that was not asked for is not scanned or listed", func(t *testing.T) {
		_, p, _ := previewAs(t, d, adminViewer(), "build_cache=true")
		assert.Nil(t, p.Containers)
		assert.Nil(t, p.Images)
		assert.NotNil(t, p.BuildCache)
	})
}

func TestPrunePreview_ParentImagesAndOversizedLists(t *testing.T) {
	now := time.Now()
	old := now.Add(-100 * time.Hour).Unix()
	items := pruneImageItems([]image.Summary{
		{ID: "sha256:parent", RepoTags: nil, Created: old, Size: 10, SharedSize: -1},
		{ID: "sha256:child", ParentID: "sha256:parent", RepoTags: []string{"child:1"}, Created: old, Size: 10, SharedSize: -1},
		{ID: "sha256:shared", RepoTags: nil, Created: old, Size: 100, SharedSize: 60},
	}, map[string]bool{}, false, now)
	require.Len(t, items, 2, "the tagged child is not a candidate without all")
	byID := map[string]pruneItem{}
	for _, it := range items {
		byID[it.ID] = it
	}
	assert.Equal(t, []string{protectParentImage}, byID["sha256:parent"].Reasons)
	assert.False(t, byID["sha256:shared"].Protected)
	assert.EqualValues(t, 40, byID["sha256:shared"].SizeBytes, "only what the image alone holds can be reclaimed")

	var cat pruneCategory
	var many []pruneItem
	for i := 0; i < maxPruneCandidatesListed+50; i++ {
		many = append(many, pruneItem{Kind: "volume", ID: fmt.Sprintf("v%04d", i), Name: fmt.Sprintf("v%04d", i), SizeBytes: int64(i)})
	}
	for i := 0; i < maxPruneProtectedListed+5; i++ {
		many = append(many, pruneItem{Kind: "volume", ID: fmt.Sprintf("p%04d", i), Protected: true, Reasons: []string{protectInUse}})
	}
	finishCategory(&cat, many, true)
	assert.True(t, cat.Truncated)
	assert.Equal(t, maxPruneCandidatesListed+50, cat.Count, "the totals count everything")
	assert.Len(t, cat.Items, maxPruneCandidatesListed+maxPruneProtectedListed)
	assert.Len(t, cat.candidates, maxPruneCandidatesListed+50, "and the token covers everything, not just what is listed")
	assert.Equal(t, "v0349", cat.Items[0].ID, "largest first")
}

func TestPrunePreview_Visibility(t *testing.T) {
	d := pruneEnv(t)
	code, p, body := previewAs(t, d, &UserClaims{ID: mcpDeleter}, everything)
	require.Equal(t, http.StatusOK, code, string(body))
	assert.Equal(t, []string{"c-web"}, pruneIDs(p.Containers.Items, false), "a restricted account only ever sees containers matching its patterns")
	assert.Empty(t, pruneIDs(p.Containers.Items, true))
	for _, hidden := range []string{"old-job", "keepme", "lighthouse", "never-started", "ops-team", "jobs"} {
		assert.NotContains(t, string(body), hidden, "a hidden container must not be learnt from the preview")
	}
}

func TestPrunePreview_Permissions(t *testing.T) {
	d := pruneEnv(t)
	code, _, _ := previewAs(t, d, nil, "containers=1")
	assert.Equal(t, http.StatusUnauthorized, code)
	for name, uid := range map[string]int{"observer": mcpObserver, "starter": mcpStarter, "health": mcpHealth, "deployer": mcpDeployer, "editor": mcpEditor} {
		code, _, body := previewAs(t, d, &UserClaims{ID: uid, IsAdmin: true, CanDelete: true}, "containers=1")
		assert.Equal(t, http.StatusForbidden, code, "%s: the account's live permissions win over the token's claims: %s", name, body)
	}
	code, _, _ = previewAs(t, d, &UserClaims{ID: mcpDeactivated, IsAdmin: true}, "containers=1")
	assert.Equal(t, http.StatusForbidden, code, "a deactivated account is refused")
	for _, uid := range []int{mcpAdmin, mcpDeleter} {
		code, _, body := previewAs(t, d, &UserClaims{ID: uid}, "containers=1")
		assert.Equal(t, http.StatusOK, code, "%d: %s", uid, body)
	}
	assert.Empty(t, d.Called("DELETE"), "a preview never changes anything")
	assert.Empty(t, d.Called("POST"))
}

func TestPrunePreview_BadRequestsAndDockerFailures(t *testing.T) {
	d := pruneEnv(t)
	for _, q := range []string{"", "containers=0", "containers=maybe", "images=false&volumes=no", "bogus=1"} {
		code, _, body := previewAs(t, d, adminViewer(), q)
		assert.Equal(t, http.StatusBadRequest, code, "%q: %s", q, body)
	}

	d.Failing["GET /system/df"] = http.StatusInternalServerError
	code, _, body := previewAs(t, d, adminViewer(), "volumes=1")
	assert.Equal(t, http.StatusBadGateway, code)
	assert.NotContains(t, string(body), "mock failure", "Docker's own error text is not echoed")
	delete(d.Failing, "GET /system/df")

	code, body = safetyREST(t, handleGETPrunePreview(nil), http.MethodGet, "/x?volumes=1", "", adminViewer(), nil)
	assert.Equal(t, http.StatusServiceUnavailable, code, string(body))

	for i := 0; i < cap(pruneSlots); i++ {
		pruneSlots <- struct{}{}
	}
	code, _, _ = previewAs(t, d, adminViewer(), "volumes=1")
	assert.Equal(t, http.StatusTooManyRequests, code, "expensive scans do not queue up")
	for i := 0; i < cap(pruneSlots); i++ {
		<-pruneSlots
	}
	code, _, _ = previewAs(t, d, adminViewer(), "volumes=1")
	assert.Equal(t, http.StatusOK, code)

	prev := SECRET_KEY
	SECRET_KEY = nil
	defer func() { SECRET_KEY = prev }()
	code, body = safetyREST(t, handleGETPrunePreview(d.Client), http.MethodGet, "/x?volumes=1", "", adminViewer(), nil)
	assert.Equal(t, http.StatusServiceUnavailable, code, "no signing key, no token: "+string(body))
}

func TestPruneToken(t *testing.T) {
	pruneEnv(t)
	claims := pruneTokenClaims{Version: 1, UserID: 7, Expires: pruneClock().Add(time.Minute).Unix(), Sets: map[string]string{pruneVolumes: pruneDigest([]string{"a", "b"})}}
	token, err := signPruneToken(claims)
	require.NoError(t, err)

	got, err := verifyPruneToken(token, 7)
	require.NoError(t, err)
	assert.Equal(t, claims.Sets, got.Sets)

	t.Run("the digest does not depend on order, and any change shows", func(t *testing.T) {
		assert.Equal(t, pruneDigest([]string{"a", "b"}), pruneDigest([]string{"b", "a"}))
		assert.NotEqual(t, pruneDigest([]string{"a", "b"}), pruneDigest([]string{"a", "b", "c"}))
		assert.NotEqual(t, pruneDigest([]string{"ab"}), pruneDigest([]string{"a", "b"}), "ids cannot be glued together")
		assert.NotEqual(t, pruneDigest(nil), pruneDigest([]string{""}))
	})

	t.Run("tampering is detected", func(t *testing.T) {
		body, sig, _ := strings.Cut(token, ".")
		forged := pruneTokenClaims{Version: 1, UserID: 7, Expires: time.Now().Add(100 * time.Hour).Unix(), Sets: map[string]string{pruneVolumes: pruneDigest([]string{"everything"})}}
		forgedBody, _ := json.Marshal(forged)
		for name, bad := range map[string]string{
			"flipped payload byte": flipByte(body) + "." + sig,
			"flipped signature":    body + "." + flipByte(sig),
			"another payload":      base64.RawURLEncoding.EncodeToString(forgedBody) + "." + sig,
			"no signature":         body,
			"empty signature":      body + ".",
			"empty":                "",
			"garbage":              "not a token",
			"only a dot":           ".",
			"only whitespace":      " \n",
			"oversized":            strings.Repeat("A", 5000) + "." + sig,
			"signature of nothing": body + "." + base64.RawURLEncoding.EncodeToString([]byte("x")),
			"extra segments":       token + ".more",
		} {
			_, err := verifyPruneToken(bad, 7)
			assert.ErrorIs(t, err, errPruneTokenInvalid, name)
		}
	})

	t.Run("it belongs to the person who previewed", func(t *testing.T) {
		_, err := verifyPruneToken(token, 8)
		assert.ErrorIs(t, err, errPruneTokenInvalid)
		_, err = verifyPruneToken(token, 0)
		assert.ErrorIs(t, err, errPruneTokenInvalid)
	})

	t.Run("it expires", func(t *testing.T) {
		real := pruneClock
		defer func() { pruneClock = real }()
		pruneClock = func() time.Time { return real().Add(2 * time.Minute) }
		_, err := verifyPruneToken(token, 7)
		assert.ErrorIs(t, err, errPruneTokenExpired)
	})

	t.Run("another secret makes it worthless", func(t *testing.T) {
		prev := SECRET_KEY
		defer func() { SECRET_KEY = prev }()
		SECRET_KEY = []byte("another-secret-another-secret-12")
		_, err := verifyPruneToken(token, 7)
		assert.ErrorIs(t, err, errPruneTokenInvalid)
	})

	t.Run("without a signing key nothing is signed or accepted", func(t *testing.T) {
		prev := SECRET_KEY
		defer func() { SECRET_KEY = prev }()
		for _, key := range [][]byte{nil, []byte("short")} {
			SECRET_KEY = key
			_, err := signPruneToken(claims)
			assert.Error(t, err)
			_, err = verifyPruneToken(token, 7)
			assert.ErrorIs(t, err, errPruneTokenInvalid)
		}
	})
}

func flipByte(s string) string {
	b := []byte(s)
	b[len(b)/2] ^= 1
	return string(b)
}

func runPrune(t *testing.T, d *safetyDocker, actor int, params map[string]string, opts RunOptions) *RunReport {
	t.Helper()
	report, err := RunOperation(context.Background(), d.Client, userActor(actor), "system.prune", params, opts)
	require.NotNil(t, report, "%v", err)
	return report
}

func previewToken(t *testing.T, d *safetyDocker, uid int, query string) string {
	t.Helper()
	code, p, body := previewAs(t, d, &UserClaims{ID: uid}, query)
	require.Equal(t, http.StatusOK, code, string(body))
	return p.Token
}

func allParams(token string) map[string]string {
	return map[string]string{"containers": "true", "images": "true", "all_images": "true", "volumes": "true", "build_cache": "true", "token": token}
}

func TestSystemPruneOperation_DeletesExactlyWhatWasPreviewed(t *testing.T) {
	d := pruneEnv(t)
	token := previewToken(t, d, mcpAdmin, everything)

	report := runPrune(t, d, mcpAdmin, allParams(token), RunOptions{})
	require.Equal(t, RunSucceeded, report.Run.Status, report.Run.Message)

	assert.ElementsMatch(t, []string{"DELETE /volumes/vol-old", "DELETE /volumes/vol-old2"}, d.Called("DELETE /volumes/"), "only the previewed volumes, by name")
	assert.ElementsMatch(t, []string{"DELETE /containers/c-old", "DELETE /containers/c-web", "DELETE /containers/c-new"}, d.Called("DELETE /containers/"))
	assert.Equal(t, []string{"api", "keepme", "lighthouse"}, d.ContainerNames(), "the running, kept and platform containers stay")
	assert.Equal(t, []string{"vol-badtime", "vol-keep", "vol-new", "vol-stack", "vol-used"}, d.VolumeNames())
	for _, call := range d.Called("DELETE /volumes/") {
		assert.NotContains(t, call, "force", "volumes are never forced")
	}

	images := d.Called("POST /images/prune")
	require.Len(t, images, 1)
	assert.Contains(t, images[0], "dangling", "the image prune is limited to untagged images unless asked")
	assert.Contains(t, images[0], "until", "and never touches anything younger than a day")
	assert.Len(t, d.Called("POST /build/prune"), 1)
	assert.Empty(t, d.Called("POST /volumes/prune"), "the blunt prune API is not used for volumes")

	assert.Contains(t, report.Result.Message, "3 containers, 2 volumes")
	deleted := report.Result.Data["deleted"].(map[string]int)
	assert.Equal(t, 2, deleted[pruneVolumes])
	assert.Equal(t, 3, deleted[pruneContainers])

	t.Run("the audit trail names every volume", func(t *testing.T) {
		var logs []db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ?", "PRUNE_VOLUME").Find(&logs).Error)
		var resources []string
		for _, l := range logs {
			resources = append(resources, l.Resource)
		}
		assert.ElementsMatch(t, []string{"Volume:vol-old", "Volume:vol-old2"}, resources)
		var opLogs []db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ?", "OP:system.prune").Find(&opLogs).Error)
		assert.Len(t, opLogs, 1)
	})

	t.Run("the token never lands in the run history", func(t *testing.T) {
		var run OperationRun
		require.NoError(t, db.GormDB.Where("op_id = ?", "system.prune").Order("id desc").First(&run).Error)
		assert.NotContains(t, run.ParamsJSON, token)
		assert.Contains(t, run.ParamsJSON, "********")
	})

	t.Run("the same token cannot be replayed once the set has changed", func(t *testing.T) {
		deletes, posts := len(d.Called("DELETE")), len(d.Called("POST"))
		again := runPrune(t, d, mcpAdmin, allParams(token), RunOptions{})
		assert.Equal(t, RunBlocked, again.Run.Status)
		assert.Contains(t, codesOf(again.Findings), "prune_candidates_changed")
		assert.Equal(t, deletes, len(d.Called("DELETE")), "no further deletes")
		assert.Equal(t, posts, len(d.Called("POST")), "and no further prunes")
	})
}

func TestSystemPruneOperation_RefusesWhenTheSetChanged(t *testing.T) {
	d := pruneEnv(t)
	token := previewToken(t, d, mcpAdmin, "volumes=1")

	created := time.Now().Add(-300 * time.Hour).UTC().Format(time.RFC3339)
	d.Volumes = append(d.Volumes, map[string]interface{}{"Name": "vol-appeared", "Driver": "local", "CreatedAt": created, "Labels": map[string]string{}, "UsageData": map[string]interface{}{"RefCount": 0, "Size": 1}})

	params := map[string]string{"volumes": "true", "token": token}
	for _, opts := range []RunOptions{{DryRun: true}, {}, {Force: true}} {
		report := runPrune(t, d, mcpAdmin, params, opts)
		assert.Equal(t, RunBlocked, report.Run.Status, "%+v", opts)
		f := wantFinding(t, report.Findings, "prune_candidates_changed", SeverityBlock)
		assert.False(t, f.Overridable, "not even an administrator may delete what was not previewed")
	}
	assert.Empty(t, d.Called("DELETE"), "nothing was deleted")

	t.Run("a volume disappearing is a change too", func(t *testing.T) {
		d := pruneEnv(t)
		token := previewToken(t, d, mcpAdmin, "volumes=1")
		d.Volumes = d.Volumes[:1]
		report := runPrune(t, d, mcpAdmin, map[string]string{"volumes": "true", "token": token}, RunOptions{})
		assert.Equal(t, RunBlocked, report.Run.Status)
		assert.Empty(t, d.Called("DELETE"))
	})

	t.Run("a candidate that becomes protected is a change too", func(t *testing.T) {
		d := pruneEnv(t)
		token := previewToken(t, d, mcpAdmin, "volumes=1")
		d.Volumes[1]["Labels"] = map[string]string{"lighthouse.keep": "true"}
		report := runPrune(t, d, mcpAdmin, map[string]string{"volumes": "true", "token": token}, RunOptions{})
		assert.Equal(t, RunBlocked, report.Run.Status)
		assert.Empty(t, d.Called("DELETE"))
	})
}

func TestSystemPruneOperation_TokenRules(t *testing.T) {
	d := pruneEnv(t)
	volumes := map[string]string{"volumes": "true"}

	t.Run("volumes need a token", func(t *testing.T) {
		for _, opts := range []RunOptions{{DryRun: true}, {}, {Force: true}} {
			report := runPrune(t, d, mcpAdmin, volumes, opts)
			assert.Equal(t, RunBlocked, report.Run.Status)
			f := wantFinding(t, report.Findings, "prune_token_required", SeverityBlock)
			assert.False(t, f.Overridable)
		}
		assert.Empty(t, d.Called("DELETE"))
	})

	t.Run("a made-up token is no better", func(t *testing.T) {
		report := runPrune(t, d, mcpAdmin, map[string]string{"volumes": "true", "token": "abc.def"}, RunOptions{})
		assert.Equal(t, RunBlocked, report.Run.Status)
		wantFinding(t, report.Findings, "prune_token_invalid", SeverityBlock)
	})

	t.Run("someone else's token", func(t *testing.T) {
		token := previewToken(t, d, mcpDeleter, "volumes=1")
		report := runPrune(t, d, mcpAdmin, map[string]string{"volumes": "true", "token": token}, RunOptions{})
		assert.Equal(t, RunBlocked, report.Run.Status)
		wantFinding(t, report.Findings, "prune_token_invalid", SeverityBlock)
	})

	t.Run("an expired token", func(t *testing.T) {
		token := previewToken(t, d, mcpAdmin, "volumes=1")
		real := pruneClock
		pruneClock = func() time.Time { return real().Add(pruneTokenTTL + time.Second) }
		defer func() { pruneClock = real }()
		report := runPrune(t, d, mcpAdmin, map[string]string{"volumes": "true", "token": token}, RunOptions{})
		assert.Equal(t, RunBlocked, report.Run.Status)
		assert.Contains(t, wantFinding(t, report.Findings, "prune_token_expired", SeverityBlock).Message, "Preview again")
		assert.Empty(t, d.Called("DELETE"))
	})

	t.Run("a token only covers what was previewed", func(t *testing.T) {
		token := previewToken(t, d, mcpAdmin, "containers=1")
		report := runPrune(t, d, mcpAdmin, map[string]string{"containers": "true", "volumes": "true", "token": token}, RunOptions{})
		assert.Equal(t, RunBlocked, report.Run.Status)
		wantFinding(t, report.Findings, "prune_token_scope", SeverityBlock)

		imagesToken := previewToken(t, d, mcpAdmin, "images=1")
		report = runPrune(t, d, mcpAdmin, map[string]string{"images": "true", "all_images": "true", "token": imagesToken}, RunOptions{})
		assert.Equal(t, RunBlocked, report.Run.Status, "a preview of untagged images does not cover all unused images")
		wantFinding(t, report.Findings, "prune_token_scope", SeverityBlock)
		assert.Empty(t, d.Called("DELETE"))
	})

	t.Run("nothing selected", func(t *testing.T) {
		report := runPrune(t, d, mcpAdmin, map[string]string{"containers": "false"}, RunOptions{})
		assert.Equal(t, RunBlocked, report.Run.Status)
		wantFinding(t, report.Findings, "prune_nothing_selected", SeverityBlock)
	})

	t.Run("parameters are validated like every operation's", func(t *testing.T) {
		_, err := RunOperation(context.Background(), d.Client, userActor(mcpAdmin), "system.prune", map[string]string{"volumes": "yes"}, RunOptions{})
		assert.ErrorIs(t, err, ErrInvalidParams)
		_, err = RunOperation(context.Background(), d.Client, userActor(mcpAdmin), "system.prune", map[string]string{"rm": "-rf"}, RunOptions{})
		assert.ErrorIs(t, err, ErrInvalidParams)
	})
}

func TestSystemPruneOperation_WhoMayRunIt(t *testing.T) {
	d := pruneEnv(t)
	for name, uid := range map[string]int{"observer": mcpObserver, "starter": mcpStarter, "health": mcpHealth, "deployer": mcpDeployer, "editor": mcpEditor, "deactivated": mcpDeactivated} {
		report := runPrune(t, d, uid, map[string]string{"build_cache": "true"}, RunOptions{})
		assert.Equal(t, RunDenied, report.Run.Status, name)
	}
	assert.Empty(t, d.Called("POST /build/prune"))

	t.Run("the server's ALLOW_DELETE switch applies to everyone but administrators", func(t *testing.T) {
		prev := CanDelete
		CanDelete = false
		defer func() { CanDelete = prev }()
		report := runPrune(t, d, mcpDeleter, map[string]string{"build_cache": "true"}, RunOptions{})
		assert.Equal(t, RunDenied, report.Run.Status)
		assert.Contains(t, report.Run.Message, "disabled on this server")
		report = runPrune(t, d, mcpAdmin, map[string]string{"build_cache": "true"}, RunOptions{})
		assert.Equal(t, RunSucceeded, report.Run.Status)
	})

	t.Run("a restricted account clears only the containers it may see", func(t *testing.T) {
		report := runPrune(t, d, mcpDeleter, map[string]string{"containers": "true"}, RunOptions{})
		require.Equal(t, RunSucceeded, report.Run.Status, report.Run.Message)
		assert.Equal(t, []string{"DELETE /containers/c-web"}, d.Called("DELETE /containers/"))
	})

	t.Run("no Docker, no clean-up", func(t *testing.T) {
		report, err := RunOperation(context.Background(), nil, userActor(mcpAdmin), "system.prune", map[string]string{"build_cache": "true"}, RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, RunDenied, report.Run.Status)
		require.NotNil(t, report.Denial)
		assert.Equal(t, http.StatusServiceUnavailable, report.Denial.Status)
	})
}

func TestSystemPruneOperation_PartialFailuresAndDryRun(t *testing.T) {
	d := pruneEnv(t)
	token := previewToken(t, d, mcpAdmin, "volumes=1&containers=1")

	t.Run("a dry run describes the plan and changes nothing", func(t *testing.T) {
		report := runPrune(t, d, mcpAdmin, map[string]string{"volumes": "true", "containers": "true", "token": token}, RunOptions{DryRun: true})
		assert.Equal(t, RunDryRun, report.Run.Status)
		assert.Contains(t, report.Plan, "3 containers")
		assert.Contains(t, report.Plan, "2 volumes")
		assert.Empty(t, d.Called("DELETE"))
	})

	t.Run("a volume that became busy is reported, the rest still goes", func(t *testing.T) {
		d.VolumeBusy["vol-old"] = true
		report := runPrune(t, d, mcpAdmin, map[string]string{"volumes": "true", "containers": "true", "token": token}, RunOptions{})
		require.Equal(t, RunSucceeded, report.Run.Status, report.Run.Message)
		assert.Contains(t, report.Run.Message, "1 could not be removed")
		assert.Contains(t, report.Run.Message, "volume vol-old")
		assert.Contains(t, d.VolumeNames(), "vol-old")
		assert.NotContains(t, d.VolumeNames(), "vol-old2")
	})

	t.Run("when nothing at all could be removed the run fails", func(t *testing.T) {
		d := pruneEnv(t)
		d.Failing["POST /build/prune"] = http.StatusInternalServerError
		report, err := RunOperation(context.Background(), d.Client, userActor(mcpAdmin), "system.prune", map[string]string{"build_cache": "true"}, RunOptions{})
		require.Error(t, err)
		assert.Equal(t, RunFailed, report.Run.Status)
	})

	t.Run("without any token, containers and cache still behave like the existing prune", func(t *testing.T) {
		d := pruneEnv(t)
		report := runPrune(t, d, mcpAdmin, map[string]string{"containers": "true", "build_cache": "true"}, RunOptions{})
		require.Equal(t, RunSucceeded, report.Run.Status, report.Run.Message)
		assert.Len(t, d.Called("DELETE /containers/"), 3)
		assert.Len(t, d.Called("POST /build/prune"), 1)
	})
}

func TestSystemPruneOperation_IsRegisteredAsHighRisk(t *testing.T) {
	op, ok := GetOperation("system.prune")
	require.True(t, ok)
	assert.Equal(t, OpRiskHigh, op.Risk)
	assert.Equal(t, "system", op.Category)
	names := map[string]bool{}
	for _, p := range op.Params {
		names[p.Name] = true
	}
	for _, want := range []string{"containers", "images", "all_images", "volumes", "build_cache", "token"} {
		assert.True(t, names[want], want)
	}
}

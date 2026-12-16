package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/api/types/image"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	imgBig    = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	imgMedium = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	imgSmall  = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	imgUsed   = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	imgTagged = "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
)

// autoImageDocker is a mocked daemon with dangling images, one of them used by
// a stopped container, and a tagged image the "dangling" filter should never return.
type autoImageDocker struct {
	mu       sync.Mutex
	deleted  []string
	queries  []string
	failIDs  map[string]bool
	extra    int // additional unused dangling images
	listFail bool
	empty    bool
}

func (d *autoImageDocker) handler(req *http.Request) (*http.Response, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	p := req.URL.Path
	switch {
	case req.Method == http.MethodGet && strings.HasSuffix(p, "/images/json"):
		if d.listFail {
			return makeResponse(http.StatusInternalServerError, `{"message":"daemon is unhappy"}`), nil
		}
		d.queries = append(d.queries, req.URL.RawQuery)
		if d.empty {
			return makeResponse(http.StatusOK, `[]`), nil
		}
		items := []string{
			fmt.Sprintf(`{"Id":%q,"RepoTags":null,"Size":3000000000,"Containers":-1}`, imgBig),
			fmt.Sprintf(`{"Id":%q,"RepoTags":["<none>:<none>"],"Size":1000000000,"Containers":-1}`, imgMedium),
			fmt.Sprintf(`{"Id":%q,"RepoTags":[],"Size":5000000,"Containers":-1}`, imgSmall),
			fmt.Sprintf(`{"Id":%q,"RepoTags":null,"Size":900000000,"Containers":-1}`, imgUsed),
			fmt.Sprintf(`{"Id":%q,"RepoTags":["nginx:latest"],"Size":800000000,"Containers":-1}`, imgTagged),
		}
		for i := 0; i < d.extra; i++ {
			items = append(items, fmt.Sprintf(`{"Id":"sha256:%064d","RepoTags":null,"Size":%d,"Containers":-1}`, i, 1000+i))
		}
		return makeResponse(http.StatusOK, "["+strings.Join(items, ",")+"]"), nil
	case req.Method == http.MethodGet && strings.HasSuffix(p, "/containers/json"):
		return makeResponse(http.StatusOK, fmt.Sprintf(`[{"Id":"c1","Names":["/old-job"],"Image":"legacy","ImageID":%q,"State":"exited"}]`, imgUsed)), nil
	case req.Method == http.MethodDelete && strings.Contains(p, "/images/"):
		id := p[strings.Index(p, "/images/")+len("/images/"):]
		if d.failIDs[id] {
			return makeResponse(http.StatusConflict, `{"message":"conflict: unable to delete `+id+` (cannot be forced) - image has dependent child images"}`), nil
		}
		d.deleted = append(d.deleted, id)
		return makeResponse(http.StatusOK, fmt.Sprintf(`[{"Deleted":%q}]`, id)), nil
	}
	return makeResponse(http.StatusNotFound, `{"message":"not mocked: `+req.Method+" "+p+`"}`), nil
}

func (d *autoImageDocker) removed() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.deleted...)
}

func newAutoImageDocker(t *testing.T) (*autoImageDocker, *client.Client) {
	d := &autoImageDocker{failIDs: map[string]bool{}}
	return d, mockDockerClientWithRoundTripper(t, d.handler)
}

func TestPruneCandidates(t *testing.T) {
	images := []image.Summary{
		{ID: "sha256:small", Size: 10},
		{ID: "sha256:big", Size: 500, RepoTags: []string{"<none>:<none>"}},
		{ID: "sha256:used", Size: 900},
		{ID: "sha256:tagged", Size: 100, RepoTags: []string{"redis:7"}},
		{ID: "sha256:counted", Size: 100, Containers: 2},
		{ID: "sha256:tie-b", Size: 10},
		{ID: "sha256:digest-only", Size: 20, RepoTags: []string{}, RepoDigests: []string{"x@sha256:1"}},
	}
	plan := pruneCandidates(images, map[string]bool{"sha256:used": true})
	var ids []string
	for _, img := range plan.Remove {
		ids = append(ids, img.ID)
	}
	assert.Equal(t, []string{"sha256:big", "sha256:digest-only", "sha256:small", "sha256:tie-b"}, ids, "largest first; ties by id; never tagged or used images")
	assert.Equal(t, 2, plan.Protected, "the image a container uses and the one the daemon counts as in use")
	assert.EqualValues(t, 540, plan.totalSize())

	assert.Contains(t, plan.summary("Would remove"), "Would remove 4 dangling image(s)")
	assert.Contains(t, imagePrunePlan{Protected: 3}.summary("Would remove"), "Nothing to remove")
	assert.Equal(t, "1.5 GB", autoBytes(3<<29))
	assert.Equal(t, "512 B", autoBytes(512))
}

func TestOperationImagePruneDangling_DryRunListsExactlyWhatWouldGo(t *testing.T) {
	opsTestEnv(t)
	d, cli := newAutoImageDocker(t)

	op, ok := GetOperation("image.prune_dangling")
	require.True(t, ok, "the operation the 'clean disk' template relies on is registered")
	assert.Equal(t, "image", op.Category)
	assert.Empty(t, op.Params)

	report, err := RunOperation(context.Background(), cli, userActor(mcpAdmin), "image.prune_dangling", nil, RunOptions{DryRun: true})
	require.NoError(t, err)
	assert.Equal(t, RunDryRun, report.Run.Status)
	short := func(id string) string { return automationShortImageID(id) }
	assert.Contains(t, report.Plan, "Would remove 3 dangling image(s)")
	assert.Contains(t, report.Plan, short(imgBig))
	assert.Contains(t, report.Plan, short(imgMedium))
	assert.Contains(t, report.Plan, short(imgSmall))
	assert.NotContains(t, report.Plan, short(imgUsed), "an image a container uses is protected")
	assert.NotContains(t, report.Plan, short(imgTagged))
	assert.Contains(t, report.Plan, "1 image(s) stay because containers use them")
	require.Len(t, report.Findings, 1)
	assert.Equal(t, "prune_candidates", report.Findings[0].Code)
	assert.Equal(t, SeverityInfo, report.Findings[0].Severity)
	assert.Empty(t, d.removed(), "a dry run removes nothing")
	require.NotEmpty(t, d.queries)
	assert.Contains(t, d.queries[0], "dangling", "the daemon is asked for dangling images only")
}

func TestOperationImagePruneDangling_RemovesExactlyTheListedImages(t *testing.T) {
	opsTestEnv(t)
	d, cli := newAutoImageDocker(t)

	report, err := RunOperation(context.Background(), cli, userActor(mcpAdmin), "image.prune_dangling", nil, RunOptions{})
	require.NoError(t, err)
	require.Equal(t, RunSucceeded, report.Run.Status, report.Run.Message)
	assert.Equal(t, []string{imgBig, imgMedium, imgSmall}, d.removed())
	assert.Contains(t, report.Result.Message, "Removed 3 dangling image(s), about 3.7 GB")
	assert.EqualValues(t, 4005000000, report.Result.Data["reclaimed_bytes"])
	assert.Equal(t, "Images:dangling", report.Run.Resource)

	var audit db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", "OP:image.prune_dangling").First(&audit).Error)
	assert.Equal(t, "Success", audit.Status)

	t.Run("nothing to remove is a success that says so", func(t *testing.T) {
		quiet, quietCli := newAutoImageDocker(t)
		quiet.empty = true
		report, err := RunOperation(context.Background(), quietCli, userActor(mcpAdmin), "image.prune_dangling", nil, RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, RunSucceeded, report.Run.Status)
		assert.Contains(t, report.Result.Message, "Nothing to remove")
		assert.Empty(t, quiet.removed())
	})
}

func TestOperationImagePruneDangling_FailuresAreReportedNotHidden(t *testing.T) {
	opsTestEnv(t)

	t.Run("one image refuses to go", func(t *testing.T) {
		d, cli := newAutoImageDocker(t)
		d.failIDs[imgMedium] = true
		report, err := RunOperation(context.Background(), cli, userActor(mcpAdmin), "image.prune_dangling", nil, RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, RunSucceeded, report.Run.Status)
		assert.Equal(t, []string{imgBig, imgSmall}, d.removed())
		assert.Contains(t, report.Result.Message, "1 could not be removed")
		assert.Len(t, report.Result.Data["failed"], 1)
	})

	t.Run("every removal fails", func(t *testing.T) {
		d, cli := newAutoImageDocker(t)
		d.failIDs[imgBig], d.failIDs[imgMedium], d.failIDs[imgSmall] = true, true, true
		report, err := RunOperation(context.Background(), cli, userActor(mcpAdmin), "image.prune_dangling", nil, RunOptions{})
		require.Error(t, err)
		assert.Equal(t, RunFailed, report.Run.Status)
		assert.Contains(t, report.Run.Message, "could not remove any dangling image")
		assert.Contains(t, report.Run.Message, "dependent child images")
	})

	t.Run("the daemon cannot list images", func(t *testing.T) {
		d, cli := newAutoImageDocker(t)
		d.listFail = true
		report, err := RunOperation(context.Background(), cli, userActor(mcpAdmin), "image.prune_dangling", nil, RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, RunBlocked, report.Run.Status, "preflight refuses to start")
		require.NotEmpty(t, report.Findings)
		assert.Equal(t, "docker_unavailable", report.Findings[0].Code)
		assert.Empty(t, d.removed())
	})

	t.Run("no Docker client", func(t *testing.T) {
		report, err := RunOperation(context.Background(), nil, userActor(mcpAdmin), "image.prune_dangling", nil, RunOptions{DryRun: true})
		require.NoError(t, err)
		assert.Equal(t, RunBlocked, report.Run.Status)
	})
}

func TestOperationImagePruneDangling_IsBoundedPerRun(t *testing.T) {
	opsTestEnv(t)
	d, cli := newAutoImageDocker(t)
	d.extra = 600
	report, err := RunOperation(context.Background(), cli, userActor(mcpAdmin), "image.prune_dangling", nil, RunOptions{})
	require.NoError(t, err)
	assert.Equal(t, RunSucceeded, report.Run.Status)
	assert.Len(t, d.removed(), pruneMaxPerRun, "one run removes at most %d images; the next run continues", pruneMaxPerRun)
}

func TestOperationImagePruneDangling_Permissions(t *testing.T) {
	opsTestEnv(t)
	d, cli := newAutoImageDocker(t)

	tests := []struct {
		name string
		user int
		want string
	}{
		{"an administrator", mcpAdmin, RunDryRun},
		{"a user who may delete", mcpDeleter, RunDryRun},
		{"an observer", mcpObserver, RunDenied},
		{"a user who may only start", mcpStarter, RunDenied},
		{"a deactivated account", mcpDeactivated, RunDenied},
		{"an unknown account", mcpUnknown, RunDenied},
	}
	for _, tc := range tests {
		report, err := RunOperation(context.Background(), cli, userActor(tc.user), "image.prune_dangling", nil, RunOptions{DryRun: true})
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.want, report.Run.Status, tc.name)
	}

	t.Run("the server's ALLOW_DELETE switch applies to everyone but administrators", func(t *testing.T) {
		CanDelete = false
		report, err := RunOperation(context.Background(), cli, userActor(mcpDeleter), "image.prune_dangling", nil, RunOptions{DryRun: true})
		require.NoError(t, err)
		assert.Equal(t, RunDenied, report.Run.Status)
		assert.Contains(t, report.Run.Message, "disabled on this server")
		report, err = RunOperation(context.Background(), cli, userActor(mcpAdmin), "image.prune_dangling", nil, RunOptions{DryRun: true})
		require.NoError(t, err)
		assert.Equal(t, RunDryRun, report.Run.Status)
	})

	t.Run("the catalogue shows who may run it", func(t *testing.T) {
		CanDelete = true
		op, _ := GetOperation("image.prune_dangling")
		assert.True(t, op.Allowed(&UserClaims{IsAdmin: true}))
		assert.True(t, op.Allowed(&UserClaims{CanDelete: true}))
		assert.False(t, op.Allowed(&UserClaims{CanStart: true}))
	})
	assert.Empty(t, d.removed())
}

func TestEngine_CleanDiskRuleEndToEnd(t *testing.T) {
	opsTestEnv(t)
	d, cli := newAutoImageDocker(t)
	rig := &autoEngineRig{t: t, runner: &autoFakeRunner{}, clock: &autoTestClock{t: autoUTC(2024, 6, 1, 12, 0)}}
	rig.wire(newAutoEngine(cli))
	rig.diskTotal, rig.diskUsed = 100<<30, 90<<30
	rule := autoSeedRule(t, AutomationRule{Name: "clean disk", TriggerType: trigDiskHigh, TriggerParamsJSON: `{"percent":85}`,
		OpID: "image.prune_dangling", ParamsTemplate: `{}`, CooldownSeconds: 3600}, true, true)

	rig.tick()
	assert.Equal(t, []string{autoDecisionDryRun}, rig.decisions(rule.ID))
	assert.Contains(t, rig.logs(rule.ID)[0].Message, "Would remove 3 dangling image(s)")
	assert.Empty(t, d.removed(), "dry-run: the log says what would be removed, nothing is")

	require.NoError(t, db.GormDB.Model(&AutomationRule{}).Where("id = ?", rule.ID).Update("dry_run", false).Error)
	rig.advance(2 * time.Hour)
	rig.tick()
	assert.Equal(t, []string{autoDecisionDryRun, autoDecisionFired}, rig.decisions(rule.ID))
	assert.Equal(t, []string{imgBig, imgMedium, imgSmall}, d.removed())
	var run OperationRun
	require.NoError(t, db.GormDB.Where("op_id = ? AND dry_run = ?", "image.prune_dangling", false).First(&run).Error)
	assert.Equal(t, "automation", run.ActorKind)
	assert.Equal(t, "automation #1 clean disk", run.Via)
}

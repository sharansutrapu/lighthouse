package main

import (
	"time"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"testing"
)

func TestRaiseAttention_IsIdempotentAndRefreshes(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))

	first, err := RaiseAttention(AttentionInput{Key: "crash:web", Kind: "crash", Source: "test", Severity: AttentionHigh, Title: "web crashed", Subject: "web", SubjectKind: "container",
		Actions: []AttentionAction{{Label: "Restart", OpID: "container.restart", Params: map[string]string{"container": "web"}}}})
	require.NoError(t, err)
	assert.Equal(t, AttentionOpen, first.Status)
	assert.Equal(t, 1, first.Occurrences)

	again, err := RaiseAttention(AttentionInput{Key: "crash:web", Kind: "crash", Source: "test", Severity: AttentionCritical, Title: "web crashed 3 times", Subject: "web"})
	require.NoError(t, err)
	assert.Equal(t, first.ID, again.ID, "same key, same item")
	assert.Equal(t, 2, again.Occurrences)
	assert.Equal(t, AttentionCritical, again.Severity)
	assert.Equal(t, "web crashed 3 times", again.Title)

	var count int64
	db.GormDB.Model(&AttentionItem{}).Count(&count)
	assert.EqualValues(t, 1, count)

	actions := DecodeAttentionActions(*first)
	require.Len(t, actions, 1)
	assert.Equal(t, "container.restart", actions[0].OpID)
}

func TestRaiseAttention_Validation(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	_, err := RaiseAttention(AttentionInput{Title: "no key"})
	assert.Error(t, err)
	_, err = RaiseAttention(AttentionInput{Key: "k"})
	assert.Error(t, err)

	item, err := RaiseAttention(AttentionInput{Key: "k2", Title: "odd severity", Severity: "urgent!!"})
	require.NoError(t, err)
	assert.Equal(t, AttentionMedium, item.Severity, "an unknown severity must not sort below everything else")
}

func TestAttentionLifecycle_ResolveReopenSnooze(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	in := AttentionInput{Key: "backup:stale", Kind: "backup", Source: "test", Title: "backup is stale"}

	_, err := RaiseAttention(in)
	require.NoError(t, err)

	closed, err := ResolveAttention("backup:stale", "backup ran")
	require.NoError(t, err)
	assert.True(t, closed)
	closed, _ = ResolveAttention("backup:stale", "again")
	assert.False(t, closed, "resolving a resolved item changes nothing")
	closed, _ = ResolveAttention("never-existed", "")
	assert.False(t, closed)

	reopened, err := RaiseAttention(in)
	require.NoError(t, err)
	assert.Equal(t, AttentionOpen, reopened.Status, "a recurring problem reopens the item")
	assert.Nil(t, reopened.ResolvedAt)
	assert.Equal(t, 1, reopened.Occurrences)

	future := time.Now().Add(time.Hour)
	require.NoError(t, db.GormDB.Model(&AttentionItem{}).Where("item_key = ?", "backup:stale").
		Updates(map[string]interface{}{"status": AttentionSnoozed, "snoozed_until": future}).Error)
	snoozed, err := RaiseAttention(in)
	require.NoError(t, err)
	assert.Equal(t, AttentionSnoozed, snoozed.Status, "a snoozed item stays quiet")

	past := time.Now().Add(-time.Minute)
	require.NoError(t, db.GormDB.Model(&AttentionItem{}).Where("item_key = ?", "backup:stale").Update("snoozed_until", past).Error)
	woken, err := RaiseAttention(in)
	require.NoError(t, err)
	assert.Equal(t, AttentionOpen, woken.Status, "an expired snooze reopens")
}

func TestResolveAttentionExcept_RetiresOnlyStaleItemsOfOneDetector(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	for _, k := range []string{"posture:a", "posture:b", "posture:c"} {
		_, err := RaiseAttention(AttentionInput{Key: k, Kind: "posture", Source: "posture", Title: k})
		require.NoError(t, err)
	}
	_, err := RaiseAttention(AttentionInput{Key: "crash:x", Kind: "crash", Source: "crash", Title: "other detector"})
	require.NoError(t, err)

	n, err := ResolveAttentionExcept("posture", "posture", []string{"posture:b"}, "no longer detected")
	require.NoError(t, err)
	assert.EqualValues(t, 2, n)

	var open []AttentionItem
	require.NoError(t, db.GormDB.Where("status = ?", AttentionOpen).Order("item_key").Find(&open).Error)
	keys := []string{}
	for _, i := range open {
		keys = append(keys, i.Key)
	}
	assert.Equal(t, []string{"crash:x", "posture:b"}, keys)

	n, err = ResolveAttentionExcept("posture", "posture", nil, "all clear")
	require.NoError(t, err)
	assert.EqualValues(t, 1, n, "with an empty keep list everything of that detector closes")
}

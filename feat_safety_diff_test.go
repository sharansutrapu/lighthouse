package main

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDiffText_Basics(t *testing.T) {
	tests := []struct {
		name            string
		oldText         string
		newText         string
		wantAdded       int
		wantRemoved     int
		wantIdentical   bool
		wantNote        bool
		wantHunkCount   int
		wantFirstOldNew [2]int
	}{
		{name: "identical", oldText: "a\nb\n", newText: "a\nb\n", wantIdentical: true},
		{name: "both empty", oldText: "", newText: "", wantIdentical: true},
		{name: "line appended", oldText: "a\nb\n", newText: "a\nb\nc\n", wantAdded: 1, wantHunkCount: 1, wantFirstOldNew: [2]int{1, 1}},
		{name: "line removed", oldText: "a\nb\nc\n", newText: "a\nc\n", wantRemoved: 1, wantHunkCount: 1, wantFirstOldNew: [2]int{1, 1}},
		{name: "line replaced", oldText: "image: nginx:1.24\n", newText: "image: nginx:1.25\n", wantAdded: 1, wantRemoved: 1, wantHunkCount: 1, wantFirstOldNew: [2]int{1, 1}},
		{name: "everything new", oldText: "", newText: "a\nb\n", wantAdded: 2, wantHunkCount: 1, wantFirstOldNew: [2]int{0, 1}},
		{name: "everything gone", oldText: "a\nb\n", newText: "", wantRemoved: 2, wantHunkCount: 1, wantFirstOldNew: [2]int{1, 0}},
		{name: "only the final newline differs", oldText: "a\nb", newText: "a\nb\n", wantNote: true},
		{name: "only line endings differ", oldText: "a\r\nb\r\n", newText: "a\nb\n", wantNote: true},
		{name: "blank lines count as lines", oldText: "a\n\nb\n", newText: "a\nb\n", wantRemoved: 1, wantHunkCount: 1, wantFirstOldNew: [2]int{1, 1}},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := DiffText(tc.oldText, tc.newText)
			assert.Equal(t, tc.wantAdded, d.Added)
			assert.Equal(t, tc.wantRemoved, d.Removed)
			assert.Equal(t, tc.wantIdentical, d.Identical)
			assert.Equal(t, tc.wantNote, d.Note != "")
			assert.NotNil(t, d.Hunks, "hunks must serialise as [] rather than null")
			require.Len(t, d.Hunks, tc.wantHunkCount)
			if tc.wantHunkCount > 0 {
				assert.Equal(t, tc.wantFirstOldNew, [2]int{d.Hunks[0].OldStart, d.Hunks[0].NewStart})
			}
		})
	}
}

func numberedLines(n int, prefix string) []string {
	lines := make([]string, n)
	for i := range lines {
		lines[i] = fmt.Sprintf("%s%d", prefix, i+1)
	}
	return lines
}

func TestDiffText_HunksCarryContextAndLineNumbers(t *testing.T) {
	oldLines := numberedLines(30, "line")
	newLines := append([]string(nil), oldLines...)
	newLines[4] = "CHANGED 5"   // line 5
	newLines[24] = "CHANGED 25" // line 25, far from the first change
	oldText, newText := strings.Join(oldLines, "\n")+"\n", strings.Join(newLines, "\n")+"\n"

	d := DiffText(oldText, newText)
	require.Len(t, d.Hunks, 2, "changes more than 2*context lines apart are separate hunks")
	assert.Equal(t, 2, d.Added)
	assert.Equal(t, 2, d.Removed)

	first := d.Hunks[0]
	assert.Equal(t, 2, first.OldStart, "three lines of context before line 5")
	assert.Equal(t, 7, first.OldLines, "3 context + 1 changed + 3 context")
	assert.Equal(t, 7, first.NewLines)
	var changed []string
	for _, l := range first.Lines {
		if l.Op != DiffEqual {
			changed = append(changed, l.Op+":"+l.Text)
		}
	}
	assert.Equal(t, []string{"del:line5", "add:CHANGED 5"}, changed)

	second := d.Hunks[1]
	assert.Equal(t, 22, second.OldStart)
	assert.Equal(t, 22, second.NewStart)

	// Line numbers on every line point at the right place in each text.
	for _, h := range d.Hunks {
		for _, l := range h.Lines {
			if l.Old > 0 {
				assert.Equal(t, oldLines[l.Old-1], l.Text, "old line %d", l.Old)
			}
			if l.New > 0 && l.Op != DiffDel {
				assert.Equal(t, newLines[l.New-1], l.Text, "new line %d", l.New)
			}
		}
	}
}

func TestDiffText_NearbyChangesMergeIntoOneHunk(t *testing.T) {
	oldLines := numberedLines(20, "x")
	newLines := append([]string(nil), oldLines...)
	newLines[5], newLines[12] = "A", "B" // six unchanged lines between: exactly 2*context
	d := DiffText(strings.Join(oldLines, "\n"), strings.Join(newLines, "\n"))
	require.Len(t, d.Hunks, 1)
	assert.Equal(t, 2, d.Added)

	newLines = append([]string(nil), oldLines...)
	newLines[5], newLines[13] = "A", "B" // seven unchanged lines between
	d = DiffText(strings.Join(oldLines, "\n"), strings.Join(newLines, "\n"))
	assert.Len(t, d.Hunks, 2)
}

func lcsLength(a, b []string) int {
	dp := make([][]int, len(a)+1)
	for i := range dp {
		dp[i] = make([]int, len(b)+1)
	}
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			switch {
			case a[i-1] == b[j-1]:
				dp[i][j] = dp[i-1][j-1] + 1
			case dp[i-1][j] >= dp[i][j-1]:
				dp[i][j] = dp[i-1][j]
			default:
				dp[i][j] = dp[i][j-1]
			}
		}
	}
	return dp[len(a)][len(b)]
}

// The edit script must rebuild both texts and keep as many lines as possible.
func TestDiffEdits_ReproducesBothSidesAndIsMinimal(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	alphabet := []string{"a", "b", "c", "d", "e", ""}
	randomText := func(n int) []string {
		lines := make([]string, n)
		for i := range lines {
			lines[i] = alphabet[rng.Intn(len(alphabet))]
		}
		return lines
	}

	for i := 0; i < 300; i++ {
		a, b := randomText(rng.Intn(25)), randomText(rng.Intn(25))
		edits, approximate := diffEdits(a, b)
		require.False(t, approximate)

		var rebuiltOld, rebuiltNew []string
		equal := 0
		for _, e := range edits {
			switch e.Op {
			case DiffEqual:
				rebuiltOld, rebuiltNew = append(rebuiltOld, e.Text), append(rebuiltNew, e.Text)
				equal++
			case DiffDel:
				rebuiltOld = append(rebuiltOld, e.Text)
			case DiffAdd:
				rebuiltNew = append(rebuiltNew, e.Text)
			}
		}
		require.Equal(t, strings.Join(a, "|"), strings.Join(rebuiltOld, "|"), "old side, case %d", i)
		require.Equal(t, strings.Join(b, "|"), strings.Join(rebuiltNew, "|"), "new side, case %d", i)
		require.Equal(t, lcsLength(a, b), equal, "script must keep the longest common subsequence, case %d", i)
	}
}

func TestDiffText_HugeUnrelatedInputsFallBackToACoarseDiff(t *testing.T) {
	a, b := numberedLines(2500, "old-"), numberedLines(2500, "new-")
	d := DiffText(strings.Join(a, "\n"), strings.Join(b, "\n"))
	assert.True(t, d.Approximate)
	assert.Equal(t, 2500, d.Removed)
	assert.Equal(t, 2500, d.Added)

	// A large file with one small edit still gets an exact diff thanks to the
	// common head and tail being trimmed first.
	big := numberedLines(50000, "row-")
	edited := append([]string(nil), big...)
	edited[25000] = "edited"
	d = DiffText(strings.Join(big, "\n"), strings.Join(edited, "\n"))
	assert.False(t, d.Approximate)
	assert.Equal(t, 1, d.Added)
	assert.Equal(t, 1, d.Removed)
}

func TestDiffText_VeryLongLinesAreClipped(t *testing.T) {
	d := DiffText("", strings.Repeat("x", 10000)+"\n")
	require.Len(t, d.Hunks, 1)
	assert.LessOrEqual(t, len(d.Hunks[0].Lines[0].Text), maxDiffLineChars+len("…"))
}

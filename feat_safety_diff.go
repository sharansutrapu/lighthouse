package main

import "strings"

// A small line-based text diff used by the stack revision history. It trims the
// common head and tail, then computes a longest-common-subsequence script for
// what is left. Inputs whose middle section would need more than maxDiffCells
// table cells fall back to "everything removed, everything added" and are
// flagged Approximate, so a pathological request cannot exhaust memory.

const (
	diffContextLines = 3
	maxDiffCells     = 2_000_000
	maxDiffLineChars = 2000
)

// Diff operations carried by DiffLine.Op.
const (
	DiffEqual = "equal"
	DiffAdd   = "add"
	DiffDel   = "del"
)

// DiffLine is one line of a unified diff. Old and New are 1-based line numbers
// in the old and new text (0 when the line does not exist on that side).
type DiffLine struct {
	Op   string `json:"op"`
	Text string `json:"text"`
	Old  int    `json:"old,omitempty"`
	New  int    `json:"new,omitempty"`
}

// DiffHunk is a run of changes with its surrounding context lines.
type DiffHunk struct {
	OldStart int        `json:"old_start"`
	OldLines int        `json:"old_lines"`
	NewStart int        `json:"new_start"`
	NewLines int        `json:"new_lines"`
	Lines    []DiffLine `json:"lines"`
}

// TextDiff is the result of comparing two texts.
type TextDiff struct {
	Hunks   []DiffHunk `json:"hunks"`
	Added   int        `json:"added"`
	Removed int        `json:"removed"`
	// Identical is true when the texts are byte-for-byte equal.
	Identical bool `json:"identical"`
	// Approximate marks a coarse diff produced for inputs too large to align.
	Approximate bool `json:"approximate,omitempty"`
	// Note explains an empty diff of differing texts (line endings, final newline).
	Note string `json:"note,omitempty"`
}

// splitDiffLines splits text into lines without their terminators, treating
// CRLF and LF alike. A trailing terminator does not create an empty last line.
func splitDiffLines(text string) []string {
	if text == "" {
		return nil
	}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.TrimSuffix(text, "\n")
	return strings.Split(text, "\n")
}

func clipDiffText(s string) string {
	if len(s) <= maxDiffLineChars {
		return s
	}
	return s[:maxDiffLineChars] + "…"
}

// DiffText compares oldText with newText line by line and returns the changes
// as unified-diff style hunks with diffContextLines lines of context.
func DiffText(oldText, newText string) TextDiff {
	result := TextDiff{Hunks: []DiffHunk{}, Identical: oldText == newText}
	if result.Identical {
		return result
	}

	oldLines, newLines := splitDiffLines(oldText), splitDiffLines(newText)
	edits, approximate := diffEdits(oldLines, newLines)
	result.Approximate = approximate
	for _, e := range edits {
		switch e.Op {
		case DiffAdd:
			result.Added++
		case DiffDel:
			result.Removed++
		}
	}
	if result.Added == 0 && result.Removed == 0 {
		result.Note = "Only line endings or the final newline differ."
		return result
	}
	result.Hunks = buildHunks(edits, diffContextLines)
	return result
}

// diffEdits returns the full edit script (equal, delete and add lines in order)
// and whether it is an approximation.
func diffEdits(a, b []string) ([]DiffLine, bool) {
	prefix := 0
	for prefix < len(a) && prefix < len(b) && a[prefix] == b[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(a)-prefix && suffix < len(b)-prefix && a[len(a)-1-suffix] == b[len(b)-1-suffix] {
		suffix++
	}

	edits := make([]DiffLine, 0, len(a)+len(b))
	for i := 0; i < prefix; i++ {
		edits = append(edits, DiffLine{Op: DiffEqual, Text: a[i], Old: i + 1, New: i + 1})
	}

	midA, midB := a[prefix:len(a)-suffix], b[prefix:len(b)-suffix]
	approximate := false
	if len(midA)*len(midB) > maxDiffCells {
		approximate = true
		edits = appendReplacement(edits, midA, midB, prefix)
	} else {
		edits = appendLCSEdits(edits, midA, midB, prefix)
	}

	for i := 0; i < suffix; i++ {
		oldNo, newNo := len(a)-suffix+i, len(b)-suffix+i
		edits = append(edits, DiffLine{Op: DiffEqual, Text: a[oldNo], Old: oldNo + 1, New: newNo + 1})
	}
	return edits, approximate
}

func appendReplacement(edits []DiffLine, a, b []string, offset int) []DiffLine {
	for i, line := range a {
		edits = append(edits, DiffLine{Op: DiffDel, Text: line, Old: offset + i + 1})
	}
	for j, line := range b {
		edits = append(edits, DiffLine{Op: DiffAdd, Text: line, New: offset + j + 1})
	}
	return edits
}

// appendLCSEdits aligns a and b with a longest-common-subsequence table.
// offset is the number of lines already consumed on both sides.
func appendLCSEdits(edits []DiffLine, a, b []string, offset int) []DiffLine {
	n, m := len(a), len(b)
	if n == 0 || m == 0 {
		return appendReplacement(edits, a, b, offset)
	}

	// lcs[i*(m+1)+j] is the LCS length of a[i:] and b[j:].
	width := m + 1
	lcs := make([]int32, (n+1)*width)
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i*width+j] = lcs[(i+1)*width+j+1] + 1
			} else if lcs[(i+1)*width+j] >= lcs[i*width+j+1] {
				lcs[i*width+j] = lcs[(i+1)*width+j]
			} else {
				lcs[i*width+j] = lcs[i*width+j+1]
			}
		}
	}

	i, j := 0, 0
	for i < n && j < m {
		switch {
		case a[i] == b[j]:
			edits = append(edits, DiffLine{Op: DiffEqual, Text: a[i], Old: offset + i + 1, New: offset + j + 1})
			i++
			j++
		case lcs[(i+1)*width+j] >= lcs[i*width+j+1]:
			edits = append(edits, DiffLine{Op: DiffDel, Text: a[i], Old: offset + i + 1})
			i++
		default:
			edits = append(edits, DiffLine{Op: DiffAdd, Text: b[j], New: offset + j + 1})
			j++
		}
	}
	for ; i < n; i++ {
		edits = append(edits, DiffLine{Op: DiffDel, Text: a[i], Old: offset + i + 1})
	}
	for ; j < m; j++ {
		edits = append(edits, DiffLine{Op: DiffAdd, Text: b[j], New: offset + j + 1})
	}
	return edits
}

// buildHunks groups an edit script into hunks, merging changes that are closer
// than twice the context so that no line appears in two hunks.
func buildHunks(edits []DiffLine, context int) []DiffHunk {
	hunks := []DiffHunk{}
	n := len(edits)
	i := 0
	for i < n {
		if edits[i].Op == DiffEqual {
			i++
			continue
		}
		start := i - context
		if start < 0 {
			start = 0
		}
		end := i
		for k := i; k < n; k++ {
			if edits[k].Op != DiffEqual {
				end = k
				continue
			}
			if k-end > 2*context {
				break
			}
		}
		stop := end + context + 1
		if stop > n {
			stop = n
		}

		hunk := DiffHunk{}
		for _, e := range edits[start:stop] {
			e.Text = clipDiffText(e.Text)
			hunk.Lines = append(hunk.Lines, e)
			if e.Op != DiffAdd {
				hunk.OldLines++
			}
			if e.Op != DiffDel {
				hunk.NewLines++
			}
		}
		hunk.OldStart, hunk.NewStart = firstLineNumbers(edits, start, stop)
		hunks = append(hunks, hunk)
		i = stop
	}
	return hunks
}

// firstLineNumbers finds the old and new line number a hunk starts at. A side
// with no line in the hunk (a pure addition or deletion without context) starts
// at the line before the insertion point, as in unified diff headers ("-0,0").
func firstLineNumbers(edits []DiffLine, start, stop int) (oldStart, newStart int) {
	for _, e := range edits[start:stop] {
		if oldStart == 0 && e.Old > 0 {
			oldStart = e.Old
		}
		if newStart == 0 && e.New > 0 {
			newStart = e.New
		}
	}
	if oldStart == 0 {
		oldStart = lineBefore(edits, start, func(e DiffLine) int { return e.Old })
	}
	if newStart == 0 {
		newStart = lineBefore(edits, start, func(e DiffLine) int { return e.New })
	}
	return oldStart, newStart
}

func lineBefore(edits []DiffLine, start int, number func(DiffLine) int) int {
	for k := start - 1; k >= 0; k-- {
		if n := number(edits[k]); n > 0 {
			return n
		}
	}
	return 0
}

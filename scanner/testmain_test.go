package scanner

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/moby/moby/client"
)

// TestMain replaces everything that would reach a real Docker daemon or the
// network, so no test can pull the scanner image or export a real image.
// Tests that exercise the real implementations restore them explicitly.
func TestMain(m *testing.M) {
	EnsureTrivyDBFunc = func(context.Context) (*TrivyDBInfo, error) { return nil, nil }
	trivyDBInfoFunc = func(context.Context) (*TrivyDBInfo, error) { return nil, errNoTrivyDB }
	ImageDigestFunc = func(context.Context, *client.Client, string) string { return "" }
	GenerateSBOMFunc = func(context.Context, *client.Client, string) ([]byte, error) {
		return nil, errors.New("SBOM generation is not available in tests")
	}
	imageSaveFunc = func(context.Context, *client.Client, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("fake-image-tar")), nil
	}
	os.Exit(m.Run())
}

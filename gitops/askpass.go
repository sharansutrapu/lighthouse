package gitops

import (
	"os"
	"path/filepath"
)

// askPassScript answers git's credential prompts without the token ever
// appearing in a URL, argv or git's output: the username prompt gets
// $GIT_USERNAME, everything else (the password prompt) gets $GIT_AUTH_TOKEN.
const askPassScript = `#!/bin/sh
case "$1" in
  Username*) printf '%s\n' "${GIT_USERNAME:-oauth2}" ;;
  *) printf '%s\n' "$GIT_AUTH_TOKEN" ;;
esac
`

// writeAskPassHelper writes the GIT_ASKPASS helper into its own private
// temporary directory. It must live outside the repository work tree: `git
// clone <url> .` refuses to run in a directory that already holds files, which
// is exactly what happened when the helper was written next to the checkout.
func writeAskPassHelper() (path string, cleanup func(), err error) {
	dir, err := os.MkdirTemp("", "lighthouse-askpass-*")
	if err != nil {
		return "", func() {}, err
	}
	cleanup = func() { _ = os.RemoveAll(dir) }

	path = filepath.Join(dir, "askpass.sh")
	// The helper must be executable by git, hence 0700 (the directory is private).
	if err := os.WriteFile(path, []byte(askPassScript), 0o700); err != nil { // #nosec G306
		cleanup()
		return "", func() {}, err
	}
	return path, cleanup, nil
}

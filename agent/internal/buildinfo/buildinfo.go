// Package buildinfo carries values stamped in at link time.
package buildinfo

// Overridden via -ldflags "-X .../buildinfo.Version=...".
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"

	// UpdatePublicKey is the base64 ed25519 key that signs agent releases.
	// Empty means remote self-update is disabled for this build.
	UpdatePublicKey = ""
)

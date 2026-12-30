package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/CharitonMedia/Tremelay/tools/release"
)

func main() {
	var (
		bundlePath string
		releaseDir string
		want       release.BundleExpectations
	)
	flag.StringVar(&bundlePath, "bundle", "", "path to exported Sigstore v0.3 provenance bundle")
	flag.StringVar(&releaseDir, "release-dir", "", "directory containing built release artifacts")
	flag.StringVar(&want.Version, "version", "", "expected release version label")
	flag.StringVar(&want.Repo, "repo", "", "expected GitHub repository (owner/repo)")
	flag.StringVar(&want.SignerWorkflow, "signer-workflow", "", "expected signer workflow path (owner/repo/.github/workflows/file.yml)")
	flag.StringVar(&want.SourceRef, "source-ref", "", "expected git ref (e.g. refs/tags/v1.3.0)")
	flag.StringVar(&want.SourceDigest, "source-digest", "", "expected 40-hex git commit SHA")
	flag.Parse()

	if flag.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "verify-release-bundle: unexpected positional arguments: %v\n", flag.Args())
		os.Exit(2)
	}
	if bundlePath == "" || releaseDir == "" {
		fmt.Fprintln(os.Stderr, "verify-release-bundle: -bundle and -release-dir are required")
		os.Exit(2)
	}
	if err := release.ValidateBundleFile(bundlePath, releaseDir, want); err != nil {
		fmt.Fprintf(os.Stderr, "verify-release-bundle: %v\n", err)
		os.Exit(1)
	}
	expected, err := release.ExpectedReleaseFiles(want.Version)
	if err != nil {
		fmt.Fprintf(os.Stderr, "verify-release-bundle: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("verify-release-bundle: ok (%s, %d subjects verified against %s)\n", bundlePath, len(expected), releaseDir)
}

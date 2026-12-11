package cli

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/zzwong/coned-cli/internal/auth"
	"github.com/zzwong/coned-cli/internal/coned"
)

type fakeGreenButton struct {
	*fakeOpower
	t       *testing.T
	dir     string
	options coned.GreenButtonOptions
	err     error
}

func (f *fakeGreenButton) GreenButtonInspect(context.Context, auth.Session) (coned.GreenButtonMetadata, error) {
	return coned.GreenButtonMetadata{CustomerClass: "RESIDENTIAL", TimeZone: "America/New_York", BillIntervals: []string{"2026-01"}, AMIIntervals: []string{"2026-01", "2026-02"}}, f.err
}

func (f *fakeGreenButton) GreenButtonExport(_ context.Context, _ auth.Session, options coned.GreenButtonOptions) (string, error) {
	f.options = options
	if f.err != nil {
		return "", f.err
	}
	path := filepath.Join(f.dir, "spool-"+options.Format+".zip")
	file, err := os.Create(path)
	if err != nil {
		f.t.Fatal(err)
	}
	archive := zip.NewWriter(file)
	name, body := "usage.csv", "TYPE,DATE,USAGE\nElectric usage,2026-01-01,3\n"
	if options.Format == "xml" {
		name, body = "usage.xml", "<usage>synthetic</usage>"
	}
	member, err := archive.Create(name)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := member.Write([]byte(body)); err != nil {
		f.t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		f.t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		f.t.Fatal(err)
	}
	return path, nil
}

func greenButtonDeps(t *testing.T) (*fakeGreenButton, Dependencies) {
	fake := &fakeGreenButton{fakeOpower: &fakeOpower{}, t: t, dir: t.TempDir()}
	deps := opowerDeps(t, fake.fakeOpower)
	deps.Opower = fake
	return fake, deps
}

func TestGreenButtonInspectExportAndDownload(t *testing.T) {
	fake, deps := greenButtonDeps(t)
	output, err := runWithDependencies(t, deps, "", "green-button inspect")
	if err != nil || !strings.Contains(output, "bill intervals: 1") {
		t.Fatalf("output=%q err=%v", output, err)
	}
	output, err = runWithDependencies(t, deps, "", "--json green-button inspect")
	if err != nil || !strings.Contains(output, `"customer_class":"RESIDENTIAL"`) {
		t.Fatalf("output=%q err=%v", output, err)
	}
	output, err = runWithDependencies(t, deps, "", "green-button export --format json --from 2026-01-01 --to 2026-01-31")
	if err != nil || fake.options.Format != "csv" || !strings.Contains(output, `"USAGE":"3"`) {
		t.Fatalf("output=%q options=%#v err=%v", output, fake.options, err)
	}
	output, err = runWithDependencies(t, deps, "", "green-button export --format xml")
	if err != nil || output != "<usage>synthetic</usage>" {
		t.Fatalf("output=%q err=%v", output, err)
	}
	destination := filepath.Join(t.TempDir(), "usage.zip")
	output, err = runWithDependencies(t, deps, "", "green-button download --format csv --output "+destination)
	if err != nil || strings.TrimSpace(output) != destination {
		t.Fatalf("output=%q err=%v", output, err)
	}
	if info, err := os.Stat(destination); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("stat=%v err=%v", info, err)
	}
}

func TestGreenButtonValidationAndSafeErrors(t *testing.T) {
	_, deps := greenButtonDeps(t)
	for _, command := range []string{
		"green-button export --format zip",
		"green-button download --format json",
		"green-button export --from 2026-01-01",
		"green-button export --from bad --to 2026-01-01",
		"green-button export --from 2026-02-01 --to 2026-01-01",
	} {
		if _, err := runWithDependencies(t, deps, "", command); !errors.Is(err, coned.ErrProtocolChanged) {
			t.Fatalf("%q: %v", command, err)
		}
	}
	fake, deps := greenButtonDeps(t)
	fake.err = fmt.Errorf("private detail: %w", coned.ErrGreenButtonUnavailable)
	if _, err := runWithDependencies(t, deps, "", "green-button inspect"); !errors.Is(err, coned.ErrGreenButtonUnavailable) {
		t.Fatalf("error=%v", err)
	}
}

func TestGreenButtonUppercaseFormatsRemainCompatibleInBothModes(t *testing.T) {
	_, deps := greenButtonDeps(t)
	legacy, err := runWithDependencies(t, deps, "", "green-button export --format XML")
	if err != nil || legacy != "<usage>synthetic</usage>" {
		t.Fatalf("legacy uppercase export = %q err=%v", legacy, err)
	}
	legacyPath := filepath.Join(t.TempDir(), "legacy.zip")
	legacy, err = runWithDependencies(t, deps, "", "green-button download --format CSV --output "+legacyPath)
	if err != nil || strings.TrimSpace(legacy) != legacyPath {
		t.Fatalf("legacy uppercase download = %q err=%v", legacy, err)
	}

	code, stdout, stderr := executeEnvelopeForTest(t, deps, "", "green-button", "export", "--format", "XML", "--json-envelope")
	got := decodeEnvelopeForTest(t, stdout)
	data := got["data"].(map[string]any)
	if code != 0 || got["ok"] != true || data["format"] != "xml" || data["content"] != "<usage>synthetic</usage>" || stderr != "" {
		t.Fatalf("envelope uppercase export: code=%d envelope=%#v stderr=%q", code, got, stderr)
	}
	envelopePath := filepath.Join(t.TempDir(), "envelope.zip")
	code, stdout, stderr = executeEnvelopeForTest(t, deps, "", "green-button", "download", "--format", "CSV", "--output", envelopePath, "--json-envelope")
	got = decodeEnvelopeForTest(t, stdout)
	data = got["data"].(map[string]any)
	if code != 0 || got["ok"] != true || data["format"] != "csv" || data["path"] != envelopePath || stderr != "" {
		t.Fatalf("envelope uppercase download: code=%d envelope=%#v stderr=%q", code, got, stderr)
	}
}

func TestGreenButtonDownloadConflictAndForce(t *testing.T) {
	_, deps := greenButtonDeps(t)
	destinations := t.TempDir()
	destination := filepath.Join(destinations, "usage.zip")
	const existing = "existing-synthetic-zip"
	if err := os.WriteFile(destination, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := executeEnvelopeForTest(t, deps, "", "--json-envelope", "green-button", "download", "--format", "csv", "--output", destination)
	got := decodeEnvelopeForTest(t, stdout)
	if code != 1 || got["error"].(map[string]any)["code"] != "output_conflict" || stderr != "" {
		t.Fatalf("conflict code=%d envelope=%#v stderr=%q", code, got, stderr)
	}
	body, err := os.ReadFile(destination)
	if err != nil || string(body) != existing {
		t.Fatalf("existing output changed: %q err=%v", body, err)
	}

	output, err := runWithDependencies(t, deps, "", "green-button download --format csv --output "+destination+" --force")
	if err != nil || strings.TrimSpace(output) != destination {
		t.Fatalf("force download = %q, %v", output, err)
	}
	info, err := os.Stat(destination)
	if err != nil {
		t.Fatalf("force stat = %v", err)
	}
	// Windows reports only the read-only bit, so the Unix mode is not asserted there.
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("force stat = %v, want mode 600", info)
	}
	body, err = os.ReadFile(destination)
	if err != nil || string(body) == existing {
		t.Fatalf("force did not replace output: %q err=%v", body, err)
	}
	assertDirectoryEntries(t, destinations, "usage.zip")
}

// TestGreenButtonDownloadRejectsAmbiguousParentFolder covers a destination
// whose raw parent, the folder the shared writer stages in, is not filepath.Dir.
func TestGreenButtonDownloadRejectsAmbiguousParentFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Symlink creation needs a privilege there, and link/.. resolves differently.
		t.Skip("ambiguous parent folders need Unix symlink resolution")
	}
	_, deps := greenButtonDeps(t)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "other", "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	// link/.. resolves to root/other, while filepath.Dir reports root/actual.
	if err := os.Symlink(filepath.Join(root, "other", "nested"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "actual"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "other", "actual"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Build the path without cleaning: filepath.Join would drop "link/..".
	output := filepath.Join(root, "link") + "/../actual/usage.zip"
	code, stdout, stderr := executeEnvelopeForTest(t, deps, "", "--json-envelope", "green-button", "download", "--format", "csv", "--output", output)
	got := decodeEnvelopeForTest(t, stdout)
	if code != 1 || got["error"].(map[string]any)["code"] != "output_failed" || stderr != "" {
		t.Fatalf("ambiguous code=%d envelope=%#v stderr=%q", code, got, stderr)
	}
	assertDirectoryEntries(t, filepath.Join(root, "actual"))
	assertDirectoryEntries(t, filepath.Join(root, "other", "actual"))
	assertDirectoryEntries(t, filepath.Join(root, "other"), "actual", "nested")
}

// TestGreenButtonDownloadFailureLeavesFolderUnchanged asserts the full folder
// contents after a failed download rather than staging names alone.
func TestGreenButtonDownloadFailureLeavesFolderUnchanged(t *testing.T) {
	_, deps := greenButtonDeps(t)
	destinations := t.TempDir()
	// The destination folder does not exist, so nothing may be created for it.
	output := filepath.Join(destinations, "missing", "usage.zip")
	_, err := runWithDependencies(t, deps, "", "green-button download --format csv --output "+output)
	if !errors.Is(err, ErrOutputFailed) {
		t.Fatalf("download error = %v, want output failed", err)
	}
	assertDirectoryEntries(t, destinations)
}

func TestGreenButtonInspectFailureDiscardsPartialMetadata(t *testing.T) {
	fake, deps := greenButtonDeps(t)
	// The fake deliberately returns plausible partial data together with an error.
	fake.err = fmt.Errorf("synthetic-cursor-canary: %w", coned.ErrProtocolChanged)
	for _, command := range []string{"green-button inspect", "--json green-button inspect"} {
		var stdout, stderr bytes.Buffer
		cmd := NewRootCommandWithDependencies(strings.NewReader(""), &stdout, &stderr, deps)
		cmd.SetArgs(strings.Fields(command))
		err := cmd.Execute()
		if !errors.Is(err, coned.ErrProtocolChanged) || strings.Contains(err.Error(), "canary") {
			t.Fatalf("stdout=%q err=%v", stdout.String(), err)
		}
		for _, canary := range []string{"canary", "RESIDENTIAL", "America/New_York", "2026-01"} {
			// Legacy Cobra may render usage on stdout; neither stream may
			// contain the service's partial metadata or private error detail.
			if strings.Contains(stdout.String()+stderr.String(), canary) {
				t.Fatalf("partial metadata or provider detail leaked: %s", canary)
			}
		}
	}
	code, stdout, stderr := executeEnvelopeForTest(t, deps, "", "green-button", "inspect", "--json-envelope")
	got := decodeEnvelopeForTest(t, stdout)
	errorData, ok := got["error"].(map[string]any)
	if code != 1 || got["ok"] != false || !ok || errorData["code"] != "provider_protocol_changed" || got["data"] != nil || stderr != "" {
		t.Fatalf("code=%d envelope=%#v stderr=%q", code, got, stderr)
	}
	for _, canary := range []string{"canary", "RESIDENTIAL", "America/New_York", "2026-01"} {
		if strings.Contains(stdout+stderr, canary) {
			t.Fatalf("partial metadata or provider detail leaked: %s", canary)
		}
	}
}

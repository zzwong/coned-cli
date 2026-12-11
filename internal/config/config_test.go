package config

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestDefaults(t *testing.T) {
	cfg := Default()
	if cfg.BaseURL != DefaultBaseURL || cfg.Profile != "default" || cfg.RequestTimeout != DefaultRequestTimeout {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	loaded, err := Load(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(loaded, cfg) {
		t.Fatalf("missing config = %+v, want %+v", loaded, cfg)
	}
}

func TestLoadAppliesDefaultsToPartialConfig(t *testing.T) {
	tests := []struct {
		name string
		data string
		want Config
	}{
		{
			name: "empty object",
			data: "{}",
			want: Default(),
		},
		{
			name: "partial object",
			data: `{"base_url":"https://example.com"}`,
			want: Config{BaseURL: "https://example.com", Profile: "default", RequestTimeout: DefaultRequestTimeout},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(tt.data), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := Load(path)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("Load = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestLoadRejectsInvalidValues(t *testing.T) {
	for _, data := range []string{
		`{"base_url":"not a URL"}`,
		`{"profile":"   "}`,
		`{"request_timeout":0}`,
	} {
		t.Run(data, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err == nil {
				t.Fatalf("Load accepted invalid config %s", data)
			}
		})
	}
}

func TestSaveHas0600PermissionsAndAtomicReplacement(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	first := Config{BaseURL: "https://one.example", Profile: "one", RequestTimeout: time.Second}
	if err := first.Save(path); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if before.Mode().Perm() != 0600 {
		t.Fatalf("permissions = %o, want 600", before.Mode().Perm())
	}
	second := first
	second.BaseURL = "https://two.example"
	second.RequestTimeout = 2 * time.Hour
	if err := second.Save(path); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) {
		t.Fatal("replacement reused the original file instead of renaming a temporary file")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "two.example") || strings.Contains(string(contents), "one.example") {
		t.Fatalf("unexpected replacement contents: %s", contents)
	}
}

func TestSaveRejectsInvalidValuesWithoutReplacingExistingConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	valid := Config{BaseURL: "https://valid.example", Profile: "valid", RequestTimeout: time.Second}
	if err := valid.Save(path); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name string
		cfg  Config
	}{
		{name: "base URL", cfg: Config{BaseURL: "not a URL", Profile: "valid", RequestTimeout: time.Second}},
		{name: "profile", cfg: Config{BaseURL: "https://valid.example", Profile: "   ", RequestTimeout: time.Second}},
		{name: "request timeout", cfg: Config{BaseURL: "https://valid.example", Profile: "valid", RequestTimeout: 0}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.cfg.Save(path); err == nil {
				t.Fatal("Save accepted invalid config")
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(before) {
				t.Fatalf("invalid Save replaced config: got %q, want %q", after, before)
			}
		})
	}
}

func TestSaveReportsPublicationFailureAndCleansStaging(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := Config{BaseURL: "https://valid.example", Profile: "valid", RequestTimeout: time.Second}
	if err := cfg.Save(path); err == nil || !strings.Contains(err.Error(), "write config") {
		t.Fatalf("Save error = %v, want a wrapped write config error", err)
	}
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() {
		t.Fatalf("destination changed: %v, %v", info, err)
	}
	assertEntries(t, dir, "config.json")
}

// TestSaveRejectsAmbiguousParentFolder covers a destination whose raw parent,
// the folder the shared writer stages in, is not filepath.Dir.
func TestSaveRejectsAmbiguousParentFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Symlink creation needs a privilege there, and link/.. resolves differently.
		t.Skip("ambiguous parent folders need Unix symlink resolution")
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "other", "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	// link/.. resolves to root/other, while filepath.Dir reports root/actual.
	if err := os.Symlink(filepath.Join(root, "other", "nested"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "other", "actual"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Build the path without cleaning: filepath.Join would drop "link/..".
	path := filepath.Join(root, "link") + "/../actual/config.json"
	cfg := Config{BaseURL: "https://valid.example", Profile: "valid", RequestTimeout: time.Second}
	if err := cfg.Save(path); err == nil || !strings.Contains(err.Error(), "output path folder is ambiguous") {
		t.Fatalf("Save error = %v, want an ambiguous folder", err)
	}
	// The prepared folder stays empty and the folder beside the symlink
	// target gains nothing.
	assertEntries(t, filepath.Join(root, "actual"))
	assertEntries(t, filepath.Join(root, "other", "actual"))
	assertEntries(t, filepath.Join(root, "other"), "actual", "nested")
}

// assertEntries compares a directory with the exact names expected.
func assertEntries(t *testing.T, directory string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("directory %s = %v, want %v", directory, names, want)
	}
}

func TestLoadRejectsMalformedJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load accepted malformed JSON")
	}
}

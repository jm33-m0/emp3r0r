package evolvecore

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateModuleOptions(t *testing.T) {
	dir := t.TempDir()
	manifest := `[{"name":"loader_windows","is_local":true,"detection":true,"platform":"Windows","parameters":[` +
		`{"name":"format","type":"string","choices":["exe","dll","service"],"default":"exe"},` +
		`{"name":"process","type":"string","default":"dllhost.exe"},` +
		`{"name":"secret","type":"string","internal":true}]}]`
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := ValidateModuleOptions(dir, "loader_windows", map[string]string{
		"format":  "dll",
		"process": "",
	}); err != nil {
		t.Fatalf("valid options rejected: %v", err)
	}

	cases := []struct {
		name    string
		module  string
		values  map[string]string
		wantSub string
	}{
		{
			name:    "invalid choice",
			module:  "loader_windows",
			values:  map[string]string{"format": "pico"},
			wantSub: "must be one of",
		},
		{
			name:    "unknown option with value",
			module:  "loader_windows",
			values:  map[string]string{"bogus": "1"},
			wantSub: `has no build option "bogus"`,
		},
		{
			name:    "unknown option with empty value",
			module:  "loader_windows",
			values:  map[string]string{"bogus": ""},
			wantSub: `has no build option "bogus"`,
		},
		{
			name:    "internal option with value",
			module:  "loader_windows",
			values:  map[string]string{"secret": "x"},
			wantSub: `is filled in by the host`,
		},
		{
			name:    "internal option with empty value",
			module:  "loader_windows",
			values:  map[string]string{"secret": ""},
			wantSub: `is filled in by the host`,
		},
		{
			name:    "missing module",
			module:  "no_such_module",
			values:  map[string]string{"format": "exe"},
			wantSub: "is not defined",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateModuleOptions(dir, tc.module, tc.values)
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("ValidateModuleOptions(%s, %v) = %v, want substring %q", tc.module, tc.values, err, tc.wantSub)
			}
		})
	}
}

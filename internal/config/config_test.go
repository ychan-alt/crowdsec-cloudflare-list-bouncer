package config_test

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/config"
)

func TestLoad(t *testing.T) {
	tempDir := t.TempDir()
	targetsDir := filepath.Join(tempDir, "cf-targets")
	if err := os.Mkdir(targetsDir, 0o700); err != nil {
		t.Fatalf("failed to create targets dir: %v", err)
	}

	validTargetContent := `
name: target-alpha
cf_api_token: dummy_cf_token
cf_account_id: dummy_acc_id
cf_list_id: dummy_list_id
cf_comment_prefix: custom_cs
allowed_origins:
  - crowdsec
  - cscli
allowed_decision_types:
  - ban
`
	targetFile := filepath.Join(targetsDir, "target.yaml")
	if err := os.WriteFile(targetFile, []byte(validTargetContent), 0o600); err != nil {
		t.Fatalf("failed to write target file: %v", err)
	}

	mainConfigContent := `
api_url: http://127.0.0.1:8080
api_key: dummy_lapi_key
poll_interval: 5s
log_level: debug
log_type: json
targets_dir: ` + targetsDir + `
`
	mainConfigFile := filepath.Join(tempDir, "main_config.yaml")
	if err := os.WriteFile(mainConfigFile, []byte(mainConfigContent), 0o600); err != nil {
		t.Fatalf("failed to write main config: %v", err)
	}

	cfg, err := config.Load(mainConfigFile)
	if err != nil {
		t.Fatalf("unexpected Load error: %v", err)
	}

	if cfg.APIURL != "http://127.0.0.1:8080/" {
		t.Errorf("APIURL = %q, want %q", cfg.APIURL, "http://127.0.0.1:8080/")
	}
	if cfg.APIKey != "dummy_lapi_key" {
		t.Errorf("APIKey = %q, want dummy_lapi_key", cfg.APIKey)
	}
	if cfg.PollInterval != 5*time.Second {
		t.Errorf("PollInterval = %v, want 5s", cfg.PollInterval)
	}
	if cfg.LogLevel != slog.LevelDebug {
		t.Errorf("LogLevel = %v, want debug", cfg.LogLevel)
	}
	if cfg.LogType != "json" {
		t.Errorf("LogType = %q, want json", cfg.LogType)
	}
	if cfg.MaxResponseBodyBytes != 16*1024*1024 {
		t.Errorf("MaxResponseBodyBytes = %d, want %d", cfg.MaxResponseBodyBytes, 16*1024*1024)
	}
	if len(cfg.Targets) != 1 {
		t.Fatalf("expected 1 target, got %d", len(cfg.Targets))
	}

	assertTargetFields(t, &cfg.Targets[0])
}

func assertTargetFields(t *testing.T, target *config.TargetConfig) {
	t.Helper()
	if target.Name != "target-alpha" {
		t.Errorf("target Name = %q, want target-alpha", target.Name)
	}
	if target.CFCommentPrefix != "custom_cs" {
		t.Errorf("target CFCommentPrefix = %q, want custom_cs", target.CFCommentPrefix)
	}
	if _, ok := target.AllowedOriginsSet["crowdsec"]; !ok {
		t.Errorf("expected crowdsec in AllowedOriginsSet")
	}
	if _, ok := target.AllowedDecisionTypesSet["ban"]; !ok {
		t.Errorf("expected ban in AllowedDecisionTypesSet")
	}
}

func TestLoadValidationErrors(t *testing.T) {
	tests := []struct {
		name        string
		mainContent string
		targetData  string
		wantErr     bool
	}{
		{
			name: "missing api key",
			mainContent: `
api_url: http://127.0.0.1:8080
poll_interval: 10s
`,
			wantErr: true,
		},
		{
			name: "invalid poll interval",
			mainContent: `
poll_interval: invalid_duration
`,
			wantErr: true,
		},
		{
			name: "zero poll interval rejected",
			mainContent: `
poll_interval: 0s
`,
			wantErr: true,
		},
		{
			name: "negative poll interval rejected",
			mainContent: `
poll_interval: -5s
`,
			wantErr: true,
		},
		{
			name: "invalid log level",
			mainContent: `
log_level: verbose_unsupported
`,
			wantErr: true,
		},
		{
			name: "invalid max response body mb non-numeric",
			mainContent: `
max_response_body_mb: invalid_number
`,
			wantErr: true,
		},
		{
			name: "invalid max response body mb below minimum",
			mainContent: `
max_response_body_mb: 15
`,
			wantErr: true,
		},
		{
			name: "invalid max response body mb above maximum",
			mainContent: `
max_response_body_mb: 1024
`,
			wantErr: true,
		},
		{
			name: "unset environment variable",
			mainContent: `
api_key: ${UNSET_TEST_VAR_XYZ}
`,
			wantErr: true,
		},
		{
			name: "target missing cf_account_id",
			targetData: `
cf_api_token: incomplete_token
`,
			wantErr: true,
		},
		{
			name: "target missing cf_api_token",
			targetData: `
cf_account_id: valid_acc
cf_list_id: valid_list
`,
			wantErr: true,
		},
		{
			name: "target missing cf_list_id",
			targetData: `
cf_api_token: valid_tok
cf_account_id: valid_acc
`,
			wantErr: true,
		},
		{
			name: "target syntax error",
			targetData: `
target_broken_line_without_colon
`,
			wantErr: true,
		},
		{
			name: "target scalar unset env var",
			targetData: `
cf_api_token: ${MISSING_CF_TOKEN}
cf_account_id: valid_acc
cf_list_id: valid_list
`,
			wantErr: true,
		},
		{
			name: "target list unset env var",
			targetData: `
cf_api_token: valid_tok
cf_account_id: valid_acc
cf_list_id: valid_list
allowed_origins:
  - ${MISSING_CF_ORIGIN}
`,
			wantErr: true,
		},
		{
			name: "main config syntax error",
			mainContent: `
main_broken_line_without_colon
`,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tempDir := t.TempDir()
			targetsDir := filepath.Join(tempDir, "validation-targets")
			if err := os.Mkdir(targetsDir, 0o700); err != nil {
				t.Fatalf("failed to create targets dir: %v", err)
			}

			targetData := tc.targetData
			if targetData == "" {
				targetData = `
cf_api_token: valid_tok
cf_account_id: valid_acc
cf_list_id: valid_list
`
			}

			targetFile := filepath.Join(targetsDir, "target.yaml")
			if err := os.WriteFile(targetFile, []byte(targetData), 0o600); err != nil {
				t.Fatalf("failed to write target: %v", err)
			}

			mainContent := tc.mainContent
			if mainContent == "" {
				mainContent = "api_key: key\n"
			}
			mainContent += "targets_dir: " + targetsDir + "\n"
			mainConfigFile := filepath.Join(tempDir, "val_config.yaml")
			if err := os.WriteFile(mainConfigFile, []byte(mainContent), 0o600); err != nil {
				t.Fatalf("failed to write main config: %v", err)
			}

			_, err := config.Load(mainConfigFile)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Load() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestDirectEnvOverrides(t *testing.T) {
	tempDir := t.TempDir()
	targetsDir := filepath.Join(tempDir, "env-targets")
	if err := os.Mkdir(targetsDir, 0o700); err != nil {
		t.Fatalf("failed to create targets dir: %v", err)
	}

	targetContent := `
cf_api_token: token123
cf_account_id: acc123
cf_list_id: list123
`
	if err := os.WriteFile(filepath.Join(targetsDir, "test.yaml"), []byte(targetContent), 0o600); err != nil {
		t.Fatalf("failed to write target: %v", err)
	}

	mainContent := `
api_url: http://127.0.0.1:8080/
api_key: initial_key
poll_interval: 30s
log_level: info
log_type: text
targets_dir: ` + targetsDir + `
`
	mainConfigFile := filepath.Join(tempDir, "override_config.yaml")
	if err := os.WriteFile(mainConfigFile, []byte(mainContent), 0o600); err != nil {
		t.Fatalf("failed to write main config: %v", err)
	}

	t.Setenv("CS_LAPI_URL", "http://192.0.2.10:8080")
	t.Setenv("CS_LAPI_KEY", "overridden_key")
	t.Setenv("POLL_INTERVAL", "2s")
	t.Setenv("LOG_LEVEL", "warn")
	t.Setenv("LOG_TYPE", "json")

	cfg, err := config.Load(mainConfigFile)
	if err != nil {
		t.Fatalf("unexpected Load error: %v", err)
	}

	if cfg.APIURL != "http://192.0.2.10:8080/" {
		t.Errorf("APIURL = %q, want http://192.0.2.10:8080/", cfg.APIURL)
	}
	if cfg.APIKey != "overridden_key" {
		t.Errorf("APIKey = %q, want overridden_key", cfg.APIKey)
	}
	if cfg.PollInterval != 2*time.Second {
		t.Errorf("PollInterval = %v, want 2s", cfg.PollInterval)
	}
	if cfg.LogLevel != slog.LevelWarn {
		t.Errorf("LogLevel = %v, want warn", cfg.LogLevel)
	}
	if cfg.LogType != "json" {
		t.Errorf("LogType = %q, want json", cfg.LogType)
	}
}

func TestLoad_NonExistentFile(t *testing.T) {
	tempDir := t.TempDir()
	missingFile := filepath.Join(tempDir, "does-not-exist.yaml")
	_, err := config.Load(missingFile)
	if err == nil {
		t.Fatalf("expected error for nonexistent config file, got nil")
	}
}

func TestLoadTargets_FilteringAndErrors(t *testing.T) {
	tempDir := t.TempDir()

	if _, err := config.LoadTargets(filepath.Join(tempDir, "missing-dir")); err == nil {
		t.Fatalf("expected error for nonexistent targets dir, got nil")
	}

	emptyDir := filepath.Join(tempDir, "empty-dir")
	if err := os.Mkdir(emptyDir, 0o700); err != nil {
		t.Fatalf("failed to create empty dir: %v", err)
	}
	if _, err := config.LoadTargets(emptyDir); err == nil || !errors.Is(err, config.ErrNoTargetsFound) {
		t.Fatalf("expected ErrNoTargetsFound, got %v", err)
	}

	filterDir := filepath.Join(tempDir, "filter-dir")
	if err := os.Mkdir(filterDir, 0o700); err != nil {
		t.Fatalf("failed to create filter dir: %v", err)
	}
	if err := os.Mkdir(filepath.Join(filterDir, "nested-subdir"), 0o700); err != nil {
		t.Fatalf("failed to create nested dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(filterDir, "ignore.txt"), []byte("not yaml"), 0o600); err != nil {
		t.Fatalf("failed to write ignore.txt: %v", err)
	}
	ymlTarget := `
cf_api_token: yml_tok
cf_account_id: yml_acc
cf_list_id: yml_list
`
	if err := os.WriteFile(filepath.Join(filterDir, "target.yml"), []byte(ymlTarget), 0o600); err != nil {
		t.Fatalf("failed to write yml target: %v", err)
	}

	targets, err := config.LoadTargets(filterDir)
	if err != nil {
		t.Fatalf("unexpected LoadTargets error: %v", err)
	}
	if len(targets) != 1 {
		t.Fatalf("expected 1 target from yml file, got %d", len(targets))
	}

	badTargetDir := filepath.Join(tempDir, "bad-target-dir")
	if err := os.Mkdir(badTargetDir, 0o700); err != nil {
		t.Fatalf("failed to create bad target dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(badTargetDir, "syntax_error.yaml"), []byte("broken_target_without_colon"), 0o600); err != nil {
		t.Fatalf("failed to write bad target: %v", err)
	}
	if _, err := config.LoadTargets(badTargetDir); err == nil {
		t.Fatalf("expected error for syntax error in target, got nil")
	}
}

func TestSecretFileSupport(t *testing.T) {
	tempDir := t.TempDir()
	targetsDir := filepath.Join(tempDir, "secret-targets")
	if err := os.Mkdir(targetsDir, 0o700); err != nil {
		t.Fatalf("failed to create targets dir: %v", err)
	}

	keyFile := filepath.Join(tempDir, "lapi_key.txt")
	if err := os.WriteFile(keyFile, []byte("  secret_lapi_key_from_file\n\n"), 0o600); err != nil {
		t.Fatalf("failed to write key file: %v", err)
	}

	tokenFile := filepath.Join(tempDir, "cf_token.txt")
	if err := os.WriteFile(tokenFile, []byte("cf_token_from_file\r\n"), 0o600); err != nil {
		t.Fatalf("failed to write token file: %v", err)
	}

	accFile := filepath.Join(tempDir, "cf_acc.txt")
	if err := os.WriteFile(accFile, []byte("cf_acc_from_file\n"), 0o600); err != nil {
		t.Fatalf("failed to write acc file: %v", err)
	}

	listFile := filepath.Join(tempDir, "cf_list.txt")
	if err := os.WriteFile(listFile, []byte("cf_list_from_file"), 0o600); err != nil {
		t.Fatalf("failed to write list file: %v", err)
	}

	targetContent := `
cf_api_token: ${CF_API_TOKEN}
cf_account_id: ${CF_ACCOUNT_ID}
cf_list_id: ${CF_BAN_LIST_ID}
`
	if err := os.WriteFile(filepath.Join(targetsDir, "secret_target.yaml"), []byte(targetContent), 0o600); err != nil {
		t.Fatalf("failed to write target: %v", err)
	}

	mainContent := `
api_url: http://127.0.0.1:8080/
api_key: ${CS_LAPI_KEY}
targets_dir: ` + targetsDir + `
`
	mainConfigFile := filepath.Join(tempDir, "secret_config.yaml")
	if err := os.WriteFile(mainConfigFile, []byte(mainContent), 0o600); err != nil {
		t.Fatalf("failed to write main config: %v", err)
	}

	t.Setenv("CS_LAPI_KEY_FILE", keyFile)
	t.Setenv("CF_API_TOKEN_FILE", tokenFile)
	t.Setenv("CF_ACCOUNT_ID_FILE", accFile)
	t.Setenv("CF_BAN_LIST_ID_FILE", listFile)

	cfg, err := config.Load(mainConfigFile)
	if err != nil {
		t.Fatalf("unexpected Load error with secret files: %v", err)
	}

	if cfg.APIKey != "secret_lapi_key_from_file" {
		t.Errorf("APIKey = %q, want secret_lapi_key_from_file", cfg.APIKey)
	}
	if len(cfg.Targets) != 1 {
		t.Fatalf("expected 1 target, got %d", len(cfg.Targets))
	}
	if cfg.Targets[0].CFApiToken != "cf_token_from_file" {
		t.Errorf("CFApiToken = %q, want cf_token_from_file", cfg.Targets[0].CFApiToken)
	}
	if cfg.Targets[0].CFAccountID != "cf_acc_from_file" {
		t.Errorf("CFAccountID = %q, want cf_acc_from_file", cfg.Targets[0].CFAccountID)
	}
	if cfg.Targets[0].CFListID != "cf_list_from_file" {
		t.Errorf("CFListID = %q, want cf_list_from_file", cfg.Targets[0].CFListID)
	}

	t.Setenv("CS_LAPI_KEY_FILE", filepath.Join(tempDir, "nonexistent.txt"))
	if _, err := config.Load(mainConfigFile); err == nil {
		t.Errorf("expected error when secret file does not exist, got nil")
	}
}

func TestLoad_MaxResponseBodyMB(t *testing.T) {
	tempDir := t.TempDir()
	targetsDir := filepath.Join(tempDir, "cf-targets")
	if err := os.Mkdir(targetsDir, 0o700); err != nil {
		t.Fatalf("failed to create targets dir: %v", err)
	}

	targetContent := `
name: target-mb
cf_api_token: dummy_token
cf_account_id: dummy_acc
cf_list_id: dummy_list
`
	targetFile := filepath.Join(targetsDir, "target.yaml")
	if err := os.WriteFile(targetFile, []byte(targetContent), 0o600); err != nil {
		t.Fatalf("failed to write target file: %v", err)
	}

	tests := []struct {
		name      string
		yamlMB    string
		envMB     string
		wantBytes int64
	}{
		{
			name:      "default when unset",
			yamlMB:    "",
			envMB:     "",
			wantBytes: 16 * 1024 * 1024,
		},
		{
			name:      "configured in yaml",
			yamlMB:    "32",
			envMB:     "",
			wantBytes: 32 * 1024 * 1024,
		},
		{
			name:      "env overrides yaml",
			yamlMB:    "32",
			envMB:     "64",
			wantBytes: 64 * 1024 * 1024,
		},
		{
			name:      "invalid env ignored keeps yaml",
			yamlMB:    "32",
			envMB:     "invalid",
			wantBytes: 32 * 1024 * 1024,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mainContent := "api_url: http://127.0.0.1:8080\napi_key: dummy_key\ntargets_dir: " + targetsDir + "\n"
			if tt.yamlMB != "" {
				mainContent += "max_response_body_mb: " + tt.yamlMB + "\n"
			}
			cfgFile := filepath.Join(tempDir, tt.name+".yaml")
			if err := os.WriteFile(cfgFile, []byte(mainContent), 0o600); err != nil {
				t.Fatalf("write config file: %v", err)
			}

			if tt.envMB != "" {
				t.Setenv("MAX_RESPONSE_BODY_MB", tt.envMB)
			} else {
				t.Setenv("MAX_RESPONSE_BODY_MB", "")
			}

			cfg, err := config.Load(cfgFile)
			if err != nil {
				t.Fatalf("unexpected Load error: %v", err)
			}

			if cfg.MaxResponseBodyBytes != tt.wantBytes {
				t.Errorf("MaxResponseBodyBytes = %d, want %d", cfg.MaxResponseBodyBytes, tt.wantBytes)
			}
		})
	}
}

func TestLoad_MaxListItemsAndOriginPriority(t *testing.T) {
	tempDir := t.TempDir()
	targetsDir := filepath.Join(tempDir, "targets")
	if err := os.Mkdir(targetsDir, 0o700); err != nil {
		t.Fatalf("mkdir targets: %v", err)
	}

	targetContent := `
name: priority-target
cf_api_token: dummy_token
cf_account_id: dummy_acc
cf_list_id: dummy_list
max_list_items: 8000
allowed_origins:
  - crowdsec
  - cscli
  - null
  - "*"
`
	if err := os.WriteFile(filepath.Join(targetsDir, "main.yaml"), []byte(targetContent), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}

	mainFile := filepath.Join(tempDir, "main.yaml")
	if err := os.WriteFile(mainFile, []byte("api_key: k\ntargets_dir: "+targetsDir+"\n"), 0o600); err != nil {
		t.Fatalf("write main: %v", err)
	}

	cfg, err := config.Load(mainFile)
	if err != nil {
		t.Fatalf("unexpected Load error: %v", err)
	}
	tgt := cfg.Targets[0]
	if tgt.MaxListItems != 8000 {
		t.Errorf("MaxListItems = %d, want 8000", tgt.MaxListItems)
	}
	if tgt.OriginPriority["crowdsec"] != 0 || tgt.OriginPriority["cscli"] != 1 || tgt.OriginPriority[""] != 2 {
		t.Errorf("unexpected OriginPriority: %+v", tgt.OriginPriority)
	}
	if !tgt.HasWildcardOrigin || tgt.WildcardPriority != 3 {
		t.Errorf("expected HasWildcardOrigin=true WildcardPriority=3, got %v %d", tgt.HasWildcardOrigin, tgt.WildcardPriority)
	}
}

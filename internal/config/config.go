package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Sentinel errors returned during configuration loading and validation.
var (
	ErrMissingRequiredField     = errors.New("missing required configuration field")
	ErrInvalidValue             = errors.New("invalid configuration value")
	ErrNoTargetsFound           = errors.New("no target configurations found")
	ErrUnsetEnvironmentVariable = errors.New("unset environment variable in configuration")
)

func defaultFileClose(f *os.File) error {
	if err := f.Close(); err != nil {
		return fmt.Errorf("close file: %w", err)
	}
	return nil
}

var fileClose = defaultFileClose

const (
	defaultAPIURL               = "http://127.0.0.1:8080/"
	defaultPollInterval         = 10 * time.Second
	defaultLogType              = "text"
	defaultTargetsDir           = "/etc/crowdsec/bouncers/cloudflare-list-targets.d/"
	defaultCFCommentPrefix      = "crowdsec"
	defaultMaxResponseBodyBytes = 16 * 1024 * 1024
	minMaxResponseBodyMB        = 16
	maxMaxResponseBodyMB        = 512
)

// TargetConfig represents an individual Cloudflare account and destination list target.
type TargetConfig struct {
	Name                    string
	CFApiToken              string
	CFAccountID             string
	CFListID                string
	CFCommentPrefix         string
	AllowedOriginsSet       map[string]struct{}
	AllowedDecisionTypesSet map[string]struct{}
	OriginPriority          map[string]int
	AllowedOrigins          []string
	AllowedDecisionTypes    []string
	MaxListItems            int
	WildcardPriority        int
	HasWildcardOrigin       bool
}

// MainConfig aggregates the primary daemon settings and all active Cloudflare sync targets.
type MainConfig struct {
	APIURL               string
	APIKey               string
	LogType              string
	TargetsDir           string
	Targets              []TargetConfig
	PollInterval         time.Duration
	LogLevel             slog.Level
	MaxResponseBodyBytes int64
}

// Load reads and validates the primary configuration file and its associated target directory.
func Load(mainConfigPath string) (MainConfig, error) {
	cfg := MainConfig{
		Targets:              make([]TargetConfig, 0),
		APIURL:               defaultAPIURL,
		LogType:              defaultLogType,
		TargetsDir:           defaultTargetsDir,
		PollInterval:         defaultPollInterval,
		LogLevel:             slog.LevelInfo,
		MaxResponseBodyBytes: defaultMaxResponseBodyBytes,
	}

	if mainConfigPath != "" {
		if err := loadMainFile(mainConfigPath, &cfg); err != nil {
			return MainConfig{}, fmt.Errorf("load main config %q: %w", mainConfigPath, err)
		}
	}

	applyMainEnvOverrides(&cfg)

	if cfg.APIKey == "" {
		return MainConfig{}, fmt.Errorf("%w: api_key (or CS_LAPI_KEY)", ErrMissingRequiredField)
	}

	targets, err := LoadTargets(cfg.TargetsDir)
	if err != nil {
		return MainConfig{}, fmt.Errorf("load targets from %q: %w", cfg.TargetsDir, err)
	}
	cfg.Targets = targets

	return cfg, nil
}

// LoadTargets discovers and parses all target definitions within the specified directory.
func LoadTargets(dirPath string) ([]TargetConfig, error) {
	entries, err := os.ReadDir(filepath.Clean(dirPath))
	if err != nil {
		return nil, fmt.Errorf("read targets directory: %w", err)
	}

	targets := make([]TargetConfig, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := filepath.Ext(entry.Name())
		if ext != ".yaml" && ext != ".yml" {
			continue
		}

		targetPath := filepath.Join(dirPath, entry.Name())
		target, err := loadTargetFile(targetPath)
		if err != nil {
			return nil, fmt.Errorf("parse target %q: %w", targetPath, err)
		}
		targets = append(targets, target)
	}

	if len(targets) == 0 {
		return nil, fmt.Errorf("%w in %s", ErrNoTargetsFound, dirPath)
	}

	return targets, nil
}

func loadMainFile(path string, cfg *MainConfig) (err error) {
	file, openErr := os.Open(filepath.Clean(path))
	if openErr != nil {
		return fmt.Errorf("open file: %w", openErr)
	}
	defer func() {
		if closeErr := fileClose(file); closeErr != nil && err == nil {
			err = fmt.Errorf("close file: %w", closeErr)
		}
	}()

	doc, docErr := ParseDocument(file)
	if docErr != nil {
		return fmt.Errorf("parse document: %w", docErr)
	}

	for k, v := range doc.Scalars {
		if scalarErr := applyMainScalar(cfg, k, v); scalarErr != nil {
			return scalarErr
		}
	}

	return nil
}

func applyMainScalar(cfg *MainConfig, key, val string) error {
	expanded, err := expandEnv(val)
	if err != nil {
		return err
	}

	switch key {
	case "api_url":
		cfg.APIURL = ensureTrailingSlash(expanded)
	case "api_key":
		cfg.APIKey = expanded
	case "poll_interval":
		dur, parseErr := time.ParseDuration(expanded)
		if parseErr != nil {
			return fmt.Errorf("%w: invalid poll_interval %q: %w", ErrInvalidValue, expanded, parseErr)
		}
		if dur <= 0 {
			return fmt.Errorf("%w: poll_interval must be positive, got %q", ErrInvalidValue, expanded)
		}
		cfg.PollInterval = dur
	case "log_level":
		lvl, lvlErr := parseLogLevel(expanded)
		if lvlErr != nil {
			return lvlErr
		}
		cfg.LogLevel = lvl
	case "log_type":
		cfg.LogType = strings.ToLower(expanded)
	case "targets_dir":
		cfg.TargetsDir = expanded
	case "max_response_body_mb":
		bytesVal, parseErr := parseMaxResponseBodyMB(expanded)
		if parseErr != nil {
			return parseErr
		}
		cfg.MaxResponseBodyBytes = bytesVal
	}
	return nil
}

func loadTargetFile(path string) (target TargetConfig, err error) {
	file, openErr := os.Open(filepath.Clean(path))
	if openErr != nil {
		return TargetConfig{}, fmt.Errorf("open file: %w", openErr)
	}
	defer func() {
		if closeErr := fileClose(file); closeErr != nil && err == nil {
			err = fmt.Errorf("close file: %w", closeErr)
		}
	}()

	doc, docErr := ParseDocument(file)
	if docErr != nil {
		return TargetConfig{}, fmt.Errorf("parse document: %w", docErr)
	}

	baseName := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	target = TargetConfig{
		AllowedOrigins:          []string{"crowdsec", "cscli"},
		AllowedDecisionTypes:    []string{"ban"},
		AllowedOriginsSet:       make(map[string]struct{}),
		AllowedDecisionTypesSet: make(map[string]struct{}),
		OriginPriority:          make(map[string]int),
		Name:                    baseName,
		CFCommentPrefix:         defaultCFCommentPrefix,
	}

	for k, v := range doc.Scalars {
		if scalarErr := applyTargetScalar(&target, k, v); scalarErr != nil {
			return TargetConfig{}, scalarErr
		}
	}

	for k, list := range doc.Lists {
		if listErr := applyTargetList(&target, k, list); listErr != nil {
			return TargetConfig{}, listErr
		}
	}

	if target.CFApiToken == "" {
		return TargetConfig{}, fmt.Errorf("%w: cf_api_token in %s", ErrMissingRequiredField, path)
	}
	if target.CFAccountID == "" {
		return TargetConfig{}, fmt.Errorf("%w: cf_account_id in %s", ErrMissingRequiredField, path)
	}
	if target.CFListID == "" {
		return TargetConfig{}, fmt.Errorf("%w: cf_list_id in %s", ErrMissingRequiredField, path)
	}

	populateTargetOriginsAndTypes(&target)
	return target, nil
}

func populateTargetOriginsAndTypes(target *TargetConfig) {
	for idx, origin := range target.AllowedOrigins {
		trimmed := strings.TrimSpace(origin)
		if trimmed == "*" {
			if !target.HasWildcardOrigin {
				target.HasWildcardOrigin = true
				target.WildcardPriority = idx
			}
			continue
		}
		normalized := trimmed
		if strings.EqualFold(trimmed, "null") {
			normalized = ""
		}
		target.AllowedOriginsSet[normalized] = struct{}{}
		if _, exists := target.OriginPriority[normalized]; !exists {
			target.OriginPriority[normalized] = idx
		}
	}
	for _, dType := range target.AllowedDecisionTypes {
		target.AllowedDecisionTypesSet[dType] = struct{}{}
	}
}

func applyTargetScalar(target *TargetConfig, key, val string) error {
	expanded, err := expandEnv(val)
	if err != nil {
		return err
	}

	switch key {
	case "name":
		if strings.TrimSpace(expanded) != "" {
			target.Name = expanded
		}
	case "cf_api_token":
		target.CFApiToken = expanded
	case "cf_account_id":
		target.CFAccountID = expanded
	case "cf_list_id":
		target.CFListID = expanded
	case "cf_comment_prefix":
		target.CFCommentPrefix = expanded
	case "max_list_items":
		limit, parseErr := strconv.Atoi(strings.TrimSpace(expanded))
		if parseErr != nil || limit < 0 {
			return fmt.Errorf("%w: invalid max_list_items %q", ErrInvalidValue, expanded)
		}
		target.MaxListItems = limit
	}
	return nil
}

func applyTargetList(target *TargetConfig, key string, list []string) error {
	if len(list) == 0 {
		return nil
	}

	expandedList := make([]string, 0, len(list))
	for _, item := range list {
		expanded, err := expandEnv(item)
		if err != nil {
			return err
		}
		expandedList = append(expandedList, expanded)
	}

	switch key {
	case "allowed_origins":
		target.AllowedOrigins = expandedList
	case "allowed_decision_types":
		target.AllowedDecisionTypes = expandedList
	}
	return nil
}

func applyMainEnvOverrides(cfg *MainConfig) {
	applyMainSecretEnvOverrides(cfg)
	if val := os.Getenv("POLL_INTERVAL"); val != "" {
		if dur, err := time.ParseDuration(val); err == nil && dur > 0 {
			cfg.PollInterval = dur
		}
	}
	if val := os.Getenv("LOG_LEVEL"); val != "" {
		if level, err := parseLogLevel(val); err == nil {
			cfg.LogLevel = level
		}
	}
	if val := os.Getenv("LOG_TYPE"); val != "" {
		cfg.LogType = strings.ToLower(val)
	}
	if val := os.Getenv("TARGETS_DIR"); val != "" {
		cfg.TargetsDir = val
	}
	if val := os.Getenv("MAX_RESPONSE_BODY_MB"); val != "" {
		if bytesVal, err := parseMaxResponseBodyMB(val); err == nil {
			cfg.MaxResponseBodyBytes = bytesVal
		}
	}
}

func applyMainSecretEnvOverrides(cfg *MainConfig) {
	if val, exists, err := getEnvOrSecretFile("CS_LAPI_URL"); err == nil && exists && val != "" {
		cfg.APIURL = ensureTrailingSlash(val)
	}
	if val, exists, err := getEnvOrSecretFile("CS_LAPI_KEY"); err == nil && exists && val != "" {
		cfg.APIKey = val
	}
}

func parseMaxResponseBodyMB(val string) (int64, error) {
	num, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid max_response_body_mb %q: %w", ErrInvalidValue, val, err)
	}
	if num < minMaxResponseBodyMB || num > maxMaxResponseBodyMB {
		return 0, fmt.Errorf("%w: max_response_body_mb must be between %d and %d, got %d", ErrInvalidValue, minMaxResponseBodyMB, maxMaxResponseBodyMB, num)
	}
	return num * 1024 * 1024, nil
}

func parseLogLevel(val string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("%w: unknown log level %q", ErrInvalidValue, val)
	}
}

func ensureTrailingSlash(url string) string {
	if !strings.HasSuffix(url, "/") {
		return url + "/"
	}
	return url
}

func getEnvOrSecretFile(varName string) (val string, exists bool, err error) {
	if val, exists := os.LookupEnv(varName); exists && val != "" {
		return val, true, nil
	}
	fileVar := varName + "_FILE"
	if filePath, exists := os.LookupEnv(fileVar); exists && filePath != "" {
		data, err := os.ReadFile(filepath.Clean(filePath))
		if err != nil {
			return "", false, fmt.Errorf("read secret file %q for %s: %w", filePath, fileVar, err)
		}
		return strings.TrimSpace(string(data)), true, nil
	}
	return "", false, nil
}

func expandEnv(raw string) (string, error) {
	if !strings.Contains(raw, "${") {
		return raw, nil
	}

	result := raw
	for {
		start := strings.Index(result, "${")
		if start == -1 {
			break
		}
		end := strings.Index(result[start:], "}")
		if end == -1 {
			break
		}
		end += start

		varName := result[start+2 : end]
		envVal, exists, err := getEnvOrSecretFile(varName)
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrInvalidValue, err)
		}
		if !exists || envVal == "" {
			return "", fmt.Errorf("%w: %q", ErrUnsetEnvironmentVariable, varName)
		}
		result = result[:start] + envVal + result[end+1:]
	}

	return result, nil
}

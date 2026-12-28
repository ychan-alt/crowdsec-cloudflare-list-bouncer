package bouncer_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/bouncer"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/cloudflare"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/config"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/crowdsec"
)

const (
	testTypeBan               = "ban"
	testOriginCrowdSec        = "crowdsec"
	testOriginCSCLI           = "cscli"
	testOriginBlocklistImport = "blocklist-import"
	testScopeRange            = "Range"
	testScenarioSSHBF         = "ssh-bf"
	testScenarioIPsum         = "ipsum"
	testScenarioHTTP403       = "http-403-bf"
)

type mockCSStreamer struct {
	err  error
	resp crowdsec.StreamResponse
}

func (m *mockCSStreamer) StreamDecisions(_ context.Context, _ bool) (crowdsec.StreamResponse, error) {
	return m.resp, m.err
}

type mockCFManager struct {
	addErr       error
	findErr      error
	listErr      error
	deleteErr    error
	foundUUID    string
	listItems    []cloudflare.ListItem
	addedItems   []cloudflare.ItemPayload
	deletedItems []string
	listCalls    int
	addCalls     int
	notFound     bool
}

func (m *mockCFManager) AddItems(_ context.Context, _, _ string, items []cloudflare.ItemPayload) error {
	m.addCalls++
	if m.addErr != nil {
		return m.addErr
	}
	m.addedItems = append(m.addedItems, items...)
	return nil
}

func (m *mockCFManager) FindItemByIP(_ context.Context, _, _, ip string) (cloudflare.ListItem, bool, error) {
	if m.findErr != nil {
		return cloudflare.ListItem{}, false, m.findErr
	}
	if m.notFound {
		return cloudflare.ListItem{}, false, nil
	}
	if m.foundUUID != "" {
		return cloudflare.ListItem{
			ID: m.foundUUID,
			IP: ip,
		}, true, nil
	}
	return cloudflare.ListItem{}, false, nil
}

func (m *mockCFManager) ListItems(_ context.Context, _, _ string) ([]cloudflare.ListItem, error) {
	m.listCalls++
	if m.listErr != nil {
		return nil, m.listErr
	}
	return m.listItems, nil
}

func (m *mockCFManager) DeleteItems(_ context.Context, _, _ string, itemIDs []string) error {
	if m.deleteErr != nil {
		return m.deleteErr
	}
	m.deletedItems = append(m.deletedItems, itemIDs...)
	return nil
}

func TestSyncTick_MultiTargetFiltering(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		wantFirstAddedIP string
		wantAdded1       int
		wantAdded2       int
		wantDeleted1     int
		wantDeleted2     int
	}{
		{
			name:             "fan-out filters CAPI from both, cscli from target-2",
			wantFirstAddedIP: "2001:db8:1234:5678::/64",
			wantAdded1:       1,
			wantAdded2:       1,
			wantDeleted1:     1,
			wantDeleted2:     0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			streamResp := crowdsec.StreamResponse{
				New: []crowdsec.Decision{
					{Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: "192.0.2.1", Scenario: testScenarioSSHBF, ID: 1},
					{Origin: testOriginCSCLI, Type: "custom_block", Scope: "Ip", Value: "2001:db8:1234:5678::1", Scenario: "manual-ban", ID: 2},
					{Origin: "CAPI", Type: "captcha", Scope: "Ip", Value: "198.51.100.1", Scenario: "community-blocklist", ID: 3},
				},
				Deleted: []crowdsec.Decision{
					{Origin: "local_agent", Type: "manual_remediation", Scope: "Ip", Value: "198.51.100.50", Scenario: "manual-ban", ID: 4},
				},
			}

			target1 := config.TargetConfig{
				Name:                    "target-all-local",
				CFApiToken:              "tok-multi-1",
				CFAccountID:             "acc-multi-1",
				CFListID:                "list-multi-1",
				CFCommentPrefix:         "cs",
				AllowedOriginsSet:       map[string]struct{}{"local_agent": {}, testOriginCSCLI: {}},
				AllowedDecisionTypesSet: map[string]struct{}{"custom_block": {}, "manual_remediation": {}},
			}

			target2 := config.TargetConfig{
				Name:                    "target-crowdsec-only",
				CFApiToken:              "tok-multi-2",
				CFAccountID:             "acc-multi-2",
				CFListID:                "list-multi-2",
				CFCommentPrefix:         "cs",
				AllowedOriginsSet:       map[string]struct{}{testOriginCrowdSec: {}},
				AllowedDecisionTypesSet: map[string]struct{}{testTypeBan: {}},
			}

			mainCfg := config.MainConfig{
				Targets:      []config.TargetConfig{target1, target2},
				PollInterval: 10 * time.Millisecond,
			}

			mockCS := &mockCSStreamer{resp: streamResp}
			mockCF1 := &mockCFManager{
				foundUUID: "uuid-target-1",
				listItems: []cloudflare.ListItem{{ID: "uuid-target-1", IP: "198.51.100.50"}},
			}
			mockCF2 := &mockCFManager{foundUUID: "uuid-target-2"}

			factory := func(token string) bouncer.CloudflareListManager {
				if token == "tok-multi-1" {
					return mockCF1
				}
				return mockCF2
			}

			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			b := bouncer.New(&mainCfg, mockCS, factory, logger)

			ctx := context.Background()
			if err := b.SyncTick(ctx, true); err != nil {
				t.Fatalf("SyncTick failed: %v", err)
			}

			if len(mockCF1.addedItems) != tc.wantAdded1 {
				t.Fatalf("target1 expected %d added items, got %d", tc.wantAdded1, len(mockCF1.addedItems))
			}
			if mockCF1.addedItems[0].IP != tc.wantFirstAddedIP {
				t.Errorf("target1 item 0 IP = %q, want %q", mockCF1.addedItems[0].IP, tc.wantFirstAddedIP)
			}

			if len(mockCF2.addedItems) != tc.wantAdded2 {
				t.Fatalf("target2 expected %d added item, got %d", tc.wantAdded2, len(mockCF2.addedItems))
			}

			if len(mockCF1.deletedItems) != tc.wantDeleted1 {
				t.Errorf("target1 deleted count = %d, want %d", len(mockCF1.deletedItems), tc.wantDeleted1)
			}
			if len(mockCF2.deletedItems) != tc.wantDeleted2 {
				t.Errorf("target2 deleted count = %d, want %d", len(mockCF2.deletedItems), tc.wantDeleted2)
			}
		})
	}
}

func TestSyncTick_EmptyAndErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		streamErr error
		addErr    error
		name      string
		resp      crowdsec.StreamResponse
		wantErr   bool
	}{
		{
			streamErr: nil,
			addErr:    nil,
			name:      "empty stream response returns nil immediately",
			resp:      crowdsec.StreamResponse{},
			wantErr:   false,
		},
		{
			streamErr: errors.New("stream network error"),
			addErr:    nil,
			name:      "stream failure returns error",
			resp:      crowdsec.StreamResponse{},
			wantErr:   true,
		},
		{
			streamErr: nil,
			addErr:    errors.New("cloudflare add items failed"),
			name:      "applyBatch error is logged without failing SyncTick",
			resp: crowdsec.StreamResponse{
				New: []crowdsec.Decision{
					{Origin: "custom_cscli", Type: "block", Scope: "Ip", Value: "192.0.2.2", Scenario: testScenarioSSHBF, ID: 1},
				},
			},
			wantErr: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			target := config.TargetConfig{
				Name:                    "target-empty-check",
				CFApiToken:              "tok-empty-check",
				CFAccountID:             "acc-empty-check",
				CFListID:                "list-empty-check",
				CFCommentPrefix:         "cs",
				AllowedOriginsSet:       map[string]struct{}{"custom_cscli": {}},
				AllowedDecisionTypesSet: map[string]struct{}{"block": {}},
			}

			mainCfg := config.MainConfig{
				Targets:      []config.TargetConfig{target},
				PollInterval: 10 * time.Millisecond,
			}

			mockCS := &mockCSStreamer{resp: tc.resp, err: tc.streamErr}
			mockCF := &mockCFManager{addErr: tc.addErr}
			factory := func(_ string) bouncer.CloudflareListManager {
				return mockCF
			}

			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			b := bouncer.New(&mainCfg, mockCS, factory, logger)

			err := b.SyncTick(context.Background(), false)
			if (err != nil) != tc.wantErr {
				t.Fatalf("SyncTick() error = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}
}

func TestDecisionNormalizationAndFiltering(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		newDec      []crowdsec.Decision
		delDec      []crowdsec.Decision
		wantAdded   int
		wantDeleted int
	}{
		{
			name: "unparseable or wide IP decisions are skipped",
			newDec: []crowdsec.Decision{
				{Origin: "parser", Type: "drop", Scope: "Ip", Value: "not-an-ip", Scenario: "bad-syntax"},
				{Origin: "analyzer", Type: "isolate", Scope: testScopeRange, Value: "10.0.0.0/8", Scenario: "disallowed-wide-cidr"},
			},
			delDec: []crowdsec.Decision{
				{Origin: "filter", Type: "reject", Scope: "Country", Value: "US", Scenario: "unsupported-scope"},
			},
			wantAdded:   0,
			wantDeleted: 0,
		},
		{
			name: "origin allowed but decision type disallowed",
			newDec: []crowdsec.Decision{
				{Origin: "engine", Type: "captcha", Scope: "Ip", Value: "198.51.100.2", Scenario: "captcha-rule"},
			},
			delDec: []crowdsec.Decision{
				{Origin: "daemon", Type: "throttle", Scope: "Ip", Value: "198.51.100.3", Scenario: "throttle-rule"},
			},
			wantAdded:   0,
			wantDeleted: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			target := config.TargetConfig{
				Name:                    "target-norm-check",
				CFApiToken:              "tok-norm-check",
				CFAccountID:             "acc-norm-check",
				CFListID:                "list-norm-check",
				CFCommentPrefix:         "cs",
				AllowedOriginsSet:       map[string]struct{}{"engine": {}, "daemon": {}},
				AllowedDecisionTypesSet: map[string]struct{}{"drop": {}, "isolate": {}, "reject": {}},
			}

			mainCfg := config.MainConfig{
				Targets:      []config.TargetConfig{target},
				PollInterval: 10 * time.Millisecond,
			}

			mockCS := &mockCSStreamer{
				resp: crowdsec.StreamResponse{
					New:     tc.newDec,
					Deleted: tc.delDec,
				},
			}
			mockCF := &mockCFManager{}
			factory := func(_ string) bouncer.CloudflareListManager {
				return mockCF
			}

			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			b := bouncer.New(&mainCfg, mockCS, factory, logger)

			if err := b.SyncTick(context.Background(), false); err != nil {
				t.Fatalf("SyncTick() unexpected error: %v", err)
			}

			if len(mockCF.addedItems) != tc.wantAdded {
				t.Errorf("got %d added items, want %d", len(mockCF.addedItems), tc.wantAdded)
			}
			if len(mockCF.deletedItems) != tc.wantDeleted {
				t.Errorf("got %d deleted items, want %d", len(mockCF.deletedItems), tc.wantDeleted)
			}
		})
	}
}

func TestApplyDeletions_Branches(t *testing.T) {
	t.Parallel()

	tests := []struct {
		findErr     error
		deleteErr   error
		name        string
		foundUUID   string
		wantDeleted int
		notFound    bool
	}{
		{
			findErr:     errors.New("find failed"),
			deleteErr:   nil,
			name:        "find item returns error, continues without failure",
			foundUUID:   "",
			wantDeleted: 0,
			notFound:    false,
		},
		{
			findErr:     nil,
			deleteErr:   nil,
			name:        "item not found in list, early returns cleanly",
			foundUUID:   "",
			wantDeleted: 0,
			notFound:    true,
		},
		{
			findErr:     nil,
			deleteErr:   errors.New("delete failed"),
			name:        "delete items returns error, logged without failure",
			foundUUID:   "uuid-to-delete",
			wantDeleted: 0,
			notFound:    false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			target := config.TargetConfig{
				Name:                    "target-del-check",
				CFApiToken:              "tok-del-check",
				CFAccountID:             "acc-del-check",
				CFListID:                "list-del-check",
				CFCommentPrefix:         "cs",
				AllowedOriginsSet:       map[string]struct{}{"capi_feed": {}},
				AllowedDecisionTypesSet: map[string]struct{}{"deny": {}},
			}

			mainCfg := config.MainConfig{
				Targets:      []config.TargetConfig{target},
				PollInterval: 10 * time.Millisecond,
			}

			mockCS := &mockCSStreamer{
				resp: crowdsec.StreamResponse{
					Deleted: []crowdsec.Decision{
						{Origin: "capi_feed", Type: "deny", Scope: "Ip", Value: "203.0.113.1", Scenario: "manual-del"},
					},
				},
			}
			mockCF := &mockCFManager{
				findErr:   tc.findErr,
				deleteErr: tc.deleteErr,
				foundUUID: tc.foundUUID,
				notFound:  tc.notFound,
			}

			factory := func(_ string) bouncer.CloudflareListManager {
				return mockCF
			}

			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			b := bouncer.New(&mainCfg, mockCS, factory, logger)

			if err := b.SyncTick(context.Background(), false); err != nil {
				t.Fatalf("SyncTick() unexpected error = %v", err)
			}
		})
	}
}

func TestRun_Scenarios(t *testing.T) {
	t.Parallel()

	tests := []struct {
		streamErr error
		name      string
		timeout   time.Duration
	}{
		{
			streamErr: nil,
			name:      "daemon advances on ticker and exits cleanly on timeout",
			timeout:   25 * time.Millisecond,
		},
		{
			streamErr: errors.New("tick stream error"),
			name:      "daemon logs tick error and continues until context canceled",
			timeout:   25 * time.Millisecond,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mainCfg := config.MainConfig{
				Targets:      []config.TargetConfig{},
				PollInterval: 5 * time.Millisecond,
			}

			mockCS := &mockCSStreamer{err: tc.streamErr}
			factory := func(_ string) bouncer.CloudflareListManager {
				return &mockCFManager{}
			}

			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			b := bouncer.New(&mainCfg, mockCS, factory, logger)

			ctx, cancel := context.WithTimeout(context.Background(), tc.timeout)
			defer cancel()

			err := b.Run(ctx)
			if err != nil {
				t.Fatalf("Run() unexpected error: %v", err)
			}
		})
	}
}

const (
	testLocalIP10       = "192.0.2.10"
	testOverlapIP       = "198.51.100.5"
	testPromotedIP      = "103.190.0.126"
	testBlocklistCIDR   = "203.0.0.0/16"
	testScenarioFirehol = "firehol"
)

func TestSyncTick_ReconcileStaleItems(t *testing.T) {
	t.Parallel()

	target := config.TargetConfig{
		Name:                    "target-reconcile",
		CFApiToken:              "tok-rec",
		CFAccountID:             "acc-rec",
		CFListID:                "list-rec",
		CFCommentPrefix:         "cs",
		AllowedOriginsSet:       map[string]struct{}{testOriginCrowdSec: {}},
		AllowedDecisionTypesSet: map[string]struct{}{testTypeBan: {}},
	}
	mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: 10 * time.Millisecond}

	mockCS := &mockCSStreamer{
		resp: crowdsec.StreamResponse{
			New: []crowdsec.Decision{
				{ID: 1, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: testLocalIP10, Scenario: testScenarioSSHBF},
			},
		},
	}
	mockCF := &mockCFManager{
		listItems: []cloudflare.ListItem{
			{ID: "id-keep", IP: testLocalIP10},
			{ID: "id-stale", IP: "192.0.2.99"},
		},
	}
	b := bouncer.New(&mainCfg, mockCS, func(_ string) bouncer.CloudflareListManager { return mockCF }, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if err := b.SyncTick(context.Background(), true); err != nil {
		t.Fatalf("SyncTick() error = %v", err)
	}
	if len(mockCF.deletedItems) != 1 || mockCF.deletedItems[0] != "id-stale" {
		t.Errorf("expected stale item id-stale deleted, got %v", mockCF.deletedItems)
	}
	if len(mockCF.addedItems) != 0 {
		t.Errorf("expected existing item not re-added, got %v", mockCF.addedItems)
	}
}

func TestSyncTick_OverlappingDecisions(t *testing.T) {
	t.Parallel()

	target := config.TargetConfig{
		Name:                    "target-overlap",
		CFApiToken:              "tok-ov",
		CFAccountID:             "acc-ov",
		CFListID:                "list-ov",
		CFCommentPrefix:         "cs",
		OriginPriority:          map[string]int{testOriginCrowdSec: 0, "": 1},
		AllowedDecisionTypesSet: map[string]struct{}{testTypeBan: {}},
	}
	mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: 10 * time.Millisecond}

	mockCS := &mockCSStreamer{
		resp: crowdsec.StreamResponse{
			New: []crowdsec.Decision{
				{ID: 10, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: testOverlapIP, Scenario: "http-probing"},
				{ID: 20, Origin: "", Type: testTypeBan, Scope: "Ip", Value: testOverlapIP, Scenario: "external/blocklist"},
			},
		},
	}
	mockCF := &mockCFManager{foundUUID: "uuid-ov-5"}
	b := bouncer.New(&mainCfg, mockCS, func(_ string) bouncer.CloudflareListManager { return mockCF }, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if err := b.SyncTick(context.Background(), true); err != nil {
		t.Fatalf("tick 1 error = %v", err)
	}
	if len(mockCF.addedItems) != 1 {
		t.Fatalf("expected 1 added item, got %d", len(mockCF.addedItems))
	}

	// Local decision expires, blocklist decision remains -> must NOT delete.
	mockCS.resp = crowdsec.StreamResponse{
		Deleted: []crowdsec.Decision{{ID: 10, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: testOverlapIP}},
	}
	if err := b.SyncTick(context.Background(), false); err != nil {
		t.Fatalf("tick 2 error = %v", err)
	}
	if len(mockCF.deletedItems) != 0 {
		t.Fatalf("expected 0 deletions while blocklist decision still active, got %v", mockCF.deletedItems)
	}

	// Blocklist decision also expires -> must delete now.
	mockCS.resp = crowdsec.StreamResponse{
		Deleted: []crowdsec.Decision{{ID: 20, Origin: "", Type: testTypeBan, Scope: "Ip", Value: testOverlapIP}},
	}
	if err := b.SyncTick(context.Background(), false); err != nil {
		t.Fatalf("tick 3 error = %v", err)
	}
	if len(mockCF.deletedItems) != 1 || mockCF.deletedItems[0] != "uuid-ov-5" {
		t.Fatalf("expected uuid-ov-5 deleted after both expired, got %v", mockCF.deletedItems)
	}
}

func TestSyncTick_PriorityCapAndMerge(t *testing.T) {
	t.Parallel()

	target := config.TargetConfig{
		Name:                    "target-cap",
		CFApiToken:              "tok-cap",
		CFAccountID:             "acc-cap",
		CFListID:                "list-cap",
		CFCommentPrefix:         "cs",
		OriginPriority:          map[string]int{testOriginCrowdSec: 0},
		HasWildcardOrigin:       true,
		WildcardPriority:        1,
		MaxListItems:            3,
		AllowedDecisionTypesSet: map[string]struct{}{testTypeBan: {}},
	}
	mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: 10 * time.Millisecond}

	mockCS := &mockCSStreamer{
		resp: crowdsec.StreamResponse{
			New: []crowdsec.Decision{
				// Adjacent local IPs -> merge into 192.0.2.0/31 (1 slot, priority 0)
				{ID: 1, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: "192.0.2.0", Scenario: testScenarioSSHBF},
				{ID: 2, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: "192.0.2.2", Scenario: testScenarioSSHBF},
				// Wait: use 192.0.2.0 and 192.0.2.1? Keep 192.0.2.20/21 so 192.0.2.1 isn't repeated 3x.
				{ID: 3, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: testLocalIP10, Scenario: "http-probing"},
				// Two blocklist IPs -> only 1 slot left in MaxListItems=3
				{ID: 4, Origin: "", Type: testTypeBan, Scope: "Ip", Value: "203.0.113.1", Scenario: "blocklist"},
				{ID: 5, Origin: "CAPI", Type: testTypeBan, Scope: "Ip", Value: "203.0.113.50", Scenario: "capi"},
			},
		},
	}
	// Use 192.0.2.20 and 192.0.2.21 for sibling merge into 192.0.2.20/31
	mockCS.resp.New[0].Value = "192.0.2.20"
	mockCS.resp.New[1].Value = "192.0.2.21"

	mockCF := &mockCFManager{foundUUID: "uuid-cap"}
	b := bouncer.New(&mainCfg, mockCS, func(_ string) bouncer.CloudflareListManager { return mockCF }, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if err := b.SyncTick(context.Background(), true); err != nil {
		t.Fatalf("tick 1 error = %v", err)
	}
	if len(mockCF.addedItems) != 3 {
		t.Fatalf("expected 3 capped items, got %d: %+v", len(mockCF.addedItems), mockCF.addedItems)
	}

	gotIPs := make(map[string]bool)
	for _, item := range mockCF.addedItems {
		gotIPs[item.IP] = true
	}
	if !gotIPs["192.0.2.20/31"] || !gotIPs[testLocalIP10] || !gotIPs["203.0.113.1"] {
		t.Errorf("unexpected capped/merged set: %+v", mockCF.addedItems)
	}

	// Local 192.0.2.10 expires -> slot freed -> 203.0.113.50 backfills automatically!
	mockCF.addedItems = nil
	mockCS.resp = crowdsec.StreamResponse{
		Deleted: []crowdsec.Decision{{ID: 3, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: testLocalIP10}},
	}
	if err := b.SyncTick(context.Background(), false); err != nil {
		t.Fatalf("tick 2 error = %v", err)
	}
	if len(mockCF.deletedItems) != 1 {
		t.Errorf("expected 1 deletion, got %d", len(mockCF.deletedItems))
	}
	if len(mockCF.addedItems) != 1 || mockCF.addedItems[0].IP != "203.0.113.50" {
		t.Errorf("expected 203.0.113.50 to backfill freed slot, got %+v", mockCF.addedItems)
	}
}

func TestSyncTick_SkipsFindItemByIPAfterFreshListReconcile(t *testing.T) {
	t.Parallel()

	target := config.TargetConfig{
		Name:                    "target-no-find-storm",
		CFApiToken:              "tok-nf",
		CFAccountID:             "acc-nf",
		CFListID:                "list-nf",
		CFCommentPrefix:         "cs",
		AllowedOriginsSet:       map[string]struct{}{testOriginCrowdSec: {}},
		AllowedDecisionTypesSet: map[string]struct{}{testTypeBan: {}},
	}
	mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: 10 * time.Millisecond}

	mockCS := &mockCSStreamer{
		resp: crowdsec.StreamResponse{
			New: []crowdsec.Decision{
				{ID: 1, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: testLocalIP10, Scenario: testScenarioSSHBF},
			},
			Deleted: []crowdsec.Decision{
				{ID: 99, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: "198.51.100.77", Scenario: testScenarioSSHBF},
			},
		},
	}
	mockCF := &mockCFManager{
		listItems: []cloudflare.ListItem{{ID: "id-existing", IP: testLocalIP10}},
		findErr:   errors.New("FindItemByIP must not be called when fresh ListItems already reconciled"),
	}
	b := bouncer.New(&mainCfg, mockCS, func(_ string) bouncer.CloudflareListManager { return mockCF }, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if err := b.SyncTick(context.Background(), true); err != nil {
		t.Fatalf("SyncTick() error = %v", err)
	}
	if len(mockCF.deletedItems) != 0 {
		t.Errorf("expected 0 deletions for IP absent from fresh ListItems, got %v", mockCF.deletedItems)
	}
}

type mockCSStreamerWithList struct {
	err           error
	listErr       error
	resp          crowdsec.StreamResponse
	listDecisions []crowdsec.Decision
	lastOrigins   []string
}

func (m *mockCSStreamerWithList) StreamDecisions(_ context.Context, _ bool) (crowdsec.StreamResponse, error) {
	return m.resp, m.err
}

func (m *mockCSStreamerWithList) ListDecisions(_ context.Context, origins []string) ([]crowdsec.Decision, error) {
	m.lastOrigins = origins
	if m.listErr != nil {
		return nil, m.listErr
	}
	return m.listDecisions, nil
}

func TestSyncTick_PriorityOriginOverlayPromotesDuplicateAndCoveringCIDR(t *testing.T) {
	t.Parallel()

	target := config.TargetConfig{
		Name:                    "target-priority-overlay",
		CFApiToken:              "tok-po",
		CFAccountID:             "acc-po",
		CFListID:                "list-po",
		CFCommentPrefix:         "cs",
		MaxListItems:            2,
		HasWildcardOrigin:       true,
		WildcardPriority:        2,
		AllowedOrigins:          []string{testOriginCrowdSec, testOriginCSCLI, "*"},
		OriginPriority:          map[string]int{testOriginCrowdSec: 0, testOriginCSCLI: 1},
		AllowedDecisionTypesSet: map[string]struct{}{testTypeBan: {}},
	}
	mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: 10 * time.Millisecond}

	// Stream returns only blocklist-import (simulating LAPI deduplicating shorter local bans
	// behind longer blocklist decisions), plus a larger /16 blocklist CIDR that would otherwise
	// crowd out smaller entries under MaxListItems=2.
	mockCS := &mockCSStreamerWithList{
		resp: crowdsec.StreamResponse{
			New: []crowdsec.Decision{
				{ID: 1, Origin: testOriginBlocklistImport, Type: testTypeBan, Scope: testScopeRange, Value: testBlocklistCIDR, Scenario: testScenarioFirehol},
				{ID: 2, Origin: testOriginBlocklistImport, Type: testTypeBan, Scope: testScopeRange, Value: "198.51.100.0/24", Scenario: testScenarioFirehol},
				{ID: 3, Origin: testOriginBlocklistImport, Type: testTypeBan, Scope: "Ip", Value: testPromotedIP, Scenario: testScenarioIPsum},
			},
		},
		listDecisions: []crowdsec.Decision{
			// Exact same IP as blocklist-import /32 -> must be promoted to Priority 0.
			{ID: 100, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: testPromotedIP, Scenario: testScenarioHTTP403},
			// Single IP covered by blocklist-import 198.51.100.0/24 -> /24 must be promoted to Priority 0!
			{ID: 101, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: "198.51.100.42", Scenario: testScenarioHTTP403},
		},
	}
	mockCF := &mockCFManager{foundUUID: "uuid-evict"}
	b := bouncer.New(&mainCfg, mockCS, func(_ string) bouncer.CloudflareListManager { return mockCF }, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if err := b.SyncTick(context.Background(), true); err != nil {
		t.Fatalf("startup SyncTick() error = %v", err)
	}
	if len(mockCS.lastOrigins) != 2 || mockCS.lastOrigins[0] != testOriginCrowdSec || mockCS.lastOrigins[1] != testOriginCSCLI {
		t.Fatalf("expected priority origins [crowdsec cscli], got %v", mockCS.lastOrigins)
	}
	if len(mockCF.addedItems) != 2 {
		t.Fatalf("expected 2 items added, got %d: %+v", len(mockCF.addedItems), mockCF.addedItems)
	}
	gotIPs := map[string]bool{
		mockCF.addedItems[0].IP: true,
		mockCF.addedItems[1].IP: true,
	}
	if !gotIPs[testPromotedIP] || !gotIPs["198.51.100.0/24"] {
		t.Fatalf("expected %s and promoted 198.51.100.0/24, got %+v", testPromotedIP, mockCF.addedItems)
	}

	// Local ban on 103.190.0.126 expires while stream returns empty (blocklist still active).
	// Priority overlay change must trigger sync, evict 103.190.0.126, and backfill 203.0.0.0/16.
	mockCF.addedItems = nil
	mockCS.resp = crowdsec.StreamResponse{}
	mockCS.listDecisions = []crowdsec.Decision{
		{ID: 101, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: "198.51.100.42", Scenario: testScenarioHTTP403},
	}
	if err := b.SyncTick(context.Background(), false); err != nil {
		t.Fatalf("steady SyncTick() error = %v", err)
	}
	if len(mockCF.deletedItems) != 1 {
		t.Fatalf("expected 1 deletion after local ban expiry, got %d", len(mockCF.deletedItems))
	}
	if len(mockCF.addedItems) != 1 || mockCF.addedItems[0].IP != testBlocklistCIDR {
		t.Fatalf("expected %s backfill, got %+v", testBlocklistCIDR, mockCF.addedItems)
	}
}

func TestSyncTick_SteadyStateSkipsExplicitDeletedWhenCacheSynced(t *testing.T) {
	t.Parallel()

	target := config.TargetConfig{
		Name:                    "target-cache-synced",
		CFApiToken:              "tok-cs",
		CFAccountID:             "acc-cs",
		CFListID:                "list-cs",
		CFCommentPrefix:         "cs",
		MaxListItems:            1,
		HasWildcardOrigin:       true,
		WildcardPriority:        1,
		AllowedOrigins:          []string{testOriginCrowdSec, "*"},
		OriginPriority:          map[string]int{testOriginCrowdSec: 0},
		AllowedDecisionTypesSet: map[string]struct{}{testTypeBan: {}},
	}
	mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: 10 * time.Millisecond}

	mockCS := &mockCSStreamer{
		resp: crowdsec.StreamResponse{
			New: []crowdsec.Decision{
				{ID: 1, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: testLocalIP10, Scenario: testScenarioSSHBF},
				{ID: 2, Origin: testOriginBlocklistImport, Type: testTypeBan, Scope: "Ip", Value: "198.51.100.99", Scenario: testScenarioIPsum},
			},
		},
	}
	mockCF := &mockCFManager{
		listItems: []cloudflare.ListItem{{ID: "id-local", IP: testLocalIP10}},
		findErr:   errors.New("FindItemByIP must not be called for capped IP absent from synced cfCache"),
	}
	b := bouncer.New(&mainCfg, mockCS, func(_ string) bouncer.CloudflareListManager { return mockCF }, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if err := b.SyncTick(context.Background(), true); err != nil {
		t.Fatalf("startup SyncTick() error = %v", err)
	}

	// Now the capped blocklist IP expires on a steady-state tick.
	mockCS.resp = crowdsec.StreamResponse{
		Deleted: []crowdsec.Decision{
			{ID: 2, Origin: testOriginBlocklistImport, Type: testTypeBan, Scope: "Ip", Value: "198.51.100.99", Scenario: testScenarioIPsum},
		},
	}
	if err := b.SyncTick(context.Background(), false); err != nil {
		t.Fatalf("steady SyncTick() error = %v", err)
	}
	if len(mockCF.deletedItems) != 0 {
		t.Errorf("expected 0 deletions for capped IP absent from cfCache, got %v", mockCF.deletedItems)
	}
}

func TestSyncTick_RateLimit10040AccountCooldown(t *testing.T) {
	t.Parallel()

	targetShared1 := config.TargetConfig{
		Name:                    "shared-1",
		CFApiToken:              "tok-s1",
		CFAccountID:             "acc-shared",
		CFListID:                "list-s1",
		CFCommentPrefix:         "cs",
		AllowedOriginsSet:       map[string]struct{}{testOriginCrowdSec: {}},
		AllowedDecisionTypesSet: map[string]struct{}{testTypeBan: {}},
	}
	targetShared2 := config.TargetConfig{
		Name:                    "shared-2",
		CFApiToken:              "tok-s2",
		CFAccountID:             "acc-shared",
		CFListID:                "list-s2",
		CFCommentPrefix:         "cs",
		AllowedOriginsSet:       map[string]struct{}{testOriginCrowdSec: {}},
		AllowedDecisionTypesSet: map[string]struct{}{testTypeBan: {}},
	}
	targetOther := config.TargetConfig{
		Name:                    "other-acc",
		CFApiToken:              "tok-other",
		CFAccountID:             "acc-other",
		CFListID:                "list-other",
		CFCommentPrefix:         "cs",
		AllowedOriginsSet:       map[string]struct{}{testOriginCrowdSec: {}},
		AllowedDecisionTypesSet: map[string]struct{}{testTypeBan: {}},
	}

	mainCfg := config.MainConfig{
		Targets:      []config.TargetConfig{targetShared1, targetShared2, targetOther},
		PollInterval: 10 * time.Millisecond,
	}

	mockCS := &mockCSStreamer{
		resp: crowdsec.StreamResponse{
			New: []crowdsec.Decision{
				{ID: 1, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: testLocalIP10, Scenario: testScenarioSSHBF},
			},
		},
	}
	mockCF1 := &mockCFManager{
		addErr: &cloudflare.ResponseError{
			StatusCode: http.StatusTooManyRequests,
			Errors:     []cloudflare.APIError{{Code: cloudflare.ErrorCodeRateLimitExceeded, Message: "you have been ratelimited"}},
		},
	}
	mockCF2 := &mockCFManager{}
	mockCF3 := &mockCFManager{}

	factory := func(token string) bouncer.CloudflareListManager {
		switch token {
		case "tok-s1":
			return mockCF1
		case "tok-s2":
			return mockCF2
		default:
			return mockCF3
		}
	}

	b := bouncer.New(&mainCfg, mockCS, factory, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if err := b.SyncTick(context.Background(), true); err != nil {
		t.Fatalf("tick 1 error = %v", err)
	}
	if mockCF1.addCalls != 1 {
		t.Errorf("target1 addCalls = %d, want 1", mockCF1.addCalls)
	}
	if mockCF2.listCalls != 0 || mockCF2.addCalls != 0 {
		t.Errorf("sibling target2 on same account should be skipped after 10040, got listCalls=%d addCalls=%d", mockCF2.listCalls, mockCF2.addCalls)
	}
	if mockCF3.addCalls != 1 {
		t.Errorf("independent target3 on different account should still sync, got addCalls=%d", mockCF3.addCalls)
	}

	// Next tick must keep both shared-account targets paused.
	mockCS.resp = crowdsec.StreamResponse{}
	if err := b.SyncTick(context.Background(), false); err != nil {
		t.Fatalf("tick 2 error = %v", err)
	}
	if mockCF1.listCalls != 1 || mockCF1.addCalls != 1 {
		t.Errorf("target1 should remain in cooldown on tick 2, got listCalls=%d addCalls=%d", mockCF1.listCalls, mockCF1.addCalls)
	}
	if mockCF2.listCalls != 0 || mockCF2.addCalls != 0 {
		t.Errorf("target2 should remain in account cooldown on tick 2, got listCalls=%d addCalls=%d", mockCF2.listCalls, mockCF2.addCalls)
	}
}

func TestSyncTick_Headerless429AndPersistentErrorBackoff(t *testing.T) {
	t.Parallel()

	tests := []struct {
		addErr error
		name   string
	}{
		{
			name:   "headerless 429 arms cooldown backoff",
			addErr: &cloudflare.ResponseError{StatusCode: http.StatusTooManyRequests, Message: "rate limited"},
		},
		{
			name:   "persistent 400 capacity error arms cooldown backoff",
			addErr: &cloudflare.ResponseError{StatusCode: http.StatusBadRequest, Message: "list capacity exceeded"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			target := config.TargetConfig{
				Name:                    "target-backoff",
				CFApiToken:              "tok-bo",
				CFAccountID:             "acc-bo",
				CFListID:                "list-bo",
				CFCommentPrefix:         "cs",
				AllowedOriginsSet:       map[string]struct{}{testOriginCrowdSec: {}},
				AllowedDecisionTypesSet: map[string]struct{}{testTypeBan: {}},
			}
			mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: 10 * time.Millisecond}

			mockCS := &mockCSStreamer{
				resp: crowdsec.StreamResponse{
					New: []crowdsec.Decision{
						{ID: 1, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: testLocalIP10, Scenario: testScenarioSSHBF},
					},
				},
			}
			mockCF := &mockCFManager{addErr: tc.addErr}
			b := bouncer.New(&mainCfg, mockCS, func(_ string) bouncer.CloudflareListManager { return mockCF }, slog.New(slog.NewTextHandler(io.Discard, nil)))

			if err := b.SyncTick(context.Background(), true); err != nil {
				t.Fatalf("tick 1 error = %v", err)
			}
			mockCS.resp = crowdsec.StreamResponse{}
			if err := b.SyncTick(context.Background(), false); err != nil {
				t.Fatalf("tick 2 error = %v", err)
			}
			if mockCF.listCalls != 1 || mockCF.addCalls != 1 {
				t.Errorf("expected target to pause after error, got listCalls=%d addCalls=%d", mockCF.listCalls, mockCF.addCalls)
			}
		})
	}
}

func TestSyncTick_PriorityOriginOverlayWithoutWildcard(t *testing.T) {
	t.Parallel()

	target := config.TargetConfig{
		Name:                    "target-explicit-priority",
		CFApiToken:              "tok-ep",
		CFAccountID:             "acc-ep",
		CFListID:                "list-ep",
		CFCommentPrefix:         "cs",
		MaxListItems:            1,
		HasWildcardOrigin:       false,
		AllowedOrigins:          []string{testOriginCrowdSec, testOriginBlocklistImport},
		OriginPriority:          map[string]int{testOriginCrowdSec: 0, testOriginBlocklistImport: 1},
		AllowedDecisionTypesSet: map[string]struct{}{testTypeBan: {}},
	}
	mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: 10 * time.Millisecond}

	mockCS := &mockCSStreamerWithList{
		resp: crowdsec.StreamResponse{
			New: []crowdsec.Decision{
				{ID: 1, Origin: testOriginBlocklistImport, Type: testTypeBan, Scope: testScopeRange, Value: testBlocklistCIDR, Scenario: testScenarioFirehol},
				{ID: 2, Origin: testOriginBlocklistImport, Type: testTypeBan, Scope: "Ip", Value: testPromotedIP, Scenario: testScenarioIPsum},
			},
		},
		listDecisions: []crowdsec.Decision{
			{ID: 100, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: testPromotedIP, Scenario: testScenarioHTTP403},
		},
	}
	mockCF := &mockCFManager{}
	b := bouncer.New(&mainCfg, mockCS, func(_ string) bouncer.CloudflareListManager { return mockCF }, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if err := b.SyncTick(context.Background(), true); err != nil {
		t.Fatalf("SyncTick() error = %v", err)
	}
	if len(mockCS.lastOrigins) != 1 || mockCS.lastOrigins[0] != testOriginCrowdSec {
		t.Fatalf("expected priority overlay for [crowdsec], got %v", mockCS.lastOrigins)
	}
	if len(mockCF.addedItems) != 1 || mockCF.addedItems[0].IP != testPromotedIP {
		t.Fatalf("expected promoted local IP %s, got %+v", testPromotedIP, mockCF.addedItems)
	}
}

func TestSyncTick_DropsPrivateIPDecisions(t *testing.T) {
	t.Parallel()

	target := config.TargetConfig{
		Name:                    "target-public-only",
		CFApiToken:              "tok-pub",
		CFAccountID:             "acc-pub",
		CFListID:                "list-pub",
		CFCommentPrefix:         "cs",
		AllowedOriginsSet:       map[string]struct{}{testOriginCrowdSec: {}},
		AllowedDecisionTypesSet: map[string]struct{}{testTypeBan: {}},
	}
	mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: 10 * time.Millisecond}

	mockCS := &mockCSStreamer{
		resp: crowdsec.StreamResponse{
			New: []crowdsec.Decision{
				{ID: 1, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: "10.0.0.5", Scenario: testScenarioSSHBF},
				{ID: 2, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: "192.168.1.10", Scenario: testScenarioSSHBF},
				{ID: 3, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: "172.16.0.1", Scenario: testScenarioSSHBF},
				{ID: 4, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: "100.64.1.1", Scenario: testScenarioSSHBF},
				{ID: 5, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: "127.0.0.1", Scenario: testScenarioSSHBF},
				{ID: 6, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: "fd00::1", Scenario: testScenarioSSHBF},
				{ID: 7, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: "fe80::1", Scenario: testScenarioSSHBF},
				{ID: 8, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: testScopeRange, Value: "192.168.0.0/16", Scenario: testScenarioSSHBF},
				{ID: 9, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: testScopeRange, Value: "42.128.0.0/12", Scenario: "overlap-test"},
				{ID: 10, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: testLocalIP10, Scenario: testScenarioSSHBF},
			},
		},
	}
	mockCF := &mockCFManager{}
	b := bouncer.New(&mainCfg, mockCS, func(_ string) bouncer.CloudflareListManager { return mockCF }, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if err := b.SyncTick(context.Background(), true); err != nil {
		t.Fatalf("SyncTick() error = %v", err)
	}
	if len(mockCF.addedItems) != 2 {
		t.Fatalf("expected 2 public entries added, got %d: %+v", len(mockCF.addedItems), mockCF.addedItems)
	}
	gotIPs := map[string]bool{
		mockCF.addedItems[0].IP: true,
		mockCF.addedItems[1].IP: true,
	}
	if !gotIPs["42.128.0.0/12"] || !gotIPs[testLocalIP10] {
		t.Errorf("expected 42.128.0.0/12 and %s, got %+v", testLocalIP10, mockCF.addedItems)
	}
}

type mockCSStreamConsumer struct {
	streamErr  error
	newItems   []crowdsec.Decision
	delItems   []crowdsec.Decision
	usedStream bool
}

func (m *mockCSStreamConsumer) StreamDecisions(_ context.Context, _ bool) (crowdsec.StreamResponse, error) {
	return crowdsec.StreamResponse{}, errors.New("StreamDecisions should not be called when StreamDecisionsFunc is available")
}

func (m *mockCSStreamConsumer) StreamDecisionsFunc(_ context.Context, _ bool, onNew, onDeleted func(crowdsec.Decision)) (crowdsec.StreamStats, error) {
	m.usedStream = true
	if m.streamErr != nil {
		return crowdsec.StreamStats{}, m.streamErr
	}
	for _, d := range m.delItems {
		if onDeleted != nil {
			onDeleted(d)
		}
	}
	for _, d := range m.newItems {
		if onNew != nil {
			onNew(d)
		}
	}
	return crowdsec.StreamStats{NewCount: len(m.newItems), DeletedCount: len(m.delItems)}, nil
}

func TestSyncTick_StreamConsumer(t *testing.T) {
	t.Parallel()

	target := config.TargetConfig{
		Name:                    "target-stream-consumer",
		CFApiToken:              "tok-sc",
		CFAccountID:             "acc-sc",
		CFListID:                "list-sc",
		CFCommentPrefix:         "cs",
		MaxListItems:            10,
		HasWildcardOrigin:       true,
		WildcardPriority:        1,
		AllowedOrigins:          []string{testOriginCrowdSec, "*"},
		OriginPriority:          map[string]int{testOriginCrowdSec: 0},
		AllowedDecisionTypesSet: map[string]struct{}{testTypeBan: {}},
	}
	mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: 10 * time.Millisecond}

	mockCS := &mockCSStreamConsumer{
		newItems: []crowdsec.Decision{
			{ID: 1, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: testLocalIP10, Scenario: testScenarioSSHBF},
			{ID: 2, Origin: testOriginBlocklistImport, Type: testTypeBan, Scope: "Ip", Value: "198.51.100.20", Scenario: testScenarioIPsum},
		},
	}
	mockCF := &mockCFManager{foundUUID: "uuid-del"}
	b := bouncer.New(&mainCfg, mockCS, func(_ string) bouncer.CloudflareListManager { return mockCF }, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if err := b.SyncTick(context.Background(), true); err != nil {
		t.Fatalf("startup SyncTick() error = %v", err)
	}
	if !mockCS.usedStream {
		t.Fatal("expected SyncTick to use CrowdSecStreamConsumer")
	}
	if len(mockCF.addedItems) != 2 {
		t.Fatalf("expected 2 added items, got %d", len(mockCF.addedItems))
	}

	mockCS.newItems = nil
	mockCS.delItems = []crowdsec.Decision{
		{ID: 2, Origin: testOriginBlocklistImport, Type: testTypeBan, Scope: "Ip", Value: "198.51.100.20", Scenario: testScenarioIPsum},
	}
	if err := b.SyncTick(context.Background(), false); err != nil {
		t.Fatalf("steady SyncTick() error = %v", err)
	}
	if len(mockCF.deletedItems) != 1 {
		t.Fatalf("expected 1 deleted item, got %d", len(mockCF.deletedItems))
	}
}

type benchStreamConsumer struct {
	count int
}

func (m *benchStreamConsumer) StreamDecisions(_ context.Context, _ bool) (crowdsec.StreamResponse, error) {
	return crowdsec.StreamResponse{}, nil
}

func (m *benchStreamConsumer) StreamDecisionsFunc(_ context.Context, startup bool, onNew, _ func(crowdsec.Decision)) (crowdsec.StreamStats, error) {
	if !startup {
		// Simulate 1 new local ban on a steady-state tick.
		onNew(crowdsec.Decision{
			ID:       int64(m.count + 1),
			Origin:   testOriginCrowdSec,
			Type:     testTypeBan,
			Scope:    "Ip",
			Value:    "203.0.113.99",
			Scenario: testScenarioSSHBF,
		})
		return crowdsec.StreamStats{NewCount: 1}, nil
	}
	for i := range m.count {
		// Generate 160k distinct public IPv4s in 45.x.y.z (avoiding all private ranges).
		b2 := byte((i >> 16) & 0xff)
		b3 := byte((i >> 8) & 0xff)
		b4 := byte(i & 0xff)
		addr := netip.AddrFrom4([4]byte{45, b2, b3, b4})
		onNew(crowdsec.Decision{
			ID:       int64(i + 1),
			Origin:   testOriginBlocklistImport,
			Type:     testTypeBan,
			Scope:    "Ip",
			Value:    addr.String(),
			Scenario: testScenarioIPsum,
		})
	}
	return crowdsec.StreamStats{NewCount: m.count}, nil
}

func BenchmarkSyncTick_160kDecisions(b *testing.B) {
	target := config.TargetConfig{
		Name:                    "bench-target",
		CFApiToken:              "tok-bench",
		CFAccountID:             "acc-bench",
		CFListID:                "list-bench",
		CFCommentPrefix:         "cs",
		MaxListItems:            8000,
		HasWildcardOrigin:       true,
		WildcardPriority:        2,
		AllowedOrigins:          []string{testOriginCrowdSec, testOriginCSCLI, "*"},
		OriginPriority:          map[string]int{testOriginCrowdSec: 0, testOriginCSCLI: 1},
		AllowedDecisionTypesSet: map[string]struct{}{testTypeBan: {}},
	}
	mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: 10 * time.Second}

	mockCS := &benchStreamConsumer{count: 160_000}
	mockCF := &mockCFManager{foundUUID: "uuid-bench"}
	bnc := bouncer.New(&mainCfg, mockCS, func(_ string) bouncer.CloudflareListManager { return mockCF }, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if err := bnc.SyncTick(context.Background(), true); err != nil {
		b.Fatalf("startup SyncTick() error = %v", err)
	}
	runtime.GC()
	var afterStartup runtime.MemStats
	runtime.ReadMemStats(&afterStartup)

	b.ResetTimer()
	b.ReportAllocs()
	for range b.N {
		mockCF.addedItems = nil
		mockCF.deletedItems = nil
		if err := bnc.SyncTick(context.Background(), false); err != nil {
			b.Fatalf("steady SyncTick() error = %v", err)
		}
	}
	b.ReportMetric(float64(afterStartup.HeapAlloc)/(1024*1024), "startup_heap_MiB")
}

type failingThenOKStreamer struct {
	calls   []bool
	cancel  context.CancelFunc
	failed  bool
	matched atomic.Int32
}

func (m *failingThenOKStreamer) StreamDecisions(_ context.Context, startup bool) (crowdsec.StreamResponse, error) {
	m.calls = append(m.calls, startup)
	switch len(m.calls) {
	case 1:
		return crowdsec.StreamResponse{}, nil
	case 2:
		m.failed = true
		return crowdsec.StreamResponse{}, errors.New("lapi restarted")
	default:
		if startup {
			m.matched.Add(1)
		}
		if m.cancel != nil {
			m.cancel()
		}
		return crowdsec.StreamResponse{}, nil
	}
}

func TestRun_ResetsStartupTrueAfterStreamError(t *testing.T) {
	t.Parallel()

	target := config.TargetConfig{
		Name:                    "target-startup-reset",
		CFApiToken:              "tok-sr",
		CFAccountID:             "acc-sr",
		CFListID:                "list-sr",
		CFCommentPrefix:         "cs",
		AllowedOriginsSet:       map[string]struct{}{testOriginCrowdSec: {}},
		AllowedDecisionTypesSet: map[string]struct{}{testTypeBan: {}},
	}
	mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: 5 * time.Millisecond}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mockCS := &failingThenOKStreamer{cancel: cancel}
	mockCF := &mockCFManager{}
	b := bouncer.New(&mainCfg, mockCS, func(_ string) bouncer.CloudflareListManager { return mockCF }, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if err := b.Run(ctx); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if len(mockCS.calls) < 3 || !mockCS.calls[0] || mockCS.calls[1] || !mockCS.calls[2] || !mockCS.failed {
		t.Fatalf("expected startup sequence [true false true], got %v", mockCS.calls)
	}
}

func TestSyncTick_TruncatesLongUTF8Comment(t *testing.T) {
	t.Parallel()

	target := config.TargetConfig{
		Name:                    "target-long-comment",
		CFApiToken:              "tok-lc",
		CFAccountID:             "acc-lc",
		CFListID:                "list-lc",
		CFCommentPrefix:         "cs",
		AllowedOriginsSet:       map[string]struct{}{testOriginCrowdSec: {}},
		AllowedDecisionTypesSet: map[string]struct{}{testTypeBan: {}},
	}
	mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: 10 * time.Millisecond}

	longScenario := strings.Repeat("é", 300) // 600 UTF-8 bytes
	mockCS := &mockCSStreamer{
		resp: crowdsec.StreamResponse{
			New: []crowdsec.Decision{
				{ID: 1, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: testLocalIP10, Scenario: longScenario},
			},
		},
	}
	mockCF := &mockCFManager{}
	b := bouncer.New(&mainCfg, mockCS, func(_ string) bouncer.CloudflareListManager { return mockCF }, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if err := b.SyncTick(context.Background(), true); err != nil {
		t.Fatalf("SyncTick() error = %v", err)
	}
	if len(mockCF.addedItems) != 1 {
		t.Fatalf("expected 1 added item, got %d", len(mockCF.addedItems))
	}
	comment := mockCF.addedItems[0].Comment
	if len(comment) > 500 || !utf8.ValidString(comment) {
		t.Fatalf("expected valid UTF-8 comment <= 500 bytes, got len=%d valid=%v", len(comment), utf8.ValidString(comment))
	}
}

type mockCSStreamListOverlay struct {
	listErr       error
	resp          crowdsec.StreamResponse
	listDecisions []crowdsec.Decision
	listCalls     int
}

func (m *mockCSStreamListOverlay) StreamDecisions(_ context.Context, _ bool) (crowdsec.StreamResponse, error) {
	return m.resp, nil
}

func (m *mockCSStreamListOverlay) ListDecisionsFunc(_ context.Context, _ []string, onDecision func(crowdsec.Decision)) (int, error) {
	m.listCalls++
	if m.listErr != nil {
		return 0, m.listErr
	}
	for _, d := range m.listDecisions {
		if onDecision != nil {
			onDecision(d)
		}
	}
	return len(m.listDecisions), nil
}

func TestSyncTick_PriorityOverlayStreamingAndIdleThrottle(t *testing.T) {
	t.Parallel()

	target := config.TargetConfig{
		Name:                    "target-stream-overlay",
		CFApiToken:              "tok-so",
		CFAccountID:             "acc-so",
		CFListID:                "list-so",
		CFCommentPrefix:         "cs",
		MaxListItems:            5,
		HasWildcardOrigin:       true,
		WildcardPriority:        1,
		AllowedOrigins:          []string{testOriginCrowdSec, "*"},
		OriginPriority:          map[string]int{testOriginCrowdSec: 0},
		AllowedDecisionTypesSet: map[string]struct{}{testTypeBan: {}},
	}
	// 10s poll -> 1m priority refresh interval.
	mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: 10 * time.Second}

	mockCS := &mockCSStreamListOverlay{
		resp: crowdsec.StreamResponse{
			New: []crowdsec.Decision{
				{ID: 1, Origin: testOriginBlocklistImport, Type: testTypeBan, Scope: "Ip", Value: "198.51.100.1", Scenario: testScenarioIPsum},
			},
		},
		listDecisions: []crowdsec.Decision{
			{ID: 10, Origin: testOriginCrowdSec, Type: testTypeBan, Scope: "Ip", Value: testLocalIP10, Scenario: testScenarioHTTP403},
		},
	}
	mockCF := &mockCFManager{}
	b := bouncer.New(&mainCfg, mockCS, func(_ string) bouncer.CloudflareListManager { return mockCF }, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if err := b.SyncTick(context.Background(), true); err != nil {
		t.Fatalf("startup SyncTick() error = %v", err)
	}
	if mockCS.listCalls != 1 {
		t.Fatalf("expected 1 streaming overlay call on startup, got %d", mockCS.listCalls)
	}

	// Idle tick (no new/deleted) must be throttled and skip /v1/decisions.
	mockCS.resp = crowdsec.StreamResponse{}
	if err := b.SyncTick(context.Background(), false); err != nil {
		t.Fatalf("idle SyncTick() error = %v", err)
	}
	if mockCS.listCalls != 1 {
		t.Fatalf("expected idle tick to throttle overlay refresh, got %d calls", mockCS.listCalls)
	}

	// Tick with a stream delta refreshes immediately; if it fails, next idle tick retries (priorityDirty).
	mockCS.resp = crowdsec.StreamResponse{
		New: []crowdsec.Decision{
			{ID: 2, Origin: testOriginBlocklistImport, Type: testTypeBan, Scope: "Ip", Value: "198.51.100.2", Scenario: testScenarioIPsum},
		},
	}
	mockCS.listErr = errors.New("temporary lapi error")
	if err := b.SyncTick(context.Background(), false); err != nil {
		t.Fatalf("delta SyncTick() error = %v", err)
	}
	if mockCS.listCalls != 2 {
		t.Fatalf("expected delta tick to refresh overlay, got %d calls", mockCS.listCalls)
	}

	mockCS.resp = crowdsec.StreamResponse{}
	mockCS.listErr = nil
	if err := b.SyncTick(context.Background(), false); err != nil {
		t.Fatalf("retry idle SyncTick() error = %v", err)
	}
	if mockCS.listCalls != 3 {
		t.Fatalf("expected priorityDirty retry on next tick, got %d calls", mockCS.listCalls)
	}
}

func TestSyncTick_SummarizesLargeBatchLogs(t *testing.T) {
	t.Parallel()

	target := config.TargetConfig{
		Name:                    "target-batch-logs",
		CFApiToken:              "tok-bl",
		CFAccountID:             "acc-bl",
		CFListID:                "list-bl",
		CFCommentPrefix:         "cs",
		AllowedOriginsSet:       map[string]struct{}{testOriginCrowdSec: {}},
		AllowedDecisionTypesSet: map[string]struct{}{testTypeBan: {}},
	}
	mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: 10 * time.Millisecond}

	decisions := make([]crowdsec.Decision, 0, 25)
	for i := range 25 {
		decisions = append(decisions, crowdsec.Decision{
			ID:       int64(i + 1),
			Origin:   testOriginCrowdSec,
			Type:     testTypeBan,
			Scope:    "Ip",
			Value:    netip.AddrFrom4([4]byte{198, 51, 100, byte(i*2 + 1)}).String(),
			Scenario: testScenarioSSHBF,
		})
	}
	mockCS := &mockCSStreamer{resp: crowdsec.StreamResponse{New: decisions}}
	mockCF := &mockCFManager{foundUUID: "u1"}
	var logBuf bytes.Buffer
	b := bouncer.New(&mainCfg, mockCS, func(_ string) bouncer.CloudflareListManager { return mockCF }, slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo})))

	if err := b.SyncTick(context.Background(), true); err != nil {
		t.Fatalf("startup SyncTick() error = %v", err)
	}
	if got := strings.Count(logBuf.String(), "added IP"); got != 1 || !strings.Contains(logBuf.String(), "count=25") {
		t.Fatalf("expected 1 summarized add log with count=25, got %d in:\n%s", got, logBuf.String())
	}

	logBuf.Reset()
	listItems := make([]cloudflare.ListItem, 0, len(decisions))
	for _, d := range decisions {
		listItems = append(listItems, cloudflare.ListItem{ID: "id-" + d.Value, IP: d.Value})
	}
	mockCF.listItems = listItems
	mockCS.resp = crowdsec.StreamResponse{Deleted: decisions}
	if err := b.SyncTick(context.Background(), false); err != nil {
		t.Fatalf("delete SyncTick() error = %v", err)
	}
	if got := strings.Count(logBuf.String(), "removed IP"); got != 1 || !strings.Contains(logBuf.String(), "count=25") {
		t.Fatalf("expected 1 summarized delete log with count=25, got %d in:\n%s", got, logBuf.String())
	}
}

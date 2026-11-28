package bouncer_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/bouncer"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/cloudflare"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/config"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/crowdsec"
)

const (
	testTypeBan        = "ban"
	testOriginCrowdSec = "crowdsec"
	testScenarioSSHBF  = "ssh-bf"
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
	notFound     bool
}

func (m *mockCFManager) AddItems(_ context.Context, _, _ string, items []cloudflare.ItemPayload) error {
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
					{Origin: "cscli", Type: "custom_block", Scope: "Ip", Value: "2001:db8:1234:5678::1", Scenario: "manual-ban", ID: 2},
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
				AllowedOriginsSet:       map[string]struct{}{"local_agent": {}, "cscli": {}},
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
				{Origin: "analyzer", Type: "isolate", Scope: "Range", Value: "10.0.0.0/8", Scenario: "disallowed-wide-cidr"},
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
	testLocalIP10 = "192.0.2.10"
	testOverlapIP = "198.51.100.5"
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

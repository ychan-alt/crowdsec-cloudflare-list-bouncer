package bouncer

import (
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/config"
)

func TestStringPoolCompactionReclaimsUnusedEntries(t *testing.T) {
	t.Parallel()

	const (
		originCrowdSec = "crowdsec"
		typeBan        = "ban"
		activeScenario = "active-scenario"
	)

	cfg := config.MainConfig{
		Targets: []config.TargetConfig{
			{
				Name:                    "compact-test",
				CFApiToken:              "tok",
				CFAccountID:             "acc",
				CFListID:                "list",
				CFCommentPrefix:         "cs",
				AllowedOriginsSet:       map[string]struct{}{originCrowdSec: {}},
				AllowedDecisionTypesSet: map[string]struct{}{typeBan: {}},
			},
		},
		PollInterval: 10 * time.Millisecond,
	}

	b := New(&cfg, nil, func(string) CloudflareListManager { return nil }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	for i := range stringPoolInitialCompactAt + 10 {
		b.strings.intern(fmt.Sprintf("ephemeral-scenario-%d", i))
	}
	keepPrefix := netip.MustParsePrefix("192.0.2.42/32")
	cd := compactDecision{
		prefix:     keepPrefix,
		originID:   b.strings.intern(originCrowdSec),
		typeID:     b.strings.intern(typeBan),
		scenarioID: b.strings.intern(activeScenario),
	}
	b.activeByID[1] = cd
	b.priorityDecisions = []compactDecision{cd}

	if !b.compactStringPoolIfNeeded() {
		t.Fatal("expected stringPool compaction to run")
	}
	if len(b.strings.items) != 3 {
		t.Fatalf("expected 3 live strings after compaction, got %d", len(b.strings.items))
	}
	got := b.activeByID[1]
	if b.strings.get(got.originID) != originCrowdSec || b.strings.get(got.typeID) != typeBan || b.strings.get(got.scenarioID) != activeScenario {
		t.Fatalf("active decision strings corrupted after compaction: %+v (%v)", got, b.strings.items)
	}
}

// Package bouncer orchestrates decision streaming from CrowdSec LAPI
// and propagates qualified IP bans to configured Cloudflare list targets.
package bouncer

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"runtime/debug"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/cloudflare"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/config"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/crowdsec"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/netutil"
)

const (
	bulkLookupThreshold        = 10
	bulkDeleteCompactThreshold = 10_000
	activePeakCompactThreshold = 20_000
	stringPoolInitialCompactAt = 4096
	maxCFCommentBytes          = 500
	verboseLogLimit            = 20
	baseSyncErrorBackoff       = 30 * time.Second
	maxSyncErrorBackoff        = 15 * time.Minute
	baseRateLimitBackoff       = 1 * time.Minute
	maxRateLimitBackoff        = 1 * time.Hour
	crowdsecRateLimitBase      = 1 * time.Hour
	crowdsecRateLimitMax       = 24 * time.Hour
	minPriorityRefreshInterval = 1 * time.Minute
	maxPriorityRefreshInterval = 5 * time.Minute
	priorityRefreshMultiplier  = 6
)

// CrowdSecStreamer abstracts decision streaming operations for testing and decoupling.
type CrowdSecStreamer interface {
	StreamDecisions(ctx context.Context, startup bool) (crowdsec.StreamResponse, error)
}

// CrowdSecStreamConsumer optionally streams decisions token-by-token so large
// 100k+ LAPI responses never materialize a full []crowdsec.Decision slice in RAM.
type CrowdSecStreamConsumer interface {
	StreamDecisionsFunc(ctx context.Context, startup bool, onNew, onDeleted func(crowdsec.Decision)) (crowdsec.StreamStats, error)
}

// CrowdSecDecisionLister optionally supplements StreamDecisions with origin-filtered
// /v1/decisions queries so LAPI server-side deduplication cannot hide shorter-lived
// high-priority decisions behind longer-lived wildcard/blocklist decisions.
type CrowdSecDecisionLister interface {
	ListDecisions(ctx context.Context, origins []string) ([]crowdsec.Decision, error)
}

// CrowdSecDecisionStreamLister optionally streams /v1/decisions token-by-token so
// priority-origin refreshes never materialize a full []crowdsec.Decision slice in memory.
type CrowdSecDecisionStreamLister interface {
	ListDecisionsFunc(ctx context.Context, origins []string, onDecision func(crowdsec.Decision)) (int, error)
}

// CloudflareListManager abstracts account list modifications for testing and decoupling.
type CloudflareListManager interface {
	AddItems(ctx context.Context, accountID, listID string, items []cloudflare.ItemPayload) error
	FindItemByIP(ctx context.Context, accountID, listID, ip string) (cloudflare.ListItem, bool, error)
	ListItems(ctx context.Context, accountID, listID string) ([]cloudflare.ListItem, error)
	DeleteItems(ctx context.Context, accountID, listID string, itemIDs []string) error
}

type additionItem struct {
	Payload  cloudflare.ItemPayload
	Scenario string
	Origin   string
}

type deletionItem struct {
	IP       string
	ID       string
	Scenario string
	Origin   string
}

type targetRunner struct {
	cfClient            CloudflareListManager
	logger              *slog.Logger
	cfCache             map[string]string
	cooldownUntil       time.Time
	cfg                 config.TargetConfig
	consecutiveFailures int
	needsReconcile      bool
	cacheSynced         bool
}

type compactDecision struct {
	prefix     netip.Prefix
	originID   uint32
	typeID     uint32
	scenarioID uint32
}

type stringPool struct {
	index map[string]uint32
	items []string
}

func newStringPool() *stringPool {
	return &stringPool{
		index: make(map[string]uint32),
		items: make([]string, 0, 32),
	}
}

func (p *stringPool) intern(s string) uint32 {
	if id, ok := p.index[s]; ok {
		return id
	}
	id := uint32(len(p.items)) //nolint:gosec // interned string count is bounded by distinct origins/types/scenarios
	p.index[s] = id
	p.items = append(p.items, s)
	return id
}

func (p *stringPool) get(id uint32) string {
	return p.items[id]
}

// Bouncer encapsulates the state and dependencies required for synchronization.
type Bouncer struct {
	lastPriorityRefresh     time.Time
	csClient                CrowdSecStreamer
	logger                  *slog.Logger
	strings                 *stringPool
	activeByID              map[int64]compactDecision
	activeByKey             map[string]compactDecision
	accountCooldowns        map[string]time.Time
	accountFailures         map[string]int
	priorityOrigins         []string
	priorityDecisions       []compactDecision
	targets                 []targetRunner
	cfg                     config.MainConfig
	priorityRefreshInterval time.Duration
	activePeakSize          int
	stringPoolCompactAt     int
	priorityDirty           bool
}

// New constructs an initialized Bouncer with all configured target runners.
func New(cfg *config.MainConfig, csClient CrowdSecStreamer, cfClientFactory func(token string) CloudflareListManager, logger *slog.Logger) *Bouncer {
	runners := make([]targetRunner, 0, len(cfg.Targets))
	for i := range cfg.Targets {
		targetCfg := cfg.Targets[i]
		runners = append(runners, targetRunner{
			cfg:      targetCfg,
			cfClient: cfClientFactory(targetCfg.CFApiToken),
			logger:   logger.With("target", targetCfg.Name),
			cfCache:  make(map[string]string),
		})
	}

	return &Bouncer{
		cfg:                     *cfg,
		csClient:                csClient,
		strings:                 newStringPool(),
		activeByID:              make(map[int64]compactDecision),
		activeByKey:             make(map[string]compactDecision),
		accountCooldowns:        make(map[string]time.Time),
		accountFailures:         make(map[string]int),
		priorityOrigins:         collectPriorityOrigins(cfg.Targets),
		targets:                 runners,
		logger:                  logger,
		priorityRefreshInterval: computePriorityRefreshInterval(cfg.PollInterval),
		stringPoolCompactAt:     stringPoolInitialCompactAt,
	}
}

func computePriorityRefreshInterval(pollInterval time.Duration) time.Duration {
	if pollInterval < time.Second {
		return 0
	}
	return min(max(pollInterval*priorityRefreshMultiplier, minPriorityRefreshInterval), maxPriorityRefreshInterval)
}

func collectPriorityOrigins(targets []config.TargetConfig) []string {
	originSet := make(map[string]struct{})
	for i := range targets {
		collectTargetPriorityOrigins(&targets[i], originSet)
	}
	if len(originSet) == 0 {
		return nil
	}
	origins := make([]string, 0, len(originSet))
	for origin := range originSet {
		origins = append(origins, origin)
	}
	slices.Sort(origins)
	return origins
}

func collectTargetPriorityOrigins(t *config.TargetConfig, originSet map[string]struct{}) {
	cutoff, ok := priorityOriginCutoff(t)
	if !ok {
		return
	}
	for origin, prio := range t.OriginPriority {
		if origin == "" || prio >= cutoff {
			continue
		}
		originSet[origin] = struct{}{}
	}
}

func priorityOriginCutoff(t *config.TargetConfig) (int, bool) {
	if t.HasWildcardOrigin {
		return t.WildcardPriority, true
	}
	if t.MaxListItems <= 0 || len(t.OriginPriority) < 2 {
		return 0, false
	}
	maxPrio := -1
	for _, prio := range t.OriginPriority {
		if prio > maxPrio {
			maxPrio = prio
		}
	}
	if maxPrio <= 0 {
		return 0, false
	}
	return maxPrio, true
}

// Run executes the continuous synchronization loop until the context is canceled.
func (b *Bouncer) Run(ctx context.Context) error {
	b.logger.Info("starting crowdsec to cloudflare synchronization daemon",
		"targets", len(b.targets),
		"poll_interval", b.cfg.PollInterval,
	)

	startup := true
	for {
		if err := b.SyncTick(ctx, startup); err != nil {
			b.logger.Error("synchronization tick failed", "error", err)
			startup = true
		} else {
			startup = false
		}

		select {
		case <-ctx.Done():
			b.logger.Info("shutting down synchronization daemon")
			return nil
		default:
		}

		timer := time.NewTimer(b.cfg.PollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			b.logger.Info("shutting down synchronization daemon")
			return nil
		case <-timer.C:
		}
	}
}

// SyncTick performs a single stream poll and distributes additions and deletions to all targets.
func (b *Bouncer) SyncTick(ctx context.Context, startup bool) error {
	stats, explicitDeleted, err := b.ingestDecisionStream(ctx, startup)
	if err != nil {
		return err
	}

	b.activePeakSize = max(b.activePeakSize, len(b.activeByID))
	priorityChanged := b.refreshPriorityDecisions(ctx, startup, stats)

	if stats.NewCount == 0 && stats.DeletedCount == 0 && !priorityChanged && !b.anyTargetNeedsReconcile() {
		return nil
	}

	now := time.Now()
	for i := range b.targets {
		runner := &b.targets[i]
		if b.isTargetInCooldown(runner, now) {
			runner.needsReconcile = true
			continue
		}
		if syncErr := b.syncTarget(ctx, runner, explicitDeleted); syncErr != nil {
			b.handleSyncTargetError(runner, syncErr, now)
		} else {
			b.clearTargetCooldown(runner)
		}
	}

	b.maintenanceAfterSync(startup, stats)
	return nil
}

func (b *Bouncer) maintenanceAfterSync(startup bool, stats crowdsec.StreamStats) {
	shouldCompactMap := stats.DeletedCount >= bulkDeleteCompactThreshold ||
		(b.activePeakSize >= activePeakCompactThreshold && len(b.activeByID) <= b.activePeakSize/2)
	if shouldCompactMap {
		b.compactActiveMap()
	}
	poolCompacted := b.compactStringPoolIfNeeded()
	if startup || shouldCompactMap || poolCompacted || stats.NewCount >= bulkDeleteCompactThreshold {
		debug.FreeOSMemory()
	}
}

func (b *Bouncer) ingestDecisionStream(ctx context.Context, startup bool) (crowdsec.StreamStats, []crowdsec.Decision, error) {
	if consumer, ok := b.csClient.(CrowdSecStreamConsumer); ok {
		if startup {
			b.resetStartupState()
		}
		needExplicitDeleted := !startup && b.anyTargetNeedsExplicitDeleted()
		var explicitDeleted []crowdsec.Decision
		stats, err := consumer.StreamDecisionsFunc(
			ctx,
			startup,
			func(d crowdsec.Decision) {
				b.applyNewDecision(&d)
			},
			func(d crowdsec.Decision) {
				b.applyDeletedDecision(&d)
				if needExplicitDeleted {
					explicitDeleted = append(explicitDeleted, d)
				}
			},
		)
		if err != nil {
			return crowdsec.StreamStats{}, nil, fmt.Errorf("fetch decisions stream: %w", err)
		}
		if startup {
			b.logger.Info("fetched initial crowdsec decisions",
				"new", stats.NewCount,
				"deleted", stats.DeletedCount,
			)
		}
		return stats, explicitDeleted, nil
	}

	streamResp, err := b.csClient.StreamDecisions(ctx, startup)
	if err != nil {
		return crowdsec.StreamStats{}, nil, fmt.Errorf("fetch decisions stream: %w", err)
	}
	if startup {
		b.logger.Info("fetched initial crowdsec decisions",
			"new", len(streamResp.New),
			"deleted", len(streamResp.Deleted),
		)
		b.resetStartupState()
	}
	b.applyStreamDelta(streamResp)
	stats := crowdsec.StreamStats{
		NewCount:     len(streamResp.New),
		DeletedCount: len(streamResp.Deleted),
	}
	return stats, streamResp.Deleted, nil
}

func (b *Bouncer) resetStartupState() {
	b.activeByID = make(map[int64]compactDecision)
	clear(b.activeByKey)
	b.strings = newStringPool()
	b.activePeakSize = 0
	b.stringPoolCompactAt = stringPoolInitialCompactAt
	b.priorityDecisions = nil
	b.lastPriorityRefresh = time.Time{}
	b.priorityDirty = false
	for i := range b.targets {
		b.targets[i].needsReconcile = true
	}
}

func (b *Bouncer) anyTargetNeedsExplicitDeleted() bool {
	for i := range b.targets {
		if !b.targets[i].needsReconcile && !b.targets[i].cacheSynced {
			return true
		}
	}
	return false
}

func (b *Bouncer) compactActiveMap() {
	rebuilt := make(map[int64]compactDecision, len(b.activeByID))
	maps.Copy(rebuilt, b.activeByID)
	b.activeByID = rebuilt
	b.activePeakSize = len(b.activeByID)
}

func (b *Bouncer) compactStringPoolIfNeeded() bool {
	if len(b.strings.items) < b.stringPoolCompactAt {
		return false
	}

	nextPool := newStringPool()
	remap := func(cd compactDecision) compactDecision {
		return compactDecision{
			prefix:     cd.prefix,
			originID:   nextPool.intern(b.strings.get(cd.originID)),
			typeID:     nextPool.intern(b.strings.get(cd.typeID)),
			scenarioID: nextPool.intern(b.strings.get(cd.scenarioID)),
		}
	}
	for id, cd := range b.activeByID {
		b.activeByID[id] = remap(cd)
	}
	for k, cd := range b.activeByKey {
		b.activeByKey[k] = remap(cd)
	}
	for i := range b.priorityDecisions {
		b.priorityDecisions[i] = remap(b.priorityDecisions[i])
	}
	slices.SortFunc(b.priorityDecisions, compareCompactDecision)

	b.strings = nextPool
	b.stringPoolCompactAt = max(stringPoolInitialCompactAt, len(nextPool.items)*2)
	return true
}

func (b *Bouncer) isTargetInCooldown(runner *targetRunner, now time.Time) bool {
	if !runner.cooldownUntil.IsZero() && now.Before(runner.cooldownUntil) {
		return true
	}
	if until, ok := b.accountCooldowns[runner.cfg.CFAccountID]; ok && now.Before(until) {
		return true
	}
	return false
}

func (b *Bouncer) clearTargetCooldown(runner *targetRunner) {
	runner.cooldownUntil = time.Time{}
	runner.consecutiveFailures = 0
	delete(b.accountCooldowns, runner.cfg.CFAccountID)
	delete(b.accountFailures, runner.cfg.CFAccountID)
}

func (b *Bouncer) handleSyncTargetError(runner *targetRunner, syncErr error, now time.Time) {
	runner.consecutiveFailures++
	runner.needsReconcile = true

	var cfErr *cloudflare.ResponseError
	if errors.As(syncErr, &cfErr) && cfErr.StatusCode == http.StatusTooManyRequests {
		b.handleRateLimitError(runner, cfErr, syncErr, now)
		return
	}

	backoff := exponentialBackoff(baseSyncErrorBackoff, maxSyncErrorBackoff, runner.consecutiveFailures)
	runner.cooldownUntil = now.Add(backoff)
	runner.logger.Error("failed applying batch updates",
		"backoff", backoff,
		"consecutive_failures", runner.consecutiveFailures,
		"error", syncErr,
	)
}

func (b *Bouncer) handleRateLimitError(runner *targetRunner, cfErr *cloudflare.ResponseError, syncErr error, now time.Time) {
	if cfErr.HasErrorCode(cloudflare.ErrorCodeRateLimitExceeded) {
		accID := runner.cfg.CFAccountID
		b.accountFailures[accID]++
		backoff := max(cfErr.RetryAfter, exponentialBackoff(crowdsecRateLimitBase, crowdsecRateLimitMax, b.accountFailures[accID]))
		until := now.Add(backoff)
		b.accountCooldowns[accID] = until
		runner.cooldownUntil = until
		runner.logger.Warn("cloudflare crowdsec rate limit (10040), pausing account sync",
			"account_id", accID,
			"backoff", backoff,
			"error", syncErr,
		)
		return
	}

	backoff := cfErr.RetryAfter
	if backoff <= 0 {
		backoff = exponentialBackoff(baseRateLimitBackoff, maxRateLimitBackoff, runner.consecutiveFailures)
	}
	runner.cooldownUntil = now.Add(backoff)
	runner.logger.Warn("cloudflare rate limited, pausing target sync",
		"retry_after", backoff,
		"consecutive_failures", runner.consecutiveFailures,
		"error", syncErr,
	)
}

func exponentialBackoff(base, maxDelay time.Duration, failures int) time.Duration {
	if failures <= 1 {
		return min(base, maxDelay)
	}
	delay := base
	for range failures - 1 {
		if delay >= maxDelay/2 {
			return maxDelay
		}
		delay *= 2
	}
	return min(delay, maxDelay)
}

func (b *Bouncer) shouldRefreshPriority(startup bool, stats crowdsec.StreamStats) bool {
	return startup ||
		b.priorityDirty ||
		stats.NewCount > 0 ||
		stats.DeletedCount > 0 ||
		b.lastPriorityRefresh.IsZero() ||
		b.priorityRefreshInterval <= 0 ||
		time.Since(b.lastPriorityRefresh) >= b.priorityRefreshInterval
}

func (b *Bouncer) refreshPriorityDecisions(ctx context.Context, startup bool, stats crowdsec.StreamStats) bool {
	if len(b.priorityOrigins) == 0 || !b.shouldRefreshPriority(startup, stats) {
		return false
	}
	next, supported, err := b.fetchPriorityDecisions(ctx)
	if !supported {
		return false
	}
	if err != nil {
		b.priorityDirty = true
		b.logger.Warn("failed fetching priority origin decisions", "origins", b.priorityOrigins, "error", err)
		return false
	}

	slices.SortFunc(next, compareCompactDecision)
	next = slices.Compact(next)
	changed := !slices.Equal(b.priorityDecisions, next)
	b.priorityDecisions = next
	b.lastPriorityRefresh = time.Now()
	b.priorityDirty = false
	return changed
}

func (b *Bouncer) fetchPriorityDecisions(ctx context.Context) ([]compactDecision, bool, error) {
	if streamLister, ok := b.csClient.(CrowdSecDecisionStreamLister); ok {
		var next []compactDecision
		_, err := streamLister.ListDecisionsFunc(ctx, b.priorityOrigins, func(d crowdsec.Decision) {
			if cd, valid := b.toCompactDecision(&d); valid {
				next = append(next, cd)
			}
		})
		if err != nil {
			return nil, true, fmt.Errorf("stream priority decisions: %w", err)
		}
		return next, true, nil
	}

	lister, ok := b.csClient.(CrowdSecDecisionLister)
	if !ok {
		return nil, false, nil
	}
	decisions, err := lister.ListDecisions(ctx, b.priorityOrigins)
	if err != nil {
		return nil, true, fmt.Errorf("list priority decisions: %w", err)
	}
	next := make([]compactDecision, 0, len(decisions))
	for i := range decisions {
		if cd, valid := b.toCompactDecision(&decisions[i]); valid {
			next = append(next, cd)
		}
	}
	return next, true, nil
}

func (b *Bouncer) toCompactDecision(d *crowdsec.Decision) (compactDecision, bool) {
	prefix, valid := netutil.NormalizePrefix(d.Scope, d.Value)
	if !valid {
		return compactDecision{}, false
	}
	return compactDecision{
		prefix:     prefix,
		originID:   b.strings.intern(d.Origin),
		typeID:     b.strings.intern(d.Type),
		scenarioID: b.strings.intern(d.Scenario),
	}, true
}

func compareCompactDecision(a, b compactDecision) int {
	if c := a.prefix.Addr().Compare(b.prefix.Addr()); c != 0 {
		return c
	}
	if c := cmp.Compare(a.prefix.Bits(), b.prefix.Bits()); c != 0 {
		return c
	}
	if c := cmp.Compare(a.originID, b.originID); c != 0 {
		return c
	}
	if c := cmp.Compare(a.typeID, b.typeID); c != 0 {
		return c
	}
	return cmp.Compare(a.scenarioID, b.scenarioID)
}

func (b *Bouncer) anyTargetNeedsReconcile() bool {
	for i := range b.targets {
		if b.targets[i].needsReconcile {
			return true
		}
	}
	return false
}

func (b *Bouncer) applyStreamDelta(streamResp crowdsec.StreamResponse) {
	for i := range streamResp.Deleted {
		b.applyDeletedDecision(&streamResp.Deleted[i])
	}
	for i := range streamResp.New {
		b.applyNewDecision(&streamResp.New[i])
	}
}

func (b *Bouncer) applyDeletedDecision(d *crowdsec.Decision) {
	if d.ID > 0 {
		delete(b.activeByID, d.ID)
	} else {
		delete(b.activeByKey, fallbackDecisionKey(d))
	}
}

func (b *Bouncer) applyNewDecision(d *crowdsec.Decision) {
	prefix, ok := netutil.NormalizePrefix(d.Scope, d.Value)
	if !ok {
		b.logger.Debug("skipping decision with unparseable or out-of-range IP",
			"scope", d.Scope,
			"value", d.Value,
		)
		return
	}
	cd := compactDecision{
		prefix:     prefix,
		originID:   b.strings.intern(d.Origin),
		typeID:     b.strings.intern(d.Type),
		scenarioID: b.strings.intern(d.Scenario),
	}
	if d.ID > 0 {
		b.activeByID[d.ID] = cd
	} else {
		b.activeByKey[fallbackDecisionKey(d)] = cd
	}
}

func fallbackDecisionKey(d *crowdsec.Decision) string {
	return d.Origin + "|" + d.Type + "|" + d.Scope + "|" + d.Value + "|" + d.Scenario
}

func (b *Bouncer) syncTarget(ctx context.Context, runner *targetRunner, explicitDeleted []crowdsec.Decision) error {
	desired := b.buildDesiredMap(runner)
	reconciling := runner.needsReconcile

	if reconciling {
		if err := b.refreshCacheFromCloudflare(ctx, runner); err != nil {
			return err
		}
	}

	var deletions []deletionItem
	if reconciling || runner.cacheSynced {
		deletions = b.collectDeletions(runner, desired, nil)
	} else {
		deletions = b.collectDeletions(runner, desired, explicitDeleted)
	}
	additions := b.collectAdditions(runner, desired)
	if reconciling {
		runner.logger.Info("reconciled cloudflare list",
			"desired", len(desired),
			"cf_cached", len(runner.cfCache),
			"to_delete", len(deletions),
			"to_add", len(additions),
		)
	}

	lookupFailed := false
	if len(deletions) > 0 {
		var delErr error
		lookupFailed, delErr = b.applyDeletions(ctx, runner, deletions, reconciling)
		if delErr != nil {
			return delErr
		}
	}

	if len(additions) > 0 {
		if err := b.applyAdditions(ctx, runner, additions); err != nil {
			return err
		}
	}

	runner.needsReconcile = lookupFailed
	return nil
}

func (b *Bouncer) refreshCacheFromCloudflare(ctx context.Context, runner *targetRunner) error {
	items, err := runner.cfClient.ListItems(ctx, runner.cfg.CFAccountID, runner.cfg.CFListID)
	if err != nil {
		return fmt.Errorf("list items from target %s: %w", runner.cfg.Name, err)
	}

	clear(runner.cfCache)
	for _, item := range items {
		runner.cfCache[normalizeCachedIP(item.IP)] = item.ID
	}
	runner.cacheSynced = true
	return nil
}

func normalizeCachedIP(raw string) string {
	if p, ok := netutil.NormalizePrefix("Range", raw); ok {
		return netutil.FormatPrefix(p)
	}
	if p, ok := netutil.NormalizePrefix("Ip", raw); ok {
		return netutil.FormatPrefix(p)
	}
	return raw
}

func (b *Bouncer) buildDesiredMap(runner *targetRunner) map[string]additionItem {
	entries := make([]netutil.CompactPrefixEntry, 0, len(b.activeByID)+len(b.activeByKey)+len(b.priorityDecisions))
	appendAllowedEntries(b.strings, runner, b.activeByID, &entries)
	appendAllowedEntries(b.strings, runner, b.activeByKey, &entries)
	appendAllowedSlice(b.strings, runner, b.priorityDecisions, &entries)

	merged := netutil.MergeCompactPrefixes(entries)
	selected := merged
	if runner.cfg.MaxListItems > 0 && len(merged) > runner.cfg.MaxListItems {
		slices.SortFunc(merged, compareCompactByPriority)
		selected = merged[:runner.cfg.MaxListItems]
	}

	desired := make(map[string]additionItem, len(selected))
	for i := range selected {
		e := &selected[i]
		ipStr := netutil.FormatPrefix(e.Prefix)
		origin := b.strings.get(e.OriginID)
		scenario := b.strings.get(e.ScenarioID)
		desired[ipStr] = additionItem{
			Payload: cloudflare.ItemPayload{
				IP:      ipStr,
				Comment: truncateUTF8(runner.cfg.CFCommentPrefix+":"+scenario, maxCFCommentBytes),
			},
			Scenario: scenario,
			Origin:   origin,
		}
	}
	return desired
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

func appendAllowedEntries[K comparable](pool *stringPool, runner *targetRunner, decisions map[K]compactDecision, entries *[]netutil.CompactPrefixEntry) {
	for _, cd := range decisions {
		origin := pool.get(cd.originID)
		dType := pool.get(cd.typeID)
		prio, ok := decisionPriority(&runner.cfg, origin, dType)
		if !ok {
			continue
		}
		*entries = append(*entries, netutil.CompactPrefixEntry{
			Prefix:     cd.prefix,
			OriginID:   cd.originID,
			ScenarioID: cd.scenarioID,
			Priority:   int32(prio), //nolint:gosec // priority index is bounded by configured allowed_origins length
		})
	}
}

func appendAllowedSlice(pool *stringPool, runner *targetRunner, decisions []compactDecision, entries *[]netutil.CompactPrefixEntry) {
	for i := range decisions {
		cd := decisions[i]
		origin := pool.get(cd.originID)
		dType := pool.get(cd.typeID)
		prio, ok := decisionPriority(&runner.cfg, origin, dType)
		if !ok {
			continue
		}
		*entries = append(*entries, netutil.CompactPrefixEntry{
			Prefix:     cd.prefix,
			OriginID:   cd.originID,
			ScenarioID: cd.scenarioID,
			Priority:   int32(prio), //nolint:gosec // priority index is bounded by configured allowed_origins length
		})
	}
}

func compareCompactByPriority(a, b netutil.CompactPrefixEntry) int {
	if a.Priority != b.Priority {
		return cmp.Compare(a.Priority, b.Priority)
	}
	if a.Prefix.Bits() != b.Prefix.Bits() {
		return cmp.Compare(a.Prefix.Bits(), b.Prefix.Bits())
	}
	return a.Prefix.Addr().Compare(b.Prefix.Addr())
}

func decisionPriority(cfg *config.TargetConfig, origin, dType string) (int, bool) {
	if _, ok := cfg.AllowedDecisionTypesSet[dType]; !ok {
		return 0, false
	}
	if len(cfg.OriginPriority) > 0 {
		if prio, ok := cfg.OriginPriority[origin]; ok {
			return prio, true
		}
		if cfg.HasWildcardOrigin {
			return cfg.WildcardPriority, true
		}
		return 0, false
	}
	if _, ok := cfg.AllowedOriginsSet[origin]; ok {
		return 0, true
	}
	if cfg.HasWildcardOrigin {
		return cfg.WildcardPriority, true
	}
	return 0, false
}

func (b *Bouncer) collectDeletions(runner *targetRunner, desired map[string]additionItem, explicitDeleted []crowdsec.Decision) []deletionItem {
	seen := make(map[string]struct{})
	deletions := make([]deletionItem, 0)

	for ip, id := range runner.cfCache {
		if _, keep := desired[ip]; keep {
			continue
		}
		seen[ip] = struct{}{}
		deletions = append(deletions, deletionItem{
			IP: ip,
			ID: id,
		})
	}

	for i := range explicitDeleted {
		d := &explicitDeleted[i]
		if _, ok := decisionPriority(&runner.cfg, d.Origin, d.Type); !ok {
			continue
		}
		normIP, ok := netutil.NormalizeIP(d.Scope, d.Value)
		if !ok {
			continue
		}
		if _, keep := desired[normIP]; keep {
			continue
		}
		if _, already := seen[normIP]; already {
			continue
		}
		seen[normIP] = struct{}{}
		deletions = append(deletions, deletionItem{
			IP:       normIP,
			ID:       runner.cfCache[normIP],
			Scenario: d.Scenario,
			Origin:   d.Origin,
		})
	}

	return deletions
}

func (b *Bouncer) collectAdditions(runner *targetRunner, desired map[string]additionItem) []additionItem {
	additions := make([]additionItem, 0)
	for ip, item := range desired {
		if _, exists := runner.cfCache[ip]; exists {
			continue
		}
		additions = append(additions, item)
	}
	slices.SortFunc(additions, func(a, b additionItem) int {
		return cmp.Compare(a.Payload.IP, b.Payload.IP)
	})
	return additions
}

func (b *Bouncer) applyAdditions(ctx context.Context, runner *targetRunner, additions []additionItem) error {
	payloads := make([]cloudflare.ItemPayload, len(additions))
	for i := range additions {
		payloads[i] = additions[i].Payload
	}

	if err := runner.cfClient.AddItems(ctx, runner.cfg.CFAccountID, runner.cfg.CFListID, payloads); err != nil {
		return fmt.Errorf("add items to target %s: %w", runner.cfg.Name, err)
	}

	for _, item := range additions {
		if _, exists := runner.cfCache[item.Payload.IP]; !exists {
			runner.cfCache[item.Payload.IP] = ""
		}
	}
	logAppliedAdditions(ctx, runner, additions)
	return nil
}

func logAppliedAdditions(ctx context.Context, runner *targetRunner, additions []additionItem) {
	if len(additions) > verboseLogLimit {
		runner.logger.Info("added IPs to cloudflare list", "count", len(additions))
		if !runner.logger.Enabled(ctx, slog.LevelDebug) {
			return
		}
		for _, item := range additions {
			runner.logger.Debug("added IP to cloudflare list",
				"ip", item.Payload.IP,
				"origin", item.Origin,
				"reason", item.Scenario,
			)
		}
		return
	}
	for _, item := range additions {
		runner.logger.Info("added IP to cloudflare list",
			"ip", item.Payload.IP,
			"origin", item.Origin,
			"reason", item.Scenario,
		)
	}
}

func (b *Bouncer) applyDeletions(ctx context.Context, runner *targetRunner, deletions []deletionItem, cacheFresh bool) (bool, error) {
	resolved, lookupFailed, err := b.resolveDeletionIDs(ctx, runner, deletions, cacheFresh)
	if err != nil {
		return lookupFailed, err
	}
	if len(resolved) == 0 {
		return lookupFailed, nil
	}

	itemIDs := make([]string, len(resolved))
	for i, del := range resolved {
		itemIDs[i] = del.ID
	}

	if err := runner.cfClient.DeleteItems(ctx, runner.cfg.CFAccountID, runner.cfg.CFListID, itemIDs); err != nil {
		return lookupFailed, fmt.Errorf("delete items from target %s: %w", runner.cfg.Name, err)
	}

	for _, del := range resolved {
		delete(runner.cfCache, del.IP)
	}
	logAppliedDeletions(ctx, runner, resolved)
	return lookupFailed, nil
}

func logAppliedDeletions(ctx context.Context, runner *targetRunner, resolved []deletionItem) {
	if len(resolved) > verboseLogLimit {
		runner.logger.Info("removed IPs from cloudflare list", "count", len(resolved))
		if !runner.logger.Enabled(ctx, slog.LevelDebug) {
			return
		}
		for _, del := range resolved {
			runner.logger.Debug("removed IP from cloudflare list",
				"ip", del.IP,
				"origin", del.Origin,
				"reason", del.Scenario,
			)
		}
		return
	}
	for _, del := range resolved {
		runner.logger.Info("removed IP from cloudflare list",
			"ip", del.IP,
			"origin", del.Origin,
			"reason", del.Scenario,
		)
	}
}

func countUnknownDeletionIDs(deletions []deletionItem) int {
	unknownCount := 0
	for _, del := range deletions {
		if del.ID == "" {
			unknownCount++
		}
	}
	return unknownCount
}

func (b *Bouncer) resolveDeletionIDs(ctx context.Context, runner *targetRunner, deletions []deletionItem, cacheFresh bool) ([]deletionItem, bool, error) {
	if !cacheFresh && countUnknownDeletionIDs(deletions) > bulkLookupThreshold {
		if err := b.refreshCacheFromCloudflare(ctx, runner); err != nil {
			return nil, false, err
		}
		cacheFresh = true
	}

	lookupFailed := false
	resolved := make([]deletionItem, 0, len(deletions))
	for _, del := range deletions {
		if del.ID == "" {
			del.ID = runner.cfCache[del.IP]
		}
		if del.ID != "" {
			resolved = append(resolved, del)
			continue
		}
		if cacheFresh {
			continue
		}

		item, found, err := runner.cfClient.FindItemByIP(ctx, runner.cfg.CFAccountID, runner.cfg.CFListID, del.IP)
		if err != nil {
			var cfErr *cloudflare.ResponseError
			if errors.As(err, &cfErr) && cfErr.StatusCode == http.StatusTooManyRequests {
				return nil, true, fmt.Errorf("find item %s for deletion: %w", del.IP, err)
			}
			runner.logger.Warn("failed searching item by IP for deletion", "ip", del.IP, "origin", del.Origin, "reason", del.Scenario, "error", err)
			lookupFailed = true
			continue
		}
		if !found {
			delete(runner.cfCache, del.IP)
			runner.logger.Debug("item not found in cloudflare list, already removed", "ip", del.IP, "origin", del.Origin, "reason", del.Scenario)
			continue
		}
		del.ID = item.ID
		resolved = append(resolved, del)
	}
	return resolved, lookupFailed, nil
}

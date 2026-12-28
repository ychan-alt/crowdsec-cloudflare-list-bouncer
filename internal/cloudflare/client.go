// Package cloudflare provides an API v4 client for managing Cloudflare
// Account-level Rules Lists with batching and resilience against rate limits.
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/retry"
)

const (
	defaultBaseURL          = "https://api.cloudflare.com/client/v4/"
	defaultBatchSize        = 1000
	defaultListPageSize     = 500
	defaultSearchPageSize   = 100
	maxSearchPages          = 10
	defaultTimeout          = 30 * time.Second
	defaultBulkOpPollPeriod = 500 * time.Millisecond
	defaultBulkOpMaxWait    = 2 * time.Minute
	maxResponseBodyBytes    = 16 * 1024 * 1024
	defaultUserAgent        = "cf-ip-list-sync"

	// ErrorCodeRateLimitExceeded is the Cloudflare Lists API error code returned
	// when an account-wide CrowdSec integration write rate limit is enforced.
	ErrorCodeRateLimitExceeded = 10040
)

// ErrListNotFound indicates that the configured Cloudflare list ID does not exist.
var ErrListNotFound = errors.New("cloudflare list not found")

var bulkOpPollInterval = defaultBulkOpPollPeriod

func defaultJSONMarshal(v any) ([]byte, error) {
	return json.Marshal(v)
}

var jsonMarshal = defaultJSONMarshal

// ListItem represents an IP entry retrieved from a Cloudflare IP List.
type ListItem struct {
	ID      string `json:"id"`
	IP      string `json:"ip"`
	Comment string `json:"comment"`
}

// ItemPayload represents a new IP entry to be inserted into a Cloudflare list.
type ItemPayload struct {
	IP      string `json:"ip"`
	Comment string `json:"comment"`
}

// DeleteItemEntry represents an item identifier scheduled for removal.
type DeleteItemEntry struct {
	ID string `json:"id"`
}

// DeleteItemsPayload encapsulates the collection of item identifiers to delete.
type DeleteItemsPayload struct {
	Items []DeleteItemEntry `json:"items"`
}

// APIError represents an error entry returned in the Cloudflare response envelope.
type APIError struct {
	Message string `json:"message"`
	Code    int    `json:"code"`
}

// OperationResult holds the asynchronous operation identifier returned by list mutations.
type OperationResult struct {
	OperationID string `json:"operation_id"`
}

// BulkOperationStatus represents the status of an asynchronous Cloudflare list operation.
type BulkOperationStatus struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Error  string `json:"error"`
}

// ListCursors holds pagination cursor tokens returned by Cloudflare Rules Lists endpoints.
type ListCursors struct {
	Before string `json:"before"`
	After  string `json:"after"`
}

// ListResultInfo holds pagination metadata returned in Cloudflare API responses.
type ListResultInfo struct {
	Cursors ListCursors `json:"cursors"`
}

// APIResponse encapsulates the standard Cloudflare v4 envelope structure.
type APIResponse[T any] struct {
	Result     T               `json:"result"`
	ResultInfo *ListResultInfo `json:"result_info,omitempty"`
	Errors     []APIError      `json:"errors"`
	Messages   jsontext.Value  `json:"messages"`
	Success    bool            `json:"success"`
}

// ResponseError describes an HTTP error returned by the Cloudflare API.
type ResponseError struct {
	Message    string
	Errors     []APIError
	StatusCode int
	RetryAfter time.Duration
}

// Error formats the HTTP status code and any detailed API error descriptions.
func (e *ResponseError) Error() string {
	if len(e.Errors) > 0 {
		var b strings.Builder
		fmt.Fprintf(&b, "cloudflare api status %d: ", e.StatusCode)
		for i, apiErr := range e.Errors {
			if i > 0 {
				b.WriteString("; ")
			}
			fmt.Fprintf(&b, "[%d] %s", apiErr.Code, apiErr.Message)
		}
		return b.String()
	}
	return fmt.Sprintf("cloudflare api status %d: %s", e.StatusCode, e.Message)
}

// HasErrorCode reports whether the API error envelope contains the given Cloudflare error code.
func (e *ResponseError) HasErrorCode(code int) bool {
	for _, apiErr := range e.Errors {
		if apiErr.Code == code {
			return true
		}
	}
	return false
}

// IsRetryable returns true when the error represents a short-lived asynchronous lock (429) or transient 5xx server error.
// Account-wide rate-limit locks (code 10040) and long rate-limit windows (Retry-After > 30s) are not retried
// immediately so the caller can arm cooldown backoff instead.
func (e *ResponseError) IsRetryable() bool {
	if e.StatusCode == http.StatusTooManyRequests {
		if e.HasErrorCode(ErrorCodeRateLimitExceeded) {
			return false
		}
		return e.RetryAfter <= 30*time.Second
	}
	return e.StatusCode >= 500
}

// Client manages authenticated HTTP requests to the Cloudflare API v4.
type Client struct {
	httpClient *http.Client
	baseURL    string
	token      string
}

// NewClient constructs a Cloudflare API client with token authorization and optimized connection pooling.
func NewClient(token string, customClient *http.Client) *Client {
	client := customClient
	if client == nil {
		client = &http.Client{
			Timeout: defaultTimeout,
			Transport: &http.Transport{
				MaxIdleConns:        100,
				MaxIdleConnsPerHost: 20,
				IdleConnTimeout:     90 * time.Second,
			},
		}
	}

	return &Client{
		httpClient: client,
		baseURL:    defaultBaseURL,
		token:      token,
	}
}

// SetBaseURL overrides the API base URL, facilitating local mocking in tests.
func (c *Client) SetBaseURL(baseURL string) {
	if !strings.HasSuffix(baseURL, "/") {
		c.baseURL = baseURL + "/"
	} else {
		c.baseURL = baseURL
	}
}

// AddItems pushes a batch of IP items to the specified Cloudflare account list.
func (c *Client) AddItems(ctx context.Context, accountID, listID string, items []ItemPayload) error {
	if len(items) == 0 {
		return nil
	}

	for i := 0; i < len(items); i += defaultBatchSize {
		end := min(i+defaultBatchSize, len(items))
		chunk := items[i:end]

		payloadBytes, err := jsonMarshal(chunk)
		if err != nil {
			return fmt.Errorf("marshal add items payload: %w", err)
		}

		path := fmt.Sprintf("accounts/%s/rules/lists/%s/items", accountID, listID)
		var opResp APIResponse[OperationResult]
		if sendErr := c.doWithRetry(ctx, http.MethodPost, path, payloadBytes, &opResp); sendErr != nil {
			return fmt.Errorf("add items batch [%d:%d]: %w", i, end, sendErr)
		}
		if opResp.Result.OperationID != "" {
			if waitErr := c.waitForBulkOperation(ctx, accountID, opResp.Result.OperationID); waitErr != nil {
				return fmt.Errorf("add items batch [%d:%d]: %w", i, end, waitErr)
			}
		}
	}

	return nil
}

// FindItemByIP searches for an existing item in the list matching the given IP, returning its UUID if found.
func (c *Client) FindItemByIP(ctx context.Context, accountID, listID, ip string) (ListItem, bool, error) {
	escapedIP := url.QueryEscape(ip)
	seenCursors := make(map[string]struct{})
	cursor := ""

	for range maxSearchPages {
		path := fmt.Sprintf("accounts/%s/rules/lists/%s/items?search=%s&per_page=%d", accountID, listID, escapedIP, defaultSearchPageSize)
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}

		var respEnvelope APIResponse[[]ListItem]
		if err := c.doWithRetry(ctx, http.MethodGet, path, nil, &respEnvelope); err != nil {
			return ListItem{}, false, fmt.Errorf("search item by ip %q: %w", ip, err)
		}

		if item, ok := matchListItemByIP(respEnvelope.Result, ip); ok {
			return item, true, nil
		}

		if respEnvelope.ResultInfo == nil || respEnvelope.ResultInfo.Cursors.After == "" || len(respEnvelope.Result) == 0 {
			break
		}

		next := respEnvelope.ResultInfo.Cursors.After
		if _, seen := seenCursors[next]; seen {
			break
		}
		seenCursors[next] = struct{}{}
		cursor = next
	}

	return ListItem{}, false, nil
}

func matchListItemByIP(items []ListItem, rawTarget string) (ListItem, bool) {
	if targetPfx, ok := parseCanonicalIPOrPrefix(rawTarget); ok {
		for _, item := range items {
			if candPfx, valid := parseCanonicalIPOrPrefix(item.IP); valid && candPfx == targetPfx {
				return item, true
			}
		}
		return ListItem{}, false
	}

	normTarget := strings.TrimSuffix(strings.TrimSpace(rawTarget), "/32")
	for _, item := range items {
		normItem := strings.TrimSuffix(strings.TrimSpace(item.IP), "/32")
		if strings.EqualFold(normItem, normTarget) {
			return item, true
		}
	}
	return ListItem{}, false
}

func parseCanonicalIPOrPrefix(raw string) (netip.Prefix, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Prefix{}, false
	}
	if pfx, err := netip.ParsePrefix(trimmed); err == nil {
		if pfx.Addr().Is4In6() {
			bits := pfx.Bits() - 96
			if bits < 0 {
				return netip.Prefix{}, false
			}
			return netip.PrefixFrom(pfx.Addr().Unmap(), bits).Masked(), true
		}
		return netip.PrefixFrom(pfx.Addr(), pfx.Bits()).Masked(), true
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()).Masked(), true
	}
	return netip.Prefix{}, false
}

// ListItems retrieves all items currently stored in the specified Cloudflare list using cursor pagination.
func (c *Client) ListItems(ctx context.Context, accountID, listID string) ([]ListItem, error) {
	const maxCursorResets = 2
	for attempt := 0; attempt <= maxCursorResets; attempt++ {
		items, cursorExpired, err := c.listItemsPass(ctx, accountID, listID)
		if err == nil {
			return items, nil
		}
		if !cursorExpired || attempt == maxCursorResets {
			return nil, err
		}
	}
	return nil, nil
}

func (c *Client) listItemsPass(ctx context.Context, accountID, listID string) ([]ListItem, bool, error) {
	allItems := make([]ListItem, 0)
	seenCursors := make(map[string]struct{})
	cursor := ""

	for {
		path := fmt.Sprintf("accounts/%s/rules/lists/%s/items?per_page=%d", accountID, listID, defaultListPageSize)
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}

		var respEnvelope APIResponse[[]ListItem]
		if err := c.doWithRetry(ctx, http.MethodGet, path, nil, &respEnvelope); err != nil {
			if isExpiredCursorError(err) {
				return nil, true, fmt.Errorf("list items: %w", err)
			}
			return nil, false, fmt.Errorf("list items: %w", err)
		}

		allItems = append(allItems, respEnvelope.Result...)

		if respEnvelope.ResultInfo == nil || respEnvelope.ResultInfo.Cursors.After == "" || len(respEnvelope.Result) == 0 {
			break
		}

		next := respEnvelope.ResultInfo.Cursors.After
		if _, seen := seenCursors[next]; seen {
			break
		}
		seenCursors[next] = struct{}{}
		cursor = next
	}

	return allItems, false, nil
}

func isExpiredCursorError(err error) bool {
	var respErr *ResponseError
	if !errors.As(err, &respErr) || respErr.StatusCode != http.StatusBadRequest {
		return false
	}
	for _, apiErr := range respErr.Errors {
		if apiErr.Code == 10027 {
			return true
		}
	}
	return false
}

// DeleteItems removes items from the target list in chunks matching the item UUIDs.
func (c *Client) DeleteItems(ctx context.Context, accountID, listID string, itemIDs []string) error {
	uniqueIDs := deduplicateStrings(itemIDs)
	if len(uniqueIDs) == 0 {
		return nil
	}

	for i := 0; i < len(uniqueIDs); i += defaultBatchSize {
		end := min(i+defaultBatchSize, len(uniqueIDs))
		chunkIDs := uniqueIDs[i:end]

		entries := make([]DeleteItemEntry, 0, len(chunkIDs))
		for _, id := range chunkIDs {
			entries = append(entries, DeleteItemEntry{ID: id})
		}

		payload := DeleteItemsPayload{Items: entries}
		payloadBytes, err := jsonMarshal(payload)
		if err != nil {
			return fmt.Errorf("marshal delete payload: %w", err)
		}

		path := fmt.Sprintf("accounts/%s/rules/lists/%s/items", accountID, listID)
		var opResp APIResponse[OperationResult]
		if delErr := c.doWithRetry(ctx, http.MethodDelete, path, payloadBytes, &opResp); delErr != nil {
			return fmt.Errorf("delete items batch [%d:%d]: %w", i, end, delErr)
		}
		if opResp.Result.OperationID != "" {
			if waitErr := c.waitForBulkOperation(ctx, accountID, opResp.Result.OperationID); waitErr != nil {
				return fmt.Errorf("delete items batch [%d:%d]: %w", i, end, waitErr)
			}
		}
	}

	return nil
}

func (c *Client) waitForBulkOperation(ctx context.Context, accountID, operationID string) error {
	deadline := time.Now().Add(defaultBulkOpMaxWait)
	path := fmt.Sprintf("accounts/%s/rules/lists/bulk_operations/%s", accountID, operationID)

	for {
		var statusResp APIResponse[BulkOperationStatus]
		if err := c.doWithRetry(ctx, http.MethodGet, path, nil, &statusResp); err != nil {
			return fmt.Errorf("poll bulk operation %s: %w", operationID, err)
		}

		switch statusResp.Result.Status {
		case "completed":
			return nil
		case "failed":
			return fmt.Errorf("bulk operation %s failed: %s", operationID, statusResp.Result.Error)
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for bulk operation %s (last status: %s)", operationID, statusResp.Result.Status)
		}

		timer := time.NewTimer(bulkOpPollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("wait for bulk operation %s: %w", operationID, ctx.Err())
		case <-timer.C:
		}
	}
}

// TestConnection verifies that the API token is valid and the destination list exists and is accessible.
func (c *Client) TestConnection(ctx context.Context, accountID, listID string) error {
	path := fmt.Sprintf("accounts/%s/rules/lists/%s", accountID, listID)
	var respEnvelope APIResponse[map[string]any]

	err := c.doWithRetry(ctx, http.MethodGet, path, nil, &respEnvelope)
	if err != nil {
		var errResp *ResponseError
		if errors.As(err, &errResp) && errResp.StatusCode == http.StatusNotFound {
			return fmt.Errorf("%w: list %s under account %s", ErrListNotFound, listID, accountID)
		}
		return fmt.Errorf("test connection to list %s: %w", listID, err)
	}

	return nil
}

func (c *Client) doWithRetry(ctx context.Context, method, path string, body []byte, target any) error {
	endpoint := c.baseURL + path

	retryErr := retry.Do(ctx, 5, 500*time.Millisecond, 10*time.Second, func(opCtx context.Context) (opErr error) {
		var bodyReader io.Reader = http.NoBody
		if len(body) > 0 {
			bodyReader = bytes.NewReader(body)
		}

		req, reqErr := http.NewRequestWithContext(opCtx, method, endpoint, bodyReader)
		if reqErr != nil {
			return fmt.Errorf("create cloudflare request: %w", reqErr)
		}

		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", defaultUserAgent)

		resp, doErr := c.httpClient.Do(req)
		if doErr != nil {
			return fmt.Errorf("execute cloudflare request: %w", doErr)
		}
		defer func() {
			if closeErr := resp.Body.Close(); closeErr != nil && opErr == nil {
				opErr = fmt.Errorf("close response body: %w", closeErr)
			}
		}()

		respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
		if readErr != nil {
			return fmt.Errorf("read response body: %w", readErr)
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"))
			var errEnvelope APIResponse[any]
			if unmarshalErr := json.Unmarshal(respBytes, &errEnvelope); unmarshalErr == nil && len(errEnvelope.Errors) > 0 {
				return &ResponseError{
					StatusCode: resp.StatusCode,
					Errors:     errEnvelope.Errors,
					RetryAfter: retryAfter,
				}
			}
			return &ResponseError{
				StatusCode: resp.StatusCode,
				Message:    strings.TrimSpace(string(respBytes)),
				RetryAfter: retryAfter,
			}
		}

		if target != nil && len(respBytes) > 0 {
			if unmarshalErr := json.Unmarshal(respBytes, target); unmarshalErr != nil {
				return fmt.Errorf("unmarshal cloudflare response: %w", unmarshalErr)
			}
		}

		return nil
	})

	if retryErr != nil {
		return fmt.Errorf("execute request: %w", retryErr)
	}

	return nil
}

func parseRetryAfter(val string) time.Duration {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return 0
	}
	if secs, err := strconv.Atoi(trimmed); err == nil {
		if secs <= 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if retryAt, err := http.ParseTime(trimmed); err == nil {
		if wait := time.Until(retryAt); wait > 0 {
			return wait
		}
	}
	return 0
}

func deduplicateStrings(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, s := range items {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

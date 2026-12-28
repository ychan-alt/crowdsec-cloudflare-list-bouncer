// Package crowdsec implements communication with the CrowdSec Local API (LAPI)
// decision stream endpoint using the standard Go 1.27 encoding/json/v2 engine.
package crowdsec

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/retry"
)

const (
	defaultMaxResponseBodyBytes = 16 * 1024 * 1024
	defaultTimeout              = 30 * time.Second
	bouncerName                 = "crowdsec-cloudflare-list-bouncer"
)

func defaultNewRequestWithContext(ctx context.Context, method, rawURL string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, fmt.Errorf("new request with context: %w", err)
	}
	return req, nil
}

var newRequestWithContext = defaultNewRequestWithContext

// Decision represents an individual remediation rule issued by CrowdSec.
type Decision struct {
	Origin   string `json:"origin"`
	Type     string `json:"type"`
	Scope    string `json:"scope"`
	Value    string `json:"value"`
	Scenario string `json:"scenario"`
	Duration string `json:"duration"`
	ID       int64  `json:"id"`
}

// StreamResponse encapsulates additions and deletions returned by the decisions stream.
type StreamResponse struct {
	New     []Decision `json:"new"`
	Deleted []Decision `json:"deleted"`
}

// StreamStats summarizes decision counts decoded during a streaming poll.
type StreamStats struct {
	NewCount     int
	DeletedCount int
}

// APIError represents an unexpected or non-success HTTP status code from LAPI.
type APIError struct {
	Message    string
	StatusCode int
}

// Error formats the HTTP status and body response message.
func (e *APIError) Error() string {
	return fmt.Sprintf("crowdsec lapi returned status %d: %s", e.StatusCode, e.Message)
}

// IsRetryable determines if the HTTP failure warrants an automated retry.
func (e *APIError) IsRetryable() bool {
	return e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= 500
}

// Client manages authenticated HTTP requests to the CrowdSec LAPI.
type Client struct {
	httpClient           *http.Client
	baseURL              string
	apiKey               string
	userAgent            string
	origins              []string
	maxResponseBodyBytes int64
}

// NewClient constructs a Client configured with base URL, authentication key,
// release version, allowed origins filter, response body size limit, and custom transport options.
// Providing allowed origins instructs the LAPI stream endpoint to filter decisions at the source,
// while maxResponseBodyBytes bounds response memory consumption to protect against memory exhaustion.
func NewClient(baseURL, apiKey, version string, origins []string, maxBodyBytes int64, customClient *http.Client) *Client {
	normalizedURL := baseURL
	if !strings.HasSuffix(normalizedURL, "/") {
		normalizedURL += "/"
	}

	userAgent := bouncerName + "/dev"
	if version != "" {
		userAgent = bouncerName + "/" + version
	}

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

	bodyLimit := maxBodyBytes
	if bodyLimit <= 0 {
		bodyLimit = defaultMaxResponseBodyBytes
	}

	var clonedOrigins []string
	if len(origins) > 0 {
		clonedOrigins = slices.Clone(origins)
	}

	return &Client{
		httpClient:           client,
		baseURL:              normalizedURL,
		apiKey:               apiKey,
		userAgent:            userAgent,
		origins:              clonedOrigins,
		maxResponseBodyBytes: bodyLimit,
	}
}

// StreamDecisions fetches active or delta decisions from the LAPI stream endpoint with automated backoff retries.
func (c *Client) StreamDecisions(ctx context.Context, startup bool) (StreamResponse, error) {
	u, parseErr := url.Parse(c.baseURL + "v1/decisions/stream")
	if parseErr != nil {
		return StreamResponse{}, fmt.Errorf("parse stream url: %w", parseErr)
	}

	q := u.Query()
	if startup {
		q.Set("startup", "true")
	}
	if len(c.origins) > 0 {
		q.Set("origins", strings.Join(c.origins, ","))
	}
	u.RawQuery = q.Encode()
	endpoint := u.String()

	var result StreamResponse
	err := retry.Do(ctx, 5, 500*time.Millisecond, 10*time.Second, func(opCtx context.Context) (opErr error) {
		req, reqErr := newRequestWithContext(opCtx, http.MethodGet, endpoint, http.NoBody)
		if reqErr != nil {
			return fmt.Errorf("create stream request: %w", reqErr)
		}

		req.Header.Set("X-Api-Key", c.apiKey)
		req.Header.Set("User-Agent", c.userAgent)

		resp, doErr := c.httpClient.Do(req)
		if doErr != nil {
			return fmt.Errorf("execute stream request: %w", doErr)
		}
		defer func() {
			if closeErr := resp.Body.Close(); closeErr != nil && opErr == nil {
				opErr = fmt.Errorf("close stream response body: %w", closeErr)
			}
		}()

		if resp.StatusCode != http.StatusOK {
			errBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
			if readErr != nil {
				return fmt.Errorf("read stream error body: %w", readErr)
			}
			return &APIError{
				StatusCode: resp.StatusCode,
				Message:    strings.TrimSpace(string(errBytes)),
			}
		}

		if unmarshalErr := json.UnmarshalRead(io.LimitReader(resp.Body, c.maxResponseBodyBytes), &result); unmarshalErr != nil {
			return fmt.Errorf("unmarshal stream response: %w", unmarshalErr)
		}

		return nil
	})

	if err != nil {
		return StreamResponse{}, fmt.Errorf("stream decisions: %w", err)
	}

	return result, nil
}

// StreamDecisionsFunc streams active or delta decisions from the LAPI stream endpoint
// token-by-token, invoking onNew and onDeleted as each Decision object is decoded so
// large 100k+ responses never materialize a full []Decision slice in memory.
func (c *Client) StreamDecisionsFunc(
	ctx context.Context,
	startup bool,
	onNew func(Decision),
	onDeleted func(Decision),
) (StreamStats, error) {
	u, parseErr := url.Parse(c.baseURL + "v1/decisions/stream")
	if parseErr != nil {
		return StreamStats{}, fmt.Errorf("parse stream url: %w", parseErr)
	}

	q := u.Query()
	if startup {
		q.Set("startup", "true")
	}
	if len(c.origins) > 0 {
		q.Set("origins", strings.Join(c.origins, ","))
	}
	u.RawQuery = q.Encode()
	endpoint := u.String()

	var stats StreamStats
	err := c.doStreamGet(ctx, endpoint, "stream", func(r io.Reader) error {
		decodedStats, decodeErr := decodeStreamResponse(r, onNew, onDeleted)
		if decodeErr != nil {
			return decodeErr
		}
		stats = decodedStats
		return nil
	})
	if err != nil {
		return StreamStats{}, fmt.Errorf("stream decisions: %w", err)
	}

	return stats, nil
}

func (c *Client) doStreamGet(ctx context.Context, endpoint, opName string, decode func(r io.Reader) error) error {
	err := retry.Do(ctx, 5, 500*time.Millisecond, 10*time.Second, func(opCtx context.Context) (opErr error) {
		req, reqErr := newRequestWithContext(opCtx, http.MethodGet, endpoint, http.NoBody)
		if reqErr != nil {
			return fmt.Errorf("create %s request: %w", opName, reqErr)
		}

		req.Header.Set("X-Api-Key", c.apiKey)
		req.Header.Set("User-Agent", c.userAgent)

		resp, doErr := c.httpClient.Do(req)
		if doErr != nil {
			return fmt.Errorf("execute %s request: %w", opName, doErr)
		}
		defer func() {
			if closeErr := resp.Body.Close(); closeErr != nil && opErr == nil {
				opErr = fmt.Errorf("close %s response body: %w", opName, closeErr)
			}
		}()

		if resp.StatusCode != http.StatusOK {
			errBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
			if readErr != nil {
				return fmt.Errorf("read %s error body: %w", opName, readErr)
			}
			return &APIError{
				StatusCode: resp.StatusCode,
				Message:    strings.TrimSpace(string(errBytes)),
			}
		}

		limited := &io.LimitedReader{R: resp.Body, N: c.maxResponseBodyBytes + 1}
		if decodeErr := decode(limited); decodeErr != nil {
			if limited.N == 0 {
				return fmt.Errorf("%s response body exceeded max size of %d bytes: %w", opName, c.maxResponseBodyBytes, decodeErr)
			}
			return fmt.Errorf("decode %s response: %w", opName, decodeErr)
		}
		if limited.N == 0 {
			return fmt.Errorf("%s response body exceeded max size of %d bytes", opName, c.maxResponseBodyBytes)
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("execute %s retry loop: %w", opName, err)
	}
	return nil
}

func decodeStreamResponse(r io.Reader, onNew, onDeleted func(Decision)) (StreamStats, error) {
	dec := jsontext.NewDecoder(r)
	tok, err := dec.ReadToken()
	if err != nil {
		return StreamStats{}, fmt.Errorf("read root object start: %w", err)
	}
	if tok.Kind() != '{' {
		return StreamStats{}, fmt.Errorf("expected JSON object, got %q", tok.Kind())
	}

	var stats StreamStats
	for dec.PeekKind() != '}' {
		keyTok, keyErr := dec.ReadToken()
		if keyErr != nil {
			return stats, fmt.Errorf("read object key: %w", keyErr)
		}
		switch keyTok.String() {
		case "new":
			n, arrErr := decodeDecisionArray(dec, onNew)
			if arrErr != nil {
				return stats, fmt.Errorf("decode new array: %w", arrErr)
			}
			stats.NewCount += n
		case "deleted":
			n, arrErr := decodeDecisionArray(dec, onDeleted)
			if arrErr != nil {
				return stats, fmt.Errorf("decode deleted array: %w", arrErr)
			}
			stats.DeletedCount += n
		default:
			if skipErr := dec.SkipValue(); skipErr != nil {
				return stats, fmt.Errorf("skip unknown field %q: %w", keyTok.String(), skipErr)
			}
		}
	}

	if _, err := dec.ReadToken(); err != nil {
		return stats, fmt.Errorf("read root object end: %w", err)
	}
	return stats, nil
}

func decodeDecisionArray(dec *jsontext.Decoder, cb func(Decision)) (int, error) {
	if dec.PeekKind() == 'n' {
		if _, err := dec.ReadToken(); err != nil {
			return 0, fmt.Errorf("read null array: %w", err)
		}
		return 0, nil
	}

	tok, err := dec.ReadToken()
	if err != nil {
		return 0, fmt.Errorf("read array start: %w", err)
	}
	if tok.Kind() != '[' {
		return 0, fmt.Errorf("expected JSON array, got %q", tok.Kind())
	}

	count := 0
	for dec.PeekKind() != ']' {
		var d Decision
		if err := json.UnmarshalDecode(dec, &d); err != nil {
			return count, fmt.Errorf("unmarshal decision item: %w", err)
		}
		count++
		if cb != nil {
			cb(d)
		}
	}

	if _, err := dec.ReadToken(); err != nil {
		return count, fmt.Errorf("read array end: %w", err)
	}
	return count, nil
}

// ListDecisionsFunc streams active decisions from the non-stream /v1/decisions endpoint
// filtered by the provided origins without materializing a full []Decision slice in memory.
func (c *Client) ListDecisionsFunc(ctx context.Context, origins []string, onDecision func(Decision)) (int, error) {
	u, parseErr := url.Parse(c.baseURL + "v1/decisions")
	if parseErr != nil {
		return 0, fmt.Errorf("parse decisions url: %w", parseErr)
	}

	if len(origins) > 0 {
		q := u.Query()
		q.Set("origins", strings.Join(origins, ","))
		u.RawQuery = q.Encode()
	}

	var count int
	err := c.doStreamGet(ctx, u.String(), "decisions", func(r io.Reader) error {
		dec := jsontext.NewDecoder(r)
		n, decErr := decodeDecisionArray(dec, onDecision)
		if decErr != nil {
			return decErr
		}
		count = n
		return nil
	})
	if err != nil {
		return count, fmt.Errorf("list decisions: %w", err)
	}

	return count, nil
}

// ListDecisions fetches active decisions from the non-stream /v1/decisions endpoint
// filtered by the provided origins without advancing the bouncer's stream cursor.
func (c *Client) ListDecisions(ctx context.Context, origins []string) ([]Decision, error) {
	var result []Decision
	_, err := c.ListDecisionsFunc(ctx, origins, func(d Decision) {
		result = append(result, d)
	})
	if err != nil {
		return nil, err
	}

	return result, nil
}

// TestConnection validates credentials and connectivity against the LAPI stream endpoint.
func (c *Client) TestConnection(ctx context.Context) (err error) {
	u, parseErr := url.Parse(c.baseURL + "v1/decisions/stream")
	if parseErr != nil {
		return fmt.Errorf("parse stream url: %w", parseErr)
	}

	q := u.Query()
	q.Set("startup", "false")
	u.RawQuery = q.Encode()

	req, reqErr := newRequestWithContext(ctx, http.MethodGet, u.String(), http.NoBody)
	if reqErr != nil {
		return fmt.Errorf("create test request: %w", reqErr)
	}

	req.Header.Set("X-Api-Key", c.apiKey)
	req.Header.Set("User-Agent", c.userAgent)

	resp, doErr := c.httpClient.Do(req)
	if doErr != nil {
		return fmt.Errorf("execute test request: %w", doErr)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close test response body: %w", closeErr)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 1024))
		msg := ""
		if readErr == nil {
			msg = strings.TrimSpace(string(bodyBytes))
		}
		return &APIError{
			StatusCode: resp.StatusCode,
			Message:    msg,
		}
	}

	return nil
}

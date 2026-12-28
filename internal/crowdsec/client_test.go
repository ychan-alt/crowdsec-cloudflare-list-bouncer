package crowdsec_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/crowdsec"
)

type roundTripFunc func(req *http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type errCloser struct {
	io.Reader
}

func (e *errCloser) Close() error {
	return errors.New("simulated close failure")
}

type errReader struct{}

func (e *errReader) Read(_ []byte) (int, error) {
	return 0, errors.New("simulated read failure")
}

func (e *errReader) Close() error {
	return nil
}

func TestStreamDecisions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		responseJSON string
		statusCode   int
		wantNewCount int
		wantDelCount int
		startup      bool
		wantErr      bool
	}{
		{
			name: "initial sync startup with active bans",
			responseJSON: `{
				"new": [
					{
						"origin": "crowdsec",
						"type": "ban",
						"scope": "Ip",
						"value": "192.0.2.1",
						"scenario": "ssh-bf",
						"duration": "4h0m0s",
						"id": 101
					}
				],
				"deleted": []
			}`,
			statusCode:   http.StatusOK,
			wantNewCount: 1,
			wantDelCount: 0,
			startup:      true,
			wantErr:      false,
		},
		{
			name: "incremental stream with additions and deletions",
			responseJSON: `{
				"new": [
					{
						"origin": "cscli",
						"type": "ban",
						"scope": "Range",
						"value": "198.51.100.0/24",
						"scenario": "manual-ban",
						"duration": "24h0m0s",
						"id": 102
					}
				],
				"deleted": [
					{
						"origin": "crowdsec",
						"type": "ban",
						"scope": "Ip",
						"value": "192.0.2.1",
						"scenario": "ssh-bf",
						"duration": "0s",
						"id": 101
					}
				]
			}`,
			statusCode:   http.StatusOK,
			wantNewCount: 1,
			wantDelCount: 1,
			startup:      false,
			wantErr:      false,
		},
		{
			name:         "malformed json payload error",
			responseJSON: `{"invalid_json": true`,
			statusCode:   http.StatusOK,
			wantNewCount: 0,
			wantDelCount: 0,
			startup:      false,
			wantErr:      true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mockTransport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Header.Get("X-Api-Key") != "dummy-lapi-auth-key" {
					return &http.Response{
						StatusCode: http.StatusUnauthorized,
						Body:       io.NopCloser(strings.NewReader(`{"message":"unauthorized"}`)),
						Header:     make(http.Header),
					}, nil
				}

				if r.Header.Get("User-Agent") != "crowdsec-cloudflare-list-bouncer/test-version" {
					return &http.Response{
						StatusCode: http.StatusBadRequest,
						Body:       io.NopCloser(strings.NewReader(`{"message":"bad user agent"}`)),
						Header:     make(http.Header),
					}, nil
				}

				return &http.Response{
					StatusCode: tc.statusCode,
					Body:       io.NopCloser(strings.NewReader(tc.responseJSON)),
					Header:     make(http.Header),
				}, nil
			})

			httpClient := &http.Client{Transport: mockTransport}
			client := crowdsec.NewClient("http://127.0.0.1:8080", "dummy-lapi-auth-key", "test-version", nil, 0, httpClient)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			res, err := client.StreamDecisions(ctx, tc.startup)
			if (err != nil) != tc.wantErr {
				t.Fatalf("StreamDecisions() error = %v, wantErr = %v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}

			if len(res.New) != tc.wantNewCount {
				t.Errorf("New decisions count = %d, want %d", len(res.New), tc.wantNewCount)
			}
			if len(res.Deleted) != tc.wantDelCount {
				t.Errorf("Deleted decisions count = %d, want %d", len(res.Deleted), tc.wantDelCount)
			}
		})
	}
}

func TestStreamDecisionsRetry(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	mockTransport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		current := attempts.Add(1)
		if current < 3 {
			return &http.Response{
				StatusCode: http.StatusServiceUnavailable,
				Body:       io.NopCloser(strings.NewReader(`{"error":"lapi booting"}`)),
				Header:     make(http.Header),
			}, nil
		}

		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"new":[], "deleted":[]}`)),
			Header:     make(http.Header),
		}, nil
	})

	httpClient := &http.Client{Transport: mockTransport}
	client := crowdsec.NewClient("http://127.0.0.1:8080", "retry-test-key", "0.0.0-test", nil, 0, httpClient)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	res, err := client.StreamDecisions(ctx, false)
	if err != nil {
		t.Fatalf("expected stream to succeed after retries, got %v", err)
	}
	if len(res.New) != 0 || len(res.Deleted) != 0 {
		t.Errorf("expected empty lists, got %v", res)
	}
	if attempts.Load() != 3 {
		t.Errorf("expected 3 attempts, got %d", attempts.Load())
	}
}

func TestConnection(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		statusCode int
		wantErr    bool
	}{
		{
			name:       "successful ping",
			statusCode: http.StatusOK,
			wantErr:    false,
		},
		{
			name:       "forbidden invalid key",
			statusCode: http.StatusForbidden,
			wantErr:    true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mockTransport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: tc.statusCode,
					Body:       io.NopCloser(strings.NewReader("")),
					Header:     make(http.Header),
				}, nil
			})

			httpClient := &http.Client{Transport: mockTransport}
			client := crowdsec.NewClient("http://127.0.0.1:8080", "test-key", "0.0.0-test", nil, 0, httpClient)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			err := client.TestConnection(ctx)
			if (err != nil) != tc.wantErr {
				t.Fatalf("TestConnection() error = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}
}

func TestAPIError_Error(t *testing.T) {
	t.Parallel()

	apiErr := &crowdsec.APIError{
		StatusCode: http.StatusForbidden,
		Message:    "invalid credentials",
	}
	want := "crowdsec lapi returned status 403: invalid credentials"
	if apiErr.Error() != want {
		t.Fatalf("APIError.Error() = %q, want %q", apiErr.Error(), want)
	}
}

func TestNewClient_DefaultTransportAndEmptyVersion(t *testing.T) {
	t.Parallel()

	client := crowdsec.NewClient("http://127.0.0.1:8080", "default-cs-key", "", nil, 0, nil)
	if client == nil {
		t.Fatalf("expected non-nil client")
	}

	clientTrailing := crowdsec.NewClient("http://127.0.0.1:8080/", "default-cs-key-alt", "1.0.0", nil, 0, nil)
	if clientTrailing == nil {
		t.Fatalf("expected non-nil clientTrailing")
	}
}

func TestStreamDecisions_EdgeCases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		transport roundTripFunc
		name      string
	}{
		{
			name: "transport network failure",
			transport: func(_ *http.Request) (*http.Response, error) {
				return nil, errors.New("simulated network drop")
			},
		},
		{
			name: "body read error",
			transport: func(_ *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       &errReader{},
					Header:     make(http.Header),
				}, nil
			},
		},
		{
			name: "body close error",
			transport: func(_ *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       &errCloser{Reader: strings.NewReader(`{"new":[],"deleted":[]}`)},
					Header:     make(http.Header),
				}, nil
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			httpClient := &http.Client{Transport: tc.transport}
			client := crowdsec.NewClient("http://127.0.0.1:8080", "edge-stream-key", "0.0.1", nil, 0, httpClient)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			_, err := client.StreamDecisions(ctx, false)
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestStreamDecisions_BadURL(t *testing.T) {
	t.Parallel()

	badURLClient := crowdsec.NewClient("http://127.0.0.1:8080/\x7f", "bad-stream-url-key", "0.0.1", nil, 0, nil)
	if _, err := badURLClient.StreamDecisions(context.Background(), false); err == nil {
		t.Fatalf("expected url parse error, got nil")
	}
}

func TestTestConnection_EdgeCases(t *testing.T) {
	t.Parallel()

	badURLClient := crowdsec.NewClient("http://127.0.0.1:8080/\x7f", "bad-url-key", "0.0.1", nil, 0, nil)
	if err := badURLClient.TestConnection(context.Background()); err == nil {
		t.Fatalf("expected url parse error, got nil")
	}

	failTransport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return nil, errors.New("simulated dial failure")
	})
	failClient := crowdsec.NewClient("http://127.0.0.1:8080", "fail-dial-key", "0.0.1", nil, 0, &http.Client{Transport: failTransport})
	if err := failClient.TestConnection(context.Background()); err == nil {
		t.Fatalf("expected dial failure error, got nil")
	}

	closeFailTransport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       &errCloser{Reader: strings.NewReader("")},
			Header:     make(http.Header),
		}, nil
	})
	closeFailClient := crowdsec.NewClient("http://127.0.0.1:8080", "close-fail-key", "0.0.1", nil, 0, &http.Client{Transport: closeFailTransport})
	if err := closeFailClient.TestConnection(context.Background()); err == nil {
		t.Fatalf("expected body close error, got nil")
	}

	readErrTransport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusBadGateway,
			Body:       &errReader{},
			Header:     make(http.Header),
		}, nil
	})
	readErrClient := crowdsec.NewClient("http://127.0.0.1:8080", "read-err-key", "0.0.1", nil, 0, &http.Client{Transport: readErrTransport})
	err := readErrClient.TestConnection(context.Background())
	if err == nil {
		t.Fatalf("expected error from non-200 with read error, got nil")
	}
	var apiErr *crowdsec.APIError
	if !errors.As(err, &apiErr) || apiErr.Message != "" {
		t.Fatalf("expected empty message on read error, got %v", apiErr)
	}

	msgTransport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusBadRequest,
			Body:       io.NopCloser(strings.NewReader("specific reason")),
			Header:     make(http.Header),
		}, nil
	})
	msgClient := crowdsec.NewClient("http://127.0.0.1:8080", "msg-key", "0.0.1", nil, 0, &http.Client{Transport: msgTransport})
	err = msgClient.TestConnection(context.Background())
	if err == nil {
		t.Fatalf("expected error from bad request, got nil")
	}
	if !errors.As(err, &apiErr) || apiErr.Message != "specific reason" {
		t.Fatalf("expected specific reason message, got %v", apiErr)
	}
}

func TestStreamDecisions_QueryParams(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		wantOrigins string
		wantStartup string
		origins     []string
		startup     bool
	}{
		{
			origins:     []string{"cscli", "engine"},
			name:        "with origins and startup true",
			wantOrigins: "cscli,engine",
			wantStartup: "true",
			startup:     true,
		},
		{
			origins:     []string{"daemon"},
			name:        "with origins and startup false",
			wantOrigins: "daemon",
			wantStartup: "",
			startup:     false,
		},
		{
			origins:     nil,
			name:        "nil origins and startup true",
			wantOrigins: "",
			wantStartup: "true",
			startup:     true,
		},
		{
			origins:     nil,
			name:        "nil origins and startup false",
			wantOrigins: "",
			wantStartup: "",
			startup:     false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var capturedURL string
			mockTransport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				capturedURL = r.URL.String()
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"new":[],"deleted":[]}`)),
					Header:     make(http.Header),
				}, nil
			})

			client := crowdsec.NewClient("http://127.0.0.1:8080", "test-key", "0.0.1", tc.origins, 0, &http.Client{Transport: mockTransport})
			_, err := client.StreamDecisions(context.Background(), tc.startup)
			if err != nil {
				t.Fatalf("StreamDecisions() unexpected error: %v", err)
			}

			parsedURL, parseErr := url.Parse(capturedURL)
			if parseErr != nil {
				t.Fatalf("failed to parse captured URL: %v", parseErr)
			}
			query := parsedURL.Query()

			if tc.wantOrigins != "" {
				if got := query.Get("origins"); got != tc.wantOrigins {
					t.Errorf("origins param = %q, want %q", got, tc.wantOrigins)
				}
			} else if query.Has("origins") {
				t.Errorf("expected no origins param, got %q", query.Get("origins"))
			}

			if tc.wantStartup != "" {
				if got := query.Get("startup"); got != tc.wantStartup {
					t.Errorf("startup param = %q, want %q", got, tc.wantStartup)
				}
			} else if query.Has("startup") {
				t.Errorf("expected no startup param, got %q", query.Get("startup"))
			}
		})
	}
}

func TestStreamDecisions_MaxResponseBodyBytesLimit(t *testing.T) {
	t.Parallel()

	oversizedPayload := strings.Repeat("x", 2048)
	mockTransport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(oversizedPayload)),
			Header:     make(http.Header),
		}, nil
	})

	client := crowdsec.NewClient("http://127.0.0.1:8080", "limit-key", "0.0.1", nil, 1024, &http.Client{Transport: mockTransport})
	_, err := client.StreamDecisions(context.Background(), false)
	if err == nil {
		t.Fatalf("expected unmarshal error due to truncated body, got nil")
	}
}

func TestNewClient_OriginsCloned(t *testing.T) {
	t.Parallel()

	origins := []string{"sensor", "scanner"}
	var capturedURL string
	mockTransport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		capturedURL = r.URL.String()
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"new":[],"deleted":[]}`)),
			Header:     make(http.Header),
		}, nil
	})

	client := crowdsec.NewClient("http://127.0.0.1:8080", "clone-key", "0.0.1", origins, 0, &http.Client{Transport: mockTransport})
	origins[0] = "mutated_origin"

	_, err := client.StreamDecisions(context.Background(), false)
	if err != nil {
		t.Fatalf("unexpected StreamDecisions error: %v", err)
	}

	parsedURL, parseErr := url.Parse(capturedURL)
	if parseErr != nil {
		t.Fatalf("failed to parse captured URL: %v", parseErr)
	}
	if got := parsedURL.Query().Get("origins"); got != "sensor,scanner" {
		t.Errorf("expected cloned origins 'sensor,scanner', got %q", got)
	}
}

func TestListDecisions(t *testing.T) {
	t.Parallel()

	const originCrowdSec = "crowdsec"

	t.Run("filters by origins and parses decisions", func(t *testing.T) {
		t.Parallel()

		var capturedURL string
		mockTransport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			capturedURL = r.URL.String()
			return &http.Response{
				StatusCode: http.StatusOK,
				Body: io.NopCloser(strings.NewReader(`[
					{"id": 10, "origin": "crowdsec", "type": "ban", "scope": "Ip", "value": "103.190.0.126", "scenario": "http-bf"}
				]`)),
				Header: make(http.Header),
			}, nil
		})

		client := crowdsec.NewClient("http://127.0.0.1:8080", "test-key", "0.4.10", nil, 0, &http.Client{Transport: mockTransport})
		got, err := client.ListDecisions(context.Background(), []string{originCrowdSec, "cscli"})
		if err != nil {
			t.Fatalf("ListDecisions() error = %v", err)
		}
		if len(got) != 1 || got[0].Value != "103.190.0.126" || got[0].Origin != originCrowdSec {
			t.Fatalf("unexpected decisions: %+v", got)
		}
		parsedURL, err := url.Parse(capturedURL)
		if err != nil {
			t.Fatalf("url.Parse() error = %v", err)
		}
		if parsedURL.Path != "/v1/decisions" {
			t.Errorf("path = %q, want /v1/decisions", parsedURL.Path)
		}
		if parsedURL.Query().Get("origins") != "crowdsec,cscli" {
			t.Errorf("origins = %q, want crowdsec,cscli", parsedURL.Query().Get("origins"))
		}
	})

	t.Run("handles null response cleanly", func(t *testing.T) {
		t.Parallel()

		mockTransport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`null`)),
				Header:     make(http.Header),
			}, nil
		})

		client := crowdsec.NewClient("http://127.0.0.1:8080", "test-key", "0.4.10", nil, 0, &http.Client{Transport: mockTransport})
		got, err := client.ListDecisions(context.Background(), []string{originCrowdSec})
		if err != nil {
			t.Fatalf("ListDecisions() error = %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("expected 0 decisions for null payload, got %d", len(got))
		}
	})
}

func TestStreamDecisionsFunc(t *testing.T) {
	t.Parallel()

	t.Run("streams new and deleted decisions and ignores unknown fields", func(t *testing.T) {
		t.Parallel()

		payload := `{
			"meta": {"extra": [1, 2, 3]},
			"deleted": [
				{"id": 1, "origin": "blocklist-import", "type": "ban", "scope": "Ip", "value": "198.51.100.1", "scenario": "ipsum"}
			],
			"new": [
				{"id": 2, "origin": "crowdsec", "type": "ban", "scope": "Ip", "value": "192.0.2.10", "scenario": "ssh-bf"},
				{"id": 3, "origin": "cscli", "type": "ban", "scope": "Range", "value": "203.0.113.0/24", "scenario": "manual"}
			]
		}`

		mockTransport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(payload)),
				Header:     make(http.Header),
			}, nil
		})

		client := crowdsec.NewClient("http://127.0.0.1:8080", "test-key", "0.4.12", nil, 0, &http.Client{Transport: mockTransport})
		var gotNew, gotDeleted []crowdsec.Decision
		stats, err := client.StreamDecisionsFunc(
			context.Background(),
			true,
			func(d crowdsec.Decision) { gotNew = append(gotNew, d) },
			func(d crowdsec.Decision) { gotDeleted = append(gotDeleted, d) },
		)
		if err != nil {
			t.Fatalf("StreamDecisionsFunc() error = %v", err)
		}
		if stats.NewCount != 2 || stats.DeletedCount != 1 {
			t.Fatalf("unexpected stats: %+v", stats)
		}
		if len(gotNew) != 2 || gotNew[0].ID != 2 || gotNew[1].Value != "203.0.113.0/24" {
			t.Fatalf("unexpected new decisions: %+v", gotNew)
		}
		if len(gotDeleted) != 1 || gotDeleted[0].ID != 1 {
			t.Fatalf("unexpected deleted decisions: %+v", gotDeleted)
		}
	})

	t.Run("handles null new and deleted arrays", func(t *testing.T) {
		t.Parallel()

		mockTransport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"new":null,"deleted":null}`)),
				Header:     make(http.Header),
			}, nil
		})

		client := crowdsec.NewClient("http://127.0.0.1:8080", "test-key", "0.4.12", nil, 0, &http.Client{Transport: mockTransport})
		stats, err := client.StreamDecisionsFunc(context.Background(), false, nil, nil)
		if err != nil {
			t.Fatalf("StreamDecisionsFunc() error = %v", err)
		}
		if stats.NewCount != 0 || stats.DeletedCount != 0 {
			t.Fatalf("expected zero stats, got %+v", stats)
		}
	})

	t.Run("returns explicit error when body exceeds max size", func(t *testing.T) {
		t.Parallel()

		payload := `{"new":[{"id":1,"origin":"crowdsec","type":"ban","scope":"Ip","value":"192.0.2.10","scenario":"ssh-bf"}]}`
		mockTransport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(payload)),
				Header:     make(http.Header),
			}, nil
		})

		client := crowdsec.NewClient("http://127.0.0.1:8080", "test-key", "0.4.13", nil, 32, &http.Client{Transport: mockTransport})
		_, err := client.StreamDecisionsFunc(context.Background(), true, nil, nil)
		if err == nil || !strings.Contains(err.Error(), "exceeded max size") {
			t.Fatalf("expected exceeded max size error, got %v", err)
		}
	})
}

func TestListDecisionsFunc(t *testing.T) {
	t.Parallel()

	const (
		originCrowdSec = "crowdsec"
		originCSCLI    = "cscli"
	)

	t.Run("streams decisions without buffering full slice", func(t *testing.T) {
		t.Parallel()

		payload := `[
			{"id": 1, "origin": "crowdsec", "type": "ban", "scope": "Ip", "value": "192.0.2.1", "scenario": "ssh-bf"},
			{"id": 2, "origin": "cscli", "type": "ban", "scope": "Ip", "value": "192.0.2.2", "scenario": "manual"}
		]`
		mockTransport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(payload)),
				Header:     make(http.Header),
			}, nil
		})

		client := crowdsec.NewClient("http://127.0.0.1:8080", "test-key", "0.4.13", nil, 0, &http.Client{Transport: mockTransport})
		var got []crowdsec.Decision
		count, err := client.ListDecisionsFunc(context.Background(), []string{originCrowdSec, originCSCLI}, func(d crowdsec.Decision) {
			got = append(got, d)
		})
		if err != nil {
			t.Fatalf("ListDecisionsFunc() error = %v", err)
		}
		if count != 2 || len(got) != 2 || got[1].Origin != originCSCLI {
			t.Fatalf("unexpected streamed decisions: count=%d got=%+v", count, got)
		}
	})

	t.Run("returns explicit error on HTTP error or max body overflow", func(t *testing.T) {
		t.Parallel()

		errTransport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusUnauthorized,
				Body:       io.NopCloser(strings.NewReader("unauthorized")),
				Header:     make(http.Header),
			}, nil
		})
		errClient := crowdsec.NewClient("http://127.0.0.1:8080", "bad", "0.4.13", nil, 0, &http.Client{Transport: errTransport})
		if _, err := errClient.ListDecisionsFunc(context.Background(), []string{originCrowdSec}, nil); err == nil {
			t.Fatal("expected HTTP error from ListDecisionsFunc")
		}

		bigTransport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`[{"id":1,"origin":"crowdsec","type":"ban","scope":"Ip","value":"192.0.2.1","scenario":"ssh-bf"}]`)),
				Header:     make(http.Header),
			}, nil
		})
		bigClient := crowdsec.NewClient("http://127.0.0.1:8080", "ok", "0.4.13", nil, 32, &http.Client{Transport: bigTransport})
		if _, err := bigClient.ListDecisionsFunc(context.Background(), []string{originCrowdSec}, nil); err == nil || !strings.Contains(err.Error(), "exceeded max size") {
			t.Fatalf("expected exceeded max size error, got %v", err)
		}
	})
}

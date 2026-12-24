package telemetry

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
)

func floatPtr(v float64) *float64 { return &v }

func TestBootstrapSyncSnapshotProcedureAllowlisted(t *testing.T) {
	proc := openmspv1connect.SyncServiceBootstrapSyncSnapshotProcedure
	if got := BoundedProcedureLabel(proc); got != proc {
		t.Fatalf("expected %q to be allowlisted, got %q", proc, got)
	}
	if got := BoundedProcedureLabel("/openmsp.v1.Unknown/ExploitPath12345"); got != "/unmatched" {
		t.Fatalf("expected unrecognized path to map to /unmatched, got %q", got)
	}
}

func TestOTLPExportResponseAccounting(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		body         string
		sendSpans    int
		wantExported uint64
		wantDropped  uint64
		wantFailures uint64
	}{
		{
			name:         "full_success_empty_200",
			status:       http.StatusOK,
			body:         "",
			sendSpans:    2,
			wantExported: 2,
			wantDropped:  0,
			wantFailures: 0,
		},
		{
			name:         "full_success_empty_204",
			status:       http.StatusNoContent,
			body:         "",
			sendSpans:    1,
			wantExported: 1,
			wantDropped:  0,
			wantFailures: 0,
		},
		{
			name:         "full_success_empty_json_object",
			status:       http.StatusOK,
			body:         `{}`,
			sendSpans:    3,
			wantExported: 3,
			wantDropped:  0,
			wantFailures: 0,
		},
		{
			name:         "partial_rejection_numeric_all_rejected",
			status:       http.StatusOK,
			body:         `{"partialSuccess":{"rejectedSpans":1,"errorMessage":"quota exceeded"}}`,
			sendSpans:    1,
			wantExported: 0,
			wantDropped:  1,
			wantFailures: 1,
		},
		{
			name:         "partial_rejection_numeric_subset",
			status:       http.StatusOK,
			body:         `{"partialSuccess":{"rejectedSpans":1}}`,
			sendSpans:    3,
			wantExported: 2,
			wantDropped:  1,
			wantFailures: 1,
		},
		{
			name:         "partial_rejection_protobuf_json_string_int64",
			status:       http.StatusOK,
			body:         `{"partialSuccess":{"rejectedSpans":"1","errorMessage":"invalid span"}}`,
			sendSpans:    3,
			wantExported: 2,
			wantDropped:  1,
			wantFailures: 1,
		},
		{
			name:         "malformed_json_response",
			status:       http.StatusOK,
			body:         `not-valid-json`,
			sendSpans:    2,
			wantExported: 0,
			wantDropped:  2,
			wantFailures: 1,
		},
		{
			name:         "malformed_negative_rejected_spans",
			status:       http.StatusOK,
			body:         `{"partialSuccess":{"rejectedSpans":-1}}`,
			sendSpans:    2,
			wantExported: 0,
			wantDropped:  2,
			wantFailures: 1,
		},
		{
			name:         "http_500_collector_error",
			status:       http.StatusInternalServerError,
			body:         `{"error":"collector overloaded"}`,
			sendSpans:    2,
			wantExported: 0,
			wantDropped:  2,
			wantFailures: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/traces" {
					t.Errorf("unexpected OTLP path %q", r.URL.Path)
				}
				hits.Add(1)
				w.WriteHeader(tc.status)
				if tc.body != "" {
					_, _ = w.Write([]byte(tc.body))
				}
			}))
			defer srv.Close()

			col := NewCollectorWithOptions(CollectorOptions{
				ServiceName:   "openmsp-test",
				OTLPEndpoint:  srv.URL,
				SamplingRatio: floatPtr(1.0),
			})
			handler := col.WrapHTTPHandler("control_plane", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))

			for i := 0; i < tc.sendSpans; i++ {
				req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
			}

			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := col.Shutdown(shutdownCtx); err != nil {
				t.Fatalf("Shutdown: %v", err)
			}

			if hits.Load() == 0 {
				t.Fatal("expected at least one OTLP POST request")
			}
			if col.ExportedSpans() != tc.wantExported || col.DroppedSpans() != tc.wantDropped || col.ExportFailures() != tc.wantFailures {
				t.Fatalf("got exported=%d dropped=%d failures=%d; want exported=%d dropped=%d failures=%d",
					col.ExportedSpans(), col.DroppedSpans(), col.ExportFailures(),
					tc.wantExported, tc.wantDropped, tc.wantFailures)
			}

			var promBuf bytes.Buffer
			col.WritePrometheusMetrics(&promBuf)
			prom := promBuf.String()
			for _, wantLine := range []string{
				fmt.Sprintf("openmsp_otlp_exported_spans_total %d", tc.wantExported),
				fmt.Sprintf("openmsp_otlp_dropped_spans_total %d", tc.wantDropped),
				fmt.Sprintf("openmsp_otlp_export_failures_total %d", tc.wantFailures),
			} {
				if !strings.Contains(prom, wantLine) {
					t.Fatalf("expected Prometheus output to contain %q, got:\n%s", wantLine, prom)
				}
			}
		})
	}
}

func TestSamplingRatioZeroOneDeterministicAndParentBased(t *testing.T) {
	// 1. Deterministic TraceID ratio checks
	lowTraceID := "4bf92f3577b34da60000000000000001"
	midTraceID := "4bf92f3577b34da67fffffffffffffff"
	highTraceID := "4bf92f3577b34da6ffffffffffffffff"

	if ShouldSampleTraceID(lowTraceID, 0.0) {
		t.Fatal("ratio=0.0 must never sample")
	}
	if !ShouldSampleTraceID(highTraceID, 1.0) {
		t.Fatal("ratio=1.0 must always sample")
	}
	if !ShouldSampleTraceID(lowTraceID, 0.25) {
		t.Fatal("low trace ID should be sampled at ratio=0.25")
	}
	if ShouldSampleTraceID(highTraceID, 0.25) {
		t.Fatal("high trace ID should not be sampled at ratio=0.25")
	}
	if !ShouldSampleTraceID(midTraceID, 0.5) {
		t.Fatal("0x7fffffffffffffff (< 2^63) should be sampled at ratio=0.5")
	}
	// Determinism check: repeated calls return identical decision
	first := ShouldSampleTraceID(midTraceID, 0.37)
	for i := 0; i < 10; i++ {
		if ShouldSampleTraceID(midTraceID, 0.37) != first {
			t.Fatal("ShouldSampleTraceID must be deterministic for the same trace ID and ratio")
		}
	}

	// 2. samplingRatio=0 exports ZERO root spans, while honoring parent `-01`
	var zeroHits atomic.Int32
	zeroSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		zeroHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer zeroSrv.Close()

	colZero := NewCollectorWithOptions(CollectorOptions{
		ServiceName:   "openmsp-zero",
		OTLPEndpoint:  zeroSrv.URL,
		SamplingRatio: floatPtr(0.0),
	})
	hZero := colZero.WrapHTTPHandler("control_plane", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 5 unsampled root requests (no Traceparent)
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodGet, "/livez", nil)
		rec := httptest.NewRecorder()
		hZero.ServeHTTP(rec, req)
		tp := rec.Header().Get("Traceparent")
		if !strings.HasSuffix(tp, "-00") {
			t.Fatalf("expected unsampled Traceparent ending in -00 for ratio=0, got %q", tp)
		}
	}
	// 1 request with parent Traceparent `-01` MUST be sampled despite local ratio=0
	reqParentSampled := httptest.NewRequest(http.MethodGet, "/livez", nil)
	reqParentSampled.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	recParentSampled := httptest.NewRecorder()
	hZero.ServeHTTP(recParentSampled, reqParentSampled)
	if !strings.HasSuffix(recParentSampled.Header().Get("Traceparent"), "-01") {
		t.Fatalf("expected parent-sampled Traceparent ending in -01, got %q", recParentSampled.Header().Get("Traceparent"))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := colZero.Shutdown(ctx); err != nil {
		t.Fatalf("colZero.Shutdown: %v", err)
	}
	if colZero.ExportedSpans() != 1 {
		t.Fatalf("expected exactly 1 exported span (only parent-sampled request) when ratio=0, got %d", colZero.ExportedSpans())
	}

	// 3. samplingRatio=1 exports ALL root spans, while honoring parent `-00`
	oneSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer oneSrv.Close()

	colOne := NewCollectorWithOptions(CollectorOptions{
		ServiceName:   "openmsp-one",
		OTLPEndpoint:  oneSrv.URL,
		SamplingRatio: floatPtr(1.0),
	})
	hOne := colOne.WrapHTTPHandler("control_plane", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for i := 0; i < 4; i++ {
		req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
		rec := httptest.NewRecorder()
		hOne.ServeHTTP(rec, req)
		if !strings.HasSuffix(rec.Header().Get("Traceparent"), "-01") {
			t.Fatalf("expected sampled Traceparent ending in -01 for ratio=1, got %q", rec.Header().Get("Traceparent"))
		}
	}
	// Parent explicitly unsampled `-00` MUST NOT be exported even with ratio=1
	reqParentUnsampled := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	reqParentUnsampled.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00")
	recParentUnsampled := httptest.NewRecorder()
	hOne.ServeHTTP(recParentUnsampled, reqParentUnsampled)
	if !strings.HasSuffix(recParentUnsampled.Header().Get("Traceparent"), "-00") {
		t.Fatalf("expected parent-unsampled Traceparent ending in -00, got %q", recParentUnsampled.Header().Get("Traceparent"))
	}

	if err := colOne.Shutdown(ctx); err != nil {
		t.Fatalf("colOne.Shutdown: %v", err)
	}
	if colOne.ExportedSpans() != 4 {
		t.Fatalf("expected 4 exported spans (all root spans, excluding parent-unsampled) when ratio=1, got %d", colOne.ExportedSpans())
	}

	// 4. Env var OPENMSP_OTEL_SAMPLING_RATIO is loaded by NewCollector
	t.Setenv("OPENMSP_OTEL_SAMPLING_RATIO", "0.25")
	colEnv := NewCollector("openmsp-env", "")
	if colEnv.SamplingRatio() != 0.25 {
		t.Fatalf("expected SamplingRatio=0.25 from env, got %v", colEnv.SamplingRatio())
	}
	colEnv.SetSamplingRatio(0.0)
	if colEnv.SamplingRatio() != 0.0 {
		t.Fatalf("expected SamplingRatio=0.0 after SetSamplingRatio, got %v", colEnv.SamplingRatio())
	}
}

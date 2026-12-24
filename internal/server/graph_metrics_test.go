package server

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/martinthommesen/openmsp/internal/streaming"
)

func TestGraphWatermarkUnavailable(t *testing.T) {
	st, cp, _, _, _ := v101StartMemServer(t)
	st.StreamBus = &streaming.NATSStreamBus{}
	defer func() { st.StreamBus = nil }()
	w := httptest.NewRecorder()
	cp.MetricsHandler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	body := w.Body.String()
	if !strings.Contains(body, "openmsp_graph_scrape_ok 0\n") || !strings.Contains(body, "openmsp_metrics_scrape_ok 0\n") || strings.Contains(body, "openmsp_neo4j_projector_lag_seq") || !strings.Contains(body, "openmsp_tenants_total ") {
		t.Fatalf("unable to distinguish unavailable graph collection from an empty graph:\n%s", body)
	}
}

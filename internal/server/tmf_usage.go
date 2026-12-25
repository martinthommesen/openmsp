package server

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const usageStatus = "rated"

func setStatementHeaders(w http.ResponseWriter, st *v1.TenantUsageStatement) {
	w.Header().Set("X-OpenMSP-Statement-JCS-SHA256", st.JcsStatementSha256)
	w.Header().Set("X-OpenMSP-Transit-HMAC", st.OpenbaoTransitHmac)
}

// The protobuf declaration is the inventory of exported fields. Both CSV
// writers follow its field order, including the revision and format identifier.
var usageFields = (&v1.TenantUsageStatement{}).ProtoReflect().Descriptor().Fields()

func usageFieldValue(msg protoreflect.Message, field protoreflect.FieldDescriptor) any {
	value := msg.Get(field)
	if field.Kind() == protoreflect.MessageKind {
		if !msg.Has(field) {
			return ""
		}
		return value.Message().Interface().(*timestamppb.Timestamp).AsTime().UTC().Format(time.RFC3339Nano)
	}
	return value.Interface()
}

func usageStatementToTMF635(basePath string, st *v1.TenantUsageStatement) map[string]any {
	msg := st.ProtoReflect()
	chars := make([]map[string]any, 0, usageFields.Len()-2)
	for i := 0; i < usageFields.Len(); i++ {
		field := usageFields.Get(i)
		if field.Name() == "id" || field.Name() == "tenant_id" {
			continue
		}
		kind, typ := "string", "StringCharacteristic"
		if field.Kind() == protoreflect.Int32Kind || field.Kind() == protoreflect.Int64Kind {
			kind, typ = "integer", "IntegerCharacteristic"
		}
		chars = append(chars, map[string]any{"name": field.JSONName(), "valueType": kind, "value": usageFieldValue(msg, field), "@type": typ})
	}
	genDate := st.GeneratedAt.AsTime().UTC().Format(time.RFC3339Nano)
	return map[string]any{
		"id":                  st.Id,
		"href":                basePath + "/usageManagement/v5/usage/" + url.PathEscape(st.Id),
		"usageDate":           genDate,
		"usageType":           "OpenMSPTenantMonthlyMetering",
		"description":         fmt.Sprintf("OpenBao-signed TMF635 Tenant Usage & SLA Statement (%s)", st.BillingPeriod),
		"status":              usageStatus,
		"relatedParty":        relatedTenantParty(st.TenantId),
		"usageCharacteristic": chars,
		"@type":               "Usage",
		"@baseType":           "Entity",
		"@schemaLocation":     basePath + "/schema/v5/Usage.schema.json",
	}
}

func wantsCSVExport(r *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "csv") {
		return true
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(accept, "text/csv")
}

// Neutralize formula prefixes even when a spreadsheet trims leading spaces.
func escapeCSVFormulaCell(val string) string {
	trimmed := strings.TrimLeft(val, " ")
	if trimmed == "" {
		return val
	}
	switch trimmed[0] {
	case '=', '+', '-', '@', '\t', '\r', '\n':
		return "'" + val
	default:
		return val
	}
}

func writeUsageStatementsCSV(w http.ResponseWriter, statements []*v1.TenantUsageStatement) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="openmsp-tmf635-usage.csv"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if len(statements) == 1 && statements[0] != nil {
		setStatementHeaders(w, statements[0])
	}
	w.WriteHeader(http.StatusOK)
	cw := csv.NewWriter(w)
	cw.UseCRLF = true
	defer cw.Flush()
	cells := make([]string, usageFields.Len())
	for i := range cells {
		cells[i] = string(usageFields.Get(i).Name())
		if cells[i] == "id" {
			cells[i] = "statement_id"
		}
	}
	if err := cw.Write(cells); err != nil {
		return
	}
	for _, st := range statements {
		if st == nil {
			continue
		}
		msg := st.ProtoReflect()
		for i := range cells {
			cells[i] = escapeCSVFormulaCell(fmt.Sprint(usageFieldValue(msg, usageFields.Get(i))))
		}
		if err := cw.Write(cells); err != nil {
			return
		}
	}
}

// TMF635 exposes a paged JSON collection, full CSV exports and verified details.
func (s *ControlPlaneServer) mountTMFUsage(mux *http.ServeMux, base string) {
	usgBase := base + "/usageManagement/v5/usage"
	mux.HandleFunc(usgBase, func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		ctx := r.Context()
		switch r.Method {
		case http.MethodPost:
			r.Body = http.MaxBytesReader(w, r.Body, maxTMFBodyBytes)
			var body *struct {
				IdempotencyKey   string `json:"idempotencyKey"`
				AllowNewRevision bool   `json:"allowNewRevision"`
				TenantID         string `json:"tenantId"`
				BillingPeriod    string `json:"billingPeriod"`
				RelatedParty     []struct {
					ID string `json:"id"`
				} `json:"relatedParty"`
			}
			dec := json.NewDecoder(r.Body)
			if err := dec.Decode(&body); err != nil || body == nil || dec.Decode(new(any)) != io.EOF {
				writeTMFError(w, http.StatusBadRequest, "400", "expected a single usage statement request object")
				return
			}
			tid := strings.TrimSpace(body.TenantID)
			if tid == "" && len(body.RelatedParty) > 0 {
				tid = strings.TrimSpace(body.RelatedParty[0].ID)
			}
			if tid == "" {
				tid = caller.BoundTenantID
			}
			genRes, gErr := s.GenerateTenantUsageStatement(ctx, cloneHeaderOntoConnect(&v1.GenerateTenantUsageStatementRequest{
				TenantId:         tid,
				BillingPeriod:    body.BillingPeriod,
				IdempotencyKey:   extractTMFIdempotencyKey(r, body.IdempotencyKey),
				AllowNewRevision: body.AllowNewRevision,
			}, r.Header))
			if gErr != nil {
				writeTMFConnectError(w, gErr)
				return
			}
			st := genRes.Msg.Statement
			setStatementHeaders(w, st)
			writeTMFEntity(w, r, http.StatusCreated, usageStatementToTMF635(base, st))

		case http.MethodGet:
			s.readTMFUsage(w, r, base, caller, "")
		default:
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
		}
	})
	mux.HandleFunc(usgBase+"/", func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		statement := strings.TrimPrefix(r.URL.Path, usgBase+"/")
		if statement == "" {
			writeTMFError(w, http.StatusNotFound, "404", "usage statement not found")
			return
		}
		s.readTMFUsage(w, r, base, caller, statement)
	})
}

func (s *ControlPlaneServer) readTMFUsage(w http.ResponseWriter, r *http.Request, base string, caller CallerPrincipal, statement string) {
	ctx := r.Context()
	tid := firstNonEmptyString(r.Header.Get("X-OpenMSP-Tenant-Id"), caller.BoundTenantID)
	if raw, provided := r.URL.Query()["tenantId"]; provided {
		if len(raw) != 1 || strings.TrimSpace(raw[0]) == "" {
			writeTMFError(w, http.StatusBadRequest, "400", "specify one usage tenant")
			return
		}
		tid = strings.TrimSpace(raw[0])
	}
	sess, err := s.usageSession(ctx, caller, tid, r.Header)
	if err != nil {
		writeTMFConnectError(w, err)
		return
	}
	csvExport := wantsCSVExport(r)
	if statement != "" {
		verified, err := s.verifyUsageStatement(ctx, sess, statement)
		if err != nil {
			writeTMFConnectError(w, err)
			return
		}
		if !verified.JcsDigestValid || !verified.SignatureValid {
			writeTMFError(w, http.StatusInternalServerError, "500", "usage statement integrity verification failed")
			return
		}
		st := verified.Statement
		if csvExport {
			writeUsageStatementsCSV(w, []*v1.TenantUsageStatement{st})
			return
		}
		setStatementHeaders(w, st)
		writeTMFEntity(w, r, http.StatusOK, usageStatementToTMF635(base, st))
		return
	}
	// Every issued statement has the same status, the only filterable attribute.
	if len(filterTMFAttributes(r, []map[string]any{{"status": usageStatus}})) == 0 {
		if csvExport {
			writeUsageStatementsCSV(w, nil)
		} else {
			writeTMFPage(w, r, nil, 0)
		}
		return
	}
	var window postgres.StatementWindow
	if !csvExport {
		window.Offset, window.Limit = parseTMFPagination(r)
		window.IncludeTotal = true
	}
	rows, total, err := s.State.readStatements(ctx, sess, window)
	if err != nil {
		writeTMFConnectError(w, err)
		return
	}
	if csvExport {
		writeUsageStatementsCSV(w, rows)
		return
	}
	page := make([]map[string]any, len(rows))
	for i, st := range rows {
		page[i] = usageStatementToTMF635(base, st)
	}
	writeTMFPage(w, r, page, total)
}

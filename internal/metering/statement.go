// Package metering defines the signed monthly usage document shared by the
// database and in-process stores.
package metering

import (
	"encoding/json"
	"errors"
	"math/bits"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/audit"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const StatementSchema = "openmsp.tmf635.usage_statement.v2"

// BillingWindow is the half-open UTC month representable in a protobuf timestamp.
func BillingWindow(period string) (time.Time, time.Time, error) {
	start, err := time.Parse("2006-01", period)
	end := start.AddDate(0, 1, 0)
	if err != nil || start.Year() < 1 || end.Year() > 9999 || start.Format("2006-01") != period {
		return time.Time{}, time.Time{}, errors.New("billing_period must be a UTC month in YYYY-MM format from 0001-01 through 9999-11")
	}
	return start, end, nil
}

func NewStatement(tenantID, providerID, period string, start, end time.Time) *v1.TenantUsageStatement {
	return &v1.TenantUsageStatement{
		StatementSchema: StatementSchema,
		TenantId:        tenantID, ProviderId: providerID, BillingPeriod: period,
		PeriodStart: timestamppb.New(start), PeriodEnd: timestamppb.New(end),
	}
}

// Digest signs every document field except the two derived proof fields.
// ProtoJSON uses decimal strings for int64 counters, including values beyond
// the exact integer range of JavaScript and JCS numbers.
func Digest(stmt *v1.TenantUsageStatement) (string, error) {
	if stmt.GetStatementSchema() != StatementSchema || stmt.StatementRevision < 1 || stmt.Id == "" || stmt.TenantId == "" || stmt.ProviderId == "" ||
		!stmt.PeriodStart.IsValid() || !stmt.PeriodEnd.IsValid() || !stmt.GeneratedAt.IsValid() || stmt.GeneratedAt.Nanos != 0 {
		return "", errors.New("invalid usage document schema, identity or timestamps")
	}
	start, end, err := BillingWindow(stmt.BillingPeriod)
	if err != nil || !stmt.PeriodStart.AsTime().Equal(start) || !stmt.PeriodEnd.AsTime().Equal(end) {
		return "", errors.New("usage statement date range does not match its billing period")
	}
	raw, err := protojson.MarshalOptions{UseProtoNames: true, EmitDefaultValues: true}.Marshal(stmt)
	if err != nil {
		return "", err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return "", err
	}
	delete(fields, "jcs_statement_sha256")
	delete(fields, "openbao_transit_hmac")
	_, digest, err := audit.CanonicalizeJCS(fields)
	return digest, err
}

func ComplianceBasisPoints(met, evaluated int64) int32 {
	if evaluated == 0 || met >= evaluated {
		return 10000
	}
	if met <= 0 {
		return 0
	}
	// The product can exceed int64 even when both counters fit.
	hi, lo := bits.Mul64(uint64(met), 10000)
	result, _ := bits.Div64(hi, lo, uint64(evaluated))
	return int32(result)
}

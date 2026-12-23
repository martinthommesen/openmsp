package audit

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

const GenesisPrevHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Entry mirrors `audit_ledger` in schemas/postgres/001_core_tenancy_and_rls.sql byte-for-byte.
type Entry struct {
	TenantID                  string
	TenantSeq                 int64
	ActorPseudonymID          string
	ActorKind                 string
	Action                    string
	TargetURI                 string
	SpiceDBZedToken           string
	OPADecisionID             string
	TraceID                   string
	JCSPayloadSHA256          string
	StoredPayloadSHA256       string
	TenantKEKForensicEnvelope string
	OpenBaoTransitHMAC        string
	OccurredEpochUS           int64
	PrevHash                  string
	EntryHash                 string
}

type AppendInput struct {
	TenantID         string
	ActorPseudonymID string
	ActorKind        string
	Action           string
	TargetURI        string
	SpiceDBZedToken  string
	OPADecisionID    string
	TraceID          string
	ForensicPayload  any
}

// Ledger maintains per-tenant RFC-8785 JCS length-prefixed SHA-256 chains signed
// with an OpenBao Transit HMAC key.
type Ledger struct {
	mu         sync.RWMutex
	hmacSecret []byte
	chains     map[string][]Entry
}

// NewLedger creates a tamper-evident audit ledger using the supplied Transit HMAC key.
// Panics if transitHMACKey is empty so callers never silently run with an unkeyed ledger.
func NewLedger(transitHMACKey []byte) *Ledger {
	if len(transitHMACKey) == 0 {
		panic("audit.NewLedger: non-empty OpenBao Transit HMAC key is required")
	}
	keyCopy := append([]byte(nil), transitHMACKey...)
	return &Ledger{
		hmacSecret: keyCopy,
		chains:     make(map[string][]Entry),
	}
}

// LengthPrefixedField implements `app.lp_field(p_val)` (`<byte_len>:<value>;`),
// eliminating all field-delimiter second-preimage collisions.
func LengthPrefixedField(val string) string {
	return strconv.Itoa(len(val)) + ":" + val + ";"
}

// CanonicalizeJCS serializes JSON values deterministically following RFC 8785:
//   - §3.2.2.2: Unescaped UTF-8 literals (never HTML-escaping `<`, `>`, `&`) with
//     mandatory short escapes (`\b`, `\t`, `\n`, `\f`, `\r`, `\"`, `\\`) and lowercase `\u00xx`.
//   - §3.2.2.3: ECMAScript IEEE-754 number formatting (`-0.0` -> `0`, `1.00` -> `1`, `1e2` -> `100`).
//   - §3.2.3: Lexicographical object property sorting by UTF-16 code units.
func CanonicalizeJCS(v any) ([]byte, string, error) {
	var raw []byte
	switch typed := v.(type) {
	case json.RawMessage:
		raw = typed
	default:
		var err error
		raw, err = json.Marshal(v)
		if err != nil {
			return nil, "", fmt.Errorf("marshal payload: %w", err)
		}
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, "", errors.New("empty JSON payload")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return nil, "", fmt.Errorf("decode payload: %w", err)
	}
	// Reject trailing tokens
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, "", errors.New("trailing data after JSON value")
	}

	var buf bytes.Buffer
	if err := writeCanonicalJSON(&buf, generic); err != nil {
		return nil, "", err
	}
	canonical := buf.Bytes()
	sum := sha256.Sum256(canonical)
	return canonical, hex.EncodeToString(sum[:]), nil
}

func utf16Less(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	minLen := len(ua)
	if len(ub) < minLen {
		minLen = len(ub)
	}
	for i := 0; i < minLen; i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

// formatECMAScriptNumber formats a finite IEEE-754 float64 according to ECMA-262 §7.1.12.1
// as required by RFC 8785 §3.2.2.3.
func formatECMAScriptNumber(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", errors.New("RFC 8785 JCS forbids NaN and Infinity")
	}
	if f == 0 {
		return "0", nil
	}
	neg := f < 0
	abs := math.Abs(f)

	// Ryū shortest decimal digits in scientific notation: "<d>[.<dd>]e<±><exp>"
	sci := strconv.FormatFloat(abs, 'e', -1, 64)
	eIdx := strings.IndexByte(sci, 'e')
	if eIdx < 0 {
		return "", fmt.Errorf("unexpected float format %q", sci)
	}
	mantissa := sci[:eIdx]
	exp, err := strconv.Atoi(sci[eIdx+1:])
	if err != nil {
		return "", err
	}
	digits := strings.ReplaceAll(mantissa, ".", "")
	// Strip any trailing zeros produced in mantissa ("1e+00" -> "1")
	digits = strings.TrimRight(digits, "0")
	if digits == "" {
		return "0", nil
	}

	k := len(digits)
	n := exp + 1

	var out strings.Builder
	if neg {
		out.WriteByte('-')
	}

	switch {
	case k <= n && n <= 21:
		out.WriteString(digits)
		out.WriteString(strings.Repeat("0", n-k))
	case 0 < n && n <= 21:
		out.WriteString(digits[:n])
		out.WriteByte('.')
		out.WriteString(digits[n:])
	case -6 < n && n <= 0:
		out.WriteString("0.")
		out.WriteString(strings.Repeat("0", -n))
		out.WriteString(digits)
	default:
		if k == 1 {
			out.WriteString(digits)
		} else {
			out.WriteString(digits[:1])
			out.WriteByte('.')
			out.WriteString(digits[1:])
		}
		out.WriteByte('e')
		if exp >= 0 {
			out.WriteByte('+')
			out.WriteString(strconv.Itoa(exp))
		} else {
			out.WriteByte('-')
			out.WriteString(strconv.Itoa(-exp))
		}
	}
	return out.String(), nil
}

func writeJCSString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return errors.New("RFC 8785 JCS requires valid UTF-8 strings")
	}
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\b':
			buf.WriteString(`\b`)
		case '\t':
			buf.WriteString(`\t`)
		case '\n':
			buf.WriteString(`\n`)
		case '\f':
			buf.WriteString(`\f`)
		case '\r':
			buf.WriteString(`\r`)
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
	return nil
}

func writeCanonicalJSON(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		f, err := strconv.ParseFloat(val.String(), 64)
		if err != nil {
			return fmt.Errorf("invalid JCS number %q: %w", val.String(), err)
		}
		formatted, err := formatECMAScriptNumber(f)
		if err != nil {
			return err
		}
		buf.WriteString(formatted)
	case float64:
		formatted, err := formatECMAScriptNumber(val)
		if err != nil {
			return err
		}
		buf.WriteString(formatted)
	case string:
		return writeJCSString(buf, val)
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalJSON(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return utf16Less(keys[i], keys[j])
		})
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJCSString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeCanonicalJSON(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("unsupported JCS type %T", v)
	}
	return nil
}

// FormatChainHMACFrame builds the canonical domain-separated frame signed by
// OpenBao Transit (`openmsp-audit-root`) over the full 13-field chained `entry_hash`.
// Because `entry_hash` commits to `(tenant_id, tenant_seq, prev_hash, actor, action,
// target, spicedb_zed_token, opa_decision_id, trace_id, occurred_epoch_us,
// jcs_payload_sha256, stored_payload_sha256)`, signing `entry_hash` makes DBA row
// deletion, tail truncation, sequence rewriting, or reordering cryptographically detectable!
func FormatChainHMACFrame(entryHash string) []byte {
	return []byte(LengthPrefixedField("openmsp.audit.entry_hash.v2") + LengthPrefixedField(entryHash))
}

func ComputeEntryHash(e Entry) string {
	var b strings.Builder
	b.WriteString(LengthPrefixedField(e.TenantID))
	b.WriteString(LengthPrefixedField(strconv.FormatInt(e.TenantSeq, 10)))
	b.WriteString(LengthPrefixedField(e.PrevHash))
	b.WriteString(LengthPrefixedField(e.ActorPseudonymID))
	b.WriteString(LengthPrefixedField(e.ActorKind))
	b.WriteString(LengthPrefixedField(e.Action))
	b.WriteString(LengthPrefixedField(e.TargetURI))
	b.WriteString(LengthPrefixedField(e.SpiceDBZedToken))
	b.WriteString(LengthPrefixedField(e.OPADecisionID))
	b.WriteString(LengthPrefixedField(e.TraceID))
	b.WriteString(LengthPrefixedField(strconv.FormatInt(e.OccurredEpochUS, 10)))
	b.WriteString(LengthPrefixedField(e.JCSPayloadSHA256))
	b.WriteString(LengthPrefixedField(e.StoredPayloadSHA256))
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func (l *Ledger) computeHMAC(entryHash string) string {
	mac := hmac.New(sha256.New, l.hmacSecret)
	mac.Write(FormatChainHMACFrame(entryHash))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyEntryHMAC verifies an in-memory Ledger entry's HMAC against the Ledger's Transit key.
func (l *Ledger) VerifyEntryHMAC(e Entry) bool {
	if l == nil {
		return false
	}
	expectedHMAC := l.computeHMAC(e.EntryHash)
	return hmac.Equal([]byte(e.OpenBaoTransitHMAC), []byte(expectedHMAC))
}

func (l *Ledger) Append(in AppendInput) (Entry, error) {
	if in.TenantID == "" || in.ActorPseudonymID == "" {
		return Entry{}, fmt.Errorf("tenant_id and actor_pseudonym_id are required")
	}
	canonicalBytes, jcsSHA, err := CanonicalizeJCS(in.ForensicPayload)
	if err != nil {
		return Entry{}, err
	}
	storedSum := sha256.Sum256(canonicalBytes)
	storedSHA := hex.EncodeToString(storedSum[:])

	l.mu.Lock()
	defer l.mu.Unlock()

	existing := l.chains[in.TenantID]
	seq := int64(len(existing) + 1)
	prevHash := GenesisPrevHash
	if len(existing) > 0 {
		prevHash = existing[len(existing)-1].EntryHash
	}

	entry := Entry{
		TenantID:                  in.TenantID,
		TenantSeq:                 seq,
		ActorPseudonymID:          in.ActorPseudonymID,
		ActorKind:                 in.ActorKind,
		Action:                    in.Action,
		TargetURI:                 in.TargetURI,
		SpiceDBZedToken:           in.SpiceDBZedToken,
		OPADecisionID:             in.OPADecisionID,
		TraceID:                   in.TraceID,
		JCSPayloadSHA256:          jcsSHA,
		StoredPayloadSHA256:       storedSHA,
		TenantKEKForensicEnvelope: string(canonicalBytes),
		OccurredEpochUS:           time.Now().UTC().UnixMicro(),
		PrevHash:                  prevHash,
	}
	entry.EntryHash = ComputeEntryHash(entry)
	entry.OpenBaoTransitHMAC = l.computeHMAC(entry.EntryHash)
	l.chains[in.TenantID] = append(existing, entry)
	return entry, nil
}

func (l *Ledger) List(tenantID string, fromSeq, toSeq int64) []Entry {
	l.mu.RLock()
	defer l.mu.RUnlock()
	chain := l.chains[tenantID]
	out := make([]Entry, 0, len(chain))
	for _, e := range chain {
		if fromSeq > 0 && e.TenantSeq < fromSeq {
			continue
		}
		if toSeq > 0 && e.TenantSeq > toSeq {
			continue
		}
		out = append(out, e)
	}
	return out
}

func (l *Ledger) VerifyChain(tenantID string) (intact bool, hmacsOK bool, count int64, firstCorruptedSeq int64) {
	l.mu.RLock()
	defer l.mu.RUnlock()

	chain := l.chains[tenantID]
	expectedPrev := GenesisPrevHash
	for i, e := range chain {
		expectedSeq := int64(i + 1)
		storedSum := sha256.Sum256([]byte(e.TenantKEKForensicEnvelope))
		expectedStoredSHA := hex.EncodeToString(storedSum[:])

		if e.TenantSeq != expectedSeq || e.PrevHash != expectedPrev || e.StoredPayloadSHA256 != expectedStoredSHA {
			return false, false, int64(i), e.TenantSeq
		}
		if ComputeEntryHash(e) != e.EntryHash {
			return false, false, int64(i), e.TenantSeq
		}
		expectedHMAC := l.computeHMAC(e.EntryHash)
		if !hmac.Equal([]byte(e.OpenBaoTransitHMAC), []byte(expectedHMAC)) {
			return true, false, int64(i), e.TenantSeq
		}
		expectedPrev = e.EntryHash
	}
	return true, true, int64(len(chain)), 0
}

package postgres

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/martinthommesen/openmsp/internal/blueprint"
)

// PostgreSQL adds spaces and writes exponents out in full in JSONB::text.
// Keep storage formatting from invalidating documents accepted on the wire.
type blueprintDocument string

func (dst *blueprintDocument) ScanText(src pgtype.Text) error {
	if !src.Valid {
		return errors.New("missing blueprint document")
	}
	const limit = min(blueprint.MaxBlueprintPayloadBytes, blueprint.MaxBlueprintSchemaBytes)
	if len(src.String) <= limit {
		*dst = blueprintDocument(src.String)
		return nil
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(src.String)); err != nil {
		return err
	}
	if compact.Len() <= limit {
		*dst = blueprintDocument(compact.String())
		return nil
	}
	raw := compact.Bytes()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out strings.Builder
	start := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		n, ok := tok.(json.Number)
		if !ok {
			continue
		}
		short := compactDecimal(n.String())
		if len(short) >= len(n) {
			continue
		}
		end := int(dec.InputOffset())
		out.Write(raw[start : end-len(n)])
		out.WriteString(short)
		start = end
	}
	out.Write(raw[start:])
	*dst = blueprintDocument(out.String())
	return nil
}

// JSONB returns plain decimal tokens. Move the point by counting digits
// without converting through float64, which would round 64-bit identifiers.
func compactDecimal(raw string) string {
	unsigned, negative := strings.CutPrefix(raw, "-")
	whole, fraction, hasFraction := strings.Cut(unsigned, ".")
	digits := whole + fraction
	trimmed := strings.TrimRight(digits, "0")
	coefficient := strings.TrimLeft(trimmed, "0")
	if coefficient == "" {
		return "0"
	}
	exponent := len(whole) - len(trimmed)
	if hasFraction {
		unsigned = strings.TrimSuffix(strings.TrimRight(unsigned, "0"), ".")
	}
	if exponent != 0 && len(coefficient)+2 < len(unsigned) {
		if shorter := coefficient + "e" + strconv.Itoa(exponent); len(shorter) < len(unsigned) {
			unsigned = shorter
		}
	}
	if negative {
		return "-" + unsigned
	}
	return unsigned
}

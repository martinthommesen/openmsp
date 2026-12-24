package storage

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/martinthommesen/openmsp/schemas/attachments"
)

var (
	ErrAttachmentEmpty          = errors.New("storage: uploaded attachment is empty")
	ErrAttachmentTooLarge       = errors.New("storage: uploaded attachment exceeds maximum byte limit")
	ErrAttachmentSizeMismatch   = errors.New("storage: uploaded attachment byte size does not match declared size")
	ErrAttachmentDigestMismatch = errors.New("storage: uploaded attachment SHA-256 digest does not match declared digest")
	ErrDisallowedAttachmentMIME = errors.New("storage: disallowed or active XSS/executable attachment content type")
)

var (
	hex64Pattern         = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	activeMarkupTagRegex = regexp.MustCompile(`(?i)<\s*(!doctype\s+html|\?xml-stylesheet|html\b|head\b|body\b|script\b|svg\b|iframe\b|object\b|embed\b|applet\b|math\b|meta\b|link\b|style\b|form\b|base\b|xsl:)|(?i)\bon(load|error|click|dblclick|mouseover|mouseenter|mousedown|mouseup|focus|blur|change|submit|input|keydown|keyup|keypress|toggle|animationstart|transitionend)\s*=|(?i)(javascript|vbscript)\s*:`)
)

type VerifiedObjectResult struct {
	VerifiedContentType string
	ByteSize            int64
	SHA256Digest        string
}

func IsValidSHA256Hex(s string) bool {
	return hex64Pattern.MatchString(strings.TrimSpace(s))
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := s[:maxBytes]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut
}

// SanitizeAttachmentFilename strips directory traversal, `%` / `..` SQL CHECK triggers, quotes,
// CR/LF, and non-printable runes, and truncates on valid UTF-8 rune boundaries while preserving
// the file extension so `Content-Disposition` and PostgreSQL `object_store_key` never fail.
func SanitizeAttachmentFilename(raw string) string {
	base := filepath.Base(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"))
	var sb strings.Builder
	prevDot := false
	for _, r := range base {
		if r == '"' || r == '\'' || r == ';' || r == '/' || r == '\\' || r == '%' || r < 0x20 || r == 0x7f || !unicode.IsPrint(r) {
			sb.WriteByte('_')
			prevDot = false
			continue
		}
		if r == '.' {
			if prevDot {
				continue
			}
			prevDot = true
			sb.WriteByte('.')
			continue
		}
		prevDot = false
		sb.WriteRune(r)
	}
	cleaned := strings.Trim(sb.String(), " ._")
	if cleaned == "" {
		return "attachment.txt"
	}
	if len(cleaned) > 160 {
		ext := filepath.Ext(cleaned)
		if len(ext) > 16 {
			ext = ""
		}
		stem := strings.TrimSuffix(cleaned, ext)
		stem = strings.TrimRight(truncateUTF8Bytes(stem, 160-len(ext)), " ._")
		if stem == "" {
			stem = "attachment"
		}
		cleaned = stem + ext
	}
	return cleaned
}

func containsActiveMarkupSample(sample []byte) bool {
	return activeMarkupTagRegex.Match(sample)
}

func isBinaryAllowedMIME(mime string) bool {
	switch mime {
	case "application/pdf", "image/png", "image/jpeg", "image/webp", "application/zip", "application/gzip":
		return true
	default:
		return false
	}
}

// DetectAllowedMagicMIME inspects the leading up-to-4096 bytes of an uploaded object
// and returns the canonical verified MIME type from OpenMSP's strict allowlist:
//   - Binary signatures: PDF, PNG, JPEG, WebP, ZIP, GZIP
//   - UTF-8 structured/log text (strictly NUL-free, valid UTF-8, and free of HTML/SVG/XML/JS markup):
//     `application/json`, `application/yaml`, `text/csv`, `text/plain`
func DetectAllowedMagicMIME(head []byte, declaredContentType, filename string) (string, error) {
	if len(head) == 0 {
		return "", ErrAttachmentEmpty
	}
	expected := attachments.MediaType(filename, declaredContentType)
	if expected == "" {
		return "", fmt.Errorf("%w: extension or declared MIME outside operational allowlist", ErrDisallowedAttachmentMIME)
	}

	// Block executable binary headers (ELF, PE/MZ, Mach-O) immediately.
	if bytes.HasPrefix(head, []byte{0x7f, 'E', 'L', 'F'}) ||
		bytes.HasPrefix(head, []byte{'M', 'Z'}) ||
		bytes.HasPrefix(head, []byte{0xfe, 0xed, 0xfa, 0xce}) ||
		bytes.HasPrefix(head, []byte{0xfe, 0xed, 0xfa, 0xcf}) ||
		bytes.HasPrefix(head, []byte{0xcf, 0xfa, 0xed, 0xfe}) {
		return "", fmt.Errorf("%w: executable binary header forbidden", ErrDisallowedAttachmentMIME)
	}

	if detected := detectBinaryFormat(head); detected != "" || isBinaryAllowedMIME(expected) {
		if detected != expected {
			return "", fmt.Errorf("%w: file signature does not match extension", ErrDisallowedAttachmentMIME)
		}
		return detected, nil
	}

	if bytes.IndexByte(head, 0x00) >= 0 {
		return "", fmt.Errorf("%w: unrecognized binary signature", ErrDisallowedAttachmentMIME)
	}
	validSample := head
	for i := 0; i < 3 && len(validSample) > 0 && !utf8.Valid(validSample); i++ {
		validSample = validSample[:len(validSample)-1]
	}
	if !utf8.Valid(validSample) {
		return "", fmt.Errorf("%w: invalid UTF-8 in non-binary attachment", ErrDisallowedAttachmentMIME)
	}
	if containsActiveMarkupSample(validSample) {
		return "", fmt.Errorf("%w: active HTML/SVG/XML/Script markup forbidden", ErrDisallowedAttachmentMIME)
	}

	return expected, nil
}

func detectBinaryFormat(head []byte) string {
	if bytes.HasPrefix(head, []byte("%PDF-")) {
		return "application/pdf"
	}
	if bytes.HasPrefix(head, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		return "image/png"
	}
	if bytes.HasPrefix(head, []byte{0xff, 0xd8, 0xff}) {
		return "image/jpeg"
	}
	if len(head) >= 12 && bytes.HasPrefix(head, []byte("RIFF")) && bytes.Equal(head[8:12], []byte("WEBP")) {
		return "image/webp"
	}
	if bytes.HasPrefix(head, []byte{'P', 'K', 0x03, 0x04}) || bytes.HasPrefix(head, []byte{'P', 'K', 0x05, 0x06}) {
		return "application/zip"
	}
	if len(head) >= 3 && head[0] == 0x1f && head[1] == 0x8b && head[2] == 0x08 {
		return "application/gzip"
	}

	return ""
}

// VerifyUploadedAttachmentStream streams an uploaded S3 object in bounded 32 KiB chunks,
// enforcing max byte cap, exact declared byte size (> 0), strict extension & magic-byte MIME
// allowlist, full-stream 64-byte-overlap active markup scanning on text files, and exact SHA-256.
func VerifyUploadedAttachmentStream(
	r io.Reader,
	declaredSize int64,
	maxBytes int64,
	expectedSHA256Hex string,
	declaredContentType string,
	filename string,
) (VerifiedObjectResult, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxAttachmentBytes
	}
	expectedHex := strings.ToLower(strings.TrimSpace(expectedSHA256Hex))
	if !IsValidSHA256Hex(expectedHex) {
		return VerifiedObjectResult{}, fmt.Errorf("%w: invalid 64-hex SHA-256 digest", ErrAttachmentDigestMismatch)
	}
	if declaredSize <= 0 {
		return VerifiedObjectResult{}, fmt.Errorf("%w: declared size must be > 0", ErrAttachmentSizeMismatch)
	}
	if declaredSize > maxBytes {
		return VerifiedObjectResult{}, ErrAttachmentTooLarge
	}

	hasher := sha256.New()
	var headBuf bytes.Buffer
	const (
		sniffCap   = 4096
		overlapCap = 64
	)
	buf := make([]byte, 32*1024)
	var (
		total         int64
		sniffedMIME   string
		sniffDone     bool
		isTextStream  bool
		markupOverlap []byte
		utf8Carry     []byte
	)

	checkTextChunk := func(data []byte, isFinal bool) error {
		if bytes.IndexByte(data, 0x00) >= 0 {
			return fmt.Errorf("%w: NUL byte forbidden in text attachment", ErrDisallowedAttachmentMIME)
		}
		combinedUTF8 := append(utf8Carry, data...)
		validCheck := combinedUTF8
		if !isFinal {
			trimCount := 0
			for trimCount < 3 && len(validCheck) > 0 && !utf8.Valid(validCheck) {
				validCheck = validCheck[:len(validCheck)-1]
				trimCount++
			}
			utf8Carry = append([]byte(nil), combinedUTF8[len(validCheck):]...)
		} else {
			utf8Carry = nil
		}
		if !utf8.Valid(validCheck) {
			return fmt.Errorf("%w: invalid UTF-8 in text attachment", ErrDisallowedAttachmentMIME)
		}

		window := make([]byte, 0, len(markupOverlap)+len(data))
		window = append(window, markupOverlap...)
		window = append(window, data...)
		if containsActiveMarkupSample(window) {
			return fmt.Errorf("%w: active HTML/SVG/XML/Script markup forbidden in text attachment", ErrDisallowedAttachmentMIME)
		}
		if len(window) > overlapCap {
			markupOverlap = append([]byte(nil), window[len(window)-overlapCap:]...)
		} else {
			markupOverlap = append([]byte(nil), window...)
		}
		return nil
	}

	limited := io.LimitReader(r, maxBytes+1)
	for {
		n, err := limited.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			total += int64(n)
			if total > maxBytes {
				return VerifiedObjectResult{}, ErrAttachmentTooLarge
			}
			_, _ = hasher.Write(chunk)
			prevHeadLen := headBuf.Len()
			if prevHeadLen < sniffCap {
				rem := sniffCap - prevHeadLen
				if len(chunk) < rem {
					rem = len(chunk)
				}
				_, _ = headBuf.Write(chunk[:rem])
			}
			if !sniffDone && headBuf.Len() >= sniffCap {
				var mErr error
				sniffedMIME, mErr = DetectAllowedMagicMIME(headBuf.Bytes(), declaredContentType, filename)
				if mErr != nil {
					return VerifiedObjectResult{}, mErr
				}
				sniffDone = true
				isTextStream = !isBinaryAllowedMIME(sniffedMIME)
				if isTextStream {
					if prevHeadLen > 0 {
						if cErr := checkTextChunk(headBuf.Bytes()[:prevHeadLen], false); cErr != nil {
							return VerifiedObjectResult{}, cErr
						}
					}
					if cErr := checkTextChunk(chunk, false); cErr != nil {
						return VerifiedObjectResult{}, cErr
					}
				}
			} else if sniffDone && isTextStream {
				if cErr := checkTextChunk(chunk, false); cErr != nil {
					return VerifiedObjectResult{}, cErr
				}
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return VerifiedObjectResult{}, err
		}
	}

	if total == 0 {
		return VerifiedObjectResult{}, ErrAttachmentEmpty
	}
	if total != declaredSize {
		return VerifiedObjectResult{}, fmt.Errorf("%w: declared %d bytes, actual %d bytes", ErrAttachmentSizeMismatch, declaredSize, total)
	}

	if !sniffDone {
		var mErr error
		sniffedMIME, mErr = DetectAllowedMagicMIME(headBuf.Bytes(), declaredContentType, filename)
		if mErr != nil {
			return VerifiedObjectResult{}, mErr
		}
		isTextStream = !isBinaryAllowedMIME(sniffedMIME)
		if isTextStream {
			if cErr := checkTextChunk(headBuf.Bytes(), true); cErr != nil {
				return VerifiedObjectResult{}, cErr
			}
		}
	} else if isTextStream && len(utf8Carry) > 0 {
		if !utf8.Valid(utf8Carry) {
			return VerifiedObjectResult{}, fmt.Errorf("%w: trailing incomplete UTF-8 sequence in text attachment", ErrDisallowedAttachmentMIME)
		}
	}

	actualHex := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actualHex), []byte(expectedHex)) != 1 {
		return VerifiedObjectResult{}, fmt.Errorf("%w: expected %s, actual %s", ErrAttachmentDigestMismatch, expectedHex, actualHex)
	}

	return VerifiedObjectResult{
		VerifiedContentType: sniffedMIME,
		ByteSize:            total,
		SHA256Digest:        actualHex,
	}, nil
}

// IsInvalidAttachment distinguishes a rejected payload from a temporary
// failure while reading it. Only evidence about the bytes permits quarantine.
func IsInvalidAttachment(err error) bool {
	return errors.Is(err, ErrAttachmentEmpty) || errors.Is(err, ErrAttachmentTooLarge) ||
		errors.Is(err, ErrAttachmentSizeMismatch) || errors.Is(err, ErrAttachmentDigestMismatch) ||
		errors.Is(err, ErrDisallowedAttachmentMIME)
}

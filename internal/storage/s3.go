package storage

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultAttachmentsBucket  = "openmsp-attachments"
	DefaultAuditWORMBucket    = "openmsp-audit-worm"
	DefaultS3Region           = "us-east-1"
	DefaultMaxAttachmentBytes = int64(25 * 1024 * 1024) // 25 MiB
)

var (
	ErrObjectNotFound = errors.New("storage: object not found")
	ErrWORMImmutable  = errors.New("storage: object is locked under WORM compliance retention")
)

type ObjectMeta struct {
	ContentType     string
	ContentLength   int64
	ETag            string
	VersionID       string
	ObjectLockMode  string
	RetainUntilDate time.Time
}

type ObjectSummary struct {
	Key          string
	Size         int64
	ETag         string
	LastModified time.Time
}

// ObjectStore abstracts split-endpoint S3 SigV4 presigning, server-side streaming
// verification reads, bucket CORS/listing, and S3 Object Lock WORM storage for SeaweedFS / Cloud S3.
type ObjectStore interface {
	AttachmentsBucket() string
	AuditWORMBucket() string
	MaxAttachmentBytes() int64

	EnsureBuckets(ctx context.Context) error
	EnsureBucketCORS(ctx context.Context, allowedOrigins []string) error
	PresignPutURL(bucket, key string, ttl time.Duration, contentLength int64, sha256Hex, contentType string) (string, error)
	PresignGetURL(bucket, key string, ttl time.Duration, downloadFilename, responseContentType string) (string, error)

	HeadObject(ctx context.Context, bucket, key string) (ObjectMeta, error)
	ListObjects(ctx context.Context, bucket, prefix string) ([]ObjectSummary, error)
	PutObject(ctx context.Context, bucket, key string, body []byte, contentType string) error
	OpenObject(ctx context.Context, bucket, key string) (io.ReadCloser, ObjectMeta, error)
	DeleteObject(ctx context.Context, bucket, key string) error

	PutWORMObject(ctx context.Context, key string, body []byte, contentType string, retainUntil time.Time) (wormURI string, err error)
	GetWORMObject(ctx context.Context, wormURIOrKey string) ([]byte, ObjectMeta, error)
	ListWORMObjects(ctx context.Context, prefix string) ([]ObjectSummary, error)
}

type S3Config struct {
	InternalEndpoint   string
	PublicEndpoint     string
	Region             string
	AccessKeyID        string
	SecretAccessKey    string
	AttachmentsBucket  string
	AuditWORMBucket    string
	MaxAttachmentBytes int64
	InternalTLSCAFile  string
	AllowedCORSOrigins []string
	HTTPClient         *http.Client
	Now                func() time.Time
}

type S3Client struct {
	internalURL        *url.URL
	publicURL          *url.URL
	region             string
	accessKeyID        string
	secretAccessKey    string
	attachmentsBucket  string
	auditWORMBucket    string
	maxAttachmentBytes int64
	allowedCORSOrigins []string
	httpClient         *http.Client
	now                func() time.Time
}

func NewS3Client(cfg S3Config) (*S3Client, error) {
	internalRaw := strings.TrimRight(strings.TrimSpace(cfg.InternalEndpoint), "/")
	if internalRaw == "" {
		return nil, errors.New("storage: InternalEndpoint is required")
	}
	intURL, err := url.Parse(internalRaw)
	if err != nil || (intURL.Scheme != "http" && intURL.Scheme != "https") || intURL.Host == "" {
		return nil, fmt.Errorf("storage: invalid InternalEndpoint %q", cfg.InternalEndpoint)
	}

	pubRaw := strings.TrimRight(strings.TrimSpace(cfg.PublicEndpoint), "/")
	if pubRaw == "" {
		pubRaw = internalRaw
	}
	pubURL, err := url.Parse(pubRaw)
	if err != nil || (pubURL.Scheme != "http" && pubURL.Scheme != "https") || pubURL.Host == "" {
		return nil, fmt.Errorf("storage: invalid PublicEndpoint %q", cfg.PublicEndpoint)
	}

	ak := strings.TrimSpace(cfg.AccessKeyID)
	sk := strings.TrimSpace(cfg.SecretAccessKey)
	if ak == "" || sk == "" {
		return nil, errors.New("storage: AccessKeyID and SecretAccessKey are required")
	}

	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = DefaultS3Region
	}
	attBucket := strings.TrimSpace(cfg.AttachmentsBucket)
	if attBucket == "" {
		attBucket = DefaultAttachmentsBucket
	}
	wormBucket := strings.TrimSpace(cfg.AuditWORMBucket)
	if wormBucket == "" {
		wormBucket = DefaultAuditWORMBucket
	}
	maxBytes := cfg.MaxAttachmentBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxAttachmentBytes
	}

	hc := cfg.HTTPClient
	if hc == nil {
		tr := &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			MaxIdleConns:        32,
			MaxIdleConnsPerHost: 16,
			IdleConnTimeout:     60 * time.Second,
		}
		if caPath := strings.TrimSpace(cfg.InternalTLSCAFile); caPath != "" {
			pemBytes, rErr := os.ReadFile(caPath)
			if rErr != nil {
				return nil, fmt.Errorf("storage: read InternalTLSCAFile %q: %w", caPath, rErr)
			}
			pool, sysErr := x509.SystemCertPool()
			if sysErr != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, fmt.Errorf("storage: no valid PEM certificates in %q", caPath)
			}
			tr.TLSClientConfig = &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    pool,
			}
		}
		hc = &http.Client{
			Transport: tr,
			Timeout:   30 * time.Second,
		}
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	var origins []string
	for _, o := range cfg.AllowedCORSOrigins {
		if trimmed := strings.TrimSpace(o); trimmed != "" {
			origins = append(origins, trimmed)
		}
	}

	return &S3Client{
		internalURL:        intURL,
		publicURL:          pubURL,
		region:             region,
		accessKeyID:        ak,
		secretAccessKey:    sk,
		attachmentsBucket:  attBucket,
		auditWORMBucket:    wormBucket,
		maxAttachmentBytes: maxBytes,
		allowedCORSOrigins: origins,
		httpClient:         hc,
		now:                nowFn,
	}, nil
}

func (c *S3Client) AttachmentsBucket() string { return c.attachmentsBucket }
func (c *S3Client) AuditWORMBucket() string   { return c.auditWORMBucket }
func (c *S3Client) MaxAttachmentBytes() int64 { return c.maxAttachmentBytes }

func canonicalHost(u *url.URL) string {
	host := u.Host
	if u.Scheme == "http" && strings.HasSuffix(host, ":80") {
		return strings.TrimSuffix(host, ":80")
	}
	if u.Scheme == "https" && strings.HasSuffix(host, ":443") {
		return strings.TrimSuffix(host, ":443")
	}
	return host
}

func isUnreservedAWSByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '-' || b == '_' || b == '.' || b == '~'
}

// awsPercentEncode strictly percent-encodes bytes per AWS SigV4 RFC 3986 rules
// (spaces become %20 rather than '+', uppercase hex).
func awsPercentEncode(s string, keepSlashes bool) string {
	var sb strings.Builder
	sb.Grow(len(s) + 16)
	for i := 0; i < len(s); i++ {
		b := s[i]
		if isUnreservedAWSByte(b) || (keepSlashes && b == '/') {
			sb.WriteByte(b)
		} else {
			fmt.Fprintf(&sb, "%%%02X", b)
		}
	}
	return sb.String()
}

type encodedKV struct {
	k string
	v string
}

func canonicalQueryString(params map[string][]string) string {
	if len(params) == 0 {
		return ""
	}
	pairs := make([]encodedKV, 0, len(params))
	for rawK, vals := range params {
		ek := awsPercentEncode(rawK, false)
		if len(vals) == 0 {
			pairs = append(pairs, encodedKV{k: ek, v: ""})
			continue
		}
		for _, rawV := range vals {
			pairs = append(pairs, encodedKV{k: ek, v: awsPercentEncode(rawV, false)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	var sb strings.Builder
	for idx, p := range pairs {
		if idx > 0 {
			sb.WriteByte('&')
		}
		sb.WriteString(p.k)
		sb.WriteByte('=')
		sb.WriteString(p.v)
	}
	return sb.String()
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func deriveSigV4Key(secret, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	return hmacSHA256(kService, "aws4_request")
}

func buildS3ObjectPath(basePath, bucket, key string) string {
	cleanBase := strings.TrimRight(basePath, "/")
	cleanBucket := strings.Trim(bucket, "/")
	cleanKey := strings.TrimLeft(key, "/")
	if cleanKey == "" {
		return cleanBase + "/" + cleanBucket
	}
	return cleanBase + "/" + cleanBucket + "/" + cleanKey
}

func (c *S3Client) presignURL(
	method, bucket, key string,
	ttl time.Duration,
	extraQuery map[string]string,
	extraSignedHeaders map[string]string,
	payloadHash string,
) (string, error) {
	if strings.TrimSpace(bucket) == "" || strings.TrimSpace(key) == "" {
		return "", errors.New("storage: bucket and key are required for presigning")
	}
	secs := int64(ttl.Seconds())
	if secs <= 0 {
		secs = 300
	}
	if secs > 604800 {
		secs = 604800
	}

	now := c.now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	credScope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, c.region)
	host := canonicalHost(c.publicURL)

	rawPath := buildS3ObjectPath(c.publicURL.Path, bucket, key)
	canonicalURI := awsPercentEncode(rawPath, true)

	hdrMap := map[string]string{
		"host": host,
	}
	for k, v := range extraSignedHeaders {
		lk := strings.ToLower(strings.TrimSpace(k))
		tv := strings.TrimSpace(v)
		if lk != "" && tv != "" {
			hdrMap[lk] = tv
		}
	}
	hdrNames := make([]string, 0, len(hdrMap))
	for k := range hdrMap {
		hdrNames = append(hdrNames, k)
	}
	sort.Strings(hdrNames)

	var canHdrBuilder strings.Builder
	for _, k := range hdrNames {
		canHdrBuilder.WriteString(k)
		canHdrBuilder.WriteByte(':')
		canHdrBuilder.WriteString(hdrMap[k])
		canHdrBuilder.WriteByte('\n')
	}
	signedHeadersStr := strings.Join(hdrNames, ";")
	if strings.TrimSpace(payloadHash) == "" {
		payloadHash = "UNSIGNED-PAYLOAD"
	}

	qParams := map[string][]string{
		"X-Amz-Algorithm":     {"AWS4-HMAC-SHA256"},
		"X-Amz-Credential":    {fmt.Sprintf("%s/%s", c.accessKeyID, credScope)},
		"X-Amz-Date":          {amzDate},
		"X-Amz-Expires":       {strconv.FormatInt(secs, 10)},
		"X-Amz-SignedHeaders": {signedHeadersStr},
	}
	for k, v := range extraQuery {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			qParams[k] = []string{v}
		}
	}

	canQuery := canonicalQueryString(qParams)
	canonicalReq := strings.Join([]string{
		method,
		canonicalURI,
		canQuery,
		canHdrBuilder.String(),
		signedHeadersStr,
		payloadHash,
	}, "\n")

	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credScope,
		sha256Hex([]byte(canonicalReq)),
	}, "\n")

	sigKey := deriveSigV4Key(c.secretAccessKey, dateStamp, c.region, "s3")
	sigHex := hex.EncodeToString(hmacSHA256(sigKey, stringToSign))

	finalQuery := canQuery + "&X-Amz-Signature=" + sigHex
	return fmt.Sprintf("%s://%s%s?%s", c.publicURL.Scheme, c.publicURL.Host, canonicalURI, finalQuery), nil
}

// PresignPutURL binds exact `content-length`, `content-type`, and `x-amz-content-sha256`
// into the AWS SigV4 signature (`M4-P0-01`) so oversized or tampered uploads are rejected
// at the S3/SeaweedFS edge before consuming storage capacity.
func (c *S3Client) PresignPutURL(bucket, key string, ttl time.Duration, contentLength int64, sha256Digest, contentType string) (string, error) {
	if contentLength <= 0 {
		return "", errors.New("storage: PresignPutURL requires contentLength > 0")
	}
	if contentLength > c.maxAttachmentBytes {
		return "", ErrAttachmentTooLarge
	}
	normSHA := strings.ToLower(strings.TrimSpace(sha256Digest))
	if !IsValidSHA256Hex(normSHA) {
		return "", errors.New("storage: PresignPutURL requires a valid 64-hex SHA-256 digest")
	}
	normCT := strings.TrimSpace(contentType)
	if normCT == "" {
		normCT = "application/octet-stream"
	}
	return c.presignURL(
		http.MethodPut,
		bucket,
		key,
		ttl,
		nil,
		map[string]string{
			"content-length":       strconv.FormatInt(contentLength, 10),
			"content-type":         normCT,
			"x-amz-content-sha256": normSHA,
		},
		normSHA,
	)
}

func (c *S3Client) PresignGetURL(bucket, key string, ttl time.Duration, downloadFilename, responseContentType string) (string, error) {
	safeName := SanitizeAttachmentFilename(downloadFilename)
	extra := map[string]string{
		"response-content-disposition": fmt.Sprintf(`attachment; filename="%s"`, safeName),
	}
	if ct := strings.TrimSpace(responseContentType); ct != "" {
		extra["response-content-type"] = ct
	}
	return c.presignURL(http.MethodGet, bucket, key, ttl, extra, nil, "UNSIGNED-PAYLOAD")
}

func (c *S3Client) doSignedInternalRequest(
	ctx context.Context,
	method string,
	bucket string,
	key string,
	query map[string][]string,
	headers map[string]string,
	body []byte,
) (*http.Response, error) {
	now := c.now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	credScope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, c.region)
	host := canonicalHost(c.internalURL)

	rawPath := buildS3ObjectPath(c.internalURL.Path, bucket, key)
	canonicalURI := awsPercentEncode(rawPath, true)
	canQuery := canonicalQueryString(query)
	payloadHash := sha256Hex(body)

	reqURL := fmt.Sprintf("%s://%s%s", c.internalURL.Scheme, c.internalURL.Host, canonicalURI)
	if canQuery != "" {
		reqURL += "?" + canQuery
	}

	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Host = host
	if body != nil {
		req.ContentLength = int64(len(body))
	}

	signHdrMap := map[string]string{
		"host":                 host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	req.Header.Set("X-Amz-Date", amzDate)

	for k, v := range headers {
		trimmedV := strings.TrimSpace(v)
		if trimmedV == "" {
			continue
		}
		req.Header.Set(k, trimmedV)
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "content-md5" || lk == "content-type" || strings.HasPrefix(lk, "x-amz-") {
			signHdrMap[lk] = trimmedV
		}
	}

	signedNames := make([]string, 0, len(signHdrMap))
	for k := range signHdrMap {
		signedNames = append(signedNames, k)
	}
	sort.Strings(signedNames)

	var canHdrBuilder strings.Builder
	for _, k := range signedNames {
		canHdrBuilder.WriteString(k)
		canHdrBuilder.WriteByte(':')
		canHdrBuilder.WriteString(signHdrMap[k])
		canHdrBuilder.WriteByte('\n')
	}
	signedHeadersStr := strings.Join(signedNames, ";")

	canonicalReq := strings.Join([]string{
		method,
		canonicalURI,
		canQuery,
		canHdrBuilder.String(),
		signedHeadersStr,
		payloadHash,
	}, "\n")

	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credScope,
		sha256Hex([]byte(canonicalReq)),
	}, "\n")

	sigKey := deriveSigV4Key(c.secretAccessKey, dateStamp, c.region, "s3")
	sigHex := hex.EncodeToString(hmacSHA256(sigKey, stringToSign))
	authVal := fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		c.accessKeyID,
		credScope,
		signedHeadersStr,
		sigHex,
	)
	req.Header.Set("Authorization", authVal)

	return c.httpClient.Do(req)
}

func (c *S3Client) verifyBucketObjectLockEnabled(ctx context.Context, bucket string) error {
	resp, err := c.doSignedInternalRequest(ctx, http.MethodGet, bucket, "", map[string][]string{"object-lock": {""}}, nil, nil)
	if err != nil {
		return fmt.Errorf("storage: GET %s?object-lock: %w", bucket, err)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	_ = resp.Body.Close()
	bodyStr := strings.TrimSpace(string(raw))
	// Some S3-compatible engines (e.g. SeaweedFS 3.80) do not route the `?object-lock`
	// subresource on GET and fall through to `ListObjectsV1` (`<ListBucketResult>`) instead of 501.
	// AWS S3, MinIO, and Ceph RGW return HTTP 404 `ObjectLockConfigurationNotFoundError` (or an
	// `<ObjectLockConfiguration>` without `<ObjectLockEnabled>Enabled</ObjectLockEnabled>`) when
	// a pre-existing bucket lacks Object Lock, which continues to fail closed below.
	if resp.StatusCode == http.StatusNotImplemented || (resp.StatusCode == http.StatusOK && strings.Contains(bodyStr, "<ListBucketResult")) {
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("storage: bucket %s lacks S3 Object Lock configuration (HTTP %d: %s)", bucket, resp.StatusCode, bodyStr)
	}
	if !strings.Contains(bodyStr, "<ObjectLockEnabled>Enabled</ObjectLockEnabled>") {
		return fmt.Errorf("storage: bucket %s does not have ObjectLockEnabled=Enabled (got: %s)", bucket, bodyStr)
	}
	return nil
}

func (c *S3Client) ensureSingleBucket(ctx context.Context, bucket string, enableObjectLock bool) error {
	headResp, err := c.doSignedInternalRequest(ctx, http.MethodHead, bucket, "", nil, nil, nil)
	if err != nil {
		return fmt.Errorf("storage: HEAD bucket %s: %w", bucket, err)
	}
	_, _ = io.Copy(io.Discard, headResp.Body)
	_ = headResp.Body.Close()
	if headResp.StatusCode >= 200 && headResp.StatusCode < 300 {
		if enableObjectLock {
			return c.verifyBucketObjectLockEnabled(ctx, bucket)
		}
		return nil
	}
	if headResp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("storage: HEAD bucket %s returned HTTP %d", bucket, headResp.StatusCode)
	}

	hdrs := map[string]string{}
	if enableObjectLock {
		hdrs["X-Amz-Bucket-Object-Lock-Enabled"] = "true"
	}
	var createBody []byte
	if c.region != "" && c.region != "us-east-1" {
		var xmlBuf bytes.Buffer
		xmlBuf.WriteString(`<CreateBucketConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><LocationConstraint>`)
		_ = xml.EscapeText(&xmlBuf, []byte(c.region))
		xmlBuf.WriteString(`</LocationConstraint></CreateBucketConfiguration>`)
		createBody = xmlBuf.Bytes()
		hdrs["Content-Type"] = "application/xml"
	}
	putResp, err := c.doSignedInternalRequest(ctx, http.MethodPut, bucket, "", nil, hdrs, createBody)
	if err != nil {
		return fmt.Errorf("storage: create bucket %s: %w", bucket, err)
	}
	respBytes, _ := io.ReadAll(io.LimitReader(putResp.Body, 4096))
	_ = putResp.Body.Close()
	if (putResp.StatusCode >= 200 && putResp.StatusCode < 300) || putResp.StatusCode == http.StatusConflict {
		return nil
	}
	// Fallback without LocationConstraint body for S3-compatible servers that ignore non-AWS regions
	if len(createBody) > 0 && putResp.StatusCode == http.StatusBadRequest {
		delete(hdrs, "Content-Type")
		retryResp, rErr := c.doSignedInternalRequest(ctx, http.MethodPut, bucket, "", nil, hdrs, nil)
		if rErr == nil {
			_, _ = io.Copy(io.Discard, retryResp.Body)
			_ = retryResp.Body.Close()
			if (retryResp.StatusCode >= 200 && retryResp.StatusCode < 300) || retryResp.StatusCode == http.StatusConflict {
				return nil
			}
		}
	}
	return fmt.Errorf("storage: create bucket %s failed HTTP %d: %s", bucket, putResp.StatusCode, strings.TrimSpace(string(respBytes)))
}

func (c *S3Client) EnsureBucketCORS(ctx context.Context, allowedOrigins []string) error {
	origins := allowedOrigins
	if len(origins) == 0 {
		origins = c.allowedCORSOrigins
	}
	if len(origins) == 0 {
		return nil
	}
	var xmlBuf bytes.Buffer
	xmlBuf.WriteString(`<CORSConfiguration><CORSRule>`)
	for _, o := range origins {
		trimmed := strings.TrimSpace(o)
		if trimmed == "" {
			continue
		}
		xmlBuf.WriteString(`<AllowedOrigin>`)
		_ = xml.EscapeText(&xmlBuf, []byte(trimmed))
		xmlBuf.WriteString(`</AllowedOrigin>`)
	}
	xmlBuf.WriteString(`<AllowedMethod>PUT</AllowedMethod><AllowedMethod>GET</AllowedMethod><AllowedMethod>HEAD</AllowedMethod>`)
	xmlBuf.WriteString(`<AllowedHeader>content-type</AllowedHeader><AllowedHeader>content-length</AllowedHeader><AllowedHeader>x-amz-content-sha256</AllowedHeader><AllowedHeader>x-amz-*</AllowedHeader>`)
	xmlBuf.WriteString(`<ExposeHeader>ETag</ExposeHeader><MaxAgeSeconds>3600</MaxAgeSeconds>`)
	xmlBuf.WriteString(`</CORSRule></CORSConfiguration>`)

	body := xmlBuf.Bytes()
	sumMD5 := md5.Sum(body)
	hdrs := map[string]string{
		"Content-Type": "application/xml",
		"Content-MD5":  base64.StdEncoding.EncodeToString(sumMD5[:]),
	}
	resp, err := c.doSignedInternalRequest(ctx, http.MethodPut, c.attachmentsBucket, "", map[string][]string{"cors": {""}}, hdrs, body)
	if err != nil {
		return fmt.Errorf("storage: PutBucketCors %s: %w", c.attachmentsBucket, err)
	}
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotImplemented {
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("storage: PutBucketCors %s failed HTTP %d: %s", c.attachmentsBucket, resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	return nil
}

func (c *S3Client) EnsureBuckets(ctx context.Context) error {
	if err := c.ensureSingleBucket(ctx, c.attachmentsBucket, false); err != nil {
		return err
	}
	if len(c.allowedCORSOrigins) > 0 {
		if err := c.EnsureBucketCORS(ctx, c.allowedCORSOrigins); err != nil {
			return err
		}
	}
	return c.ensureSingleBucket(ctx, c.auditWORMBucket, true)
}

func (c *S3Client) PutObject(ctx context.Context, bucket, key string, body []byte, contentType string) error {
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	sumMD5 := md5.Sum(body)
	hdrs := map[string]string{
		"Content-Type": contentType,
		"Content-MD5":  base64.StdEncoding.EncodeToString(sumMD5[:]),
	}
	resp, err := c.doSignedInternalRequest(ctx, http.MethodPut, bucket, key, nil, hdrs, body)
	if err != nil {
		return err
	}
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("storage: PUT s3://%s/%s failed HTTP %d: %s", bucket, key, resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	return nil
}

func parseObjectMetaFromResponse(resp *http.Response) ObjectMeta {
	cl := resp.ContentLength
	if cl < 0 {
		if rawCL := strings.TrimSpace(resp.Header.Get("Content-Length")); rawCL != "" {
			if parsed, err := strconv.ParseInt(rawCL, 10, 64); err == nil {
				cl = parsed
			}
		}
	}
	meta := ObjectMeta{
		ContentType:    resp.Header.Get("Content-Type"),
		ContentLength:  cl,
		ETag:           strings.Trim(resp.Header.Get("ETag"), `"`),
		VersionID:      strings.TrimSpace(resp.Header.Get("X-Amz-Version-Id")),
		ObjectLockMode: resp.Header.Get("X-Amz-Object-Lock-Mode"),
	}
	if rawRetain := strings.TrimSpace(resp.Header.Get("X-Amz-Object-Lock-Retain-Until-Date")); rawRetain != "" {
		if parsed, err := time.Parse(time.RFC3339, rawRetain); err == nil {
			meta.RetainUntilDate = parsed
		} else if parsedNano, errNano := time.Parse(time.RFC3339Nano, rawRetain); errNano == nil {
			meta.RetainUntilDate = parsedNano
		}
	}
	return meta
}

func (c *S3Client) HeadObject(ctx context.Context, bucket, key string) (ObjectMeta, error) {
	resp, err := c.doSignedInternalRequest(ctx, http.MethodHead, bucket, key, nil, nil, nil)
	if err != nil {
		return ObjectMeta{}, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return ObjectMeta{}, ErrObjectNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ObjectMeta{}, fmt.Errorf("storage: HEAD s3://%s/%s failed HTTP %d", bucket, key, resp.StatusCode)
	}
	return parseObjectMetaFromResponse(resp), nil
}

type listBucketResultXML struct {
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
	Contents              []struct {
		Key          string `xml:"Key"`
		LastModified string `xml:"LastModified"`
		ETag         string `xml:"ETag"`
		Size         int64  `xml:"Size"`
	} `xml:"Contents"`
}

func (c *S3Client) ListObjects(ctx context.Context, bucket, prefix string) ([]ObjectSummary, error) {
	cleanBucket := strings.TrimSpace(bucket)
	if cleanBucket == "" {
		return nil, errors.New("storage: bucket is required for ListObjects")
	}
	cleanPrefix := strings.TrimLeft(strings.TrimSpace(prefix), "/")
	var out []ObjectSummary
	var contToken string

	for page := 0; page < 1000; page++ {
		q := map[string][]string{
			"list-type": {"2"},
		}
		if cleanPrefix != "" {
			q["prefix"] = []string{cleanPrefix}
		}
		if contToken != "" {
			q["continuation-token"] = []string{contToken}
		}
		resp, err := c.doSignedInternalRequest(ctx, http.MethodGet, cleanBucket, "", q, nil, nil)
		if err != nil {
			return nil, fmt.Errorf("storage: ListObjectsV2 s3://%s/%s: %w", cleanBucket, cleanPrefix, err)
		}
		raw, rErr := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
		_ = resp.Body.Close()
		if rErr != nil {
			return nil, rErr
		}
		if resp.StatusCode == http.StatusNotFound {
			return nil, nil
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("storage: ListObjectsV2 s3://%s/%s failed HTTP %d: %s", cleanBucket, cleanPrefix, resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		var parsed listBucketResultXML
		if uErr := xml.Unmarshal(raw, &parsed); uErr != nil {
			return nil, fmt.Errorf("storage: decode ListObjectsV2 XML: %w", uErr)
		}
		for _, item := range parsed.Contents {
			var modAt time.Time
			if item.LastModified != "" {
				modAt, _ = time.Parse(time.RFC3339, item.LastModified)
			}
			out = append(out, ObjectSummary{
				Key:          item.Key,
				Size:         item.Size,
				ETag:         strings.Trim(item.ETag, `"`),
				LastModified: modAt,
			})
		}
		if !parsed.IsTruncated || strings.TrimSpace(parsed.NextContinuationToken) == "" {
			break
		}
		contToken = strings.TrimSpace(parsed.NextContinuationToken)
	}
	return out, nil
}

func (c *S3Client) ListWORMObjects(ctx context.Context, prefix string) ([]ObjectSummary, error) {
	return c.ListObjects(ctx, c.auditWORMBucket, prefix)
}

func (c *S3Client) openObjectWithVersion(ctx context.Context, bucket, key, versionID string) (io.ReadCloser, ObjectMeta, error) {
	var q map[string][]string
	if strings.TrimSpace(versionID) != "" {
		q = map[string][]string{"versionId": {strings.TrimSpace(versionID)}}
	}
	resp, err := c.doSignedInternalRequest(ctx, http.MethodGet, bucket, key, q, nil, nil)
	if err != nil {
		return nil, ObjectMeta{}, err
	}
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return nil, ObjectMeta{}, ErrObjectNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return nil, ObjectMeta{}, fmt.Errorf("storage: GET s3://%s/%s failed HTTP %d: %s", bucket, key, resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	return resp.Body, parseObjectMetaFromResponse(resp), nil
}

func (c *S3Client) OpenObject(ctx context.Context, bucket, key string) (io.ReadCloser, ObjectMeta, error) {
	return c.openObjectWithVersion(ctx, bucket, key, "")
}

func (c *S3Client) DeleteObject(ctx context.Context, bucket, key string) error {
	resp, err := c.doSignedInternalRequest(ctx, http.MethodDelete, bucket, key, nil, nil, nil)
	if err != nil {
		return err
	}
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		return nil
	}
	lowerBody := strings.ToLower(string(respBytes))
	if (resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusBadRequest) &&
		(strings.Contains(lowerBody, "lock") || strings.Contains(lowerBody, "worm") || strings.Contains(lowerBody, "retain") || bucket == c.auditWORMBucket) {
		return fmt.Errorf("%w: HTTP %d: %s", ErrWORMImmutable, resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	return fmt.Errorf("storage: DELETE s3://%s/%s failed HTTP %d: %s", bucket, key, resp.StatusCode, strings.TrimSpace(string(respBytes)))
}

func (c *S3Client) PutWORMObject(ctx context.Context, key string, body []byte, contentType string, retainUntil time.Time) (string, error) {
	if contentType == "" {
		contentType = "application/json"
	}
	cleanKey := strings.TrimLeft(strings.TrimSpace(key), "/")
	if cleanKey == "" || strings.Contains(cleanKey, "..") || strings.Contains(cleanKey, "%") {
		return "", errors.New("storage: invalid or empty WORM object key")
	}
	if retainUntil.IsZero() {
		retainUntil = c.now().UTC().Add(365 * 24 * time.Hour)
	}
	sumMD5 := md5.Sum(body)
	hdrs := map[string]string{
		"Content-Type":                        contentType,
		"Content-MD5":                         base64.StdEncoding.EncodeToString(sumMD5[:]),
		"X-Amz-Object-Lock-Mode":              "COMPLIANCE",
		"X-Amz-Object-Lock-Retain-Until-Date": retainUntil.UTC().Format(time.RFC3339),
	}
	resp, err := c.doSignedInternalRequest(ctx, http.MethodPut, c.auditWORMBucket, cleanKey, nil, hdrs, body)
	if err != nil {
		return "", err
	}
	versionID := strings.TrimSpace(resp.Header.Get("X-Amz-Version-Id"))
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("storage: PUT WORM s3://%s/%s failed HTTP %d: %s", c.auditWORMBucket, cleanKey, resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	uri := fmt.Sprintf("s3://%s/%s", c.auditWORMBucket, cleanKey)
	if versionID != "" && !strings.EqualFold(versionID, "null") {
		uri += "?versionId=" + url.QueryEscape(versionID)
	}
	return uri, nil
}

func ParseS3URI(wormURIOrKey, defaultBucket string) (bucket, key string, err error) {
	b, k, _, err := ParseS3URIWithVersion(wormURIOrKey, defaultBucket)
	return b, k, err
}

func ParseS3URIWithVersion(wormURIOrKey, defaultBucket string) (bucket, key, versionID string, err error) {
	trimmed := strings.TrimSpace(wormURIOrKey)
	if trimmed == "" {
		return "", "", "", errors.New("storage: empty S3 URI or key")
	}
	if qIdx := strings.IndexByte(trimmed, '?'); qIdx >= 0 {
		qStr := trimmed[qIdx+1:]
		trimmed = trimmed[:qIdx]
		if vals, qErr := url.ParseQuery(qStr); qErr == nil {
			versionID = strings.TrimSpace(vals.Get("versionId"))
		}
	}
	if strings.HasPrefix(trimmed, "s3://") {
		rest := strings.TrimPrefix(trimmed, "s3://")
		idx := strings.IndexByte(rest, '/')
		if idx <= 0 || idx == len(rest)-1 {
			return "", "", "", fmt.Errorf("storage: malformed s3:// URI %q", wormURIOrKey)
		}
		bucket = rest[:idx]
		key = rest[idx+1:]
	} else {
		bucket = defaultBucket
		key = strings.TrimLeft(trimmed, "/")
	}
	if strings.Contains(key, "..") || strings.Contains(key, "%") {
		return "", "", "", fmt.Errorf("storage: disallowed path sequence in key %q", key)
	}
	return bucket, key, versionID, nil
}

func (c *S3Client) GetWORMObject(ctx context.Context, wormURIOrKey string) ([]byte, ObjectMeta, error) {
	bucket, key, versionID, err := ParseS3URIWithVersion(wormURIOrKey, c.auditWORMBucket)
	if err != nil {
		return nil, ObjectMeta{}, err
	}
	if bucket != c.auditWORMBucket {
		return nil, ObjectMeta{}, fmt.Errorf("storage: WORM URI bucket %q does not match dedicated WORM bucket %q", bucket, c.auditWORMBucket)
	}
	rc, meta, err := c.openObjectWithVersion(ctx, bucket, key, versionID)
	if err != nil {
		return nil, ObjectMeta{}, err
	}
	defer rc.Close()
	if meta.ObjectLockMode != "" && !strings.EqualFold(meta.ObjectLockMode, "COMPLIANCE") {
		return nil, ObjectMeta{}, fmt.Errorf("%w: unexpected ObjectLockMode %q", ErrWORMImmutable, meta.ObjectLockMode)
	}
	data, err := io.ReadAll(io.LimitReader(rc, 32*1024*1024))
	if err != nil {
		return nil, ObjectMeta{}, err
	}
	return data, meta, nil
}

// =============================================================================
// In-Memory ObjectStore (Used in Zero-Dependency Unit & Embedded Dev Runs)
// =============================================================================

type memStoredObj struct {
	data        []byte
	contentType string
	lockMode    string
	retainUntil time.Time
	updatedAt   time.Time
}

type MemoryObjectStore struct {
	mu                 sync.RWMutex
	publicBaseURL      string
	attachmentsBucket  string
	auditWORMBucket    string
	maxAttachmentBytes int64
	allowedCORSOrigins []string
	signingSecret      []byte
	now                func() time.Time
	objects            map[string]memStoredObj
}

func NewMemoryObjectStore(publicBaseURL string, maxAttachmentBytes int64) *MemoryObjectStore {
	base := strings.TrimRight(strings.TrimSpace(publicBaseURL), "/")
	if base == "" {
		base = "https://s3.openmsp.local"
	}
	if maxAttachmentBytes <= 0 {
		maxAttachmentBytes = DefaultMaxAttachmentBytes
	}
	return &MemoryObjectStore{
		publicBaseURL:      base,
		attachmentsBucket:  DefaultAttachmentsBucket,
		auditWORMBucket:    DefaultAuditWORMBucket,
		maxAttachmentBytes: maxAttachmentBytes,
		signingSecret:      []byte("openmsp-memory-s3-presign-key"),
		now:                func() time.Time { return time.Now().UTC() },
		objects:            make(map[string]memStoredObj),
	}
}

func (m *MemoryObjectStore) SetPublicBaseURL(base string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.publicBaseURL = strings.TrimRight(strings.TrimSpace(base), "/")
}

func (m *MemoryObjectStore) AttachmentsBucket() string { return m.attachmentsBucket }
func (m *MemoryObjectStore) AuditWORMBucket() string   { return m.auditWORMBucket }
func (m *MemoryObjectStore) MaxAttachmentBytes() int64 { return m.maxAttachmentBytes }
func (m *MemoryObjectStore) EnsureBuckets(_ context.Context) error {
	return nil
}
func (m *MemoryObjectStore) EnsureBucketCORS(_ context.Context, allowedOrigins []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.allowedCORSOrigins = append([]string(nil), allowedOrigins...)
	return nil
}

func (m *MemoryObjectStore) mapKey(bucket, key string) string {
	return strings.Trim(bucket, "/") + "/" + strings.TrimLeft(key, "/")
}

func (m *MemoryObjectStore) signToken(method, bucket, key string, expUnix, contentLength int64, sha256Digest, contentType, disposition, respContentType string) string {
	frame := fmt.Sprintf(
		"%s|%s|%s|%d|%d|%s|%s|%s|%s",
		method,
		strings.Trim(bucket, "/"),
		strings.TrimLeft(key, "/"),
		expUnix,
		contentLength,
		strings.ToLower(strings.TrimSpace(sha256Digest)),
		strings.TrimSpace(contentType),
		disposition,
		strings.TrimSpace(respContentType),
	)
	return hex.EncodeToString(hmacSHA256(m.signingSecret, frame))
}

func (m *MemoryObjectStore) PresignPutURL(bucket, key string, ttl time.Duration, contentLength int64, sha256Digest, contentType string) (string, error) {
	if contentLength <= 0 {
		return "", errors.New("storage: PresignPutURL requires contentLength > 0")
	}
	if contentLength > m.maxAttachmentBytes {
		return "", ErrAttachmentTooLarge
	}
	normSHA := strings.ToLower(strings.TrimSpace(sha256Digest))
	if !IsValidSHA256Hex(normSHA) {
		return "", errors.New("storage: PresignPutURL requires a valid 64-hex SHA-256 digest")
	}
	normCT := strings.TrimSpace(contentType)
	if normCT == "" {
		normCT = "application/octet-stream"
	}

	m.mu.RLock()
	base := m.publicBaseURL
	now := m.now()
	m.mu.RUnlock()

	exp := now.Add(ttl).Unix()
	sig := m.signToken(http.MethodPut, bucket, key, exp, contentLength, normSHA, normCT, "", "")
	escapedPath := awsPercentEncode("/"+strings.Trim(bucket, "/")+"/"+strings.TrimLeft(key, "/"), true)
	q := url.Values{}
	q.Set("X-Amz-Algorithm", "AWS4-HMAC-SHA256")
	q.Set("X-Amz-SignedHeaders", "content-length;content-type;host;x-amz-content-sha256")
	q.Set("X-OpenMSP-Exp", strconv.FormatInt(exp, 10))
	q.Set("X-OpenMSP-Len", strconv.FormatInt(contentLength, 10))
	q.Set("X-OpenMSP-Sha256", normSHA)
	q.Set("X-OpenMSP-CT", normCT)
	q.Set("X-OpenMSP-Sig", sig)
	return fmt.Sprintf("%s%s?%s", base, escapedPath, q.Encode()), nil
}

func (m *MemoryObjectStore) PresignGetURL(bucket, key string, ttl time.Duration, downloadFilename, responseContentType string) (string, error) {
	m.mu.RLock()
	base := m.publicBaseURL
	now := m.now()
	m.mu.RUnlock()

	safeName := SanitizeAttachmentFilename(downloadFilename)
	disp := fmt.Sprintf(`attachment; filename="%s"`, safeName)
	normRespCT := strings.TrimSpace(responseContentType)
	exp := now.Add(ttl).Unix()
	sig := m.signToken(http.MethodGet, bucket, key, exp, 0, "", "", disp, normRespCT)
	escapedPath := awsPercentEncode("/"+strings.Trim(bucket, "/")+"/"+strings.TrimLeft(key, "/"), true)
	q := url.Values{}
	q.Set("X-Amz-Algorithm", "AWS4-HMAC-SHA256")
	q.Set("X-OpenMSP-Exp", strconv.FormatInt(exp, 10))
	q.Set("X-OpenMSP-Sig", sig)
	q.Set("response-content-disposition", disp)
	if normRespCT != "" {
		q.Set("response-content-type", normRespCT)
	}
	return fmt.Sprintf("%s%s?%s", base, escapedPath, q.Encode()), nil
}

func (m *MemoryObjectStore) HeadObject(_ context.Context, bucket, key string) (ObjectMeta, error) {
	m.mu.RLock()
	obj, ok := m.objects[m.mapKey(bucket, key)]
	m.mu.RUnlock()
	if !ok {
		return ObjectMeta{}, ErrObjectNotFound
	}
	return ObjectMeta{
		ContentType:     obj.contentType,
		ContentLength:   int64(len(obj.data)),
		ETag:            sha256Hex(obj.data),
		ObjectLockMode:  obj.lockMode,
		RetainUntilDate: obj.retainUntil,
	}, nil
}

func (m *MemoryObjectStore) ListObjects(_ context.Context, bucket, prefix string) ([]ObjectSummary, error) {
	cleanBucket := strings.Trim(bucket, "/")
	cleanPrefix := strings.TrimLeft(strings.TrimSpace(prefix), "/")
	fullPrefix := cleanBucket + "/" + cleanPrefix
	bucketSlash := cleanBucket + "/"

	m.mu.RLock()
	var out []ObjectSummary
	for mk, obj := range m.objects {
		if !strings.HasPrefix(mk, fullPrefix) {
			continue
		}
		key := strings.TrimPrefix(mk, bucketSlash)
		out = append(out, ObjectSummary{
			Key:          key,
			Size:         int64(len(obj.data)),
			ETag:         sha256Hex(obj.data),
			LastModified: obj.updatedAt,
		})
	}
	m.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func (m *MemoryObjectStore) ListWORMObjects(ctx context.Context, prefix string) ([]ObjectSummary, error) {
	return m.ListObjects(ctx, m.auditWORMBucket, prefix)
}

func (m *MemoryObjectStore) PutObject(_ context.Context, bucket, key string, body []byte, contentType string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	mk := m.mapKey(bucket, key)
	now := m.now()
	if existing, ok := m.objects[mk]; ok && existing.lockMode == "COMPLIANCE" && now.Before(existing.retainUntil) {
		return ErrWORMImmutable
	}
	cp := append([]byte(nil), body...)
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	m.objects[mk] = memStoredObj{data: cp, contentType: contentType, updatedAt: now}
	return nil
}

func (m *MemoryObjectStore) OpenObject(_ context.Context, bucket, key string) (io.ReadCloser, ObjectMeta, error) {
	m.mu.RLock()
	obj, ok := m.objects[m.mapKey(bucket, key)]
	m.mu.RUnlock()
	if !ok {
		return nil, ObjectMeta{}, ErrObjectNotFound
	}
	cp := append([]byte(nil), obj.data...)
	return io.NopCloser(bytes.NewReader(cp)), ObjectMeta{
		ContentType:     obj.contentType,
		ContentLength:   int64(len(cp)),
		ETag:            sha256Hex(cp),
		ObjectLockMode:  obj.lockMode,
		RetainUntilDate: obj.retainUntil,
	}, nil
}

func (m *MemoryObjectStore) DeleteObject(_ context.Context, bucket, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	mk := m.mapKey(bucket, key)
	if existing, ok := m.objects[mk]; ok && existing.lockMode == "COMPLIANCE" && m.now().Before(existing.retainUntil) {
		return ErrWORMImmutable
	}
	delete(m.objects, mk)
	return nil
}

func (m *MemoryObjectStore) PutWORMObject(_ context.Context, key string, body []byte, contentType string, retainUntil time.Time) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cleanKey := strings.TrimLeft(strings.TrimSpace(key), "/")
	if cleanKey == "" || strings.Contains(cleanKey, "..") || strings.Contains(cleanKey, "%") {
		return "", errors.New("storage: invalid or empty WORM object key")
	}
	mk := m.mapKey(m.auditWORMBucket, cleanKey)
	now := m.now()
	if existing, ok := m.objects[mk]; ok && existing.lockMode == "COMPLIANCE" && now.Before(existing.retainUntil) {
		return "", ErrWORMImmutable
	}
	if retainUntil.IsZero() {
		retainUntil = now.Add(365 * 24 * time.Hour)
	}
	if contentType == "" {
		contentType = "application/json"
	}
	m.objects[mk] = memStoredObj{
		data:        append([]byte(nil), body...),
		contentType: contentType,
		lockMode:    "COMPLIANCE",
		retainUntil: retainUntil.UTC(),
		updatedAt:   now,
	}
	return fmt.Sprintf("s3://%s/%s", m.auditWORMBucket, cleanKey), nil
}

func (m *MemoryObjectStore) GetWORMObject(ctx context.Context, wormURIOrKey string) ([]byte, ObjectMeta, error) {
	bucket, key, _, err := ParseS3URIWithVersion(wormURIOrKey, m.auditWORMBucket)
	if err != nil {
		return nil, ObjectMeta{}, err
	}
	if bucket != m.auditWORMBucket {
		return nil, ObjectMeta{}, fmt.Errorf("storage: WORM URI bucket %q does not match dedicated WORM bucket %q", bucket, m.auditWORMBucket)
	}
	rc, meta, err := m.OpenObject(ctx, bucket, key)
	if err != nil {
		return nil, ObjectMeta{}, err
	}
	defer rc.Close()
	if meta.ObjectLockMode != "COMPLIANCE" {
		return nil, ObjectMeta{}, fmt.Errorf("%w: unexpected ObjectLockMode %q", ErrWORMImmutable, meta.ObjectLockMode)
	}
	data, err := io.ReadAll(rc)
	return data, meta, err
}

// ServePresignedHTTP exposes an HTTP handler (mountable under `/dev-s3/` in `k3d-dev` / tests)
// so browsers and tests can `PUT` and `GET` directly against `MemoryObjectStore` presigned URLs.
func (m *MemoryObjectStore) ServePresignedHTTP(prefix string) http.Handler {
	cleanPrefix := strings.TrimRight(prefix, "/")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "PUT, GET, HEAD, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "content-type, content-length, x-amz-content-sha256")
			w.Header().Set("Access-Control-Expose-Headers", "ETag")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		rel := strings.TrimPrefix(r.URL.Path, cleanPrefix)
		rel = strings.TrimLeft(rel, "/")
		idx := strings.IndexByte(rel, '/')
		if idx <= 0 || idx == len(rel)-1 {
			http.Error(w, "invalid object path", http.StatusBadRequest)
			return
		}
		bucket := rel[:idx]
		key := rel[idx+1:]

		q := r.URL.Query()
		expUnix, err := strconv.ParseInt(q.Get("X-OpenMSP-Exp"), 10, 64)
		if err != nil || m.now().Unix() > expUnix {
			http.Error(w, "presigned URL expired", http.StatusForbidden)
			return
		}

		switch r.Method {
		case http.MethodPut:
			signedLen, lErr := strconv.ParseInt(q.Get("X-OpenMSP-Len"), 10, 64)
			signedSHA := strings.ToLower(strings.TrimSpace(q.Get("X-OpenMSP-Sha256")))
			signedCT := strings.TrimSpace(q.Get("X-OpenMSP-CT"))
			if lErr != nil || signedLen <= 0 || !IsValidSHA256Hex(signedSHA) || signedCT == "" {
				http.Error(w, "missing pinned presigned PUT constraints", http.StatusForbidden)
				return
			}
			expectedSig := m.signToken(http.MethodPut, bucket, key, expUnix, signedLen, signedSHA, signedCT, "", "")
			if !hmac.Equal([]byte(expectedSig), []byte(q.Get("X-OpenMSP-Sig"))) {
				http.Error(w, "invalid presigned signature", http.StatusForbidden)
				return
			}
			if signedLen > m.maxAttachmentBytes || r.ContentLength > m.maxAttachmentBytes {
				http.Error(w, "attachment exceeds maximum allowed byte size", http.StatusRequestEntityTooLarge)
				return
			}
			reqCT := strings.TrimSpace(r.Header.Get("Content-Type"))
			if reqCT != signedCT {
				http.Error(w, "Content-Type does not match signed presigned PUT header", http.StatusForbidden)
				return
			}
			reqSHA := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Amz-Content-Sha256")))
			if reqSHA != "" && reqSHA != signedSHA {
				http.Error(w, "X-Amz-Content-Sha256 does not match signed presigned PUT header", http.StatusForbidden)
				return
			}
			body, rErr := io.ReadAll(io.LimitReader(r.Body, m.maxAttachmentBytes+1))
			if rErr != nil {
				http.Error(w, "read upload body failed", http.StatusBadRequest)
				return
			}
			if int64(len(body)) > m.maxAttachmentBytes {
				http.Error(w, "attachment exceeds maximum allowed byte size", http.StatusRequestEntityTooLarge)
				return
			}
			if int64(len(body)) != signedLen {
				http.Error(w, "uploaded byte length does not match signed Content-Length", http.StatusForbidden)
				return
			}
			actualSHA := sha256Hex(body)
			if !hmac.Equal([]byte(actualSHA), []byte(signedSHA)) {
				http.Error(w, "uploaded payload SHA-256 does not match signed X-Amz-Content-Sha256", http.StatusForbidden)
				return
			}
			if pErr := m.PutObject(r.Context(), bucket, key, body, signedCT); pErr != nil {
				http.Error(w, pErr.Error(), http.StatusForbidden)
				return
			}
			w.Header().Set("ETag", `"`+actualSHA+`"`)
			w.WriteHeader(http.StatusOK)

		case http.MethodGet, http.MethodHead:
			disp := q.Get("response-content-disposition")
			respCT := strings.TrimSpace(q.Get("response-content-type"))
			expectedSig := m.signToken(http.MethodGet, bucket, key, expUnix, 0, "", "", disp, respCT)
			if !hmac.Equal([]byte(expectedSig), []byte(q.Get("X-OpenMSP-Sig"))) {
				http.Error(w, "invalid presigned signature", http.StatusForbidden)
				return
			}
			rc, meta, oErr := m.OpenObject(r.Context(), bucket, key)
			if oErr != nil {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			defer rc.Close()
			ct := respCT
			if ct == "" {
				ct = meta.ContentType
			}
			if disp != "" {
				w.Header().Set("Content-Disposition", disp)
			}
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Content-Type", ct)
			w.Header().Set("Content-Length", strconv.FormatInt(meta.ContentLength, 10))
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = io.Copy(w, rc)
			}
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

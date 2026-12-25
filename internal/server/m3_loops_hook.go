package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/hub"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/sla"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	MaxWebhookDeliveryAttempts = 3
)

type memQueuedWebhook struct {
	Record           *v1.WebhookDeliveryRecord
	TenantID         string
	ClaimID          string
	QueuedAt         time.Time
	CEType           string
	EventPayloadJSON []byte
}

// =============================================================================
// 2. Multi-Pod-Safe SLA Escalation Ticker (`75%` / `90%` / `breach`)
// =============================================================================

func (s *State) TickSLATimersAt(ctx context.Context, now time.Time) ([]sla.Escalation, error) {
	now = now.UTC()
	sysActor := id.CanonicalOrV5("actor", "system-sla-monitor")

	if s.PGStore != nil {
		provID, _ := s.ProviderIDs()
		tenants, err := s.PGStore.ListActiveTenantIDsForBackgroundOps(ctx, provID)
		if err != nil {
			return nil, err
		}
		var all []sla.Escalation
		var scanErr error
		for _, tid := range tenants {
			sess := postgres.SessionContext{
				ScopeMode:           "system_projector",
				ProviderID:          provID,
				ActorPseudonymID:    sysActor,
				AuthorizedTenantIDs: []string{tid},
				WriteTenantID:       tid,
			}
			s.mu.RLock()
			startCursor := s.slaScanCursors[tid]
			s.mu.RUnlock()

			fired, nextCursor, tErr := s.PGStore.AdvanceTenantSLATimersFromCursor(ctx, sess, tid, sysActor, now, startCursor, 0, encodeSLAPage)
			if tErr != nil {
				scanErr = errors.Join(scanErr, fmt.Errorf("advance SLA clocks for tenant %s: %w", tid, tErr))
			}

			s.mu.Lock()
			if s.slaScanCursors == nil {
				s.slaScanCursors = make(map[string]postgres.SLAScanCursor)
			}
			if nextCursor == (postgres.SLAScanCursor{}) {
				delete(s.slaScanCursors, tid)
			} else {
				s.slaScanCursors[tid] = nextCursor
			}
			s.mu.Unlock()

			all = append(all, fired...)
			if ctx.Err() != nil {
				return all, errors.Join(scanErr, ctx.Err())
			}
		}
		return all, scanErr
	}

	s.mu.Lock()
	var all []sla.Escalation
	var scanErr error
	sysCaller := CallerPrincipal{SubjectID: sysActor, Role: "msp_operator"}

	for _, wi := range s.workItems {
		if wi == nil || len(wi.SlaTimers) == 0 {
			continue
		}
		schedule, err := s.workItemSLA(ctx, postgres.SessionContext{}, wi)
		if err != nil {
			scanErr = errors.Join(scanErr, err)
			continue
		}
		step := schedule.clock.Tick(wi, now)
		if step.Notify {
			events, raw, err := hub.TimerUpdates(wi, step)
			if err != nil {
				scanErr = errors.Join(scanErr, err)
			}
			for _, event := range events {
				seq := s.emitDeltaLocked(wi.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, wi.Id, wi.Version, v1.DeltaKind_DELTA_KIND_UPSERT, wi.SlaTimers)
				s.enqueueWorkWebhookLocked(wi, event, seq, raw)
			}
		}
		for _, event := range step.Escalations {
			s.timelines[wi.Id] = append(s.timelines[wi.Id], &v1.TimelineEntry{
				Id:                s.nextID("tle"),
				TenantId:          wi.TenantId,
				WorkItemId:        wi.Id,
				EntryType:         "STATE_TRANSITION",
				Visibility:        v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
				AuthorPseudonymId: sysActor,
				AuthorKind:        "system",
				BodyTokenizedMd:   event.Message(), CreatedAt: timestamppb.New(now),
			})
			s.appendAuditLocked(wi.TenantId, sysCaller, "sla."+event.ThresholdKind, "openmsp://work_item/"+wi.Id, event.AuditDetail())
			all = append(all, event)
		}
	}
	s.mu.Unlock()
	return all, errors.Join(scanErr, s.autoTriggerOnCallForSLAEvents(ctx, all))
}

// =============================================================================
// 3. DNS-Pinned SSRF-Guarded TMF `/hub` CloudEvents 1.0 Webhook Delivery
// =============================================================================

var alwaysBlockedIMDSPrefixes = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("fd00:ec2::/32"),
	netip.MustParsePrefix("fe80::a9fe:a9fe/128"),
}

var privateOrLoopbackPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

var (
	nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalPrefix     = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFourPrefix      = netip.MustParsePrefix("2002::/16")
	teredoPrefix         = netip.MustParsePrefix("2001:0000::/32")
	siitPrefix           = netip.MustParsePrefix("::ffff:0:0:0/96")
	v4CompatPrefix       = netip.MustParsePrefix("::/96")
)

func extractEmbeddedIPv4FromIPv6(addr netip.Addr) (netip.Addr, bool) {
	if !addr.Is6() {
		return netip.Addr{}, false
	}
	b := addr.As16()
	switch {
	case nat64WellKnownPrefix.Contains(addr) || nat64LocalPrefix.Contains(addr) || siitPrefix.Contains(addr):
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	case v4CompatPrefix.Contains(addr) && !addr.IsUnspecified() && !addr.IsLoopback():
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	case sixToFourPrefix.Contains(addr):
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	case teredoPrefix.Contains(addr):
		// Teredo obfuscates the client IPv4 in the final 32 bits via bitwise NOT (`^0xff`)
		return netip.AddrFrom4([4]byte{b[12] ^ 0xff, b[13] ^ 0xff, b[14] ^ 0xff, b[15] ^ 0xff}), true
	case (b[8] == 0x00 || b[8] == 0x02) && b[9] == 0x00 && b[10] == 0x5e && b[11] == 0xfe:
		// ISATAP (`*:0000:5efe:w.x.y.z` / `*:0200:5efe:w.x.y.z`)
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	}
	return netip.Addr{}, false
}

func validateWebhookIP(addr netip.Addr, blockPrivate bool) error {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return errors.New("webhook SSRF guard rejected invalid IP address")
	}
	if emb4, hasEmb := extractEmbeddedIPv4FromIPv6(addr); hasEmb {
		if err := validateWebhookIP(emb4, blockPrivate); err != nil {
			return fmt.Errorf("webhook SSRF guard blocked IPv6-transition address %s (%w)", addr.String(), err)
		}
	}
	for _, p := range alwaysBlockedIMDSPrefixes {
		if p.Contains(addr) {
			return fmt.Errorf("webhook SSRF guard blocked cloud IMDS address %s", addr.String())
		}
	}
	if blockPrivate {
		for _, p := range privateOrLoopbackPrefixes {
			if p.Contains(addr) {
				return fmt.Errorf("webhook SSRF guard blocked private/loopback address %s", addr.String())
			}
		}
		if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
			return fmt.Errorf("webhook SSRF guard blocked non-global-unicast address %s", addr.String())
		}
	}
	return nil
}

func isBlockedMetadataHostname(lowerHost string) bool {
	trimmed := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(lowerHost)), ".")
	switch trimmed {
	case "metadata.google.internal", "metadata.goog", "instance-data", "metadata.azure.com", "metadata":
		return true
	}
	return strings.HasSuffix(trimmed, ".metadata.google.internal")
}

// ValidateHubCallbackURLAtRegistration enforces scheme, syntax, credential-free host,
// metadata-hostname ban, and (unless `AllowLoopbackWebhooksForTest` is enabled) literal-IP
// SSRF rejection at subscription registration time (`M3H-Q5` / `H-14`).
func ValidateHubCallbackURLAtRegistration(callbackURL string, requireHTTPS, blockPrivate bool) error {
	u, err := url.Parse(strings.TrimSpace(callbackURL))
	if err != nil || u.Host == "" {
		return errors.New("malformed webhook callback_url")
	}
	if u.User != nil || strings.Contains(callbackURL, "#") {
		return errors.New("remove user information and fragments from the webhook URL")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return errors.New("webhook port must be between 1 and 65535")
		}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return fmt.Errorf("unsupported webhook scheme %q (expected https or http)", u.Scheme)
	}
	if requireHTTPS && scheme != "https" {
		return errors.New("https:// callback_url is mandatory in production-ha")
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("webhook callback_url hostname is required")
	}
	if isBlockedMetadataHostname(host) {
		return fmt.Errorf("webhook SSRF guard blocked metadata hostname %q", host)
	}
	if blockPrivate && strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return errors.New("webhook SSRF guard blocked localhost callback_url")
	}
	if parsed, pErr := netip.ParseAddr(host); pErr == nil && blockPrivate {
		if vErr := validateWebhookIP(parsed, true); vErr != nil {
			return vErr
		}
	}
	return nil
}

func resolveAndPinWebhookTransport(ctx context.Context, callbackURL string, requireHTTPS, blockPrivate bool) (*url.URL, *http.Client, error) {
	if err := ValidateHubCallbackURLAtRegistration(callbackURL, requireHTTPS, false); err != nil {
		return nil, nil, err
	}
	u, _ := url.Parse(strings.TrimSpace(callbackURL))
	scheme := strings.ToLower(u.Scheme)
	host := u.Hostname()
	if blockPrivate && strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return nil, nil, errors.New("webhook SSRF guard blocked localhost callback_url")
	}
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}

	var pinnedTargets []string
	if parsed, pErr := netip.ParseAddr(host); pErr == nil {
		if vErr := validateWebhookIP(parsed, blockPrivate); vErr != nil {
			return nil, nil, vErr
		}
		pinnedTargets = []string{net.JoinHostPort(parsed.Unmap().String(), port)}
	} else {
		ips, lErr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if lErr != nil || len(ips) == 0 {
			return nil, nil, fmt.Errorf("webhook DNS lookup failed for %q: %v", host, lErr)
		}
		for _, ip := range ips {
			if vErr := validateWebhookIP(ip, blockPrivate); vErr != nil {
				return nil, nil, vErr
			}
			pinnedTargets = append(pinnedTargets, net.JoinHostPort(ip.Unmap().String(), port))
		}
	}

	dialer := &net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(dCtx context.Context, network, _ string) (net.Conn, error) {
			// Pin socket strictly to the pre-validated IP set with multi-IP failover!
			var lastErr error
			for _, target := range pinnedTargets {
				conn, err := dialer.DialContext(dCtx, network, target)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = errors.New("no validated webhook target IPs available")
			}
			return nil, lastErr
		},
	}
	client := &http.Client{
		Timeout:   6 * time.Second,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return u, client, nil
}

func ComputeWebhookHMACSignature256(secret string, timestampUnix int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(timestampUnix, 10)))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func (s *State) resolveWebhookHMACSecret(ctx context.Context, tenantID, secretRefURI string) (string, error) {
	uri := strings.TrimSpace(secretRefURI)
	if uri == "" {
		return "", nil
	}
	kv, err := s.KMS.ReadTenantKVSecret(ctx, s.Drivers.OpenBaoKVSecretMount, tenantID, uri)
	if err != nil {
		return "", err
	}
	for _, k := range []string{"hmac_secret", "secret", "signing_secret", "token", "value"} {
		if v := strings.TrimSpace(kv[k]); v != "" {
			return v, nil
		}
	}
	for _, v := range kv {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed, nil
		}
	}
	return "", errors.New("webhook HMAC secret KV map is empty")
}

func (s *State) deliverSingleCloudEvent(ctx context.Context, delivery postgres.ClaimedWebhookDelivery, now time.Time) (bool, int, string) {
	tenantID, subscriptionID, callbackURL := delivery.TenantID, delivery.SubscriptionID, delivery.CallbackURL
	tmfAPICode, hmacSecretRefURI := delivery.TMFAPICode, delivery.HMACSecretRefURI
	isProd := s.Config.Profile == "production-ha"
	// M3H-Q5 (`C-10`): Block private/loopback/RFC1918/link-local addresses across ALL profiles unless explicitly unlocked for unit tests!
	blockPrivate := !s.AllowLoopbackWebhooksForTest
	_, hc, pinErr := resolveAndPinWebhookTransport(ctx, callbackURL, isProd && !s.AllowLoopbackWebhooksForTest, blockPrivate)
	if pinErr != nil {
		return false, 0, pinErr.Error()
	}

	ceID := fmt.Sprintf("ce-%s-%d", subscriptionID, delivery.JetStreamSeq)
	if delivery.JetStreamSeq == 0 {
		ceID = fmt.Sprintf("ce-%s-local-%d", subscriptionID, delivery.DeliveryID)
	}
	cloudEvent := map[string]any{
		"specversion":     "1.0",
		"id":              ceID,
		"source":          fmt.Sprintf("openmsp://tenants/%s/%s", tenantID, strings.ToLower(tmfAPICode)),
		"type":            firstNonEmptyString(delivery.CEType, "io.openmsp.v1.event"),
		"subject":         tmfAPICode,
		"time":            delivery.QueuedAt.UTC().Format(time.RFC3339Nano),
		"datacontenttype": "application/json",
		"data":            json.RawMessage(delivery.EventPayloadJSON),
	}
	bodyBytes, err := json.Marshal(cloudEvent)
	if err != nil {
		return false, 0, err.Error()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, callbackURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return false, 0, err.Error()
	}
	tsUnix := now.UTC().Unix()
	req.Header.Set("Content-Type", "application/cloudevents+json")
	req.Header.Set("User-Agent", "OpenMSP-EventHub")
	req.Header.Set("Idempotency-Key", ceID)
	req.Header.Set("X-OpenMSP-Tenant-Id", tenantID)
	req.Header.Set("X-OpenMSP-Subscription-Id", subscriptionID)
	req.Header.Set("X-OpenMSP-Delivery-Timestamp", strconv.FormatInt(tsUnix, 10))

	if strings.TrimSpace(hmacSecretRefURI) != "" {
		secret, sErr := s.resolveWebhookHMACSecret(ctx, tenantID, hmacSecretRefURI)
		if sErr != nil {
			return false, 0, fmt.Sprintf("resolve webhook HMAC secret: %v", sErr)
		}
		req.Header.Set("X-OpenMSP-Signature-256", ComputeWebhookHMACSignature256(secret, tsUnix, bodyBytes))
	}

	resp, doErr := hc.Do(req)
	if doErr != nil {
		return false, 0, doErr.Error()
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return true, resp.StatusCode, ""
	}
	return false, resp.StatusCode, fmt.Sprintf("callback returned HTTP %d", resp.StatusCode)
}

func webhookBackoffDuration(attempt int32) time.Duration {
	switch {
	case attempt <= 1:
		return 2 * time.Second
	case attempt == 2:
		return 8 * time.Second
	default:
		return 30 * time.Second
	}
}

// =============================================================================
// 5. Background Ticker Loops (`State.StartBackgroundLoops`)
// =============================================================================

func (s *State) startMilestone3BackgroundLoops(ctx context.Context, wg *sync.WaitGroup, logger *slog.Logger) {
	if s == nil {
		return
	}
	// 1. Multi-Pod-Safe Business-Calendar SLA Escalation Loop
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				tCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
				if _, err := s.TickSLATimersAt(tCtx, now); err != nil && ctx.Err() == nil {
					logger.Warn("sla_timer_engine tick error", "error", err)
				}
				cancel()
			}
		}
	}()

	// Slow tenant callbacks must never spend the on-call worker's deadline.
	startDelivery := func(name string, dispatch func(context.Context, time.Time) (int, int, error)) {
		wg.Go(func() {
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
				tick, cancel := context.WithTimeout(ctx, 10*time.Second)
				_, _, err := dispatch(tick, time.Now().UTC())
				cancel()
				if err != nil && ctx.Err() == nil {
					logger.Warn(name+" tick error", "error", err)
				}
			}
		})
	}
	startDelivery("tmf_webhook_dispatcher", s.ProcessPendingWebhooksAt)
	startDelivery("oncall_outbox_dispatcher", s.ProcessPendingOnCallNotificationsAt)

	startExpiry := func(name string, sweep func(context.Context) error) {
		wg.Go(func() {
			ticker := time.NewTicker(15 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					tick, cancel := context.WithTimeout(ctx, 10*time.Second)
					err := sweep(tick)
					cancel()
					if err != nil && ctx.Err() == nil {
						logger.Warn(name+" expiry sweep failed", "error", err)
					}
				}
			}
		})
	}
	startExpiry("edge task", s.reapEdgeTasks)
	startExpiry("approval", s.expireDueApprovals)

	// 3. 30-Minute Unconfirmed S3 Attachment Orphan Reaper & Periodic WORM Merkle Anchor Rollup (`M4`)
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				rCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				if _, err := s.ReapExpiredPendingAttachmentsAt(rCtx, now, 0); err != nil && ctx.Err() == nil {
					logger.Warn("attachment_orphan_reaper tick error", "error", err)
				}
				if _, err := s.RollupPendingMerkleAnchors(rCtx); err != nil && ctx.Err() == nil {
					logger.Warn("merkle_worm_anchor_rollup tick error", "error", err)
				}
				cancel()
			}
		}
	}()
}

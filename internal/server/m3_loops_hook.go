package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/rag"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/streaming"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	MaxWebhookDeliveryAttempts = 3
	maxKnowledgeSnippetRunes   = 600
)

type webhookTriggerEvent struct {
	TenantID     string
	TMFAPICode   string
	CEType       string
	JetStreamSeq uint64
	PayloadJSON  []byte
}

type memQueuedWebhook struct {
	Record           *v1.WebhookDeliveryRecord
	TenantID         string
	CallbackURL      string
	TMFAPICode       string
	HMACSecretRefURI string
	CEType           string
	EventPayloadJSON []byte
}

// =============================================================================
// 1. Business-Calendar Validation, Overnight/Merged Intervals & SLA Seeding
// =============================================================================

type weeklyWindowSpec struct {
	Days  []int  `json:"days"`  // ISO 1=Mon..7=Sun (also accepts 0=Sun)
	Start string `json:"start"` // "HH:MM"
	End   string `json:"end"`   // "HH:MM"
}

func parseHHMMMinutes(s string) (int, bool) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 2 {
		return 0, false
	}
	hh, err1 := strconv.Atoi(parts[0])
	mm, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || hh < 0 || hh > 24 || mm < 0 || mm >= 60 {
		return 0, false
	}
	if hh == 24 && mm > 0 {
		return 0, false
	}
	return hh*60 + mm, true
}

func ValidateBusinessCalendarSpec(ianaTZ, weeklyWindowsJSON string, holidays []string) error {
	tzTrimmed := strings.TrimSpace(ianaTZ)
	if tzTrimmed != "" {
		if _, err := time.LoadLocation(tzTrimmed); err != nil {
			return fmt.Errorf("invalid IANA timezone %q: %w", ianaTZ, err)
		}
	}
	winTrimmed := strings.TrimSpace(weeklyWindowsJSON)
	if winTrimmed != "" && winTrimmed != "[]" {
		var windows []weeklyWindowSpec
		if err := json.Unmarshal([]byte(winTrimmed), &windows); err != nil {
			return fmt.Errorf("invalid weekly_windows_json: %w", err)
		}
		for idx, w := range windows {
			if len(w.Days) == 0 {
				return fmt.Errorf("weekly_windows_json[%d] must specify at least one day (0..7)", idx)
			}
			for _, d := range w.Days {
				if d < 0 || d > 7 {
					return fmt.Errorf("weekly_windows_json[%d] contains invalid weekday %d (expected 0..7)", idx, d)
				}
			}
			sMin, ok1 := parseHHMMMinutes(w.Start)
			eMin, ok2 := parseHHMMMinutes(w.End)
			if !ok1 || !ok2 || sMin == eMin {
				return fmt.Errorf("weekly_windows_json[%d] has invalid start/end HH:MM window (%q -> %q)", idx, w.Start, w.End)
			}
		}
	}
	for _, h := range holidays {
		trimmed := strings.TrimSpace(h)
		if trimmed == "" {
			continue
		}
		if len(trimmed) < 10 {
			return fmt.Errorf("invalid holiday ISO date %q (expected YYYY-MM-DD)", h)
		}
		if _, err := time.Parse("2006-01-02", trimmed[:10]); err != nil {
			return fmt.Errorf("invalid holiday ISO date %q: %w", h, err)
		}
	}
	return nil
}

// CalculateActiveBusinessSeconds integrates active SLA seconds across [from, to)
// respecting the tenant's IANA timezone, weekly operating windows (including overnight
// `22:00`–`06:00` shifts, merged overlapping windows, DST shifts, and multi-week outages),
// and holiday ISO dates (`M3H-Q5`, `B18`).
func CalculateActiveBusinessSeconds(ianaTZ, weeklyWindowsJSON string, holidays []string, from, to time.Time) int32 {
	return postgres.CalculateActiveBusinessSecondsPG(ianaTZ, weeklyWindowsJSON, holidays, from, to)
}

// DeriveInitialSLATimers seeds `first_response` and `resolution` SLA timers from matching
// `SlaPolicy.TargetRules` (falling back to a 3600s `resolution` timer when no policy/rules match).
func DeriveInitialSLATimers(pol *v1.SlaPolicy, kind v1.WorkItemKind, priority int32, now *timestamppb.Timestamp) []*v1.SlaTimerSnapshot {
	return DeriveInitialSLATimersWithCalendar(pol, nil, kind, priority, now)
}

// DeriveInitialSLATimersWithCalendar seeds initial SLA timers projecting `ProjectedBreachAt`
// strictly through the business calendar (`B18`) so weekends, holidays, and off-hours never
// compress projected deadlines to raw wall time.
func DeriveInitialSLATimersWithCalendar(pol *v1.SlaPolicy, cal *v1.BusinessCalendar, kind v1.WorkItemKind, priority int32, now *timestamppb.Timestamp) []*v1.SlaTimerSnapshot {
	baseNow := time.Now().UTC().Truncate(time.Second)
	if now != nil {
		baseNow = now.AsTime().UTC().Truncate(time.Second)
	}
	resumedProto := timestamppb.New(baseNow)

	var calTZ, calWin string
	var calHolidays []string
	if cal != nil {
		calTZ = cal.IanaTimezone
		calWin = cal.WeeklyWindowsJson
		calHolidays = cal.HolidayIsoDates
	}

	var bestRule *v1.SlaTargetRule
	bestScore := -1
	if pol != nil {
		for _, r := range pol.GetTargetRules() {
			if r == nil || (r.ResponseTargetSecs <= 0 && r.ResolutionTargetSecs <= 0) {
				continue
			}
			kindMatches := r.Kind == kind
			kindWildcard := r.Kind == v1.WorkItemKind_WORK_ITEM_KIND_UNSPECIFIED
			if !kindMatches && !kindWildcard {
				continue
			}
			prioMatches := r.Priority == priority
			prioWildcard := r.Priority <= 0
			if !prioMatches && !prioWildcard {
				continue
			}
			score := 0
			if kindMatches {
				score += 2
			}
			if prioMatches {
				score += 1
			}
			if score > bestScore {
				bestScore = score
				bestRule = r
			}
		}
	}

	projectBreach := func(targetSecs int32) *timestamppb.Timestamp {
		return timestamppb.New(postgres.ProjectBusinessDeadline(calTZ, calWin, calHolidays, baseNow, targetSecs))
	}

	var out []*v1.SlaTimerSnapshot
	if bestRule != nil {
		if bestRule.ResponseTargetSecs > 0 {
			out = append(out, &v1.SlaTimerSnapshot{
				MetricKind:            "first_response",
				TargetDurationSecs:    bestRule.ResponseTargetSecs,
				AccumulatedActiveSecs: 0,
				ClockRunning:          true,
				LastResumedAt:         resumedProto,
				ProjectedBreachAt:     projectBreach(bestRule.ResponseTargetSecs),
			})
		}
		if bestRule.ResolutionTargetSecs > 0 {
			out = append(out, &v1.SlaTimerSnapshot{
				MetricKind:            "resolution",
				TargetDurationSecs:    bestRule.ResolutionTargetSecs,
				AccumulatedActiveSecs: 0,
				ClockRunning:          true,
				LastResumedAt:         resumedProto,
				ProjectedBreachAt:     projectBreach(bestRule.ResolutionTargetSecs),
			})
		}
	}
	if len(out) == 0 {
		out = append(out, &v1.SlaTimerSnapshot{
			MetricKind:            "resolution",
			TargetDurationSecs:    3600,
			AccumulatedActiveSecs: 0,
			ClockRunning:          true,
			LastResumedAt:         resumedProto,
			ProjectedBreachAt:     projectBreach(3600),
		})
	}
	return out
}

// =============================================================================
// 2. Multi-Pod-Safe SLA Escalation Ticker (`75%` / `90%` / `breach`)
// =============================================================================

func (s *State) TickSLATimersAt(ctx context.Context, now time.Time) ([]postgres.SLATimerEscalationEvent, error) {
	now = now.UTC()
	tickWhole := now.Truncate(time.Second)
	sysActor := id.CanonicalOrV5("actor", "system-sla-monitor")

	if s.PGStore != nil {
		provID, _ := s.ProviderIDs()
		tenants, err := s.PGStore.ListActiveTenantIDsForBackgroundOps(ctx, provID)
		if err != nil {
			return nil, err
		}
		var all []postgres.SLATimerEscalationEvent
		sysCaller := CallerPrincipal{SubjectID: sysActor, Role: "msp_operator"}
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

			fired, nextCursor, tErr := s.PGStore.AdvanceTenantSLATimersFromCursor(ctx, sess, tid, sysActor, now, startCursor, 0, CalculateActiveBusinessSeconds)
			if tErr != nil {
				return all, tErr
			}

			s.mu.Lock()
			if s.slaScanCursors == nil {
				s.slaScanCursors = make(map[string]postgres.SLAScanCursor)
			}
			if nextCursor.Exhausted {
				delete(s.slaScanCursors, tid)
			} else {
				s.slaScanCursors[tid] = nextCursor
			}
			s.mu.Unlock()

			for _, ev := range fired {
				_, _ = s.AppendAuditContext(ctx, sess, tid, sysCaller, "sla."+ev.ThresholdKind, "openmsp://work_item/"+ev.WorkItemID, map[string]any{
					"display_key": ev.DisplayKey,
					"metric_kind": ev.MetricKind,
					"active_secs": ev.ActiveSecs,
					"target_secs": ev.TargetSecs,
				})
				all = append(all, ev)
			}
		}
		s.autoTriggerOnCallForSLAEvents(ctx, all)
		return all, nil
	}

	s.mu.Lock()
	var all []postgres.SLATimerEscalationEvent
	sysCaller := CallerPrincipal{SubjectID: sysActor, Role: "msp_operator"}

	for _, wi := range s.workItems {
		if wi == nil || len(wi.SlaTimers) == 0 {
			continue
		}
		calTZ, calWin, calHolidays, pauseStates := s.resolveWorkItemSLACalendarLocked(wi)

		for _, timer := range wi.SlaTimers {
			if timer == nil || timer.CompletedAt != nil {
				continue
			}
			metricLower := strings.ToLower(strings.TrimSpace(timer.MetricKind))
			timer.MetricKind = metricLower

			isTerm := postgres.IsTerminalSLAState(wi.LifecycleState, metricLower)
			isPaused := postgres.IsPausedSLAState(wi.LifecycleState, pauseStates)

			// Fast-skip paused timers whose work item is still paused so paused rows never stall active timers (`B18`).
			if !timer.ClockRunning && !isTerm && isPaused {
				continue
			}

			resumedWhole := tickWhole
			if timer.LastResumedAt != nil {
				resumedWhole = timer.LastResumedAt.AsTime().UTC().Truncate(time.Second)
			}
			active := timer.AccumulatedActiveSecs
			cursorAdvanced := false
			if timer.ClockRunning && tickWhole.After(resumedWhole) {
				active += CalculateActiveBusinessSeconds(calTZ, calWin, calHolidays, resumedWhole, tickWhole)
				cursorAdvanced = true
			}

			if isTerm {
				timer.AccumulatedActiveSecs = active
				timer.ClockRunning = false
				timer.CompletedAt = timestamppb.New(now)
				s.emitDeltaLocked(wi.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, wi.Id, wi.Version, v1.DeltaKind_DELTA_KIND_UPSERT, wi.SlaTimers)
				continue
			}
			if isPaused && timer.ClockRunning {
				timer.AccumulatedActiveSecs = active
				if cursorAdvanced {
					timer.LastResumedAt = timestamppb.New(tickWhole)
				}
				timer.ClockRunning = false
				timer.PausedAt = timestamppb.New(now)
				s.emitDeltaLocked(wi.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, wi.Id, wi.Version, v1.DeltaKind_DELTA_KIND_UPSERT, wi.SlaTimers)
				continue
			}
			if !isPaused && !timer.ClockRunning {
				timer.ClockRunning = true
				timer.LastResumedAt = timestamppb.New(tickWhole)
				timer.PausedAt = nil
				rem := max(int32(0), timer.TargetDurationSecs-active)
				projBreach := postgres.ProjectDeadlineWithCalculator(calTZ, calWin, calHolidays, tickWhole, rem, CalculateActiveBusinessSeconds)
				timer.ProjectedBreachAt = timestamppb.New(projBreach)
				s.emitDeltaLocked(wi.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, wi.Id, wi.Version, v1.DeltaKind_DELTA_KIND_UPSERT, wi.SlaTimers)
				continue
			}
			if !timer.ClockRunning {
				continue
			}

			timer.AccumulatedActiveSecs = active
			if cursorAdvanced {
				timer.LastResumedAt = timestamppb.New(tickWhole)
			}
			rem := max(int32(0), timer.TargetDurationSecs-active)
			projBreach := postgres.ProjectDeadlineWithCalculator(calTZ, calWin, calHolidays, tickWhole, rem, CalculateActiveBusinessSeconds)
			timer.ProjectedBreachAt = timestamppb.New(projBreach)

			ratio := float64(active) / float64(max(int32(1), timer.TargetDurationSecs))
			var threshold string
			if ratio >= 1.0 && !timer.Breached {
				timer.Warned_75Pct = true
				timer.Warned_90Pct = true
				timer.Breached = true
				threshold = "breached"
			} else if ratio >= 0.90 && !timer.Warned_90Pct {
				timer.Warned_75Pct = true
				timer.Warned_90Pct = true
				threshold = "warned_90"
			} else if ratio >= 0.75 && !timer.Warned_75Pct {
				timer.Warned_75Pct = true
				threshold = "warned_75"
			}

			if threshold != "" {
				s.timelines[wi.Id] = append(s.timelines[wi.Id], &v1.TimelineEntry{
					Id:                s.nextID("tle"),
					TenantId:          wi.TenantId,
					WorkItemId:        wi.Id,
					EntryType:         "state_transition",
					Visibility:        v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
					AuthorPseudonymId: sysActor,
					AuthorKind:        "system",
					BodyTokenizedMd:   fmt.Sprintf("SLA `%s` reached **%s** (%ds / %ds active business time).", metricLower, strings.ToUpper(threshold), active, timer.TargetDurationSecs),
					CreatedAt:         timestamppb.New(now),
				})
				// B12: Emit typed SLA_TIMER_UPDATE delta instead of overwriting/replacing the full WorkItem row.
				s.emitDeltaLocked(wi.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, wi.Id, wi.Version, v1.DeltaKind_DELTA_KIND_UPSERT, wi.SlaTimers)
				s.appendAuditLocked(wi.TenantId, sysCaller, "sla."+threshold, "openmsp://work_item/"+wi.Id, map[string]any{
					"display_key": wi.DisplayKey,
					"metric_kind": metricLower,
					"active_secs": active,
					"target_secs": timer.TargetDurationSecs,
				})
				all = append(all, postgres.SLATimerEscalationEvent{
					TenantID:          wi.TenantId,
					WorkItemID:        wi.Id,
					DisplayKey:        wi.DisplayKey,
					MetricKind:        metricLower,
					ThresholdKind:     threshold,
					ActiveSecs:        active,
					TargetSecs:        timer.TargetDurationSecs,
					ProjectedBreachAt: projBreach,
				})
			}
		}
	}
	s.mu.Unlock()
	s.autoTriggerOnCallForSLAEvents(ctx, all)
	return all, nil
}

func (s *State) resolveWorkItemSLACalendarLocked(wi *v1.WorkItem) (calTZ, calWin string, calHolidays, pauseStates []string) {
	pauseStates = []string{"held", "pending"}
	if wi == nil {
		return "", "", nil, pauseStates
	}
	if wi.SlaPolicyId != "" {
		for _, sp := range s.slaPolicies[wi.TenantId] {
			if sp.Id == wi.SlaPolicyId {
				if len(sp.PauseOnStates) > 0 {
					pauseStates = sp.PauseOnStates
				}
				if sp.CalendarId != "" {
					for _, bc := range s.calendars[wi.TenantId] {
						if bc.Id == sp.CalendarId {
							calTZ = bc.IanaTimezone
							calWin = bc.WeeklyWindowsJson
							calHolidays = bc.HolidayIsoDates
							break
						}
					}
				}
				break
			}
		}
	}
	if calTZ == "" && len(s.calendars[wi.TenantId]) > 0 {
		bc := s.calendars[wi.TenantId][0]
		calTZ = bc.IanaTimezone
		calWin = bc.WeeklyWindowsJson
		calHolidays = bc.HolidayIsoDates
	}
	return calTZ, calWin, calHolidays, pauseStates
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
	if u.User != nil {
		return errors.New("webhook callback_url must not embed URL userinfo credentials")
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

func mapCollectionOrSubjectToTMFAPI(natsSubject, ceType string, payload []byte) string {
	lowerSub := strings.ToLower(strings.TrimSpace(natsSubject))
	lowerCE := strings.ToLower(strings.TrimSpace(ceType))
	switch {
	case strings.HasSuffix(lowerSub, ".alarms") || strings.Contains(lowerCE, "alarm"):
		return "TMF642"
	case strings.HasSuffix(lowerSub, ".work_items") || strings.Contains(lowerCE, "work_item") || strings.Contains(lowerCE, "sla."):
		var doc map[string]any
		if len(payload) > 0 && json.Unmarshal(payload, &doc) == nil {
			if kindRaw, ok := doc["kind"].(string); ok {
				switch strings.ToLower(strings.TrimSpace(kindRaw)) {
				case "service_order", "work_item_kind_service_order":
					return "TMF641"
				case "change", "work_item_kind_change":
					return "TMF655"
				case "problem", "work_item_kind_problem":
					return "TMF656"
				case "trouble_ticket", "work_item_kind_trouble_ticket":
					return "TMF621"
				}
			}
		}
		lowerBody := strings.ToLower(string(payload))
		switch {
		case strings.Contains(lowerBody, "service_order"):
			return "TMF641"
		case strings.Contains(lowerBody, "work_item_kind_change") || strings.Contains(lowerBody, `"kind":"change"`):
			return "TMF655"
		case strings.Contains(lowerBody, "work_item_kind_problem") || strings.Contains(lowerBody, `"kind":"problem"`):
			return "TMF656"
		default:
			return "TMF621"
		}
	case strings.HasSuffix(lowerSub, ".graph_assertions") || strings.HasSuffix(lowerSub, ".graph") || strings.Contains(lowerCE, "topology") || strings.Contains(lowerCE, "graph_assertion"):
		var doc map[string]any
		if len(payload) > 0 && json.Unmarshal(payload, &doc) == nil {
			var layer string
			for _, k := range []string{"SubjectLayer", "subject_layer", "subjectLayer", "sid_layer", "sidLayer"} {
				if v, ok := doc[k].(string); ok && strings.TrimSpace(v) != "" {
					layer = strings.ToLower(strings.TrimSpace(v))
					break
				}
			}
			switch layer {
			case "customer_facing_service", "sid_entity_layer_customer_facing_service", "cfs":
				return "TMF638"
			case "resource", "sid_entity_layer_resource", "resource_facing_service", "sid_entity_layer_resource_facing_service", "rfs":
				return "TMF639"
			}
		}
		lowerBody := strings.ToLower(string(payload))
		if strings.Contains(lowerBody, "customer_facing_service") || strings.Contains(lowerBody, `"sid:cfs:`) {
			return "TMF638"
		}
		if strings.Contains(lowerBody, "resource_facing_service") || strings.Contains(lowerBody, `"sid:rfs:`) || strings.Contains(lowerBody, `"sid:resource:`) || strings.Contains(lowerBody, `"subjectlayer":"resource"`) || strings.Contains(lowerBody, `"subject_layer":"resource"`) {
			return "TMF639"
		}
		return ""
	case strings.HasSuffix(lowerSub, ".usage") || strings.HasSuffix(lowerSub, ".metering") || strings.Contains(lowerCE, "usage"):
		return "TMF635"
	default:
		// B21: Unimplemented TMF651 (approvals) is intentionally not emitted.
		return ""
	}
}

func isMSPInternalVisibilityString(vis string) bool {
	v := strings.ToLower(strings.TrimSpace(vis))
	return v == "msp_internal" || v == "visibility_tier_msp_internal"
}

// PendingWebhookTriggerCount returns the number of queued WAL webhook triggers awaiting
// durable enqueueing into PostgreSQL or memory delivery queues (`B13`).
func (s *State) PendingWebhookTriggerCount() int {
	if s == nil {
		return 0
	}
	s.webhookQueueMu.Lock()
	n := len(s.webhookPendingQueue)
	s.webhookQueueMu.Unlock()
	if s.webhookEventCh != nil {
		n += len(s.webhookEventCh)
	}
	return n
}

func (s *State) TriggerWebhookForWALEvent(seq uint64, ev streaming.RelayedWALEvent) {
	if s == nil {
		return
	}
	// M3H-Q5 (`C-10`): NEVER leak `msp_internal` operational items/notes onto customer `/hub` webhooks!
	if isMSPInternalVisibilityString(ev.Visibility) {
		return
	}
	tmfCode := mapCollectionOrSubjectToTMFAPI(ev.NATSSubject, ev.CEType, ev.TokenizedPayload)
	if tmfCode == "" || ev.TenantID == "" {
		return
	}
	trig := webhookTriggerEvent{
		TenantID:     ev.TenantID,
		TMFAPICode:   tmfCode,
		CEType:       firstNonEmptyString(ev.CEType, "io.openmsp.v1.event"),
		JetStreamSeq: seq,
		PayloadJSON:  append([]byte(nil), ev.TokenizedPayload...),
	}
	// B13: Lossless queue append under mutex + non-blocking wake signal (NEVER drop on channel full!).
	s.webhookQueueMu.Lock()
	s.webhookPendingQueue = append(s.webhookPendingQueue, trig)
	s.webhookQueueMu.Unlock()
	if s.webhookNotifyCh != nil {
		select {
		case s.webhookNotifyCh <- struct{}{}:
		default:
		}
	}
}

func (s *State) enqueueMemoryWebhookTriggerLocked(tenantID, tmfCode, ceType string, seq uint64, raw []byte) {
	s.enqueueMemoryWebhookTriggerAtLocked(tenantID, tmfCode, ceType, seq, raw, time.Now().UTC())
}

func (s *State) enqueueMemoryWebhookTriggerAtLocked(tenantID, tmfCode, ceType string, seq uint64, raw []byte, now time.Time) {
	if tenantID == "" || tmfCode == "" {
		return
	}
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	if s.hubSubLastDispatchedSeq == nil {
		s.hubSubLastDispatchedSeq = make(map[string]uint64)
	}
	payloadLower := strings.ToLower(string(raw))
	for _, sub := range s.hubSubscriptions {
		if sub == nil || !sub.Active || sub.TenantId != tenantID {
			continue
		}
		if !strings.EqualFold(sub.TmfApiCode, tmfCode) && sub.TmfApiCode != "*" && !strings.EqualFold(sub.TmfApiCode, "ALL") {
			continue
		}
		// B13: Enforce subscription start boundary (`created_seq <= jetstream_seq`).
		if seq > 0 && s.hubSubCreatedSeq != nil {
			if createdSeq := s.hubSubCreatedSeq[sub.Id]; createdSeq > 0 && seq < createdSeq {
				continue
			}
		}
		if seq > 0 && seq > s.hubSubLastDispatchedSeq[sub.Id] {
			s.hubSubLastDispatchedSeq[sub.Id] = seq
		}
		if !postgres.MatchesSimpleHubQueryFilter(sub.QueryFilter, ceType, payloadLower) {
			continue
		}
		if seq > 0 {
			dup := false
			for _, existing := range s.webhookDeliveries[sub.Id] {
				if existing.JetstreamSeq == seq {
					dup = true
					break
				}
			}
			if dup {
				continue
			}
		}
		nextID := int64(len(s.webhookDeliveries[sub.Id]) + 1)
		rec := &v1.WebhookDeliveryRecord{
			Id:             nextID,
			SubscriptionId: sub.Id,
			JetstreamSeq:   seq,
			AttemptCount:   0,
			Status:         "pending",
			NextAttemptAt:  timestamppb.New(now),
		}
		s.webhookDeliveries[sub.Id] = append(s.webhookDeliveries[sub.Id], rec)
		s.memWebhookQueue = append(s.memWebhookQueue, &memQueuedWebhook{
			Record:           rec,
			TenantID:         tenantID,
			CallbackURL:      sub.CallbackUrl,
			TMFAPICode:       sub.TmfApiCode,
			HMACSecretRefURI: s.hubSecretRefs[sub.Id],
			CEType:           ceType,
			EventPayloadJSON: append([]byte(nil), raw...),
		})
	}
}

func (s *State) TriggerWebhookForMemoryDeltaLocked(tenantID string, coll v1.SyncCollection, seq uint64, payload proto.Message) {
	// M3H-Q5 (`C-10`): Drop `VISIBILITY_TIER_MSP_INTERNAL` payloads before outbound customer webhook fan-out!
	if wi, ok := payload.(*v1.WorkItem); ok && wi.GetVisibility() == v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL {
		return
	}
	var tmfCode, ceType string
	var raw []byte
	if payload != nil {
		raw, _ = protojson.Marshal(payload)
	}
	switch coll {
	case v1.SyncCollection_SYNC_COLLECTION_ALARMS:
		tmfCode = "TMF642"
		ceType = "io.openmsp.v1.alarm.upserted"
	case v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS:
		tmfCode = "TMF621"
		if wi, ok := payload.(*v1.WorkItem); ok {
			switch wi.Kind {
			case v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER:
				tmfCode = "TMF641"
			case v1.WorkItemKind_WORK_ITEM_KIND_CHANGE:
				tmfCode = "TMF655"
			case v1.WorkItemKind_WORK_ITEM_KIND_PROBLEM:
				tmfCode = "TMF656"
			}
		}
		ceType = "io.openmsp.v1.work_item.upserted"
	case v1.SyncCollection_SYNC_COLLECTION_CFS_HEALTH:
		tmfCode = "TMF638"
		ceType = "io.openmsp.v1.topology.cfs_health"
	default:
		switch p := payload.(type) {
		case *v1.SidGraphNode:
			switch p.SidLayer {
			case v1.SidEntityLayer_SID_ENTITY_LAYER_CUSTOMER_FACING_SERVICE:
				tmfCode = "TMF638"
				ceType = "io.openmsp.v1.topology.assertion"
			case v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE, v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE_FACING_SERVICE:
				tmfCode = "TMF639"
				ceType = "io.openmsp.v1.topology.assertion"
			default:
				return
			}
		case *v1.GraphAssertionInput:
			switch p.SubjectLayer {
			case v1.SidEntityLayer_SID_ENTITY_LAYER_CUSTOMER_FACING_SERVICE:
				tmfCode = "TMF638"
				ceType = "io.openmsp.v1.topology.assertion"
			case v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE, v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE_FACING_SERVICE:
				tmfCode = "TMF639"
				ceType = "io.openmsp.v1.topology.assertion"
			default:
				return
			}
		case *v1.TenantUsageStatement:
			tmfCode = "TMF635"
			ceType = "io.openmsp.v1.metering.usage_statement.generated"
		default:
			// B21: Unimplemented TMF651 (approvals) is intentionally not emitted.
			return
		}
	}
	s.enqueueMemoryWebhookTriggerLocked(tenantID, tmfCode, ceType, seq, raw)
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

func (s *State) deliverSingleCloudEvent(
	ctx context.Context,
	tenantID, subscriptionID, callbackURL, tmfAPICode, hmacSecretRefURI, ceType string,
	jetstreamSeq uint64,
	eventPayloadJSON []byte,
	now time.Time,
) (delivered bool, httpStatus int, errMsg string) {
	isProd := s.Config.Profile == "production-ha"
	// M3H-Q5 (`C-10`): Block private/loopback/RFC1918/link-local addresses across ALL profiles unless explicitly unlocked for unit tests!
	blockPrivate := !s.AllowLoopbackWebhooksForTest
	_, hc, pinErr := resolveAndPinWebhookTransport(ctx, callbackURL, isProd && !s.AllowLoopbackWebhooksForTest, blockPrivate)
	if pinErr != nil {
		return false, 0, pinErr.Error()
	}

	var dataObj any = map[string]any{}
	if len(eventPayloadJSON) > 0 {
		_ = json.Unmarshal(eventPayloadJSON, &dataObj)
	}
	ceID := fmt.Sprintf("ce-%s-%d", subscriptionID, jetstreamSeq)
	if jetstreamSeq == 0 {
		var rnd [4]byte
		binary.BigEndian.PutUint32(rnd[:], uint32(now.UnixNano()))
		ceID = fmt.Sprintf("ce-%s-%s", subscriptionID, hex.EncodeToString(rnd[:]))
	}
	cloudEvent := map[string]any{
		"specversion":     "1.0",
		"id":              ceID,
		"source":          fmt.Sprintf("openmsp://tenants/%s/%s", tenantID, strings.ToLower(tmfAPICode)),
		"type":            firstNonEmptyString(ceType, "io.openmsp.v1.event"),
		"subject":         tmfAPICode,
		"time":            now.UTC().Format(time.RFC3339),
		"datacontenttype": "application/json",
		"data":            dataObj,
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
	req.Header.Set("User-Agent", "OpenMSP-EventHub/0.4")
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

func (s *State) popPendingWebhookTriggers(maxBatch int) []webhookTriggerEvent {
	if s == nil {
		return nil
	}
	var batch []webhookTriggerEvent
	s.webhookQueueMu.Lock()
	if len(s.webhookPendingQueue) > 0 {
		n := len(s.webhookPendingQueue)
		if maxBatch > 0 && n > maxBatch {
			n = maxBatch
		}
		batch = make([]webhookTriggerEvent, n)
		copy(batch, s.webhookPendingQueue[:n])
		remaining := len(s.webhookPendingQueue) - n
		if remaining > 0 {
			copy(s.webhookPendingQueue, s.webhookPendingQueue[n:])
			s.webhookPendingQueue = s.webhookPendingQueue[:remaining]
		} else {
			s.webhookPendingQueue = nil
		}
	}
	s.webhookQueueMu.Unlock()

	if s.webhookEventCh != nil {
		for maxBatch <= 0 || len(batch) < maxBatch {
			select {
			case trig := <-s.webhookEventCh:
				batch = append(batch, trig)
			default:
				return batch
			}
		}
	}
	return batch
}

func (s *State) requeueWebhookTriggers(failed []webhookTriggerEvent) {
	if s == nil || len(failed) == 0 {
		return
	}
	s.webhookQueueMu.Lock()
	s.webhookPendingQueue = append(failed, s.webhookPendingQueue...)
	s.webhookQueueMu.Unlock()
}

func (s *State) enqueueSingleWebhookTriggerToPostgres(ctx context.Context, provID string, trig webhookTriggerEvent) (int, error) {
	sess := postgres.SessionContext{
		ScopeMode:           "system_projector",
		ProviderID:          provID,
		AuthorizedTenantIDs: []string{trig.TenantID},
		WriteTenantID:       trig.TenantID,
	}
	subs, lErr := s.PGStore.ListActiveHubSubscriptionsWithCursors(ctx, sess, trig.TenantID)
	if lErr != nil {
		return 0, lErr
	}
	if len(subs) == 0 {
		return 0, nil
	}
	var eligible []postgres.HubSubscriptionCursor
	for _, sc := range subs {
		if sc.Subscription == nil || !sc.Subscription.Active {
			continue
		}
		if trig.JetStreamSeq > 0 && sc.CreatedSeq > 0 && trig.JetStreamSeq < sc.CreatedSeq {
			continue
		}
		if strings.EqualFold(sc.Subscription.TmfApiCode, trig.TMFAPICode) ||
			sc.Subscription.TmfApiCode == "*" ||
			strings.EqualFold(sc.Subscription.TmfApiCode, "ALL") {
			eligible = append(eligible, sc)
		}
	}
	if len(eligible) == 0 {
		return 0, nil
	}
	enq, err := s.PGStore.EnqueueMatchingHubWebhooks(ctx, sess, trig.TenantID, trig.TMFAPICode, trig.CEType, trig.JetStreamSeq, trig.PayloadJSON)
	if err != nil {
		return 0, err
	}
	if trig.JetStreamSeq > 0 {
		for _, sc := range eligible {
			if trig.JetStreamSeq > sc.LastDispatchedSeq {
				if cErr := s.PGStore.AdvanceHubSubscriptionCursor(ctx, sess, trig.TenantID, sc.Subscription.Id, trig.JetStreamSeq); cErr != nil {
					return enq, cErr
				}
			}
		}
	}
	return enq, nil
}

// drainWebhookTriggerChannelToPostgres drains BOTH `s.webhookPendingQueue` and `s.webhookEventCh`
// into PostgreSQL, requeuing any triggers whose DB insert fails so events are never dropped (`B13`).
func (s *State) drainWebhookTriggerChannelToPostgres(ctx context.Context) {
	_, _ = s.drainWebhookTriggerBatchToPostgres(ctx)
}

func (s *State) drainWebhookTriggerBatchToPostgres(ctx context.Context) (enqueuedCount int, hadError bool) {
	if s == nil || s.PGStore == nil {
		return 0, false
	}
	provID, _ := s.ProviderIDs()
	batch := s.popPendingWebhookTriggers(0)
	if len(batch) == 0 {
		return 0, false
	}
	var failed []webhookTriggerEvent
	for i, trig := range batch {
		if ctx.Err() != nil {
			failed = append(failed, batch[i:]...)
			hadError = true
			break
		}
		n, err := s.enqueueSingleWebhookTriggerToPostgres(ctx, provID, trig)
		if err != nil {
			failed = append(failed, trig)
			hadError = true
			continue
		}
		enqueuedCount += n
	}
	if len(failed) > 0 {
		s.requeueWebhookTriggers(failed)
	}
	return enqueuedCount, hadError
}

func (s *State) drainPendingWebhookTriggersToMemoryLocked(now time.Time) {
	batch := s.popPendingWebhookTriggers(0)
	for _, trig := range batch {
		s.enqueueMemoryWebhookTriggerAtLocked(trig.TenantID, trig.TMFAPICode, trig.CEType, trig.JetStreamSeq, trig.PayloadJSON, now)
	}
}

// ProcessPendingWebhooksAt claims and delivers due `pending` TMF `/hub` CloudEvents
// across all active tenants with bounded concurrency (`FOR UPDATE SKIP LOCKED` in Postgres).
func (s *State) ProcessPendingWebhooksAt(ctx context.Context, now time.Time) (attempted int, deliveredCount int, err error) {
	return s.processPendingWebhooksScopedAt(ctx, "", now)
}

// ProcessTenantPendingWebhooksAt claims and delivers due `pending` webhooks strictly for a single tenant
// (used by `ReplayDeadLetterDeliveries` so tenant replay never sweeps unrelated tenants!).
func (s *State) ProcessTenantPendingWebhooksAt(ctx context.Context, tenantID string, now time.Time) (attempted int, deliveredCount int, err error) {
	return s.processPendingWebhooksScopedAt(ctx, strings.TrimSpace(tenantID), now)
}

func (s *State) processPendingWebhooksScopedAt(ctx context.Context, onlyTenantID string, now time.Time) (int, int, error) {
	now = now.UTC()
	if s.PGStore != nil {
		s.drainWebhookTriggerChannelToPostgres(ctx)
		provID, _ := s.ProviderIDs()
		var tenants []string
		if onlyTenantID != "" {
			tenants = []string{onlyTenantID}
		} else {
			var lErr error
			tenants, lErr = s.PGStore.ListActiveTenantIDsForBackgroundOps(ctx, provID)
			if lErr != nil {
				return 0, 0, lErr
			}
		}

		var attemptedAtomic, deliveredAtomic atomic.Int32
		sem := make(chan struct{}, 4)
		var wg sync.WaitGroup

		for _, tid := range tenants {
			sess := postgres.SessionContext{
				ScopeMode:           "system_projector",
				ProviderID:          provID,
				AuthorizedTenantIDs: []string{tid},
				WriteTenantID:       tid,
			}
			claimed, cErr := s.PGStore.ClaimPendingWebhookDeliveries(ctx, sess, tid, now, 16)
			if cErr != nil {
				wg.Wait()
				return int(attemptedAtomic.Load()), int(deliveredAtomic.Load()), cErr
			}
			for _, item := range claimed {
				itemCopy := item
				sessCopy := sess
				wg.Add(1)
				sem <- struct{}{}
				go func() {
					defer wg.Done()
					defer func() { <-sem }()
					attemptedAtomic.Add(1)
					nextAttemptNum := itemCopy.AttemptCount + 1
					ok, status, errStr := s.deliverSingleCloudEvent(
						ctx, itemCopy.TenantID, itemCopy.SubscriptionID, itemCopy.CallbackURL,
						itemCopy.TMFAPICode, itemCopy.HMACSecretRefURI, itemCopy.CEType,
						itemCopy.JetStreamSeq, itemCopy.EventPayloadJSON, now,
					)
					if ok {
						deliveredAtomic.Add(1)
					}
					nextAt := now.Add(webhookBackoffDuration(nextAttemptNum))
					// Persist attempt outcome under an uncanceled bounded context so completed HTTP POSTs are never orphaned!
					completeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
					_ = s.PGStore.CompleteWebhookDeliveryAttempt(
						completeCtx, sessCopy, itemCopy.TenantID, itemCopy.DeliveryID,
						ok, status, errStr, nextAttemptNum, MaxWebhookDeliveryAttempts, nextAt,
					)
					cancel()
				}()
			}
		}
		wg.Wait()
		return int(attemptedAtomic.Load()), int(deliveredAtomic.Load()), nil
	}

	s.mu.Lock()
	s.drainPendingWebhookTriggersToMemoryLocked(now)
	var due []*memQueuedWebhook
	for _, item := range s.memWebhookQueue {
		if onlyTenantID != "" && item.TenantID != onlyTenantID {
			continue
		}
		sub := s.hubSubscriptions[item.Record.SubscriptionId]
		if sub == nil || !sub.Active {
			continue
		}
		if (item.Record.Status == "pending" || item.Record.Status == "REQUEUED") &&
			(item.Record.NextAttemptAt == nil || !item.Record.NextAttemptAt.AsTime().After(now)) {
			due = append(due, item)
		}
	}
	s.mu.Unlock()

	var attempted, deliveredCount int
	for _, item := range due {
		attempted++
		ok, status, _ := s.deliverSingleCloudEvent(
			ctx, item.TenantID, item.Record.SubscriptionId, item.CallbackURL,
			item.TMFAPICode, item.HMACSecretRefURI, item.CEType,
			item.Record.JetstreamSeq, item.EventPayloadJSON, now,
		)
		s.mu.Lock()
		item.Record.AttemptCount++
		item.Record.LastHttpStatus = int32(status)
		if ok {
			deliveredCount++
			item.Record.Status = "delivered"
			item.Record.NextAttemptAt = timestamppb.New(now)
		} else if item.Record.AttemptCount >= MaxWebhookDeliveryAttempts {
			item.Record.Status = "dead_letter"
			item.Record.NextAttemptAt = timestamppb.New(now)
		} else {
			item.Record.Status = "pending"
			item.Record.NextAttemptAt = timestamppb.New(now.Add(webhookBackoffDuration(item.Record.AttemptCount)))
		}
		s.mu.Unlock()
	}
	return attempted, deliveredCount, nil
}

// =============================================================================
// 4. GDPR Art. 17 Knowledge Re-Embedding (`NULL` Vector Fallback) & Hybrid RRF
// =============================================================================

var (
	anyPIITokenPattern     = regexp.MustCompile(`(?i)\{\{pii:[^}]+\}\}`)
	anySubjectTokenPattern = regexp.MustCompile(`(?i)\{\{subject:[^}]+\}\}`)
)

func ScrubAllPIITokensForSharedPromotion(md string) string {
	out := anyPIITokenPattern.ReplaceAllString(md, "[REDACTED_SHARED_RUNBOOK]")
	return anySubjectTokenPattern.ReplaceAllString(out, "[REDACTED_SHARED_RUNBOOK]")
}

func AllowedSQLVisibilities(caller CallerPrincipal) []string {
	out := []string{"public_requester"}
	if CanViewVisibility(caller, v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL) {
		out = append(out, "tenant_internal")
	}
	if CanViewVisibility(caller, v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL) {
		out = append(out, "msp_internal")
	}
	return out
}

func truncateKnowledgeSnippet(md string) string {
	runes := []rune(md)
	if len(runes) <= maxKnowledgeSnippetRunes {
		return md
	}
	return string(runes[:maxKnowledgeSnippetRunes])
}

func scrubSubjectTokensFromMarkdown(md, erasedSubjectID string) string {
	escaped := regexp.QuoteMeta(strings.ToLower(strings.TrimSpace(erasedSubjectID)))
	rePII := regexp.MustCompile(`(?i)\{\{pii:` + escaped + `:[^}]+\}\}`)
	reSub := regexp.MustCompile(`(?i)\{\{subject:` + escaped + `\}\}`)
	out := rePII.ReplaceAllString(md, "[ERASED_GDPR_ART17]")
	return reSub.ReplaceAllString(out, "[ERASED_GDPR_ART17]")
}

// ReembedKnowledgeForErasedSubjectContext scrubs erased subject tokens across ALL visibility
// tiers (`system_projector` scope, including `msp_internal` and shared runbooks) and immediately
// clears `embedding = NULL` if `BAAI/bge-m3` is unreachable/slow so unredacted vector representations
// NEVER survive GDPR Art. 17 erasure (`M3H-Q5` / `H-12`).
func (s *State) ReembedKnowledgeForErasedSubjectContext(ctx context.Context, _ postgres.SessionContext, tenantID, subjectID string) error {
	canonSubID := id.CanonicalOrV5("actor", subjectID)
	if s.PGStore != nil {
		provID, _ := s.ProviderIDs()
		sysSess := postgres.SessionContext{
			ScopeMode:           "system_projector",
			ProviderID:          provID,
			AuthorizedTenantIDs: []string{tenantID},
			WriteTenantID:       tenantID,
		}
		dbListCtx, cancelList := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		rows, err := s.PGStore.ListKnowledgeEntriesReferencingSubject(dbListCtx, sysSess, tenantID, canonSubID)
		cancelList()
		if err != nil {
			return err
		}
		for _, row := range rows {
			scrubbedTitle := scrubSubjectTokensFromMarkdown(row.Title, canonSubID)
			scrubbedBody := scrubSubjectTokensFromMarkdown(row.BodyTokenizedMarkdown, canonSubID)
			var lit string
			remainingRefs := rag.ExtractReferencedSubjects(scrubbedTitle + "\n" + scrubbedBody)
			if s.Embedder != nil {
				embCtx, cancelEmb := context.WithTimeout(ctx, 2*time.Second)
				vec, refs, embErr := s.Embedder.EmbedSanitized(embCtx, scrubbedTitle, scrubbedBody)
				cancelEmb()
				if embErr == nil && len(vec) == rag.EmbeddingDimensions {
					remainingRefs = refs
					lit, _ = rag.FormatPgVectorLiteral(vec)
				}
			}
			// Always persist scrubbed text and either the fresh vector OR `NULL` (`lit == ""`) via uncanceled DB context!
			rowWriteTenant := row.TenantID
			writeSess := sysSess
			if rowWriteTenant != "" {
				writeSess.AuthorizedTenantIDs = []string{rowWriteTenant}
				writeSess.WriteTenantID = rowWriteTenant
			}
			dbUpdCtx, cancelUpd := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			uErr := s.PGStore.UpdateKnowledgeEntryAfterSubjectErasure(dbUpdCtx, writeSess, rowWriteTenant, row.ID, scrubbedTitle, scrubbedBody, remainingRefs, lit)
			cancelUpd()
			if uErr != nil {
				return uErr
			}
		}
		return nil
	}

	// Memory mode caller already holds `s.mu.Lock()`
	lowerRaw := strings.ToLower(strings.TrimSpace(subjectID))
	lowerCanon := strings.ToLower(canonSubID)
	for _, ke := range s.knowledge {
		if ke == nil || (ke.TenantId != "" && ke.TenantId != tenantID) {
			continue
		}
		combinedLower := strings.ToLower(ke.Title + "\n" + ke.BodyTokenizedMarkdown)
		if strings.Contains(combinedLower, lowerCanon) || (lowerRaw != "" && strings.Contains(combinedLower, lowerRaw)) {
			ke.Title = scrubSubjectTokensFromMarkdown(ke.Title, canonSubID)
			ke.BodyTokenizedMarkdown = scrubSubjectTokensFromMarkdown(ke.BodyTokenizedMarkdown, canonSubID)
			if lowerRaw != "" && lowerRaw != lowerCanon {
				ke.Title = scrubSubjectTokensFromMarkdown(ke.Title, lowerRaw)
				ke.BodyTokenizedMarkdown = scrubSubjectTokensFromMarkdown(ke.BodyTokenizedMarkdown, lowerRaw)
			}
			// Delete stale vector BEFORE attempting re-embed so embedder failure never retains unredacted embeddings!
			delete(s.knowledgeEmbeddings, ke.Id)
			if s.Embedder != nil {
				embCtx, cancelEmb := context.WithTimeout(ctx, 2*time.Second)
				if vec, _, err := s.Embedder.EmbedSanitized(embCtx, ke.Title, ke.BodyTokenizedMarkdown); err == nil && len(vec) == rag.EmbeddingDimensions {
					s.knowledgeEmbeddings[ke.Id] = vec
				}
				cancelEmb()
			}
			ke.Version++
			ke.UpdatedAt = timestamppb.Now()
		}
	}
	return nil
}

func rankMemoryKnowledgeEntriesHybridRRF(
	entries []*v1.KnowledgeEntry,
	embeddings map[string][]float32,
	caller CallerPrincipal,
	tenantID, queryText string,
	queryVec []float32,
) []*v1.KnowledgeEntrySummary {
	type candidate struct {
		entry    *v1.KnowledgeEntry
		vecSim   float64
		ftsScore float64
		vecRank  int
		ftsRank  int
		rrf      float64
	}
	qLower := strings.ToLower(strings.TrimSpace(queryText))
	qTerms := strings.Fields(qLower)

	var cands []*candidate
	for _, ke := range entries {
		if ke.TenantId != "" && ke.TenantId != tenantID {
			continue
		}
		if !CanViewVisibility(caller, ke.Visibility) {
			continue
		}
		var vecSim float64
		if len(queryVec) == rag.EmbeddingDimensions {
			ev, ok := embeddings[ke.Id]
			if !ok && !strings.Contains(ke.BodyTokenizedMarkdown, "[ERASED_GDPR_ART17]") && !strings.Contains(ke.Title, "[ERASED_GDPR_ART17]") {
				ev = rag.DeterministicSemanticEmbed1024(rag.SanitizeForEmbedding(ke.Title, ke.BodyTokenizedMarkdown))
				ok = true
			}
			if ok && len(ev) == rag.EmbeddingDimensions {
				vecSim = math.Max(0, rag.CosineSimilarity(queryVec, ev))
			}
		}
		var fts float64
		if qLower != "" {
			hay := strings.ToLower(ke.Title + " " + ke.BodyTokenizedMarkdown)
			if strings.Contains(hay, qLower) {
				fts += 0.5
			}
			for _, term := range qTerms {
				if len(term) >= 2 && strings.Contains(hay, term) {
					fts += 0.2
				}
			}
		}
		if qLower != "" && vecSim <= 0.01 && fts <= 0 {
			continue
		}
		cands = append(cands, &candidate{entry: ke, vecSim: vecSim, ftsScore: fts})
	}
	if len(cands) == 0 {
		return nil
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].vecSim != cands[j].vecSim {
			return cands[i].vecSim > cands[j].vecSim
		}
		return cands[i].entry.Id < cands[j].entry.Id
	})
	for idx, c := range cands {
		c.vecRank = idx + 1
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].ftsScore != cands[j].ftsScore {
			return cands[i].ftsScore > cands[j].ftsScore
		}
		return cands[i].entry.Id < cands[j].entry.Id
	})
	for idx, c := range cands {
		c.ftsRank = idx + 1
		if c.vecSim > 0.01 || qLower == "" {
			c.rrf += 1.0 / (60.0 + float64(c.vecRank))
		}
		if c.ftsScore > 0 {
			c.rrf += 1.0 / (60.0 + float64(c.ftsRank))
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		if math.Abs(cands[i].rrf-cands[j].rrf) > 1e-9 {
			return cands[i].rrf > cands[j].rrf
		}
		if math.Abs(cands[i].vecSim-cands[j].vecSim) > 1e-9 {
			return cands[i].vecSim > cands[j].vecSim
		}
		return cands[i].entry.Id < cands[j].entry.Id
	})

	out := make([]*v1.KnowledgeEntrySummary, 0, len(cands))
	for _, c := range cands {
		score := 0.65*c.vecSim + 0.35*math.Min(1.0, c.rrf*30.5+math.Min(0.5, c.ftsScore))
		if qLower == "" && c.vecSim == 0 {
			score = 0.82
		}
		out = append(out, &v1.KnowledgeEntrySummary{
			Id:              c.entry.Id,
			EntryKind:       c.entry.EntryKind,
			Visibility:      c.entry.Visibility,
			Title:           c.entry.Title,
			SnippetMd:       truncateKnowledgeSnippet(c.entry.BodyTokenizedMarkdown),
			SimilarityScore: math.Min(0.999, math.Max(0.01, score)),
		})
	}
	return out
}

// =============================================================================
// 5. Background Ticker Loops (`State.StartBackgroundLoops`)
// =============================================================================

const PendingAttachmentOrphanTTL = 30 * time.Minute

// ReapExpiredPendingAttachmentsAt deletes unconfirmed `pending_upload` S3 objects and PostgreSQL
// attachment rows older than `ttl` (default 30m) across authorized tenants.
func (s *State) ReapExpiredPendingAttachmentsAt(ctx context.Context, now time.Time, ttl time.Duration) (int, error) {
	if s == nil {
		return 0, nil
	}
	if !s.AcquireShortLeaderLease(ctx, "attachment_reaper_leader") {
		return 0, nil
	}
	if ttl <= 0 {
		ttl = PendingAttachmentOrphanTTL
	}
	cutoff := now.UTC().Add(-ttl)

	if s.PGStore != nil {
		provID, _ := s.ProviderIDs()
		if prov, pErr := s.ProviderMetadata(ctx); pErr == nil && prov != nil && prov.Id != "" {
			provID = prov.Id
		}
		tenants, err := s.PGStore.ListTenants(ctx, postgres.SessionContext{
			ScopeMode:  "system_projector",
			ProviderID: provID,
		})
		if err != nil {
			return 0, err
		}
		var tenantIDs []string
		for _, t := range tenants {
			if t != nil && t.Status != v1.TenantStatus_TENANT_STATUS_SHREDDED {
				tenantIDs = append(tenantIDs, t.Id)
			}
		}
		if len(tenantIDs) == 0 {
			return 0, nil
		}
		sess := postgres.SessionContext{
			ScopeMode:           "system_projector",
			ProviderID:          provID,
			AuthorizedTenantIDs: tenantIDs,
		}
		expired, lErr := s.PGStore.ClaimExpiredPendingAttachments(ctx, sess, cutoff, 100)
		if lErr != nil {
			return 0, lErr
		}
		reaped := 0
		var firstErr error
		for _, item := range expired {
			if s.ObjectStore != nil && item.ObjectStoreKey != "" {
				if oErr := s.ObjectStore.DeleteObject(ctx, s.ObjectStore.AttachmentsBucket(), item.ObjectStoreKey); oErr != nil {
					if firstErr == nil {
						firstErr = fmt.Errorf("delete expired S3 attachment %s (%s): %w", item.ID, item.ObjectStoreKey, oErr)
					}
					continue
				}
			}
			delSess := sess
			delSess.WriteTenantID = item.TenantID
			if dErr := s.PGStore.DeleteQuarantinedAttachment(ctx, delSess, item.TenantID, item.ID); dErr != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("delete expired pending attachment %s: %w", item.ID, dErr)
				}
				continue
			}
			reaped++
		}
		return reaped, firstErr
	}

	type memExpired struct {
		id  string
		key string
	}
	var toReap []memExpired
	s.mu.Lock()
	for id, att := range s.attachments {
		if att == nil {
			continue
		}
		st := strings.ToUpper(strings.TrimSpace(att.UploadStatus))
		if st != "PENDING_UPLOAD" && st != "QUARANTINED" {
			continue
		}
		if st == "QUARANTINED" || (att.CreatedAt != nil && !att.CreatedAt.AsTime().After(cutoff)) {
			att.UploadStatus = "QUARANTINED"
			toReap = append(toReap, memExpired{id: id, key: s.attachmentKeys[id]})
		}
	}
	s.mu.Unlock()

	if len(toReap) == 0 {
		return 0, nil
	}
	var deletedIDs []string
	var firstErr error
	for _, item := range toReap {
		if s.ObjectStore != nil && item.key != "" {
			if oErr := s.ObjectStore.DeleteObject(ctx, s.ObjectStore.AttachmentsBucket(), item.key); oErr != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("delete expired S3 attachment %s (%s): %w", item.id, item.key, oErr)
				}
				continue
			}
		}
		deletedIDs = append(deletedIDs, item.id)
	}
	s.mu.Lock()
	reaped := 0
	for _, attID := range deletedIDs {
		if att, ok := s.attachments[attID]; ok && strings.EqualFold(att.UploadStatus, "QUARANTINED") {
			delete(s.attachments, attID)
			delete(s.attachmentKeys, attID)
			reaped++
		}
	}
	s.mu.Unlock()
	return reaped, firstErr
}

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

	// 2a. Lossless WAL -> PostgreSQL `tmf_webhook_deliveries` Enqueue Loop (`M3H-Q5`, `B13`)
	wakeDeliveryCh := make(chan struct{}, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		retryTicker := time.NewTicker(1 * time.Second)
		defer retryTicker.Stop()
		drainOnce := func() {
			if s.PGStore == nil {
				return
			}
			eCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			enq, hadErr := s.drainWebhookTriggerBatchToPostgres(eCtx)
			cancel()
			if hadErr && ctx.Err() == nil {
				logger.Warn("tmf_webhook_enqueue transient error; failed triggers requeued", "pending", s.PendingWebhookTriggerCount())
			}
			if enq > 0 {
				select {
				case wakeDeliveryCh <- struct{}{}:
				default:
				}
			}
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.webhookNotifyCh:
				drainOnce()
			case trig := <-s.webhookEventCh:
				s.requeueWebhookTriggers([]webhookTriggerEvent{trig})
				drainOnce()
			case <-retryTicker.C:
				if s.PendingWebhookTriggerCount() > 0 {
					drainOnce()
				}
			}
		}
	}()

	// 2b. Decoupled Bounded-Concurrency DNS-Pinned TMF `/hub` CloudEvents & On-Call Outbox Delivery Loop (`B13`, `K25`)
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		runDelivery := func(at time.Time) {
			wCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if _, _, err := s.ProcessPendingWebhooksAt(wCtx, at); err != nil && ctx.Err() == nil {
				logger.Warn("tmf_webhook_dispatcher tick error", "error", err)
			}
			if _, _, err := s.ProcessPendingOnCallNotificationsAt(wCtx, at); err != nil && ctx.Err() == nil {
				logger.Warn("oncall_outbox_dispatcher tick error", "error", err)
			}
			cancel()
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-wakeDeliveryCh:
				runDelivery(time.Now().UTC())
			case now := <-ticker.C:
				runDelivery(now)
			}
		}
	}()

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
				if _, err := s.ReapExpiredPendingAttachmentsAt(rCtx, now, PendingAttachmentOrphanTTL); err != nil && ctx.Err() == nil {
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

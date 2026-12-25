package id

import (
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"time"
)

// OpenMSPNamespaceUUID is the canonical RFC 9562 UUIDv5 namespace for deterministic
// OpenMSP seed fixtures (`8f5d2c10-6e41-4b9a-9c3d-1a2b3c4d5e6f`).
var OpenMSPNamespaceUUID = [16]byte{
	0x8f, 0x5d, 0x2c, 0x10,
	0x6e, 0x41,
	0x4b, 0x9a,
	0x9c, 0x3d,
	0x1a, 0x2b, 0x3c, 0x4d, 0x5e, 0x6f,
}

var (
	v7Mu      sync.Mutex
	v7LastMs  int64
	v7LastSeq uint16
)

// NewV7 generates a time-ordered RFC 9562 §5.7 UUIDv7 string using a monotonic
// sub-millisecond counter and crypto/rand entropy.
func NewV7() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Errorf("crypto/rand failed generating UUIDv7: %w", err))
	}

	v7Mu.Lock()
	nowMs := time.Now().UTC().UnixMilli()
	if nowMs > v7LastMs {
		v7LastMs = nowMs
		v7LastSeq = binary.BigEndian.Uint16(b[6:8]) & 0x03ff // 10-bit random seed
	} else {
		v7LastSeq++
		if v7LastSeq >= 0x0fff {
			v7LastMs++
			v7LastSeq = 0
		}
		nowMs = v7LastMs
	}
	seq := v7LastSeq
	v7Mu.Unlock()

	// 48-bit big-endian Unix timestamp in milliseconds
	b[0] = byte(nowMs >> 40)
	b[1] = byte(nowMs >> 32)
	b[2] = byte(nowMs >> 24)
	b[3] = byte(nowMs >> 16)
	b[4] = byte(nowMs >> 8)
	b[5] = byte(nowMs)

	// Version 7 (0111) + 12-bit monotonic rand_a counter
	b[6] = 0x70 | byte((seq>>8)&0x0f)
	b[7] = byte(seq & 0xff)

	// RFC 9562 variant (10xx xxxx)
	b[8] = (b[8] & 0x3f) | 0x80

	return formatUUID(b)
}

// DeterministicV5 derives a canonical lowercase RFC 9562 §5.5 UUIDv5 from OpenMSPNamespaceUUID + seed.
func DeterministicV5(seed string) string {
	h := sha1.New()
	h.Write(OpenMSPNamespaceUUID[:])
	h.Write([]byte(seed))
	sum := h.Sum(nil)

	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x50 // Version 5
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 9562 variant
	return formatUUID(b)
}

func formatUUID(b [16]byte) string {
	return fmt.Sprintf(
		"%08x-%04x-%04x-%04x-%012x",
		b[0:4],
		b[4:6],
		b[6:8],
		b[8:10],
		b[10:16],
	)
}

// IsUUID validates canonical 36-character RFC 9562 UUID syntax (case-insensitive hex).
func IsUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

// CanonicalOrV5 returns lowercase s if s is already a valid UUID, otherwise derives DeterministicV5(ns + ":" + s).
func CanonicalOrV5(ns, s string) string {
	trimmed := strings.TrimSpace(s)
	if IsUUID(trimmed) {
		return strings.ToLower(trimmed)
	}
	return DeterministicV5(ns + ":" + trimmed)
}

// TemporalWorkerID is the principal for the control plane's authenticated
// worker service account and its tenant and connector assignments.
var TemporalWorkerID = DeterministicV5("actor:agent-triage-v1")

// =============================================================================
// Canonical Deterministic UUIDv5 Demo & Bootstrap Fixture Constants
// =============================================================================

var (
	DemoProviderNordicCloudID = DeterministicV5("provider:nordiccloud-msp")

	DemoTenantSharedInfraID   = DeterministicV5("tenant:msp-shared-infra")
	DemoTenantFjordBankID     = DeterministicV5("tenant:fjordbank-asa")
	DemoTenantOsloLogisticsID = DeterministicV5("tenant:oslo-logistics")
	DemoTenantBergenEnergyID  = DeterministicV5("tenant:bergen-energy")
	DemoTenantNordicDefenseID = DeterministicV5("tenant:nordic-defense")

	DemoActorAstridID  = DeterministicV5("actor:astrid-lindqvist")
	DemoActorErikID    = DeterministicV5("actor:erik-nygaard")
	DemoActorHenrikID  = DeterministicV5("actor:henrik-solberg")
	DemoActorMajaID    = DeterministicV5("actor:maja-berg")
	DemoActorAuditorID = DeterministicV5("actor:ingrid-auditor")
	DemoActorSystemID  = DeterministicV5("actor:system-correlator")

	DemoTeamFjordPlatformID = DeterministicV5("team:fjordbank:platform-k8s")
	DemoTeamSrePaymentsID   = DeterministicV5("team:sre-payments")
	DemoTeamPlatformK8sID   = DeterministicV5("team:platform-k8s")
	DemoTeamSreSovereignID  = DeterministicV5("team:sre-sovereign")

	DemoBlueprintK8sNamespaceID   = DeterministicV5("blueprint:k8s.namespace.provision@v1")
	DemoBlueprintArgoCdRollbackID = DeterministicV5("blueprint:gitops.argocd.rollback@v1")
	DemoBlueprintJitRoleAccessID  = DeterministicV5("blueprint:iam.zitadel.jit-group@v1")

	DemoWorkItemFjordBank1042ID = DeterministicV5("work_item:FB-INC-1042")
	DemoWorkItemOsloOrder2018ID = DeterministicV5("work_item:OL-ORD-2018")
	DemoWorkItemBergen3009ID    = DeterministicV5("work_item:BE-INC-3009")
	DemoWorkItemNordicSec881ID  = DeterministicV5("work_item:ND-SEC-881")

	DemoAlarm9001ID = DeterministicV5("alarm:alm-9001")
	DemoAlarm9002ID = DeterministicV5("alarm:alm-9002")
	DemoAlarm9081ID = DeterministicV5("alarm:alm-9081")

	DemoAgentExec701ID   = DeterministicV5("agent_exec:agt-exec-701")
	DemoApprovalApr501ID = DeterministicV5("approval:apr-501")

	DemoConnectorFjordBankArgoID  = DeterministicV5("connector:fb-argocd")
	DemoConnectorFjordBankPromID  = DeterministicV5("connector:fb-prom")
	DemoConnectorBergenEdgeArgoID = DeterministicV5("connector:be-edge-argocd")
	DemoSlaPolicyPlatinumID       = DeterministicV5("sla_policy:fjordbank-platinum-24x7")
)

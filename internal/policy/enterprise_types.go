package policy

import "time"

// ObjectLockMode defines S3/dataset retention lock modes.
type ObjectLockMode string

const (
	ObjectLockModeNone       ObjectLockMode = ""
	ObjectLockModeGovernance ObjectLockMode = "GOVERNANCE"
	ObjectLockModeCompliance ObjectLockMode = "COMPLIANCE"
)

// AuditOutcome describes the result of a policy or control-plane action.
type AuditOutcome string

const (
	AuditOutcomeAllow AuditOutcome = "allow"
	AuditOutcomeDeny  AuditOutcome = "deny"
	AuditOutcomeError AuditOutcome = "error"
)

// TenantIdentity represents aligned POSIX, Qumulo AuthID, and Kerberos/AD
// identity for a Kubernetes namespace or tenant dataset.
type TenantIdentity struct {
	Namespace         string `json:"namespace"`
	AuthID            string `json:"auth_id,omitempty"`
	UID               uint32 `json:"uid"`
	GID               uint32 `json:"gid"`
	DefaultMode       string `json:"default_mode,omitempty"` // e.g. "0770" or "2770"
	KerberosPrincipal string `json:"kerberos_principal,omitempty"`
	ADDomain          string `json:"ad_domain,omitempty"`
	ADAccountName     string `json:"ad_account_name,omitempty"`
	ADGroupSID        string `json:"ad_group_sid,omitempty"`
}

// ObjectLockSpec configures WORM retention and legal hold behavior for a class or dataset.
type ObjectLockSpec struct {
	Enabled          bool           `json:"enabled"`
	Mode             ObjectLockMode `json:"mode,omitempty"`
	MinRetentionDays int            `json:"min_retention_days,omitempty"`
	MaxRetentionDays int            `json:"max_retention_days,omitempty"`
	DefaultDays      int            `json:"default_days,omitempty"`
	LegalHoldAllowed bool           `json:"legal_hold_allowed,omitempty"`
	LegalHoldActive  bool           `json:"legal_hold_active,omitempty"`
}

// ComplianceProfile defines policy-as-code tenant guardrails.
type ComplianceProfile struct {
	Name                         string         `json:"name"`
	RequireTLS                   bool           `json:"require_tls"`
	MinTLSVersion                string         `json:"min_tls_version,omitempty"` // "1.2" or "1.3"
	AllowedBasePaths             []string       `json:"allowed_base_paths,omitempty"`
	MinQuotaBytes                int64          `json:"min_quota_bytes,omitempty"`
	MaxQuotaBytes                int64          `json:"max_quota_bytes,omitempty"`
	MaxTenantAggregateQuotaBytes int64          `json:"max_tenant_aggregate_quota_bytes,omitempty"`
	DisallowWorldWritableMode    bool           `json:"disallow_world_writable_mode"`
	RequireDedicatedGrantKey     bool           `json:"require_dedicated_grant_key"`
	RequireDualProtocolAlignment bool           `json:"require_dual_protocol_alignment"`
	RequireSignedAudit           bool           `json:"require_signed_audit"`
	AuditFailClosed              bool           `json:"audit_fail_closed"`
	ObjectLock                   ObjectLockSpec `json:"object_lock,omitempty"`
}

// AuditEvent is a tamper-evident, signed control-plane audit record.
type AuditEvent struct {
	Sequence  uint64            `json:"sequence"`
	EventID   string            `json:"event_id"`
	Timestamp time.Time         `json:"timestamp"`
	Actor     string            `json:"actor"`
	Namespace string            `json:"namespace,omitempty"`
	Action    string            `json:"action"`
	Resource  string            `json:"resource"`
	Protocol  string            `json:"protocol,omitempty"` // "s3", "nfs", "smb", "dual", "admin"
	Outcome   AuditOutcome      `json:"outcome"`
	Reason    string            `json:"reason,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
	PrevHash  string            `json:"prev_hash,omitempty"`
	EventHash string            `json:"event_hash,omitempty"`
	KeyID     string            `json:"key_id,omitempty"`
	Algorithm string            `json:"algorithm,omitempty"` // "ed25519" or "hmac-sha256"
	Signature string            `json:"signature,omitempty"`
}

// DatasetBindingSpec describes a unified dual-protocol dataset served over
// S3 (COSI) and/or RWX NFS/SMB (CSI) backed by one Qumulo directory.
type DatasetBindingSpec struct {
	DatasetID        string         `json:"dataset_id"`
	FSPath           string         `json:"fs_path"`
	BucketName       string         `json:"bucket_name,omitempty"`
	NFSExportPath    string         `json:"nfs_export_path,omitempty"`
	SMBShareName     string         `json:"smb_share_name,omitempty"`
	QuotaBytes       int64          `json:"quota_bytes"`
	SnapshotPolicyID string         `json:"snapshot_policy_id,omitempty"`
	Identity         TenantIdentity `json:"identity"`
	AccessMode       string         `json:"access_mode,omitempty"` // ro, rw, full
	Protocols        []string       `json:"protocols"`             // e.g. ["s3","nfs"], ["s3","smb"], ["s3","nfs","smb"]
}

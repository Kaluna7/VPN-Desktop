package model

import "time"

type User struct {
	ID           string
	Email        string
	PasswordHash string
	DisplayName  string
	Role         string
	DisabledAt   *time.Time
	FailedLogins int
	LockedUntil  *time.Time
	CreatedAt    time.Time
}

type Session struct {
	ID           string
	UserID       string
	FamilyID     string
	RefreshHash  string
	ExpiresAt    time.Time
	ReplacedBy   *string
	RevokedAt    *time.Time
	CreatedAt    time.Time
}

type Device struct {
	ID              string
	UserID          string
	Name            string
	Platform        string
	PublicKey       string
	DeviceTokenHash *string
	LastSeenAt      *time.Time
	RevokedAt       *time.Time
	CreatedAt       time.Time
}

type Server struct {
	ID            string
	Slug          string
	Name          string
	CountryCode   string
	City          string
	Hostname      string
	Endpoint      string
	Port          int
	Subnet        string
	GatewayIP     string
	DNSServers    []string
	PublicKey     string
	MTU           int
	EgressIP      *string
	AgentURL      string
	AgentCertFP   string
	// RelayURL is the HTTPS relay next to this gateway, empty when the
	// control plane relays for it.
	RelayURL      string
	MaxPeers      int
	LoadPercent   int
	Status        string
	StatusField   string
	LastHealthAt  *time.Time
	LatencyMS     *int
	ActivePeers   int
	CreatedAt     time.Time
}

type Peer struct {
	ID            string
	ServerID      string
	UserID        string
	DeviceID      string
	PublicKey     string
	PresharedKey  string
	AssignedIP    string
	State         string
	SessionID     *string
	LockedAt      *time.Time
	LastHandshake *time.Time
	RxBytes       int64
	TxBytes       int64
	CreatedAt     time.Time
}

type AuditEntry struct {
	ActorUserID *string
	ActorIP     string
	Action      string
	TargetType  string
	TargetID    string
	Outcome     string
	Detail      map[string]any
}

const (
	RoleUser  = "user"
	RoleAdmin = "admin"

	ServerOnline      = "online"
	ServerDegraded    = "degraded"
	ServerOffline     = "offline"
	ServerMaintenance = "maintenance"

	PeerActive    = "active"
	PeerSuspended = "suspended"
	PeerRevoked   = "revoked"
)

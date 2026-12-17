package store

import (
	"context"
	"time"

	"github.com/aegisvpn/backend/internal/model"
)

const serverSelect = `
SELECT s.id::text, s.slug, s.name, s.country_code, s.city, s.hostname, s.endpoint, s.port,
       s.subnet::text, host(s.gateway_ip),
       ARRAY(SELECT host(d) FROM unnest(s.dns_servers) AS d),
       s.public_key, s.mtu, COALESCE(s.egress_ip, ''), s.agent_url, s.agent_cert_fp,
       COALESCE(s.relay_url, ''),
       s.max_peers, s.load_percent, s.status, s.status_field, s.last_health_at, s.latency_ms,
       (SELECT count(*) FROM server_peers p WHERE p.server_id = s.id AND p.state = 'active' AND p.locked_at IS NULL) AS active_peers,
       s.created_at
FROM vpn_servers s`

func scanServer(row interface{ Scan(dest ...any) error }) (model.Server, error) {
	var srv model.Server
	err := row.Scan(
		&srv.ID, &srv.Slug, &srv.Name, &srv.CountryCode, &srv.City, &srv.Hostname, &srv.Endpoint, &srv.Port,
		&srv.Subnet, &srv.GatewayIP, &srv.DNSServers, &srv.PublicKey, &srv.MTU, &srv.EgressIP,
		&srv.AgentURL, &srv.AgentCertFP, &srv.RelayURL, &srv.MaxPeers, &srv.LoadPercent, &srv.Status, &srv.StatusField,
		&srv.LastHealthAt, &srv.LatencyMS, &srv.ActivePeers, &srv.CreatedAt,
	)
	return srv, mapErr(err)
}

// ListServers returns gateways in display order. Regular users only see active
// ones; administrators pass includeDisabled.
func (s *Store) ListServers(ctx context.Context, includeDisabled bool) ([]model.Server, error) {
	query := serverSelect
	if !includeDisabled {
		query += ` WHERE s.status_field = 'active'`
	}
	query += ` ORDER BY s.country_code, s.slug`
	rows, err := s.pool.Query(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Server
	for rows.Next() {
		srv, err := scanServer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, srv)
	}
	return out, rows.Err()
}

func (s *Store) ServerByID(ctx context.Context, id string) (model.Server, error) {
	if !isUUID(id) {
		return model.Server{}, ErrNotFound
	}
	return scanServer(s.pool.QueryRow(ctx, serverSelect+` WHERE s.id = $1`, id))
}

func (s *Store) ServerBySlug(ctx context.Context, slug string) (model.Server, error) {
	return scanServer(s.pool.QueryRow(ctx, serverSelect+` WHERE s.slug = $1`, slug))
}

// ServerLink is everything that ties a server row to its gateway: where peers
// reach it on the wire and how the control plane reaches its agent.
type ServerLink struct {
	Endpoint    string
	Port        int
	PublicKey   string
	AgentURL    string
	AgentCertFP string
	EgressIP    *string
}

// UpdateServerLink rewrites the gateway link of an existing server. It exists
// so a development gateway can be re-pointed at a fresh certificate or
// endpoint without deleting the row (and the peers that hang off it).
func (s *Store) UpdateServerLink(ctx context.Context, id string, link ServerLink) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE vpn_servers
		 SET endpoint = $2, port = $3, public_key = $4, agent_url = $5, agent_cert_fp = $6,
		     egress_ip = COALESCE($7, egress_ip), updated_at = now()
		 WHERE id = $1`,
		id, link.Endpoint, link.Port, link.PublicKey, link.AgentURL, link.AgentCertFP, nullable(link.EgressIP))
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CreateServer(ctx context.Context, srv model.Server) (model.Server, error) {
	var id string
	err := s.pool.QueryRow(ctx,
		`INSERT INTO vpn_servers (slug, name, country_code, city, hostname, endpoint, port, subnet, gateway_ip,
		   dns_servers, public_key, mtu, egress_ip, agent_url, agent_cert_fp, max_peers, status, status_field, relay_url)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8::cidr, $9::inet, $10::inet[], $11, $12, $13, $14, $15, $16, $17, $18, NULLIF($19, ''))
		 RETURNING id::text`,
		srv.Slug, srv.Name, srv.CountryCode, srv.City, srv.Hostname, srv.Endpoint, srv.Port, srv.Subnet, srv.GatewayIP,
		srv.DNSServers, srv.PublicKey, srv.MTU, nullable(srv.EgressIP), srv.AgentURL, srv.AgentCertFP, srv.MaxPeers,
		srv.Status, srv.StatusField, srv.RelayURL,
	).Scan(&id)
	if err != nil {
		return model.Server{}, mapErr(err)
	}
	return s.ServerByID(ctx, id)
}

func (s *Store) UpdateServerHealth(ctx context.Context, id, status string, load int, latencyMS *int, egressIP *string, at time.Time) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE vpn_servers
		 SET status = $2, load_percent = $3, latency_ms = $4, egress_ip = COALESCE($5, egress_ip), last_health_at = $6, updated_at = now()
		 WHERE id = $1`,
		id, status, load, latencyMS, egressIP, at)
	return err
}

func (s *Store) UpdateServerStatus(ctx context.Context, id, status, statusField string) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE vpn_servers SET status = $2, status_field = $3, updated_at = now() WHERE id = $1`,
		id, status, statusField)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func nullable(s *string) *string {
	if s == nil || *s == "" {
		return nil
	}
	return s
}

-- An HTTPS relay that runs next to a gateway, so a client on a network that
-- drops WireGuard data reaches it without a detour through the control plane.
ALTER TABLE vpn_servers ADD COLUMN IF NOT EXISTS relay_url TEXT;

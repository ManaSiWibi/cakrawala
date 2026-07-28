-- Migration: Convert hosts.ip_address from VARCHAR(255) to inet
--
-- Storing IPs as text loses Postgres's native IP-address semantics: no CIDR
-- containment (`ip_address <<= '1.2.3.0/24'`), no correct numeric ordering,
-- and no dedicated network-aware storage. The column already only ever holds
-- values produced by net.ParseIP/netip.Addr.String() in Go, so every existing
-- value is a valid inet literal.

ALTER TABLE hosts
    ALTER COLUMN ip_address TYPE inet USING ip_address::inet;

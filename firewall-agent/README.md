# Sentinel Firewall Agent

Sidecar Go sans dependance externe charge de transformer la liste `banned_ips.txt` produite par `Sentinel` en regles de blocage `nftables` avec TTL automatique, tout en exposant des metriques Prometheus et des logs JSON structures.

## Architecture

- `internal/parser` : parse `IP | timestamp | reason`, valide strictement les adresses avec `net/netip`, rejette loopback/unspecified/multicast/zones et deduplique les entrees.
- `internal/enforcer` : interface `Enforcer` avec mode `dry-run` par defaut et mode `nftables` invoquant `nft` directement par arguments (sans shell) apres validation des identifiants de table et set.
- `internal/metrics` : expose `/metrics` (format Prometheus 0.0.4) et `/healthz`.
- `cmd/firewall-agent` : boucle de polling du fichier de bans et arret propre sur `SIGINT`/`SIGTERM`.

## Utilisation et tests locaux

```bash
cd firewall-agent
go vet ./...
go test -race -v ./...
go run ./cmd/firewall-agent -ban-file ../sentinel/banned_ips.txt -mode dry-run
```

En production Linux avec un set `nftables` deja cree (`table inet sentinel`, `set banned_v4 { type ipv4_addr; flags timeout; }`) :

```bash
./firewall-agent -ban-file /app/data/banned_ips.txt -mode nftables -nft-table sentinel -nft-set banned_v4 -ttl 1h
```

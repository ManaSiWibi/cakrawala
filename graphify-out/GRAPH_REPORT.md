# Graph Report - .  (2026-07-28)

## Corpus Check
- 50 files · ~100,502 words
- Verdict: corpus is large enough that graph structure adds value.

## Summary
- 162 nodes · 306 edges · 13 communities (10 shown, 3 thin omitted)
- Extraction: 95% EXTRACTED · 5% INFERRED · 0% AMBIGUOUS · INFERRED: 15 edges (avg confidence: 0.8)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- DNS Resolver
- HTTP API Server
- Port Scanner
- Banner Grabber
- Data Models
- ZGrab2 Integration
- GeoIP Enrichment
- Search Query Parser
- Project Documentation
- Domain Parser
- Setup Scripts
- DB Reset Utility
- Import Reference

## God Nodes (most connected - your core abstractions)
1. `Pool` - 30 edges
2. `processProtocol()` - 15 edges
3. `worker()` - 15 edges
4. `processDomainWithRetry()` - 13 edges
5. `ingestWorker()` - 12 edges
6. `statsCounter` - 12 edges
7. `main()` - 11 edges
8. `statsCounter` - 10 edges
9. `processDomain()` - 9 edges
10. `main()` - 9 edges

## Surprising Connections (you probably didn't know these)
- `main()` --calls--> `Parse()`  [INFERRED]
  cmd/api/main.go → internal/query/parser.go
- `handleSearch()` --calls--> `Parse()`  [INFERRED]
  cmd/api/main.go → internal/query/parser.go
- `main()` --calls--> `NewPool()`  [INFERRED]
  cmd/grabber/main.go → internal/db/pool.go
- `main()` --calls--> `Parse()`  [INFERRED]
  cmd/grabber/main.go → internal/query/parser.go
- `processProtocol()` --calls--> `ParseDomain()`  [INFERRED]
  cmd/grabber/main.go → internal/domain/parser.go

## Import Cycles
- None detected.

## Communities (13 total, 3 thin omitted)

### Community 0 - "DNS Resolver"
Cohesion: 0.14
Nodes (23): Addr, createDNSResolver(), filterNewDomains(), Context, Mutex, statsCounter, Time, WaitGroup (+15 more)

### Community 1 - "HTTP API Server"
Cohesion: 0.15
Nodes (15): BatchResults, handleDomainDetail(), handleDomains(), handleHealth(), handleHost(), handleSearch(), main(), Pool (+7 more)

### Community 2 - "Port Scanner"
Cohesion: 0.18
Nodes (24): extractBannerData(), extractHTMLTitle(), extractSoftwareFromBanner(), extractTLSInfo(), fetchSecurityTxt(), getDefaultPort(), getOrCreateHostAndService(), getProtocolsToScan() (+16 more)

### Community 3 - "Banner Grabber"
Cohesion: 0.14
Nodes (14): getTargets(), Batch, Context, Mutex, statsCounter, Time, WaitGroup, ingestWorker() (+6 more)

### Community 4 - "Data Models"
Cohesion: 0.20
Nodes (11): Time, Time, Time, BaseDomain, BaseDomainWithSubdomains, Domain, Host, HostDetail (+3 more)

### Community 5 - "ZGrab2 Integration"
Cohesion: 0.31
Nodes (9): convertScanResult(), getZGrab2Scanner(), Context, runZGrab2BatchLib(), scanTargetWithZGrab2(), ZGrabResult, ScanFlags, Scanner (+1 more)

### Community 6 - "GeoIP Enrichment"
Cohesion: 0.36
Nodes (5): Enricher, GeoData, NewEnricher(), IP, Reader

### Community 7 - "Search Query Parser"
Cohesion: 0.36
Nodes (4): Parse(), tokenize(), Condition, Query

### Community 8 - "Project Documentation"
Cohesion: 0.40
Nodes (5): GeoIP Enrichment, Scan Pipeline, Query Language, README, VERIFICATION_SUMMARY

### Community 9 - "Domain Parser"
Cohesion: 0.70
Nodes (4): ParsedDomain, isSecondLevelTLD(), isUSStateCode(), ParseDomain()

## Knowledge Gaps
- **5 isolated node(s):** `github.com/cakrawala`, `reset-db.sh script`, `setup-env.sh script`, `DATABASE_URL`, `VERIFICATION_SUMMARY`
  These have ≤1 connection - possible missing edges or undocumented components.
- **3 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Pool` connect `HTTP API Server` to `DNS Resolver`, `Port Scanner`, `Banner Grabber`?**
  _High betweenness centrality (0.411) - this node is a cross-community bridge._
- **Why does `processProtocol()` connect `Port Scanner` to `HTTP API Server`, `ZGrab2 Integration`, `Domain Parser`?**
  _High betweenness centrality (0.143) - this node is a cross-community bridge._
- **Why does `worker()` connect `DNS Resolver` to `HTTP API Server`, `GeoIP Enrichment`?**
  _High betweenness centrality (0.114) - this node is a cross-community bridge._
- **Are the 2 inferred relationships involving `processProtocol()` (e.g. with `runZGrab2BatchLib()` and `ParseDomain()`) actually correct?**
  _`processProtocol()` has 2 INFERRED edges - model-reasoned connections that need verification._
- **Are the 2 inferred relationships involving `processDomainWithRetry()` (e.g. with `ParseDomain()` and `IP`) actually correct?**
  _`processDomainWithRetry()` has 2 INFERRED edges - model-reasoned connections that need verification._
- **What connects `github.com/cakrawala`, `reset-db.sh script`, `setup-env.sh script` to the rest of the system?**
  _5 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `DNS Resolver` be split into smaller, more focused modules?**
  _Cohesion score 0.13548387096774195 - nodes in this community are weakly interconnected._
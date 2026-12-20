# Graph Report - .  (2026-08-30)

## Corpus Check
- cluster-only mode — file stats not available

## Summary
- 280 nodes · 558 edges · 22 communities (17 shown, 5 thin omitted)
- Extraction: 86% EXTRACTED · 14% INFERRED · 0% AMBIGUOUS · INFERRED: 77 edges (avg confidence: 0.8)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `f97a6e59`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- main.go
- Pool
- main_test.go
- main.go
- Parse
- ingestWorker
- Enricher
- main_test.go
- main_test.go
- runZGrab2BatchLib
- parser_test.go
- main.go
- domain.go
- envInt
- CLAUDE.md
- parser.go
- service.go
- migrate.sh script
- Host
- setup-env.sh
- Batch
- github.com/cakrawala

## God Nodes (most connected - your core abstractions)
1. `Pool` - 31 edges
2. `Parse()` - 20 edges
3. `worker()` - 15 edges
4. `processProtocol()` - 13 edges
5. `processDomainWithRetry()` - 13 edges
6. `main()` - 12 edges
7. `ingestWorker()` - 12 edges
8. `statsCounter` - 12 edges
9. `parsePorts()` - 11 edges
10. `NewPool()` - 11 edges

## Surprising Connections (you probably didn't know these)
- `main()` --calls--> `Parse()`  [INFERRED]
  cmd/api/main.go → internal/query/parser.go
- `handleSearch()` --calls--> `Parse()`  [INFERRED]
  cmd/api/main.go → internal/query/parser.go
- `main()` --calls--> `NewPool()`  [INFERRED]
  cmd/grabber/main.go → internal/db/pool.go
- `main()` --calls--> `Parse()`  [INFERRED]
  cmd/grabber/main.go → internal/query/parser.go
- `TestUpsertServiceReplacesOldProtocol()` --calls--> `NewPool()`  [INFERRED]
  cmd/grabber/upsertservice_test.go → internal/db/pool.go

## Import Cycles
- None detected.

## Communities (22 total, 5 thin omitted)

### Community 0 - "main.go"
Cohesion: 0.14
Nodes (22): Addr, createDNSResolver(), filterNewDomains(), filterRecentlyProcessed(), Context, Mutex, statsCounter, Time (+14 more)

### Community 1 - "Pool"
Cohesion: 0.13
Nodes (19): BatchResults, CancelFunc, Context, handleDomainDetail(), handleDomains(), handleHealth(), handleHost(), handleSearch() (+11 more)

### Community 2 - "main_test.go"
Cohesion: 0.17
Nodes (26): extractBannerData(), extractHTMLTitle(), extractSoftwareFromBanner(), extractTLSInfo(), getDefaultPort(), getProtocolsToScan(), T, TestExtractBannerDataEmptyData() (+18 more)

### Community 3 - "main.go"
Cohesion: 0.16
Nodes (23): fetchSecurityTxt(), getOrCreateHostAndService(), getTargets(), Context, WaitGroup, isDomainName(), main(), processProtocol() (+15 more)

### Community 4 - "Parse"
Cohesion: 0.18
Nodes (19): Parse(), T, TestBuildSQLASN(), TestBuildSQLCityAndVersionUseILIKE(), TestBuildSQLMultipleConditionsOrderAndPlaceholders(), TestBuildSQLNoConditions(), TestBuildSQLSingleCondition(), TestParseCountryUppercased() (+11 more)

### Community 5 - "ingestWorker"
Cohesion: 0.15
Nodes (12): getTargets(), Batch, Context, Mutex, statsCounter, Time, WaitGroup, ingestWorker() (+4 more)

### Community 6 - "Enricher"
Cohesion: 0.18
Nodes (15): B, Enricher, GeoData, ipinfoRecord, NewEnricher(), parseASN(), BenchmarkEnrich(), T (+7 more)

### Community 7 - "main_test.go"
Cohesion: 0.25
Nodes (18): parseHostIDs(), parsePorts(), T, TestParseHostIDs(), TestParseHostIDsEmpty(), TestParseHostIDsInvalid(), TestParseHostIDsTrimsWhitespace(), TestParsePortsCommaList() (+10 more)

### Community 8 - "main_test.go"
Cohesion: 0.26
Nodes (14): ipToLockID(), parseRecordTypes(), readDomains(), T, TestIPToLockIDDeterministic(), TestIPToLockIDDiffersAcrossIPs(), TestNullInt64(), TestNullString() (+6 more)

### Community 9 - "runZGrab2BatchLib"
Cohesion: 0.31
Nodes (9): convertScanResult(), getZGrab2Scanner(), Context, runZGrab2BatchLib(), scanTargetWithZGrab2(), ZGrabResult, ScanFlags, Scanner (+1 more)

### Community 10 - "parser_test.go"
Cohesion: 0.36
Nodes (9): T, TestIsSecondLevelTLD(), TestIsUSStateCode(), TestParseDomainBasic(), TestParseDomainMultiLevelSubdomain(), TestParseDomainNil(), TestParseDomainNormalizesCaseAndWhitespace(), TestParseDomainSecondLevelTLDs() (+1 more)

### Community 11 - "main.go"
Cohesion: 0.39
Nodes (7): apply(), Context, main(), migrationFiles(), migrationsDir(), run(), Conn

### Community 12 - "domain.go"
Cohesion: 0.36
Nodes (7): Host, Time, BaseDomain, BaseDomainWithSubdomains, HostDetail, Subdomain, Service

### Community 13 - "envInt"
Cohesion: 0.57
Nodes (6): envInt(), T, TestEnvIntDefault(), TestEnvIntInvalidFallsBackToDefault(), TestEnvIntNonPositiveFallsBackToDefault(), TestEnvIntValid()

### Community 14 - "CLAUDE.md"
Cohesion: 0.40
Nodes (5): GeoIP Enrichment, Scan Pipeline, Query Language, README, VERIFICATION_SUMMARY

### Community 15 - "parser.go"
Cohesion: 0.70
Nodes (4): ParsedDomain, isSecondLevelTLD(), isUSStateCode(), ParseDomain()

### Community 16 - "service.go"
Cohesion: 0.67
Nodes (3): Time, Service, ServiceResult

## Knowledge Gaps
- **5 isolated node(s):** `setup-env.sh script`, `DATABASE_URL`, `VERIFICATION_SUMMARY`, `github.com/cakrawala`, `ipinfoRecord`
  These have ≤1 connection - possible missing edges or undocumented components.
- **5 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Pool` connect `Pool` to `main.go`, `main.go`, `ingestWorker`?**
  _High betweenness centrality (0.299) - this node is a cross-community bridge._
- **Why does `Parse()` connect `Parse` to `main.go`, `Pool`, `main.go`, `ingestWorker`?**
  _High betweenness centrality (0.161) - this node is a cross-community bridge._
- **Why does `main()` connect `main.go` to `main_test.go`, `Pool`, `Parse`, `Enricher`?**
  _High betweenness centrality (0.125) - this node is a cross-community bridge._
- **Are the 17 inferred relationships involving `Parse()` (e.g. with `handleSearch()` and `main()`) actually correct?**
  _`Parse()` has 17 INFERRED edges - model-reasoned connections that need verification._
- **What connects `setup-env.sh script`, `DATABASE_URL`, `VERIFICATION_SUMMARY` to the rest of the system?**
  _5 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `main.go` be split into smaller, more focused modules?**
  _Cohesion score 0.1425287356321839 - nodes in this community are weakly interconnected._
- **Should `Pool` be split into smaller, more focused modules?**
  _Cohesion score 0.1330049261083744 - nodes in this community are weakly interconnected._
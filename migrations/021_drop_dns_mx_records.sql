-- Migration: Drop unused dns_mx_records table
--
-- dns_mx_records (added in 018_add_dns_mx_records.sql) was superseded before
-- any code ever read or wrote it: 019_cleanup_dns_record_columns.sql unified
-- MX data into dns_records.record_target/record_priority instead, and the
-- resolver stores MX entries there (record_type = 'MX'). No Go code
-- references dns_mx_records, mx_id, preference, or exchange.

DROP TABLE IF EXISTS dns_mx_records;

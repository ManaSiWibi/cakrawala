-- Migration: Add http_body_raw column to services table
-- This column stores the raw HTTP response body for HTTP/HTTPS services

ALTER TABLE services ADD COLUMN IF NOT EXISTS http_body_raw TEXT;

-- Note: No index needed for http_body_raw as it's typically used for full-text search
-- or retrieval of specific services, not for filtering/joining


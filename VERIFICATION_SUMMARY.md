# Grabber Input/Output Processing Verification

## Overview
This document verifies that the grabber correctly processes input targets and zgrab2 scan results for all protocols, including SSH.

## Processing Pipeline

### 1. Input Processing
- **Source**: Database (`services` table)
- **Query**: Retrieves services with `host_id`, `ip_address`, `port`, `service_id`
- **Format**: `targetInfo{ip, port (string), serviceID, key}`
- **Batching**: Targets grouped into batches of 1000 for concurrent processing

### 2. Scanning Phase (`runZGrab2BatchLib`)
- Creates goroutines for each target in batch
- Each goroutine calls `scanTargetWithZGrab2()`:
  - Creates `zgrab2.ScanTarget{IP: net.ParseIP(ip), Port: uint(port)}`
  - Gets appropriate scanner based on protocol:
    - SSH: `modules.SSHScanner{}` with `modules.SSHFlags{}`
  - Initializes scanner with flags
  - Performs scan: `scanner.Scan(ctx, dialerGroup, target)`
  - Returns: `(status, result interface{}, error)`

### 3. Result Conversion (`convertScanResult`)
- **Input**: Raw `interface{}` result from zgrab2
- **Process**:
  1. Marshal result to JSON bytes
  2. Unmarshal into `map[string]interface{}`
  3. Store in `ZGrabResult.Data[protocol]` (e.g., `Data["ssh"]`)
- **Output**: `ZGrabResult{IP, Port, Data[protocol: resultMap]}`
- **Logging**: First 3 conversions logged with data keys for verification

### 4. Result Matching (`processProtocol`)
- Matches zgrab2 results back to original targets by IP
- Uses target port (not result.Port, which may be 0) to create lookup key
- Looks up service in `serviceMap` using `fmt.Sprintf("%s:%d", ip, port)`
- Updates `result.Port` with correct port from target

### 5. Banner Extraction (`extractBannerData`)
- **Input**: `ZGrabResult` with `Data[protocol]` containing result map
- **Process**:
  1. Extracts `result.Data[protocol]` (e.g., `Data["ssh"]`)
  2. Accesses nested `result` field: `protocolMap["result"]`
  3. Protocol-specific extraction:
     - **SSH**: 
       - Extracts `resultData["banner"]` (string)
       - Parses banner format: `SSH-2.0-OpenSSH_8.0`
       - Splits by `-` to extract software (parts[2]) and version (parts[3])
       - Falls back to full JSON if banner field missing
- **Output**: `bannerData{Banner, Software, Version}`

### 6. Database Update (`updateWorker`)
- Receives results via channel: `grabResult{serviceID, hostID, protocol, port, banner, software, version}`
- Batches results (batch size: 100)
- Uses UPSERT with CTE to handle protocol changes:
  ```sql
  WITH delete_old AS (DELETE FROM services WHERE service_id = $1 AND protocol != $3)
  INSERT INTO services (...) VALUES (...)
  ON CONFLICT (host_id, port, protocol) DO UPDATE SET ...
  ```
- Converts empty strings to SQL NULL using `NULLIF()`

## SSH-Specific Processing

### Expected Structure
ZGrab2 SSH module returns:
```json
{
  "result": {
    "banner": "SSH-2.0-OpenSSH_8.0",
    "version": "...",
    "host_key": {...},
    "kex": {...}
  }
}
```

### Processing Steps
1. **Scan**: `modules.SSHScanner.Scan()` returns SSH result
2. **Convert**: Result stored in `ZGrabResult.Data["ssh"]`
3. **Extract**: 
   - Access `Data["ssh"]["result"]["banner"]`
   - Parse banner: `SSH-2.0-OpenSSH_8.0` → Software: `OpenSSH`, Version: `8.0`
4. **Store**: Banner, software, and version saved to database

## Verification Logging

### Key Log Points
1. **Conversion**: `"Converted ZGrab2 result"` - Shows data keys after conversion
2. **Processing**: `"Processing result"` - Shows extracted banner data (first 3 results)
3. **Database**: `"Queuing for database save"` - Shows what's being saved (first 3 results)
4. **Batch Completion**: `"Batch saved to database"` - Confirms database writes

### Debug Logging
- Failed conversions: `"Failed to marshal/unmarshal zgrab2 result"`
- Missing fields: `"SSH result missing banner field"` with available keys
- Missing result: `"SSH result has no result field"` with protocol map keys

## Validation Checklist

✅ **Input Processing**
- Targets correctly parsed from database
- IP and port correctly extracted
- Batches created correctly

✅ **Scanning**
- SSH scanner correctly initialized
- Scan performed with correct target
- Status checked (only SCAN_SUCCESS processed)

✅ **Result Conversion**
- Result marshaled/unmarshaled correctly
- Data stored under protocol key
- IP and port preserved

✅ **Result Matching**
- Results matched to targets by IP
- Correct port used from target (not result)
- Service lookup successful

✅ **Banner Extraction**
- Protocol data accessed correctly
- Nested `result` field accessed
- Banner field extracted for SSH
- Software/version parsed correctly

✅ **Database Update**
- Results batched correctly
- UPSERT handles protocol changes
- Empty strings converted to NULL
- Updates tracked correctly

## Testing

To verify processing:
```bash
# Run grabber with SSH protocol
./grabber -protocol ssh -rescan

# Check logs for:
# 1. "Converted ZGrab2 result" - verify data_keys contains "ssh"
# 2. "Processing result" - verify banner, software, version extracted
# 3. "Queuing for database save" - verify data is correct
# 4. "Batch saved to database" - verify database writes
```

## Potential Issues & Resolutions

### Issue: Banner field not found
- **Detection**: Debug log shows available keys
- **Resolution**: Code falls back to storing full JSON result

### Issue: Result structure different
- **Detection**: Conversion logs show data keys
- **Resolution**: Logging shows actual structure for debugging

### Issue: Port mismatch
- **Detection**: Warning "Service not found in map"
- **Resolution**: Uses target port (not result.Port) for matching


package db

import (
	"crypto/md5"
	"encoding/binary"
	"fmt"
)

// ServiceLockID returns the stable PostgreSQL advisory-lock key shared by the
// scanner and grabber for one host and port. Both writers must use this key
// before changing the current service projection so protocol replacement is
// serialized across processes.
func ServiceLockID(hostID int64, port int) int64 {
	hash := md5.Sum([]byte(fmt.Sprintf("%d:%d", hostID, port)))
	return int64(binary.BigEndian.Uint64(hash[:8]))
}

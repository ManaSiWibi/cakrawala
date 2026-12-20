package db

import (
	"context"
	"fmt"
)

// serviceWriteGenerationSequence is the sequence backing
// services.write_generation. Each scanner/grabber run claims one token
// up front; every service write then refuses to overwrite a row written by a
// newer token, so a delayed older run can never clobber a newer observation.
const serviceWriteGenerationSequence = "service_write_generation_seq"

// NextServiceWriteGeneration allocates the next monotonically increasing
// service write-generation token from the database sequence. It is safe to
// call concurrently: pg sequences hand out distinct values to every caller.
func (p *Pool) NextServiceWriteGeneration(ctx context.Context) (int64, error) {
	var generation int64
	if err := p.pool.QueryRow(ctx, "SELECT nextval($1)",
		serviceWriteGenerationSequence,
	).Scan(&generation); err != nil {
		return 0, fmt.Errorf("allocate service write generation: %w", err)
	}
	return generation, nil
}

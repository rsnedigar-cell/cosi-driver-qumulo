package csidriver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strconv"
	"strings"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// fileSystemStatsPath is Core's documented filesystem-statistics endpoint. It
// has no trailing slash, unlike Core's collection endpoints.
const fileSystemStatsPath = "/v1/file-system"

type physicalClusterCapacityBackend interface {
	ClusterCapacity(context.Context) (ClusterCapacity, error)
}

type quotaReaderBackend interface {
	GetQuota(context.Context, string) (*qumulo.Quota, error)
}

type qumuloClusterCapacityProbe struct {
	driver *Driver
}

func newQumuloClusterCapacityProbe(d *Driver) *qumuloClusterCapacityProbe {
	return &qumuloClusterCapacityProbe{driver: d}
}

func (p *qumuloClusterCapacityProbe) GetClusterCapacity(ctx context.Context, topologyKey string) (ClusterCapacity, error) {
	return p.GetClusterCapacityForSelection(ctx, capacitySelection{topologyKey: topologyKey, probeKey: topologyKey})
}

// GetClusterCapacityForSelection resolves physical and accessible capacity for
// the exact normalized request. There is no configured topology-to-array map,
// so a non-empty topology is answered honestly as unavailable rather than
// silently querying an arbitrary default array.
func (p *qumuloClusterCapacityProbe) GetClusterCapacityForSelection(ctx context.Context, selection capacitySelection) (ClusterCapacity, error) {
	if p == nil || p.driver == nil || p.driver.connector == nil {
		return ClusterCapacity{}, errors.New("Qumulo capacity probe is not configured")
	}
	if len(selection.topologySegments) > 0 || selection.topologyKey != "" {
		return ClusterCapacity{}, nil
	}
	cfg := p.driver.cfg
	endpoint, restPort := cfg.Endpoint, cfg.RESTPort
	if selection.hasOptions {
		endpoint, restPort = selection.options.Endpoint, selection.options.RESTPort
	}
	if strings.TrimSpace(endpoint) == "" {
		return ClusterCapacity{}, errors.New("capacity request must select a Qumulo array")
	}
	backend, err := p.driver.connector.Connect(ctx, endpoint, restPort, nil)
	if err != nil {
		return ClusterCapacity{}, err
	}
	physical, ok := backend.(physicalClusterCapacityBackend)
	if !ok {
		return ClusterCapacity{}, errors.New("storage backend cannot report cluster capacity")
	}
	capacity, err := physical.ClusterCapacity(ctx)
	if err != nil {
		return ClusterCapacity{}, err
	}
	// The production backend contract always reports physical usage (possibly
	// derived from total-free), including a known zero.
	capacity.UsedBytesSet = true
	if !selection.hasOptions {
		return capacity, nil
	}

	basePath := path.Dir(selection.options.FSPath)
	attrs, err := backend.FileAttributes(ctx, basePath)
	if isCapacityNotFound(err) {
		// A base that has not been created yet cannot carry a base quota.
		return capacity, nil
	}
	if err != nil {
		return ClusterCapacity{}, fmt.Errorf("inspect capacity base %q: %w", basePath, err)
	}
	if attrs == nil || attrs.ID == "" {
		return ClusterCapacity{}, fmt.Errorf("capacity base %q has no stable directory identity", basePath)
	}
	quotas, ok := backend.(quotaReaderBackend)
	if !ok {
		return ClusterCapacity{}, errors.New("storage backend cannot read accessible quota capacity")
	}
	quota, err := quotas.GetQuota(ctx, attrs.ID)
	if isCapacityNotFound(err) {
		return capacity, nil
	}
	if err != nil {
		return ClusterCapacity{}, fmt.Errorf("read capacity base quota: %w", err)
	}
	if quota == nil || quota.Limit < 0 {
		return ClusterCapacity{}, errors.New("capacity base quota is invalid")
	}
	aggregates, err := backend.SnapshotAggregates(ctx, attrs.ID, "")
	if err != nil {
		return ClusterCapacity{}, fmt.Errorf("measure capacity base usage: %w", err)
	}
	if !aggregates.HasCapacity || aggregates.Capacity < 0 {
		return ClusterCapacity{}, errors.New("capacity base usage is unavailable")
	}
	used := uint64(aggregates.Capacity)
	limit := uint64(quota.Limit)
	var headroom uint64
	if used < limit {
		headroom = limit - used
	}
	if headroom < capacity.FreeBytes {
		capacity.FreeBytes = headroom
	}
	if capacity.MaxVolumeBytes == 0 || headroom < capacity.MaxVolumeBytes {
		capacity.MaxVolumeBytes = headroom
	}
	return capacity, nil
}

func isCapacityNotFound(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errVolumeNotFound) {
		return true
	}
	api, ok := qumulo.AsAPIError(err)
	return ok && api.IsNotFound()
}

// ClusterCapacity implements the production Core filesystem-capacity read.
// Core documents total_size_bytes and free_size_bytes as decimal strings and
// reports no used size, so usage is derived. The shorter aliases are accepted
// only as a fallback and never override the documented fields.
func (b *qumuloBackend) ClusterCapacity(ctx context.Context) (ClusterCapacity, error) {
	if b == nil || b.conn == nil {
		return ClusterCapacity{}, errors.New("Qumulo connection is unavailable")
	}
	var fields map[string]json.RawMessage
	if _, err := b.conn.DoJSON(ctx, http.MethodGet, fileSystemStatsPath, nil, nil, nil, &fields); err != nil {
		return ClusterCapacity{}, err
	}
	total, found, err := capacityJSONField(fields, "total_size_bytes", "total_bytes", "total", "capacity_bytes", "capacity")
	if err != nil || !found {
		return ClusterCapacity{}, errors.New("Qumulo filesystem capacity total is unavailable")
	}
	free, found, err := capacityJSONField(fields, "free_size_bytes", "free_bytes", "free", "available_bytes", "available")
	if err != nil || !found {
		return ClusterCapacity{}, errors.New("Qumulo filesystem free capacity is unavailable")
	}
	used, usedFound, err := capacityJSONField(fields, "used_bytes", "used", "usage_bytes")
	if err != nil {
		return ClusterCapacity{}, err
	}
	if !usedFound && free <= total {
		used, usedFound = total-free, true
	}
	return ClusterCapacity{TotalBytes: total, FreeBytes: free, UsedBytes: used, UsedBytesSet: usedFound}, nil
}

func capacityJSONField(fields map[string]json.RawMessage, names ...string) (uint64, bool, error) {
	for _, name := range names {
		raw, found := fields[name]
		if !found {
			continue
		}
		value, err := parseCapacityJSONUint(raw)
		return value, true, err
	}
	return 0, false, nil
}

func parseCapacityJSONUint(raw json.RawMessage) (uint64, error) {
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		var number json.Number
		if numberErr := json.Unmarshal(raw, &number); numberErr != nil {
			return 0, fmt.Errorf("invalid capacity value: %w", err)
		}
		text = number.String()
	}
	value, err := strconv.ParseUint(strings.TrimSpace(text), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid capacity value %q", text)
	}
	return value, nil
}

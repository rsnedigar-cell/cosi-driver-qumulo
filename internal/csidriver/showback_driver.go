package csidriver

import (
	"context"
	"strings"
)

// showbackVolumeContribution is the replaceable contribution of one stable
// signed volume ID. Aggregating contributions before Update prevents retries
// from double-counting and deleting one volume from erasing its siblings.
type showbackVolumeContribution struct {
	namespace    string
	tier         string
	quotaBytes   uint64
	usedBytes    uint64
	dualProtocol bool
}

func (d *Driver) showbackVolumeUsage(ctx context.Context, backend storageBackend, directoryID string) uint64 {
	if !d.cfg.ShowbackEnabled || backend == nil || directoryID == "" {
		return 0
	}
	aggregates, err := backend.SnapshotAggregates(ctx, directoryID, "")
	if err != nil || !aggregates.HasCapacity || aggregates.Capacity < 0 {
		if err != nil {
			d.log.Warn("could not refresh showback volume usage", "directory", directoryID, "err", err)
		}
		return 0
	}
	return uint64(aggregates.Capacity)
}

// recordShowbackVolume replaces the contribution of one volume. namespace is
// empty for a volume whose ID was issued while showback was off; a volume that
// this process already attributes then keeps its namespace.
func (d *Driver) recordShowbackVolume(volumeID, namespace string, quotaBytes int64, usedBytes uint64) {
	if d == nil || !d.cfg.ShowbackEnabled {
		return
	}
	volumeID = strings.TrimSpace(volumeID)
	if volumeID == "" {
		return
	}
	if quotaBytes < 0 {
		quotaBytes = 0
	}
	collector := d.ShowbackCollector()
	if collector == nil {
		return
	}
	d.showbackMu.Lock()
	defer d.showbackMu.Unlock()
	if d.showbackVolumes == nil {
		d.showbackVolumes = map[string]showbackVolumeContribution{}
	}
	existing, exists := d.showbackVolumes[volumeID]
	if namespace == "" {
		namespace = existing.namespace
	}
	if validateShowbackNamespace(namespace) != nil {
		return
	}
	if !exists && len(d.showbackVolumes) >= defaultMaxTrackedVolumes {
		d.log.Warn("showback volume contribution limit reached", "limit", defaultMaxTrackedVolumes)
		return
	}
	contribution := showbackVolumeContribution{
		namespace: namespace, tier: showbackDefaultTier,
		quotaBytes: uint64(quotaBytes), usedBytes: usedBytes,
	}
	d.showbackVolumes[volumeID] = contribution
	d.updateShowbackAggregateLocked(collector, namespace, contribution.tier)
}

func (d *Driver) removeShowbackVolume(volumeID string) {
	if d == nil || !d.cfg.ShowbackEnabled {
		return
	}
	collector := d.ShowbackCollector()
	if collector == nil {
		return
	}
	d.showbackMu.Lock()
	contribution, found := d.showbackVolumes[volumeID]
	if found {
		delete(d.showbackVolumes, volumeID)
	}
	if found {
		d.updateShowbackAggregateLocked(collector, contribution.namespace, contribution.tier)
	}
	d.showbackMu.Unlock()
	if found {
		collector.RemoveVolume(contribution.namespace, volumeID)
	}
}

// updateShowbackAggregateLocked recomputes one namespace/tier from the complete
// per-volume snapshot. The caller holds showbackMu.
func (d *Driver) updateShowbackAggregateLocked(collector *ShowbackCollector, namespace, tier string) {
	record := ShowbackRecord{Namespace: namespace, Tier: tier}
	for _, contribution := range d.showbackVolumes {
		if contribution.namespace != namespace || contribution.tier != tier {
			continue
		}
		record.VolumeCount++
		record.QuotaBytes = saturatingAddUint64(record.QuotaBytes, contribution.quotaBytes)
		record.UsedBytes = saturatingAddUint64(record.UsedBytes, contribution.usedBytes)
		if contribution.dualProtocol {
			record.DualProtocolCount++
		}
	}
	if record.VolumeCount == 0 {
		collector.RemoveNamespaceTier(namespace, tier)
		return
	}
	if err := collector.Update(record); err != nil {
		d.log.Warn("could not update showback aggregate", "namespace", namespace, "tier", tier, "err", err)
	}
}

package permissioncache

import (
	"sync/atomic"
	"time"
)

func (c *Cache) recordRejection(notice Notice, cause error) error {
	if c.metrics != nil {
		atomic.AddUint64(&c.metrics.RejectedNotices, 1)
	}
	if c.logger != nil {
		c.logger.Warnf("permissioncache: rejected invalidation notice id=%q source=%q scope=%q: %v",
			notice.ID, notice.Source, notice.Scope, cause)
	}

	now := time.Now()
	if c.now != nil {
		now = c.now()
	}

	record := RejectionRecord{
		At:       now,
		NoticeID: notice.ID,
		Source:   notice.Source,
		Scope:    string(notice.Scope),
		Reason:   cause.Error(),
	}
	c.rejectionMu.Lock()
	c.rejections = append(c.rejections, record)
	limit := c.rejectionLimit
	if limit <= 0 {
		limit = DefaultRejectionBuffer
	}
	if len(c.rejections) > limit {
		c.rejections = c.rejections[len(c.rejections)-limit:]
	}
	c.rejectionMu.Unlock()
	return cause
}

// Rejections returns a copy of the most recent rejection records.
func (c *Cache) Rejections() []RejectionRecord {
	c.rejectionMu.Lock()
	defer c.rejectionMu.Unlock()
	result := make([]RejectionRecord, len(c.rejections))
	copy(result, c.rejections)
	return result
}

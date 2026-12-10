package permissioncache

import "time"

const (
	// DefaultMaxEntries is the hard entry limit used when a caller does not
	// provide a positive limit.
	DefaultMaxEntries = 100000

	// DefaultNoticeHistory bounds remembered notification IDs.
	DefaultNoticeHistory = 4096

	// DefaultRejectionBuffer bounds the recent rejection records kept in memory.
	DefaultRejectionBuffer = 128
)

// Logger is the minimal logging boundary used for observable rejections.
type Logger interface {
	Warnf(format string, args ...interface{})
}

type noopLogger struct{}

func (noopLogger) Warnf(string, ...interface{}) {}

// Config is the resolved cache configuration.
type Config struct {
	MaxEntries     int
	Validator      NoticeValidator
	Logger         Logger
	Now            func() time.Time
	Metrics        *Metrics
	NoticeHistory  int
	RejectionLimit int
}

// Option configures a Cache.
type Option func(*Config)

// WithMaxEntries sets the hard maximum number of decision entries.
func WithMaxEntries(maxEntries int) Option {
	return func(config *Config) {
		if maxEntries > 0 {
			config.MaxEntries = maxEntries
		}
	}
}

// WithNoticeValidator authenticates and authorizes externally delivered notices.
func WithNoticeValidator(validator NoticeValidator) Option {
	return func(config *Config) {
		config.Validator = validator
	}
}

// WithLogger receives warning logs for rejected, duplicate, and out-of-order notices.
func WithLogger(logger Logger) Option {
	return func(config *Config) {
		config.Logger = logger
	}
}

// WithClock injects the clock used for TTL and approximate LRU timestamps.
func WithClock(now func() time.Time) Option {
	return func(config *Config) {
		if now != nil {
			config.Now = now
		}
	}
}

// WithMetrics supplies an externally owned metrics object.
func WithMetrics(metrics *Metrics) Option {
	return func(config *Config) {
		if metrics != nil {
			config.Metrics = metrics
		}
	}
}

// WithNoticeHistory bounds deduplication state for notification IDs.
func WithNoticeHistory(size int) Option {
	return func(config *Config) {
		if size > 0 {
			config.NoticeHistory = size
		}
	}
}

// WithRejectionBuffer bounds the retained rejection records.
func WithRejectionBuffer(size int) Option {
	return func(config *Config) {
		if size > 0 {
			config.RejectionLimit = size
		}
	}
}

func defaultConfig(maxEntries int) Config {
	return Config{
		MaxEntries:     maxEntries,
		NoticeHistory:  DefaultNoticeHistory,
		RejectionLimit: DefaultRejectionBuffer,
	}
}

package prommetrics

import (
	"net/http"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const namespace = "fence"

var (
	GatewayStage = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace, Name: "gateway_stage_seconds", Help: "Sampled gateway stage latency by configured site and inbound protocol.",
		Buckets: prometheus.ExponentialBuckets(0.000001, 4, 14),
	}, []string{"site", "protocol", "stage"})
	RequestSize = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace, Name: "gateway_body_bytes", Help: "Sampled size of buffered request bodies.",
		Buckets: []float64{0, 1024, 4096, 16384, 65536, 262144, 1048576, 8388608, 33554432},
	}, []string{"site", "protocol"})
	LogWait        = prometheus.NewHistogram(prometheus.HistogramOpts{Namespace: namespace, Name: "log_queue_wait_seconds", Help: "Time blocked by a full gateway log queue.", Buckets: prometheus.ExponentialBuckets(0.000001, 4, 13)})
	LogCommit      = prometheus.NewHistogram(prometheus.HistogramOpts{Namespace: namespace, Name: "log_batch_commit_seconds", Help: "Time to commit each log batch, including failed attempts.", Buckets: prometheus.ExponentialBuckets(0.00001, 4, 12)})
	LogPending     = prometheus.NewGauge(prometheus.GaugeOpts{Namespace: namespace, Name: "log_pending", Help: "Gateway log records awaiting commit."})
	LogEnqueued    = prometheus.NewCounter(prometheus.CounterOpts{Namespace: namespace, Name: "log_enqueued_total", Help: "Gateway log records queued."})
	LogCommitted   = prometheus.NewCounter(prometheus.CounterOpts{Namespace: namespace, Name: "log_committed_total", Help: "Gateway log records committed."})
	LogRejected    = prometheus.NewCounter(prometheus.CounterOpts{Namespace: namespace, Name: "log_rejected_total", Help: "Gateway log records rejected before enqueue."})
	LogWriteErrors = prometheus.NewCounter(prometheus.CounterOpts{Namespace: namespace, Name: "log_write_errors_total", Help: "Failed batch attempts; rows retained for retry."})
	LogBatches     = prometheus.NewCounter(prometheus.CounterOpts{Namespace: namespace, Name: "log_batches_total", Help: "Committed gateway log batches."})
	once           sync.Once
	registry       *prometheus.Registry

	HTTPRequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "http_requests_total",
			Help:      "HTTP requests processed.",
		},
		[]string{"service", "method", "path", "status"},
	)
	HTTPRequestDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: namespace,
			Name:      "http_request_duration_seconds",
			Help:      "HTTP request latency in seconds.",
			Buckets:   prometheus.DefBuckets,
		},
		[]string{"service", "method", "path"},
	)

	GatewayConnectionsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "gateway_connections_total",
			Help:      "Proxy connections handled by waf-gateway (by outcome).",
		},
		[]string{"outcome"},
	)
	GatewayWAFDecisionsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "gateway_waf_decisions_total",
			Help:      "WAF rule evaluations with a matching rule.",
		},
		[]string{"action"},
	)
	GatewayMalwareScansTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "gateway_malware_scans_total",
			Help:      "Malware scan attempts on request bodies.",
		},
		[]string{"result", "source"},
	)

	DBRowsTotal = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: namespace,
			Name:      "db_rows_total",
			Help:      "Rows in FESS database tables.",
		},
		[]string{"table"},
	)
	DBEventsLastHour = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: namespace,
			Name:      "db_events_last_hour",
			Help:      "Event counts in the last hour from database.",
		},
		[]string{"stream"},
	)
)

func Registry() *prometheus.Registry {
	initRegistry()
	return registry
}

func initRegistry() {
	once.Do(func() {
		registry = prometheus.NewRegistry()
		registry.MustRegister(collectors.NewGoCollector())
		registry.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
		registry.MustRegister(
			GatewayStage, RequestSize, LogWait, LogCommit,
			LogPending, LogEnqueued, LogCommitted, LogRejected, LogWriteErrors, LogBatches,
			HTTPRequestsTotal,
			HTTPRequestDuration,
			GatewayConnectionsTotal,
			GatewayWAFDecisionsTotal,
			GatewayMalwareScansTotal,
			DBRowsTotal,
			DBEventsLastHour,
		)
	})
}

func Handler() http.Handler {
	initRegistry()
	return promhttp.HandlerFor(registry, promhttp.HandlerOpts{})
}

func RecordGatewayOutcome(outcome string) {
	if outcome == "" {
		outcome = "unknown"
	}
	GatewayConnectionsTotal.WithLabelValues(outcome).Inc()
}

func RecordGatewayWAF(action string) {
	if action == "" {
		action = "unknown"
	}
	GatewayWAFDecisionsTotal.WithLabelValues(action).Inc()
}

func RecordGatewayMalwareScan(clean bool, source string) {
	result := "clean"
	if !clean {
		result = "not_clean"
	}
	if source == "" {
		source = "unknown"
	}
	GatewayMalwareScansTotal.WithLabelValues(result, source).Inc()
}

package metrics

import (
	"fmt"
	"strings"
	"sync/atomic"
)

// Registry holds lock-free atomic counters and gauges for the backend.
type Registry struct {
	// Listeners
	ListenersCreated    atomic.Int64
	ListenersDeleted    atomic.Int64
	ListenersExpired    atomic.Int64
	ListenerCollisions         atomic.Int64
	ListenerBindErrors         atomic.Int64
	DegradedListenersRecovered atomic.Int64
	ActiveListenersTCP         atomic.Int64
	ActiveListenersUDP         atomic.Int64
	ActiveListenersHTTP        atomic.Int64
	ActiveListenersHTTPPlain   atomic.Int64
	ActiveListenersDNS         atomic.Int64
	ActiveListenersQUIC        atomic.Int64

	// Connections & rate/source filtering
	ConnectionsAccepted atomic.Int64
	ConnectionsActive   atomic.Int64
	ConnectionsRejected atomic.Int64
	SourceRejected      atomic.Int64
	RateLimited         atomic.Int64

	// Handshakes & sessions
	PendingHandshakes      atomic.Int64
	HandshakesOK           atomic.Int64
	HandshakesFailed       atomic.Int64
	ResumesOK              atomic.Int64
	ResumesFailed          atomic.Int64
	ReplayRejected         atomic.Int64
	TenantMismatchRejected atomic.Int64
	ActiveSessions         atomic.Int64
	SessionsExpired        atomic.Int64
	HTTPSPollsActive       atomic.Int64

	// Frames & protocol health
	FramesReceived  atomic.Int64
	FramesSent      atomic.Int64
	MalformedInputs atomic.Int64
	SlowClientDrops atomic.Int64

	// Multiplexed streams (ephemeral, non-WAL)
	ActiveStreams atomic.Int64
	StreamsOpened atomic.Int64
	StreamsReset  atomic.Int64
	StreamBytesRx atomic.Int64
	StreamBytesTx atomic.Int64

	// Tasks, results & memory/queue backpressure
	TasksSubmitted       atomic.Int64
	TasksDelivered       atomic.Int64
	TasksAcked           atomic.Int64
	TasksCompleted       atomic.Int64
	ResultsDeduplicated  atomic.Int64
	BackpressureRejected atomic.Int64
	QueuedTasks            atomic.Int64
	QueuedBytes            atomic.Int64
	RetainedCompletedTasks atomic.Int64
	RetainedCompletedBytes atomic.Int64
	CompletedTasksPruned   atomic.Int64

	// DNS & UDP reassembly
	DNSReassemblyEntries atomic.Int64
	DNSReassemblyBytes   atomic.Int64
	DNSReassemblyDropped atomic.Int64
	UDPReassemblyEntries atomic.Int64
	UDPReassemblyBytes   atomic.Int64
	UDPReassemblyDropped atomic.Int64

	// Control plane
	ControlRequests    atomic.Int64
	ControlAuthFailed  atomic.Int64
	ControlRateLimited atomic.Int64

	// Storage & audit
	WALCommits       atomic.Int64
	WALBytesWritten  atomic.Int64
	WALTruncations   atomic.Int64
	SnapshotsWritten atomic.Int64
	AuditRecords         atomic.Int64
	AuditRotations       atomic.Int64
	AuditInMemoryRecords atomic.Int64
	AuditCheckpoints     atomic.Int64
}

func NewRegistry() *Registry {
	return &Registry{}
}

// Snapshot is a JSON-serializable point-in-time view of all metrics.
type Snapshot struct {
	ListenersCreated       int64 `json:"listeners_created"`
	ListenersDeleted       int64 `json:"listeners_deleted"`
	ListenersExpired       int64 `json:"listeners_expired"`
	ListenerCollisions         int64 `json:"listener_collisions"`
	ListenerBindErrors         int64 `json:"listener_bind_errors"`
	DegradedListenersRecovered int64 `json:"degraded_listeners_recovered"`
	ActiveListenersTCP         int64 `json:"active_listeners_tcp"`
	ActiveListenersUDP         int64 `json:"active_listeners_udp"`
	ActiveListenersHTTPS       int64 `json:"active_listeners_https"`
	ActiveListenersHTTPPlain   int64 `json:"active_listeners_http"`
	ActiveListenersDNS         int64 `json:"active_listeners_dns"`
	ActiveListenersQUIC        int64 `json:"active_listeners_quic"`
	ConnectionsAccepted    int64 `json:"connections_accepted"`
	ConnectionsActive      int64 `json:"connections_active"`
	ConnectionsRejected    int64 `json:"connections_rejected"`
	SourceRejected         int64 `json:"source_rejected"`
	RateLimited            int64 `json:"rate_limited"`
	PendingHandshakes      int64 `json:"pending_handshakes"`
	HandshakesOK           int64 `json:"handshakes_ok"`
	HandshakesFailed       int64 `json:"handshakes_failed"`
	ResumesOK              int64 `json:"resumes_ok"`
	ResumesFailed          int64 `json:"resumes_failed"`
	ReplayRejected         int64 `json:"replay_rejected"`
	TenantMismatchRejected int64 `json:"tenant_mismatch_rejected"`
	ActiveSessions         int64 `json:"active_sessions"`
	SessionsExpired        int64 `json:"sessions_expired"`
	HTTPSPollsActive       int64 `json:"https_polls_active"`
	FramesReceived         int64 `json:"frames_received"`
	FramesSent             int64 `json:"frames_sent"`
	MalformedInputs        int64 `json:"malformed_inputs"`
	SlowClientDrops        int64 `json:"slow_client_drops"`
	ActiveStreams          int64 `json:"active_streams"`
	StreamsOpened          int64 `json:"streams_opened"`
	StreamsReset           int64 `json:"streams_reset"`
	StreamBytesRx          int64 `json:"stream_bytes_rx"`
	StreamBytesTx          int64 `json:"stream_bytes_tx"`
	TasksSubmitted         int64 `json:"tasks_submitted"`
	TasksDelivered         int64 `json:"tasks_delivered"`
	TasksAcked             int64 `json:"tasks_acked"`
	TasksCompleted         int64 `json:"tasks_completed"`
	ResultsDeduplicated    int64 `json:"results_deduplicated"`
	BackpressureRejected   int64 `json:"backpressure_rejected"`
	QueuedTasks            int64 `json:"queued_tasks"`
	QueuedBytes            int64 `json:"queued_bytes"`
	RetainedCompletedTasks int64 `json:"retained_completed_tasks"`
	RetainedCompletedBytes int64 `json:"retained_completed_bytes"`
	CompletedTasksPruned   int64 `json:"completed_tasks_pruned"`
	DNSReassemblyEntries   int64 `json:"dns_reassembly_entries"`
	DNSReassemblyBytes     int64 `json:"dns_reassembly_bytes"`
	DNSReassemblyDropped   int64 `json:"dns_reassembly_dropped"`
	UDPReassemblyEntries   int64 `json:"udp_reassembly_entries"`
	UDPReassemblyBytes     int64 `json:"udp_reassembly_bytes"`
	UDPReassemblyDropped   int64 `json:"udp_reassembly_dropped"`
	ControlRequests        int64 `json:"control_requests"`
	ControlAuthFailed      int64 `json:"control_auth_failed"`
	ControlRateLimited     int64 `json:"control_rate_limited"`
	WALCommits             int64 `json:"wal_commits"`
	WALBytesWritten        int64 `json:"wal_bytes_written"`
	WALTruncations         int64 `json:"wal_truncations"`
	SnapshotsWritten       int64 `json:"snapshots_written"`
	AuditRecords           int64 `json:"audit_records"`
	AuditRotations         int64 `json:"audit_rotations"`
	AuditInMemoryRecords   int64 `json:"audit_in_memory_records"`
	AuditCheckpoints       int64 `json:"audit_checkpoints"`
}

func (r *Registry) Snapshot() Snapshot {
	return Snapshot{
		ListenersCreated:       r.ListenersCreated.Load(),
		ListenersDeleted:       r.ListenersDeleted.Load(),
		ListenersExpired:       r.ListenersExpired.Load(),
		ListenerCollisions:         r.ListenerCollisions.Load(),
		ListenerBindErrors:         r.ListenerBindErrors.Load(),
		DegradedListenersRecovered: r.DegradedListenersRecovered.Load(),
		ActiveListenersTCP:         r.ActiveListenersTCP.Load(),
		ActiveListenersUDP:         r.ActiveListenersUDP.Load(),
		ActiveListenersHTTPS:       r.ActiveListenersHTTP.Load(),
		ActiveListenersHTTPPlain:   r.ActiveListenersHTTPPlain.Load(),
		ActiveListenersDNS:         r.ActiveListenersDNS.Load(),
		ActiveListenersQUIC:        r.ActiveListenersQUIC.Load(),
		ConnectionsAccepted:    r.ConnectionsAccepted.Load(),
		ConnectionsActive:      r.ConnectionsActive.Load(),
		ConnectionsRejected:    r.ConnectionsRejected.Load(),
		SourceRejected:         r.SourceRejected.Load(),
		RateLimited:            r.RateLimited.Load(),
		PendingHandshakes:      r.PendingHandshakes.Load(),
		HandshakesOK:           r.HandshakesOK.Load(),
		HandshakesFailed:       r.HandshakesFailed.Load(),
		ResumesOK:              r.ResumesOK.Load(),
		ResumesFailed:          r.ResumesFailed.Load(),
		ReplayRejected:         r.ReplayRejected.Load(),
		TenantMismatchRejected: r.TenantMismatchRejected.Load(),
		ActiveSessions:         r.ActiveSessions.Load(),
		SessionsExpired:        r.SessionsExpired.Load(),
		HTTPSPollsActive:       r.HTTPSPollsActive.Load(),
		FramesReceived:         r.FramesReceived.Load(),
		FramesSent:             r.FramesSent.Load(),
		MalformedInputs:        r.MalformedInputs.Load(),
		SlowClientDrops:        r.SlowClientDrops.Load(),
		ActiveStreams:          r.ActiveStreams.Load(),
		StreamsOpened:          r.StreamsOpened.Load(),
		StreamsReset:           r.StreamsReset.Load(),
		StreamBytesRx:          r.StreamBytesRx.Load(),
		StreamBytesTx:          r.StreamBytesTx.Load(),
		TasksSubmitted:         r.TasksSubmitted.Load(),
		TasksDelivered:         r.TasksDelivered.Load(),
		TasksAcked:             r.TasksAcked.Load(),
		TasksCompleted:         r.TasksCompleted.Load(),
		ResultsDeduplicated:    r.ResultsDeduplicated.Load(),
		BackpressureRejected:   r.BackpressureRejected.Load(),
		QueuedTasks:            r.QueuedTasks.Load(),
		QueuedBytes:            r.QueuedBytes.Load(),
		RetainedCompletedTasks: r.RetainedCompletedTasks.Load(),
		RetainedCompletedBytes: r.RetainedCompletedBytes.Load(),
		CompletedTasksPruned:   r.CompletedTasksPruned.Load(),
		DNSReassemblyEntries:   r.DNSReassemblyEntries.Load(),
		DNSReassemblyBytes:     r.DNSReassemblyBytes.Load(),
		DNSReassemblyDropped:   r.DNSReassemblyDropped.Load(),
		UDPReassemblyEntries:   r.UDPReassemblyEntries.Load(),
		UDPReassemblyBytes:     r.UDPReassemblyBytes.Load(),
		UDPReassemblyDropped:   r.UDPReassemblyDropped.Load(),
		ControlRequests:        r.ControlRequests.Load(),
		ControlAuthFailed:      r.ControlAuthFailed.Load(),
		ControlRateLimited:     r.ControlRateLimited.Load(),
		WALCommits:             r.WALCommits.Load(),
		WALBytesWritten:        r.WALBytesWritten.Load(),
		WALTruncations:         r.WALTruncations.Load(),
		SnapshotsWritten:       r.SnapshotsWritten.Load(),
		AuditRecords:           r.AuditRecords.Load(),
		AuditRotations:         r.AuditRotations.Load(),
		AuditInMemoryRecords:   r.AuditInMemoryRecords.Load(),
		AuditCheckpoints:       r.AuditCheckpoints.Load(),
	}
}

// RenderPrometheus renders all metrics in Prometheus text exposition format.
func (r *Registry) RenderPrometheus() string {
	s := r.Snapshot()
	var b strings.Builder
	write := func(name, mtype string, val int64) {
		fmt.Fprintf(&b, "# TYPE conduit_%s %s\nconduit_%s %d\n", name, mtype, name, val)
	}
	write("listeners_created_total", "counter", s.ListenersCreated)
	write("listeners_deleted_total", "counter", s.ListenersDeleted)
	write("listeners_expired_total", "counter", s.ListenersExpired)
	write("listener_collisions_total", "counter", s.ListenerCollisions)
	write("listener_bind_errors_total", "counter", s.ListenerBindErrors)
	write("degraded_listeners_recovered_total", "counter", s.DegradedListenersRecovered)
	write("active_listeners_tcp", "gauge", s.ActiveListenersTCP)
	write("active_listeners_udp", "gauge", s.ActiveListenersUDP)
	write("active_listeners_https", "gauge", s.ActiveListenersHTTPS)
	write("active_listeners_http", "gauge", s.ActiveListenersHTTPPlain)
	write("active_listeners_dns", "gauge", s.ActiveListenersDNS)
	write("active_listeners_quic", "gauge", s.ActiveListenersQUIC)
	write("connections_accepted_total", "counter", s.ConnectionsAccepted)
	write("connections_active", "gauge", s.ConnectionsActive)
	write("connections_rejected_total", "counter", s.ConnectionsRejected)
	write("source_rejected_total", "counter", s.SourceRejected)
	write("rate_limited_total", "counter", s.RateLimited)
	write("pending_handshakes", "gauge", s.PendingHandshakes)
	write("handshakes_ok_total", "counter", s.HandshakesOK)
	write("handshakes_failed_total", "counter", s.HandshakesFailed)
	write("resumes_ok_total", "counter", s.ResumesOK)
	write("resumes_failed_total", "counter", s.ResumesFailed)
	write("replay_rejected_total", "counter", s.ReplayRejected)
	write("tenant_mismatch_rejected_total", "counter", s.TenantMismatchRejected)
	write("active_sessions", "gauge", s.ActiveSessions)
	write("sessions_expired_total", "counter", s.SessionsExpired)
	write("https_polls_active", "gauge", s.HTTPSPollsActive)
	write("frames_received_total", "counter", s.FramesReceived)
	write("frames_sent_total", "counter", s.FramesSent)
	write("malformed_inputs_total", "counter", s.MalformedInputs)
	write("slow_client_drops_total", "counter", s.SlowClientDrops)
	write("active_streams", "gauge", s.ActiveStreams)
	write("streams_opened_total", "counter", s.StreamsOpened)
	write("streams_reset_total", "counter", s.StreamsReset)
	write("stream_bytes_rx_total", "counter", s.StreamBytesRx)
	write("stream_bytes_tx_total", "counter", s.StreamBytesTx)
	write("tasks_submitted_total", "counter", s.TasksSubmitted)
	write("tasks_delivered_total", "counter", s.TasksDelivered)
	write("tasks_acked_total", "counter", s.TasksAcked)
	write("tasks_completed_total", "counter", s.TasksCompleted)
	write("results_deduplicated_total", "counter", s.ResultsDeduplicated)
	write("backpressure_rejected_total", "counter", s.BackpressureRejected)
	write("queued_tasks", "gauge", s.QueuedTasks)
	write("queued_bytes", "gauge", s.QueuedBytes)
	write("retained_completed_tasks", "gauge", s.RetainedCompletedTasks)
	write("retained_completed_bytes", "gauge", s.RetainedCompletedBytes)
	write("completed_tasks_pruned_total", "counter", s.CompletedTasksPruned)
	write("dns_reassembly_entries", "gauge", s.DNSReassemblyEntries)
	write("dns_reassembly_bytes", "gauge", s.DNSReassemblyBytes)
	write("dns_reassembly_dropped_total", "counter", s.DNSReassemblyDropped)
	write("udp_reassembly_entries", "gauge", s.UDPReassemblyEntries)
	write("udp_reassembly_bytes", "gauge", s.UDPReassemblyBytes)
	write("udp_reassembly_dropped_total", "counter", s.UDPReassemblyDropped)
	write("control_requests_total", "counter", s.ControlRequests)
	write("control_auth_failed_total", "counter", s.ControlAuthFailed)
	write("control_rate_limited_total", "counter", s.ControlRateLimited)
	write("wal_commits_total", "counter", s.WALCommits)
	write("wal_bytes_written_total", "counter", s.WALBytesWritten)
	write("wal_truncations_total", "counter", s.WALTruncations)
	write("snapshots_written_total", "counter", s.SnapshotsWritten)
	write("audit_records_total", "counter", s.AuditRecords)
	write("audit_rotations_total", "counter", s.AuditRotations)
	write("audit_in_memory_records", "gauge", s.AuditInMemoryRecords)
	write("audit_checkpoints_total", "counter", s.AuditCheckpoints)
	return b.String()
}

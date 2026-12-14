package main

import (
	"context"
	"encoding/base64"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/paulchum/conduit/pkg/backend"
	"github.com/paulchum/conduit/pkg/model"
)

func main() {
	var (
		dataDir         = flag.String("data-dir", "./conduit-data", "Durable WAL/snapshot/audit data directory")
		controlAddr     = flag.String("control-listen", "127.0.0.1:8080", "Local control API listen address (unix:///path or loopback host:port)")
		adminToken      = flag.String("admin-token", os.Getenv("CONDUIT_ADMIN_TOKEN"), "Admin bearer token for control API (or set CONDUIT_ADMIN_TOKEN)")
		storageKeyB64   = flag.String("storage-key-b64", os.Getenv("CONDUIT_STORAGE_KEY_BASE64"), "Optional base64 32-byte AES-256 master key for encryption at rest")
		auditTraffic    = flag.String("audit-traffic-mode", model.AuditTrafficLifecycle, "Callback audit mode: lifecycle | verbose")
		globalAllow     = flag.String("global-source-allow", "", "Comma-separated global source IP/CIDR allowlist")
		maxConns        = flag.Int("max-conns", 4096, "Global hard connection limit")
		maxQueuedBytes  = flag.Int64("max-queued-bytes", 64<<20, "Global hard queued task memory limit in bytes")
		shutdownTimeout = flag.Duration("shutdown-timeout", 10*time.Second, "Graceful shutdown timeout")

		nodeID           = flag.String("node-id", "", "Logical node ID (required when clustering is enabled)")
		clusterRaftAddr  = flag.String("cluster-raft-addr", "", "Cluster Raft mTLS bind address (enables multi-node HA Raft mode)")
		clusterRPCAddr   = flag.String("cluster-rpc-addr", "", "Cluster leader-forwarding mTLS RPC bind address")
		clusterPeers     = flag.String("cluster-peers", "", "Comma-separated cluster peers: node1=raft:port|rpc:port,node2=...")
		clusterBootstrap = flag.Bool("cluster-bootstrap", false, "Bootstrap initial Raft cluster configuration on this node")
		clusterCACert    = flag.String("cluster-ca-cert", "", "Path to cluster root CA certificate PEM (ECDSA P-384)")
		clusterNodeCert  = flag.String("cluster-node-cert", "", "Path to this node's cluster mTLS certificate PEM")
		clusterNodeKey   = flag.String("cluster-node-key", "", "Path to this node's cluster mTLS private key PEM")
	)
	flag.Parse()

	if *adminToken == "" {
		fmt.Fprintln(os.Stderr, "error: -admin-token or CONDUIT_ADMIN_TOKEN is required")
		os.Exit(2)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg := model.DefaultConfig(*dataDir)
	cfg.ControlListenAddr = *controlAddr
	cfg.ControlTokens = []model.ControlToken{
		{Name: "admin", Token: *adminToken, Role: "admin"},
	}
	if strings.TrimSpace(*storageKeyB64) != "" {
		rawKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(*storageKeyB64))
		if err != nil || len(rawKey) != 32 {
			fmt.Fprintln(os.Stderr, "error: -storage-key-b64 / CONDUIT_STORAGE_KEY_BASE64 must decode to 32 bytes")
			os.Exit(2)
		}
		cfg.StorageMasterKey = rawKey
	}
	cfg.AuditTrafficMode = *auditTraffic
	if strings.TrimSpace(*globalAllow) != "" {
		cfg.GlobalSourceAllow = strings.Split(*globalAllow, ",")
	}
	cfg.Limits.MaxTotalConnections = *maxConns
	cfg.Limits.MaxTotalQueuedBytes = *maxQueuedBytes
	cfg.Limits.ShutdownTimeout = *shutdownTimeout
	cfg.Logger = logger

	if strings.TrimSpace(*nodeID) != "" {
		cfg.NodeID = strings.TrimSpace(*nodeID)
	}
	if strings.TrimSpace(*clusterRaftAddr) != "" {
		if cfg.NodeID == "" || strings.TrimSpace(*clusterRPCAddr) == "" {
			fmt.Fprintln(os.Stderr, "error: -node-id and -cluster-rpc-addr are required when -cluster-raft-addr is set")
			os.Exit(2)
		}
		caPEM, err := os.ReadFile(*clusterCACert)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: reading -cluster-ca-cert: %v\n", err)
			os.Exit(2)
		}
		certPEM, err := os.ReadFile(*clusterNodeCert)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: reading -cluster-node-cert: %v\n", err)
			os.Exit(2)
		}
		keyPEM, err := os.ReadFile(*clusterNodeKey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: reading -cluster-node-key: %v\n", err)
			os.Exit(2)
		}
		var peers []model.ClusterPeer
		for _, entry := range strings.Split(*clusterPeers, ",") {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			eq := strings.IndexByte(entry, '=')
			bar := strings.IndexByte(entry, '|')
			if eq <= 0 || bar <= eq+1 || bar >= len(entry)-1 {
				fmt.Fprintf(os.Stderr, "error: invalid -cluster-peers entry %q (expected id=raft:port|rpc:port)\n", entry)
				os.Exit(2)
			}
			peers = append(peers, model.ClusterPeer{
				NodeID:   strings.TrimSpace(entry[:eq]),
				RaftAddr: strings.TrimSpace(entry[eq+1 : bar]),
				RPCAddr:  strings.TrimSpace(entry[bar+1:]),
			})
		}
		cfg.Cluster = &model.ClusterConfig{
			NodeID:       cfg.NodeID,
			RaftBindAddr: strings.TrimSpace(*clusterRaftAddr),
			RPCBindAddr:  strings.TrimSpace(*clusterRPCAddr),
			Bootstrap:    *clusterBootstrap,
			Peers:        peers,
			ClusterCAPEM: caPEM,
			NodeCertPEM:  certPEM,
			NodeKeyPEM:   keyPEM,
		}
	}

	b, err := backend.New(cfg)
	if err != nil {
		logger.Error("failed to initialize backend", "err", err)
		os.Exit(1)
	}

	ctx := context.Background()
	if err := b.Start(ctx); err != nil {
		logger.Error("failed to start backend", "err", err)
		os.Exit(1)
	}
	if cfg.Cluster != nil {
		readyCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := b.WaitForClusterReady(readyCtx)
		cancel()
		if err != nil {
			logger.Error("cluster failed to become ready", "err", err)
			_ = b.Shutdown(context.Background())
			os.Exit(1)
		}
	}

	logger.Info("conduitd ready",
		"protocol", "cwp/2-hybrid-pq",
		"node_id", b.NodeID(),
		"cluster_leader", b.ClusterLeaderID(),
		"control_addr", b.ControlAddr(),
		"server_public_key_base64", base64.StdEncoding.EncodeToString(b.ServerPublicKey().Bytes()),
	)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	logger.Info("received signal; shutting down", "signal", sig.String())

	shutCtx, cancel := context.WithTimeout(context.Background(), *shutdownTimeout)
	defer cancel()
	if err := b.Shutdown(shutCtx); err != nil {
		logger.Error("shutdown error", "err", err)
		os.Exit(1)
	}
}

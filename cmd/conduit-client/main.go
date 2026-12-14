package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/paulchum/conduit/pkg/client"
	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
)

func main() {
	var (
		genKey          = flag.Bool("keygen", false, "Generate a fresh composite ML-DSA-87 + Ed25519 client keypair (base64) and exit")
		proto           = flag.String("proto", "tcp", "Callback transport: tcp | udp | https | http | quic | dns-udp | dns-tcp")
		addr            = flag.String("addr", "127.0.0.1:9000", "Remote listener host:port")
		host            = flag.String("host", "", "HTTPS/HTTP SNI/Host or DNS zone name")
		tlsCertPath     = flag.String("tls-cert", "", "Path to pinned PEM server certificate for https transport")
		clientID        = flag.String("client-id", "", "Server-assigned client ID (cli_...)")
		privB64         = flag.String("client-priv-b64", "", "Base64 4960-byte composite ML-DSA-87+Ed25519 client private key")
		srvPubB64       = flag.String("server-pub-b64", "", "Base64 2624-byte composite ML-DSA-87+Ed25519 server public key")
		stateFile       = flag.String("state-file", "", "Optional path to persist resumable session + task idempotency state across restarts")
		execLogFile     = flag.String("exec-log", "", "Optional path to append executed task IDs (one per line)")
		exitBeforeAck   = flag.Bool("exit-before-ack", false, "Simulate crash after executing and persisting first task before sending result")
		echoPrefix      = flag.String("echo-prefix", "echo:", "Prefix prepended to task payloads when replying")
		maxTasks        = flag.Int("max-tasks", 0, "Stop cleanly after handling N tasks (0 = run until signal)")
	)
	flag.Parse()

	if *genKey {
		pub, priv, err := protocol.GenerateIdentityKey()
		if err != nil {
			fmt.Fprintf(os.Stderr, "keygen error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("public_key_base64=%s\n", base64.StdEncoding.EncodeToString(pub.Bytes()))
		fmt.Printf("private_key_base64=%s\n", base64.StdEncoding.EncodeToString(priv.Bytes()))
		return
	}

	privRaw, err := base64.StdEncoding.DecodeString(*privB64)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error decoding -client-priv-b64: %v\n", err)
		os.Exit(2)
	}
	clientPriv, err := protocol.ParseIdentityPrivateKey(privRaw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: -client-priv-b64 must be a valid %d-byte composite private key: %v\n", protocol.CompositePrivKeySize, err)
		os.Exit(2)
	}
	srvPubRaw, err := base64.StdEncoding.DecodeString(*srvPubB64)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error decoding -server-pub-b64: %v\n", err)
		os.Exit(2)
	}
	srvPub, err := protocol.ParseIdentityPublicKey(srvPubRaw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: -server-pub-b64 must be a valid %d-byte composite public key: %v\n", protocol.CompositePubKeySize, err)
		os.Exit(2)
	}

	var certPEM []byte
	if *tlsCertPath != "" {
		certPEM, err = os.ReadFile(*tlsCertPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error reading -tls-cert: %v\n", err)
			os.Exit(2)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	dial := func() (client.Transport, error) {
		switch *proto {
		case "tcp":
			return client.DialTCP(ctx, *addr, 64<<10, 10*time.Second)
		case "udp":
			return client.DialUDP(*addr, 1400, 5*time.Second)
		case "https":
			return client.NewHTTPSTransport(*addr, *host, certPEM, 64<<10, 10*time.Second)
		case "http":
			return client.NewHTTPTransport(*addr, *host, nil, 64<<10, 10*time.Second), nil
		case "quic":
			return client.DialQUIC(ctx, *addr, *host, certPEM, 64<<10, 10*time.Second)
		case "dns-udp":
			return client.NewDNSTransport(*addr, *host, false, 64<<10, 10*time.Second), nil
		case "dns-tcp":
			return client.NewDNSTransport(*addr, *host, true, 64<<10, 10*time.Second), nil
		default:
			return nil, fmt.Errorf("unsupported -proto %q", *proto)
		}
	}

	tr, err := dial()
	if err != nil {
		fmt.Fprintf(os.Stderr, "dial error: %v\n", err)
		os.Exit(1)
	}

	cli, err := client.New(client.Config{
		ClientID:      *clientID,
		ClientPrivKey: clientPriv,
		ServerPubKey:  srvPub,
		StateFilePath: *stateFile,
	}, tr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "client init error: %v\n", err)
		os.Exit(1)
	}
	defer cli.CloseTransport()

	resumedFromDisk := false
	if *stateFile != "" {
		if st, loadErr := client.LoadStateFile(*stateFile); loadErr == nil && st.SessionIDStr != "" {
			cli.RestoreState(st)
			if rErr := cli.Resume(ctx); rErr != nil {
				fmt.Fprintf(os.Stderr, "resume from state-file failed: %v\n", rErr)
				os.Exit(1)
			}
			resumedFromDisk = true
		}
	}
	if !resumedFromDisk {
		if err := cli.Connect(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "connect error: %v\n", err)
			os.Exit(1)
		}
	}
	st := cli.State()
	fmt.Printf("connected session_id=%s tenant_id=%s listener_id=%s epoch=%d resumed=%v\n",
		st.SessionIDStr, st.TenantID, st.ListenerID, st.Epoch, resumedFromDisk)

	appendExecLog := func(taskID string) {
		if *execLogFile == "" {
			return
		}
		if f, err := os.OpenFile(*execLogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			_, _ = fmt.Fprintln(f, taskID)
			_ = f.Close()
		}
	}

	handled := 0
	for {
		task, err := cli.NextTask(ctx)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, model.ErrClosed) {
				break
			}
			fmt.Fprintf(os.Stderr, "transport error (%v); resuming session...\n", err)
			time.Sleep(250 * time.Millisecond)
			newTr, dErr := dial()
			if dErr != nil {
				continue
			}
			cli.AttachTransport(newTr)
			if rErr := cli.Resume(ctx); rErr != nil {
				fmt.Fprintf(os.Stderr, "resume failed: %v\n", rErr)
				continue
			}
			fmt.Printf("resumed session_id=%s epoch=%d\n", cli.State().SessionIDStr, cli.State().Epoch)
			continue
		}

		if *exitBeforeAck {
			cli.ExecuteTaskLocalOnly(task, func(tp protocol.TaskPushPayload) (int32, []byte) {
				appendExecLog(tp.TaskID)
				return 0, append([]byte(*echoPrefix), tp.Payload...)
			})
			fmt.Printf("simulated crash before ack task_id=%s seq=%d\n", task.TaskID, task.TaskSeq)
			os.Exit(0)
		}

		err = cli.ProcessTaskIdempotent(ctx, task, func(tp protocol.TaskPushPayload) (int32, []byte) {
			appendExecLog(tp.TaskID)
			return 0, append([]byte(*echoPrefix), tp.Payload...)
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "task %s result send error: %v\n", task.TaskID, err)
			continue
		}
		handled++
		fmt.Printf("completed task_id=%s seq=%d\n", task.TaskID, task.TaskSeq)
		if *maxTasks > 0 && handled >= *maxTasks {
			_ = cli.Close(context.Background(), "max-tasks reached")
			return
		}
	}
}

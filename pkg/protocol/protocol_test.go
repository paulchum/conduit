package protocol

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"
)

func TestHybridPQHandshakeCryptoAndCipherRoundTrip(t *testing.T) {
	srvPub, srvPriv, err := GenerateIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	cliPub, cliPriv, err := GenerateIdentityKey()
	if err != nil {
		t.Fatal(err)
	}

	cP384, err := GenerateP384()
	if err != nil {
		t.Fatal(err)
	}
	cMLKEM, err := GenerateMLKEM1024()
	if err != nil {
		t.Fatal(err)
	}
	sP384, err := GenerateP384()
	if err != nil {
		t.Fatal(err)
	}
	ek, err := ParseMLKEM1024EK(cMLKEM.EncapsulationKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	ssPQServer, ct := ek.Encapsulate()
	ssPQClient, err := cMLKEM.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ssPQServer, ssPQClient) {
		t.Fatal("ML-KEM-1024 shared secret mismatch")
	}

	ssClassClient, err := cP384.ECDH(sP384.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	ssClassServer, err := sP384.ECDH(cP384.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ssClassClient, ssClassServer) {
		t.Fatal("P-384 shared secret mismatch")
	}

	var clientID, sessionID [16]byte
	_, _ = rand.Read(clientID[:])
	_, _ = rand.Read(sessionID[:])
	cNonce, _ := RandomBytes(32)
	sNonce, _ := RandomBytes(32)
	ts := time.Now().Unix()

	h1 := ComputeInitialH1(
		"lst_1", "tnt_1", clientID,
		cP384.PublicKey().Bytes(), cMLKEM.EncapsulationKey().Bytes(), cNonce, ts,
		sP384.PublicKey().Bytes(), ct, sNonce, sessionID,
	)
	srvSig, err := SignServerTranscript(srvPriv, h1)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyServerTranscript(srvPub, h1, srvSig) {
		t.Fatal("composite server signature failed verification")
	}

	// Tampering with EITHER the ML-DSA-87 half OR the Ed25519 half MUST fail verification!
	tamperPQ := append([]byte(nil), srvSig...)
	tamperPQ[0] ^= 0x01
	if VerifyServerTranscript(srvPub, h1, tamperPQ) {
		t.Fatal("tampered ML-DSA-87 half unexpectedly verified")
	}
	tamperEd := append([]byte(nil), srvSig...)
	tamperEd[len(tamperEd)-1] ^= 0x01
	if VerifyServerTranscript(srvPub, h1, tamperEd) {
		t.Fatal("tampered Ed25519 half unexpectedly verified")
	}

	kClient, err := DeriveInitialKeys(ssPQClient, ssClassClient, h1)
	if err != nil {
		t.Fatal(err)
	}
	kServer, err := DeriveInitialKeys(ssPQServer, ssClassServer, h1)
	if err != nil {
		t.Fatal(err)
	}
	if kClient != kServer {
		t.Fatal("derived hybrid traffic keys differ")
	}

	h2 := ComputeInitialH2(h1, srvSig, kClient.ResumeConfirm)
	cliSig, err := SignClientTranscript(cliPriv, h2)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyClientTranscript(cliPub, h2, cliSig) {
		t.Fatal("composite client signature failed verification")
	}

	c2sSend, err := NewCipherState(kClient.C2SKey, kClient.C2SIV)
	if err != nil {
		t.Fatal(err)
	}
	c2sRecv, err := NewCipherState(kServer.C2SKey, kServer.C2SIV)
	if err != nil {
		t.Fatal(err)
	}

	msg := TaskPushPayload{TaskSeq: 7, TaskID: "tsk_abc", Payload: []byte("hello pq world")}
	f, err := c2sSend.Seal(MsgTaskPush, sessionID, 1, msg.Encode())
	if err != nil {
		t.Fatal(err)
	}
	raw := EncodeFrame(f)
	decoded, err := DecodeFrame(raw, 65536)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := c2sRecv.Open(decoded)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeTaskPushPayload(pt, 65536)
	if err != nil {
		t.Fatal(err)
	}
	if got.TaskSeq != 7 || got.TaskID != "tsk_abc" || string(got.Payload) != "hello pq world" {
		t.Fatalf("unexpected decoded payload: %+v", got)
	}

	// Reject legacy CWP/1 version downgrade!
	v1Raw := append([]byte(nil), raw...)
	v1Raw[2] = 1
	if _, err := DecodeFrame(v1Raw, 65536); err == nil {
		t.Fatal("expected legacy CWP/1 frame to be rejected")
	}

	// Tampering with AAD (epoch) MUST fail AEAD authentication.
	tampered := decoded
	tampered.Header.Epoch = 2
	if _, err := c2sRecv.Open(tampered); err == nil {
		t.Fatal("expected AEAD failure on tampered header AAD")
	}
}

func TestUDPFragmentationAndReassemblyBounds(t *testing.T) {
	payload := bytes.Repeat([]byte("pq-udp-fragment-data-"), 800) // ~16.8 KiB
	frags, err := FragmentForUDP(payload, 1400)
	if err != nil {
		t.Fatalf("FragmentForUDP: %v", err)
	}
	if len(frags) < 10 {
		t.Fatalf("expected >=10 fragments, got %d", len(frags))
	}

	now := time.Now()
	reasm := NewUDPReassembler(4, 32768, 65536, 5*time.Second, func() time.Time { return now })

	// Deliver out-of-order (reverse order!) and verify exact reassembly.
	var got []byte
	var complete bool
	for i := len(frags) - 1; i >= 0; i-- {
		df, err := DecodeUDPFragment(frags[i], 65536)
		if err != nil {
			t.Fatalf("DecodeUDPFragment %d: %v", i, err)
		}
		res, done, err := reasm.Add("lst1|127.0.0.1", df)
		if err != nil {
			t.Fatalf("Add %d: %v", i, err)
		}
		if done {
			got = res
			complete = true
		}
	}
	if !complete || !bytes.Equal(got, payload) {
		t.Fatalf("UDP reassembly mismatch: complete=%v len=%d want=%d", complete, len(got), len(payload))
	}

	// Verify memory/entry cap + TTL eviction
	for id := uint32(1); id <= 4; id++ {
		_, _, err := reasm.Add("lst1|127.0.0.1", UDPFragment{MsgID: id, FragIdx: 0, TotalFrags: 2, TotalLen: 200, Data: make([]byte, 100)})
		if err != nil {
			t.Fatalf("partial %d failed: %v", id, err)
		}
	}
	if _, _, err := reasm.Add("lst1|127.0.0.1", UDPFragment{MsgID: 99, FragIdx: 0, TotalFrags: 2, TotalLen: 200, Data: make([]byte, 100)}); err == nil {
		t.Fatal("expected backpressure when UDPReassembler entry cap exceeded")
	}
	now = now.Add(6 * time.Second)
	if _, _, err := reasm.Add("lst1|127.0.0.1", UDPFragment{MsgID: 99, FragIdx: 0, TotalFrags: 2, TotalLen: 200, Data: make([]byte, 100)}); err != nil {
		t.Fatalf("expected TTL eviction to free slot, got %v", err)
	}
}

func TestReplayWindowOrderedAndUnordered(t *testing.T) {
	ord := NewReplayWindow(true)
	if ord.Check(0) {
		t.Fatal("seq 0 must be rejected")
	}
	if !ord.Check(1) || !ord.Mark(1) {
		t.Fatal("seq 1 should be accepted")
	}
	if ord.Check(1) || ord.Mark(1) {
		t.Fatal("replayed seq 1 must be rejected")
	}
	if !ord.Mark(5) {
		t.Fatal("seq 5 should be accepted")
	}
	if ord.Check(4) {
		t.Fatal("older seq 4 must be rejected in ordered mode")
	}

	unord := NewReplayWindow(false)
	if !unord.Mark(10) {
		t.Fatal("seq 10 should pass")
	}
	if !unord.Mark(8) {
		t.Fatal("out-of-order seq 8 within window should pass")
	}
	if unord.Mark(8) {
		t.Fatal("duplicate seq 8 must fail")
	}
	if !unord.Mark(100) {
		t.Fatal("seq 100 should advance window")
	}
	if unord.Check(36) {
		t.Fatal("seq 36 outside 64-entry window (100-36=64) must fail")
	}
	if !unord.Mark(37) {
		t.Fatal("seq 37 at edge of window (100-37=63) should pass")
	}
	if unord.Mark(37) {
		t.Fatal("replayed seq 37 must fail")
	}
}

func TestReplayWindowWideStreamWindow(t *testing.T) {
	w := NewReplayWindowBits(false, StreamReplayWindowBits)
	if !w.Mark(5000) {
		t.Fatal("seq 5000 should pass")
	}
	if !w.Mark(4500) {
		t.Fatal("seq 4500 within 1024-entry window should pass")
	}
	if w.Mark(4500) {
		t.Fatal("duplicate seq 4500 must fail")
	}
	if !w.Check(3977) { // 5000-3977 = 1023
		t.Fatal("seq at window edge should be fresh")
	}
	if w.Check(3976) { // 5000-3976 = 1024, outside
		t.Fatal("seq outside 1024-entry window must fail")
	}
	if !w.Mark(6000) {
		t.Fatal("seq 6000 should advance window")
	}
	if w.Check(4976) { // 6000-4976 = 1024, outside
		t.Fatal("seq outside advanced window must fail")
	}
	if !w.Check(4977) { // 6000-4977 = 1023
		t.Fatal("seq at advanced window edge should pass")
	}
}

func FuzzDecodeFrame(f *testing.F) {
	valid := EncodeFrame(Frame{
		Header: FrameHeader{Version: ProtocolVer2, Type: MsgHelloInit},
		Body:   make([]byte, helloInitLen),
	})
	f.Add(valid)
	f.Add([]byte("CW\x02\x01"))
	f.Add([]byte{0x43, 0x57, 0x02, 0x11, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff})

	f.Fuzz(func(t *testing.T, data []byte) {
		frame, err := DecodeFrame(data, 65536)
		if err == nil {
			re := EncodeFrame(frame)
			frame2, err2 := DecodeFrame(re, 65536)
			if err2 != nil {
				t.Fatalf("round-trip decode failed: %v", err2)
			}
			if frame2.Header != frame.Header || !bytes.Equal(frame2.Body, frame.Body) {
				t.Fatalf("round-trip mismatch")
			}
		}
		_, _ = DecodeFrameBatch(data, 65536, 16)
	})
}

func FuzzDecodePayloads(f *testing.F) {
	f.Add(make([]byte, helloInitLen))
	f.Add(make([]byte, resumeInitLen))
	f.Add(make([]byte, CompositeSigSize))
	f.Add([]byte{0, 1, 0, 2, 'o', 'k'})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeHelloInit(data)
		_, _ = DecodeHelloChallenge(data)
		_, _ = DecodeHelloFinish(data)
		_, _ = DecodeResumeInit(data)
		_, _ = DecodeResumeChallenge(data)
		_, _ = DecodeResumeFinish(data)
		_, _ = DecodeErrorPayload(data)
		_, _ = DecodeSessionReadyPayload(data)
		_, _ = DecodeTaskPushPayload(data, 65536)
		_, _ = DecodeTaskResultPayload(data, 65536)
		_, _ = DecodeAckPayload(data)
		_, _ = DecodeHeartbeatPayload(data)
		_, _ = DecodeClosePayload(data)
	})
}

func FuzzUDPFragmentation(f *testing.F) {
	frags, _ := FragmentForUDP(bytes.Repeat([]byte("abc"), 600), 1400)
	if len(frags) > 0 {
		f.Add(frags[0])
	}
	f.Add([]byte("CF\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x01\x00hello"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		df, err := DecodeUDPFragment(data, 65536)
		if err == nil {
			r := NewUDPReassembler(4, 65536, 65536, time.Second, nil)
			_, _, _ = r.Add("fuzz", df)
		}
	})
}

func FuzzUDPSelectiveAck(f *testing.F) {
	var valid UDPSelectiveAck
	valid.MsgID = 0x12345678
	valid.TotalFrags = 12
	valid.Set(0)
	valid.Set(5)
	valid.Set(11)
	f.Add(EncodeUDPSelectiveAck(valid))
	f.Add([]byte("CA\x00\x00\x00\x01\x00\x02"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		ack, err := DecodeUDPSelectiveAck(data)
		if err == nil {
			re := EncodeUDPSelectiveAck(ack)
			ack2, err2 := DecodeUDPSelectiveAck(re)
			if err2 != nil || ack2 != ack {
				t.Fatalf("selective ack round-trip mismatch: %v", err2)
			}
			_ = ack.MissingIndices()
			_ = ack.Complete()
		}
	})
}

func FuzzStreamPayloads(f *testing.F) {
	f.Add(StreamOpenPayload{StreamID: 1, Kind: StreamKindBlobUpload, InitialWindow: 65536, Offset: 1024, TotalLen: 4096, Name: "blob.bin", SHA384: make([]byte, DigestSize)}.Encode())
	f.Add(StreamDataPayload{StreamID: 1, Flags: StreamFlagFIN, Data: []byte("hello stream")}.Encode())
	f.Add(StreamWindowPayload{StreamID: 1, CreditDelta: 32768}.Encode())
	f.Add(StreamResetPayload{StreamID: 1, Code: ErrCodeBackpressure, Reason: "window exceeded"}.Encode())
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		if open, err := DecodeStreamOpenPayload(data); err == nil {
			if _, err2 := DecodeStreamOpenPayload(open.Encode()); err2 != nil {
				t.Fatalf("StreamOpen round-trip failed: %v", err2)
			}
		}
		if sd, err := DecodeStreamDataPayload(data, 65536); err == nil {
			if _, err2 := DecodeStreamDataPayload(sd.Encode(), 65536); err2 != nil {
				t.Fatalf("StreamData round-trip failed: %v", err2)
			}
		}
		if sw, err := DecodeStreamWindowPayload(data); err == nil {
			if _, err2 := DecodeStreamWindowPayload(sw.Encode()); err2 != nil {
				t.Fatalf("StreamWindow round-trip failed: %v", err2)
			}
		}
		if sr, err := DecodeStreamResetPayload(data); err == nil {
			if _, err2 := DecodeStreamResetPayload(sr.Encode()); err2 != nil {
				t.Fatalf("StreamReset round-trip failed: %v", err2)
			}
		}
	})
}

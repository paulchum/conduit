package dnswire

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

func TestAuthoritativeSOANSGlueAndEDNS0(t *testing.T) {
	qPkt, err := BuildQueryEDNS(99, "MiXeD.ExAmPlE.TeSt", QTypeNS, 1232)
	if err != nil {
		t.Fatal(err)
	}
	q, err := ParseQuery(qPkt)
	if err != nil {
		t.Fatalf("ParseQuery EDNS0: %v", err)
	}
	if !q.HasEDNS || q.EDNSUDPSize != 1232 || q.QName != "mixed.example.test" {
		t.Fatalf("unexpected parsed EDNS0 query: %+v", q)
	}

	soaRR, err := MakeSOARR("example.test", "ns1.example.test", "hostmaster.example.test", 1, 3600, 600, 86400, 0, 60)
	if err != nil {
		t.Fatal(err)
	}
	nsRR, err := MakeNSRR("example.test", "ns1.example.test", 60)
	if err != nil {
		t.Fatal(err)
	}
	aRR, err := MakeARR("ns1.example.test", netip.MustParseAddr("127.0.0.1"), 60)
	if err != nil {
		t.Fatal(err)
	}
	respPkt, trunc, err := BuildResponse(q, RCodeNoError, []RR{nsRR}, []RR{soaRR}, []RR{aRR}, q.EffectiveUDPSize())
	if err != nil || trunc {
		t.Fatalf("BuildResponse failed: trunc=%v err=%v", trunc, err)
	}
	// Verify verbatim 0x20 QNAME casing echoed in RawQSec!
	if !bytes.Contains(respPkt, []byte("MiXeD")) {
		t.Fatal("0x20 mixed-case QNAME was not echoed verbatim in response")
	}
	resp, err := ParseTXTResponse(respPkt)
	if err != nil {
		t.Fatalf("ParseTXTResponse: %v", err)
	}
	if len(resp.Answers) != 1 || resp.Answers[0].Type != QTypeNS {
		t.Fatalf("expected 1 NS answer, got %+v", resp.Answers)
	}
	if len(resp.Authority) != 1 || resp.Authority[0].Type != QTypeSOA {
		t.Fatalf("expected 1 SOA authority, got %+v", resp.Authority)
	}
	if len(resp.Additional) != 2 { // A glue + EDNS0 OPT
		t.Fatalf("expected A glue + OPT in Additional, got %+v", resp.Additional)
	}
}

func TestDNSPacketAndChunkRoundTrip(t *testing.T) {
	zone := "tenant1.example.test"
	payload := bytes.Repeat([]byte("conduit-dns-test-payload!"), 20)
	maxChunk := MaxQueryChunkPayload(zone)
	chunks := SplitBytes(payload, maxChunk)

	reasm := NewReassembler(32, 65536, 65536, 10*time.Second, nil)
	var reassembled []byte
	var complete bool
	for i, ch := range chunks {
		qname, err := EncodeQueryChunk(QueryChunk{
			Kind:        ChunkKindClientData,
			MsgID:       0x11223344,
			ChunkIdx:    uint16(i),
			TotalChunks: uint16(len(chunks)),
			Data:        ch,
		}, zone)
		if err != nil {
			t.Fatalf("EncodeQueryChunk %d: %v", i, err)
		}
		pkt, err := BuildQuery(uint16(100+i), qname, QTypeTXT)
		if err != nil {
			t.Fatalf("BuildQuery: %v", err)
		}
		q, err := ParseQuery(pkt)
		if err != nil {
			t.Fatalf("ParseQuery: %v", err)
		}
		dc, err := DecodeQueryChunk(q.QName)
		if err != nil {
			t.Fatalf("DecodeQueryChunk: %v", err)
		}
		got, done, err := reasm.AddClientChunk("127.0.0.1", dc.MsgID, dc.ChunkIdx, dc.TotalChunks, dc.Data)
		if err != nil {
			t.Fatalf("AddClientChunk: %v", err)
		}
		if done {
			reassembled = got
			complete = true
		}
	}
	if !complete || !bytes.Equal(reassembled, payload) {
		t.Fatalf("reassembly mismatch: complete=%v len=%d want=%d", complete, len(reassembled), len(payload))
	}

	// Verify TXT response & TC=1 truncation when exceeding UDP 512 bytes.
	qPkt, _ := BuildQuery(42, "test.example.test", QTypeTXT)
	q, _ := ParseQuery(qPkt)

	smallEnv := EncodeTXTEnvelope(TXTEnvelope{Status: TXTStatusRespChunk, RespID: 7, ChunkIdx: 0, TotalChunks: 1, Data: []byte("ok")})
	respPkt, trunc, err := BuildTXTResponse(q, smallEnv, RCodeNoError, MaxUDPMessageBytes)
	if err != nil || trunc {
		t.Fatalf("expected non-truncated small TXT response: trunc=%v err=%v", trunc, err)
	}
	parsedResp, err := ParseTXTResponse(respPkt)
	if err != nil {
		t.Fatalf("ParseTXTResponse: %v", err)
	}
	gotEnv, err := DecodeTXTEnvelope(parsedResp.TXT)
	if err != nil || string(gotEnv.Data) != "ok" {
		t.Fatalf("TXT envelope round-trip failed: %+v err=%v", gotEnv, err)
	}

	huge := bytes.Repeat([]byte("A"), 600)
	truncPkt, trunc, err := BuildTXTResponse(q, huge, RCodeNoError, MaxUDPMessageBytes)
	if err != nil || !trunc {
		t.Fatalf("expected TC=1 truncation for 600B TXT over 512B UDP: trunc=%v err=%v", trunc, err)
	}
	parsedTrunc, err := ParseTXTResponse(truncPkt)
	if err != nil || !parsedTrunc.Truncated {
		t.Fatalf("expected Truncated=true, got %+v err=%v", parsedTrunc, err)
	}
}

func TestDNSCompressionLoopProtection(t *testing.T) {
	// Self-pointing compression pointer at offset 12: 0xC0 0x0C
	pkt := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xC0, 0x0C, 0x00, 0x10, 0x00, 0x01,
	}
	if _, err := ParseQuery(pkt); err == nil {
		t.Fatal("expected compression loop packet to be rejected")
	}
}

func TestReassemblerMemoryBounds(t *testing.T) {
	now := time.Now()
	r := NewReassembler(4, 256, 256, 5*time.Second, func() time.Time { return now })
	// Fill up 256 bytes across partial messages
	for i := uint32(0); i < 4; i++ {
		if _, _, err := r.AddClientChunk("1.2.3.4", i, 0, 2, make([]byte, 64)); err != nil {
			t.Fatalf("entry %d failed unexpectedly: %v", i, err)
		}
	}
	if _, _, err := r.AddClientChunk("1.2.3.4", 99, 0, 2, make([]byte, 64)); err == nil {
		t.Fatal("expected ErrReassemblyFull when budget exceeded")
	}
	// Advance time past TTL -> evicted cleanly
	now = now.Add(6 * time.Second)
	if _, _, err := r.AddClientChunk("1.2.3.4", 99, 0, 2, make([]byte, 64)); err != nil {
		t.Fatalf("expected eviction after TTL, got %v", err)
	}
}

func FuzzDNSPacket(f *testing.F) {
	q, _ := BuildQuery(1, "a.b.example.test", QTypeTXT)
	f.Add(q)
	f.Add([]byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		if q, err := ParseQuery(data); err == nil {
			_, _ = DecodeQueryChunk(q.QName)
		}
		if r, err := ParseTXTResponse(data); err == nil {
			_, _ = DecodeTXTEnvelope(r.TXT)
		}
	})
}

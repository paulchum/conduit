package stream

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/paulchum/conduit/pkg/model"
	"github.com/paulchum/conduit/pkg/protocol"
)

var (
	ErrStreamReset  = errors.New("stream reset by peer")
	ErrStreamClosed = errors.New("stream closed")
)

type Hooks struct {
	OnOpened func()
	OnClosed func(reset bool)
	OnRx     func(n int64)
	OnTx     func(n int64)
}

type Config struct {
	IsServer              bool
	MaxStreams            int
	MaxWindowBytes        int
	MaxChunkBytes         int
	MaxSessionBufferBytes int
	SendFrame             func(msgType protocol.MsgType, body []byte) error
	Hooks                 Hooks
}

// Mux manages credit-flow-controlled bidirectional streams multiplexed over one CWP/2 session.
// Stream traffic bypasses WAL persistence completely and enforces strict per-stream windows and
// aggregate session buffer ceilings so a stalled stream never starves control/tasks or siblings.
type Mux struct {
	cfg Config

	mu          sync.Mutex
	nextID      uint32
	closed      bool
	closeReason string
	streams     map[uint32]*Stream
	bufBytes    int64
	acceptCh    chan *Stream
	closedCh    chan struct{}
}

func NewMux(cfg Config) *Mux {
	if cfg.MaxStreams <= 0 {
		cfg.MaxStreams = 16
	}
	if cfg.MaxWindowBytes <= 0 {
		cfg.MaxWindowBytes = 256 << 10
	}
	if cfg.MaxChunkBytes <= 0 {
		cfg.MaxChunkBytes = 32 << 10
	}
	if cfg.MaxSessionBufferBytes <= 0 {
		cfg.MaxSessionBufferBytes = 2 << 20
	}
	nextID := uint32(1) // odd IDs for client-initiated streams
	if cfg.IsServer {
		nextID = 2 // even IDs for server-initiated streams
	}
	return &Mux{
		cfg:      cfg,
		nextID:   nextID,
		streams:  make(map[uint32]*Stream),
		acceptCh: make(chan *Stream, cfg.MaxStreams),
		closedCh: make(chan struct{}),
	}
}

// OpenStream opens a new bidirectional credit-flow-controlled stream to the remote peer.
func (m *Mux) OpenStream(ctx context.Context, kind protocol.StreamKind, name string, offset, totalLen uint64, sha384 []byte) (*Stream, error) {
	if !kind.Valid() {
		return nil, fmt.Errorf("%w: invalid stream kind", model.ErrInvalidArgument)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, model.ErrClosed
	}
	if len(m.streams) >= m.cfg.MaxStreams {
		m.mu.Unlock()
		return nil, model.ErrBackpressure
	}
	id := m.nextID
	m.nextID += 2
	initWin := uint32(m.cfg.MaxWindowBytes)
	st := newStream(m, id, kind, name, offset, totalLen, sha384, initWin, initWin)
	m.streams[id] = st
	m.mu.Unlock()

	if m.cfg.Hooks.OnOpened != nil {
		m.cfg.Hooks.OnOpened()
	}

	openBody := protocol.StreamOpenPayload{
		StreamID:      id,
		Kind:          kind,
		InitialWindow: initWin,
		Offset:        offset,
		TotalLen:      totalLen,
		Name:          name,
		SHA384:        sha384,
	}.Encode()
	if err := m.cfg.SendFrame(protocol.MsgStreamOpen, openBody); err != nil {
		m.removeStream(id, false)
		return nil, err
	}
	return st, nil
}

// AcceptStream blocks until the remote peer opens a stream, the mux closes, or ctx expires.
func (m *Mux) AcceptStream(ctx context.Context) (*Stream, error) {
	select {
	case st := <-m.acceptCh:
		return st, nil
	case <-m.closedCh:
		return nil, model.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// HandleFrame processes one decrypted MsgStreamOpen/Data/Window/Reset frame from the peer.
func (m *Mux) HandleFrame(msgType protocol.MsgType, pt []byte) error {
	switch msgType {
	case protocol.MsgStreamOpen:
		open, err := protocol.DecodeStreamOpenPayload(pt)
		if err != nil {
			return err
		}
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return model.ErrClosed
		}
		if _, dup := m.streams[open.StreamID]; dup {
			m.mu.Unlock()
			_ = m.sendReset(open.StreamID, protocol.ErrCodeMalformed, "duplicate stream id")
			return nil
		}
		if len(m.streams) >= m.cfg.MaxStreams {
			m.mu.Unlock()
			_ = m.sendReset(open.StreamID, protocol.ErrCodeBackpressure, "max streams per session reached")
			return nil
		}
		peerWin := open.InitialWindow
		if int(peerWin) > m.cfg.MaxWindowBytes {
			peerWin = uint32(m.cfg.MaxWindowBytes)
		}
		localRecvWin := uint32(m.cfg.MaxWindowBytes)
		st := newStream(m, open.StreamID, open.Kind, open.Name, open.Offset, open.TotalLen, open.SHA384, peerWin, localRecvWin)
		m.streams[open.StreamID] = st
		m.mu.Unlock()

		if m.cfg.Hooks.OnOpened != nil {
			m.cfg.Hooks.OnOpened()
		}
		select {
		case m.acceptCh <- st:
		default:
			m.removeStream(open.StreamID, true)
			_ = m.sendReset(open.StreamID, protocol.ErrCodeBackpressure, "accept backlog full")
		}
		return nil

	case protocol.MsgStreamData:
		dp, err := protocol.DecodeStreamDataPayload(pt, m.cfg.MaxChunkBytes)
		if err != nil {
			return err
		}
		m.mu.Lock()
		st := m.streams[dp.StreamID]
		if st == nil {
			m.mu.Unlock()
			return nil
		}
		dataLen := int64(len(dp.Data))
		if dataLen > 0 && m.bufBytes+dataLen > int64(m.cfg.MaxSessionBufferBytes) {
			m.mu.Unlock()
			st.failReset(protocol.ErrCodeBackpressure, "session stream buffer limit exceeded", true)
			return nil
		}
		m.bufBytes += dataLen
		m.mu.Unlock()

		if err := st.deliverData(dp.Data, (dp.Flags&protocol.StreamFlagFIN) != 0); err != nil {
			m.releaseBufBytes(dataLen)
			st.failReset(protocol.ErrCodeBackpressure, err.Error(), true)
			return nil
		}
		if m.cfg.Hooks.OnRx != nil && dataLen > 0 {
			m.cfg.Hooks.OnRx(dataLen)
		}
		// A send-only local side never calls Read, so reclaim the stream here once
		// both FINs have crossed and no unread bytes remain. Read performs the
		// equivalent cleanup for receive-active streams.
		if dp.Flags&protocol.StreamFlagFIN != 0 {
			st.mu.Lock()
			shouldCleanup := st.peerFIN && st.localFIN && len(st.recvChunks) == 0 && !st.removed
			if shouldCleanup {
				st.removed = true
			}
			st.mu.Unlock()
			if shouldCleanup {
				m.removeStream(dp.StreamID, false)
			}
		}
		return nil

	case protocol.MsgStreamWindow:
		wp, err := protocol.DecodeStreamWindowPayload(pt)
		if err != nil {
			return err
		}
		m.mu.Lock()
		st := m.streams[wp.StreamID]
		m.mu.Unlock()
		if st != nil {
			st.addSendCredit(wp.CreditDelta)
		}
		return nil

	case protocol.MsgStreamReset:
		rp, err := protocol.DecodeStreamResetPayload(pt)
		if err != nil {
			return err
		}
		m.mu.Lock()
		st := m.streams[rp.StreamID]
		m.mu.Unlock()
		if st != nil {
			st.failReset(rp.Code, rp.Reason, false)
		}
		return nil
	default:
		return fmt.Errorf("%w: unexpected stream frame type 0x%02x", model.ErrProtocolViolation, msgType)
	}
}

func (m *Mux) sendReset(streamID uint32, code uint16, reason string) error {
	body := protocol.StreamResetPayload{StreamID: streamID, Code: code, Reason: reason}.Encode()
	return m.cfg.SendFrame(protocol.MsgStreamReset, body)
}

func (m *Mux) releaseBufBytes(n int64) {
	if n <= 0 {
		return
	}
	m.mu.Lock()
	m.bufBytes -= n
	if m.bufBytes < 0 {
		m.bufBytes = 0
	}
	m.mu.Unlock()
}

func (m *Mux) removeStream(id uint32, wasReset bool) {
	m.mu.Lock()
	_, existed := m.streams[id]
	delete(m.streams, id)
	m.mu.Unlock()
	if existed && m.cfg.Hooks.OnClosed != nil {
		m.cfg.Hooks.OnClosed(wasReset)
	}
}

// CloseAll cleanly resets all active streams (e.g. on disconnect or epoch supersession).
func (m *Mux) CloseAll(reason string) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	m.closeReason = reason
	close(m.closedCh)
	list := make([]*Stream, 0, len(m.streams))
	for _, st := range m.streams {
		list = append(list, st)
	}
	m.mu.Unlock()

	for _, st := range list {
		st.failReset(protocol.ErrCodeSessionClosed, reason, false)
	}
}

// ActiveCount returns the number of currently open streams in this mux.
func (m *Mux) ActiveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.streams)
}

// Stream is a bidirectional credit-flow-controlled stream implementing io.ReadWriteCloser.
type Stream struct {
	mux      *Mux
	id       uint32
	kind     protocol.StreamKind
	name     string
	offset   uint64
	totalLen uint64
	sha384   []byte

	mu             sync.Mutex
	recvChunks     [][]byte
	recvWindow     uint32
	pendingCredit  uint32
	peerFIN        bool
	localFIN       bool
	sendWindow     uint32
	resetErr       error
	removed        bool
	readNotifyCh   chan struct{}
	windowNotifyCh chan struct{}
}

func newStream(m *Mux, id uint32, kind protocol.StreamKind, name string, offset, totalLen uint64, sha384 []byte, sendWin, recvWin uint32) *Stream {
	return &Stream{
		mux:            m,
		id:             id,
		kind:           kind,
		name:           name,
		offset:         offset,
		totalLen:       totalLen,
		sha384:         append([]byte(nil), sha384...),
		recvWindow:     recvWin,
		sendWindow:     sendWin,
		readNotifyCh:   make(chan struct{}, 1),
		windowNotifyCh: make(chan struct{}, 1),
	}
}

func (s *Stream) ID() uint32                { return s.id }
func (s *Stream) Kind() protocol.StreamKind { return s.kind }
func (s *Stream) Name() string              { return s.name }
func (s *Stream) Offset() uint64            { return s.offset }
func (s *Stream) TotalLen() uint64          { return s.totalLen }
func (s *Stream) SHA384() []byte            { return append([]byte(nil), s.sha384...) }

func signalChan(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (s *Stream) deliverData(data []byte, fin bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.resetErr != nil {
		return s.resetErr
	}
	if len(data) > 0 {
		if uint32(len(data)) > s.recvWindow {
			return fmt.Errorf("peer exceeded stream receive window (%d > %d)", len(data), s.recvWindow)
		}
		s.recvWindow -= uint32(len(data))
		s.recvChunks = append(s.recvChunks, data)
	}
	if fin {
		s.peerFIN = true
	}
	signalChan(s.readNotifyCh)
	return nil
}

func (s *Stream) addSendCredit(delta uint32) {
	s.mu.Lock()
	if uint64(s.sendWindow)+uint64(delta) > 0x7fffffff {
		s.sendWindow = 0x7fffffff
	} else {
		s.sendWindow += delta
	}
	signalChan(s.windowNotifyCh)
	s.mu.Unlock()
}

func (s *Stream) failReset(code uint16, reason string, notifyPeer bool) {
	s.mu.Lock()
	if s.resetErr == nil {
		s.resetErr = fmt.Errorf("%w (code=%d): %s", ErrStreamReset, code, reason)
	}
	var freed int64
	for _, ch := range s.recvChunks {
		freed += int64(len(ch))
	}
	s.recvChunks = nil
	alreadyRemoved := s.removed
	s.removed = true
	signalChan(s.readNotifyCh)
	signalChan(s.windowNotifyCh)
	s.mu.Unlock()

	if freed > 0 {
		s.mux.releaseBufBytes(freed)
	}
	if !alreadyRemoved {
		s.mux.removeStream(s.id, true)
	}
	if notifyPeer {
		_ = s.mux.sendReset(s.id, code, reason)
	}
}

// Read reads bytes from the stream and returns flow-control credit to the peer via MsgStreamWindow.
func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		s.mu.Lock()
		if len(s.recvChunks) > 0 {
			head := s.recvChunks[0]
			n := copy(p, head)
			if n == len(head) {
				s.recvChunks = s.recvChunks[1:]
			} else {
				s.recvChunks[0] = head[n:]
			}
			s.recvWindow += uint32(n)
			s.pendingCredit += uint32(n)
			var sendCredit uint32
			threshold := uint32(max(1, s.mux.cfg.MaxWindowBytes/4))
			if s.pendingCredit >= threshold || len(s.recvChunks) == 0 {
				sendCredit = s.pendingCredit
				s.pendingCredit = 0
			}
			shouldCleanup := s.peerFIN && s.localFIN && len(s.recvChunks) == 0 && !s.removed
			if shouldCleanup {
				s.removed = true
			}
			s.mu.Unlock()

			s.mux.releaseBufBytes(int64(n))
			if sendCredit > 0 {
				body := protocol.StreamWindowPayload{StreamID: s.id, CreditDelta: sendCredit}.Encode()
				_ = s.mux.cfg.SendFrame(protocol.MsgStreamWindow, body)
			}
			if shouldCleanup {
				s.mux.removeStream(s.id, false)
			}
			return n, nil
		}
		if s.peerFIN {
			shouldCleanup := s.localFIN && !s.removed
			if shouldCleanup {
				s.removed = true
			}
			s.mu.Unlock()
			if shouldCleanup {
				s.mux.removeStream(s.id, false)
			}
			return 0, io.EOF
		}
		if s.resetErr != nil {
			err := s.resetErr
			s.mu.Unlock()
			return 0, err
		}
		ch := s.readNotifyCh
		s.mu.Unlock()

		select {
		case <-ch:
		case <-s.mux.closedCh:
			return 0, model.ErrClosed
		}
	}
}

// WriteContext writes bytes respecting per-stream credit-based flow control and ctx cancellation.
func (s *Stream) WriteContext(ctx context.Context, p []byte) (int, error) {
	total := 0
	for total < len(p) {
		s.mu.Lock()
		if s.resetErr != nil {
			err := s.resetErr
			s.mu.Unlock()
			return total, err
		}
		if s.localFIN {
			s.mu.Unlock()
			return total, ErrStreamClosed
		}
		avail := int(s.sendWindow)
		if avail == 0 {
			ch := s.windowNotifyCh
			s.mu.Unlock()
			select {
			case <-ch:
				continue
			case <-ctx.Done():
				return total, ctx.Err()
			case <-s.mux.closedCh:
				return total, model.ErrClosed
			}
		}
		chunkLen := len(p) - total
		if chunkLen > avail {
			chunkLen = avail
		}
		if chunkLen > s.mux.cfg.MaxChunkBytes {
			chunkLen = s.mux.cfg.MaxChunkBytes
		}
		s.sendWindow -= uint32(chunkLen)
		s.mu.Unlock()

		chunk := append([]byte(nil), p[total:total+chunkLen]...)
		body := protocol.StreamDataPayload{StreamID: s.id, Data: chunk}.Encode()
		if err := s.mux.cfg.SendFrame(protocol.MsgStreamData, body); err != nil {
			return total, err
		}
		if s.mux.cfg.Hooks.OnTx != nil {
			s.mux.cfg.Hooks.OnTx(int64(chunkLen))
		}
		total += chunkLen
	}
	return total, nil
}

func (s *Stream) Write(p []byte) (int, error) {
	return s.WriteContext(context.Background(), p)
}

// CloseWrite sends a FIN flag indicating no further data will be written on this stream.
func (s *Stream) CloseWrite() error {
	s.mu.Lock()
	if s.localFIN {
		s.mu.Unlock()
		return nil
	}
	if s.resetErr != nil {
		err := s.resetErr
		s.mu.Unlock()
		return err
	}
	s.localFIN = true
	shouldCleanup := s.peerFIN && len(s.recvChunks) == 0 && !s.removed
	if shouldCleanup {
		s.removed = true
	}
	s.mu.Unlock()

	err := s.mux.cfg.SendFrame(protocol.MsgStreamData, protocol.StreamDataPayload{
		StreamID: s.id,
		Flags:    protocol.StreamFlagFIN,
	}.Encode())
	if shouldCleanup {
		s.mux.removeStream(s.id, false)
	}
	return err
}

// Close cleanly finishes the write half of the stream.
func (s *Stream) Close() error {
	return s.CloseWrite()
}

// Reset forcefully aborts the stream and notifies the peer.
func (s *Stream) Reset(code uint16, reason string) {
	s.failReset(code, reason, true)
}

// --- Resumable SHA-384-Verified Blob Helpers ---

// SendBlob streams a byte reader from resumeOffset to EOF over a newly opened blob stream,
// transmitting expectedSHA384 so the receiver verifies end-to-end integrity upon FIN.
func SendBlob(
	ctx context.Context,
	open func(ctx context.Context, kind protocol.StreamKind, name string, offset, totalLen uint64, sha384 []byte) (*Stream, error),
	kind protocol.StreamKind,
	transferID string,
	r io.ReadSeeker,
	totalLen int64,
	resumeOffset int64,
	expectedSHA384 []byte,
) error {
	if resumeOffset < 0 || (totalLen > 0 && resumeOffset > totalLen) {
		return fmt.Errorf("%w: invalid resume offset %d/%d", model.ErrInvalidArgument, resumeOffset, totalLen)
	}
	if _, err := r.Seek(resumeOffset, io.SeekStart); err != nil {
		return err
	}
	st, err := open(ctx, kind, transferID, uint64(resumeOffset), uint64(totalLen), expectedSHA384)
	if err != nil {
		return err
	}
	buf := make([]byte, 32<<10)
	for {
		n, rErr := r.Read(buf)
		if n > 0 {
			if _, wErr := st.WriteContext(ctx, buf[:n]); wErr != nil {
				st.Reset(protocol.ErrCodeSessionClosed, "send interrupted")
				return wErr
			}
		}
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			st.Reset(protocol.ErrCodeSessionClosed, rErr.Error())
			return rErr
		}
	}
	return st.CloseWrite()
}

// ReceiveBlobToFile writes stream bytes at st.Offset() into dstPath (0600), returning the
// updated durable file size and (when completed) verifying the complete file's SHA-384 digest.
func ReceiveBlobToFile(st *Stream, dstPath string) (writtenEnd int64, digestHex string, complete bool, err error) {
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		return 0, "", false, err
	}
	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return 0, "", false, err
	}
	defer f.Close()

	pos := int64(st.Offset())
	if _, err := f.Seek(pos, io.SeekStart); err != nil {
		return pos, "", false, err
	}
	buf := make([]byte, 32<<10)
	for {
		n, rErr := st.Read(buf)
		if n > 0 {
			wn, wErr := f.Write(buf[:n])
			pos += int64(wn)
			if wErr != nil {
				return pos, "", false, wErr
			}
		}
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			_ = f.Sync()
			return pos, "", false, rErr
		}
	}
	if err := f.Sync(); err != nil {
		return pos, "", false, err
	}
	if st.TotalLen() > 0 && uint64(pos) < st.TotalLen() {
		return pos, "", false, nil
	}

	// Verify full-file SHA-384 digest from byte 0 (covers pre-resume + post-resume segments!).
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return pos, "", false, err
	}
	h := sha512.New384()
	if _, err := io.Copy(h, f); err != nil {
		return pos, "", false, err
	}
	got := h.Sum(nil)
	want := st.SHA384()
	if len(want) == protocol.DigestSize && hex.EncodeToString(got) != hex.EncodeToString(want) {
		return pos, hex.EncodeToString(got), false, fmt.Errorf("%w: blob SHA-384 verification failed", model.ErrCorruptStorage)
	}
	return pos, hex.EncodeToString(got), true, nil
}

package storage

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"

	"github.com/paulchum/conduit/pkg/model"
)

var (
	walFileHeader = [8]byte{'C', 'W', 'A', 'L', 0x00, 0x01, 0x00, 0x00}
	recMagic      = [4]byte{'C', 'R', 'E', 'C'}
	crcTable      = crc32.MakeTable(crc32.Castagnoli)
)

const (
	walHeaderSize    = 8
	recHeaderSize    = 20 // magic(4) + lsn(8) + type(2) + flags(2) + len(4)
	recTrailerSize   = 4  // crc32c(4)
	recOverheadBytes = recHeaderSize + recTrailerSize
)

type RecordType uint16

const (
	RecTenantPut      RecordType = 1
	RecTenantDel      RecordType = 2
	RecClientPut      RecordType = 3
	RecClientRevoke   RecordType = 4
	RecListenerPut    RecordType = 5
	RecListenerDel    RecordType = 6
	RecListenerExpire RecordType = 7
	RecSessionPut     RecordType = 8
	RecSessionUpdate  RecordType = 9
	RecSessionClose   RecordType = 10
	RecTaskPut        RecordType = 11
	RecTaskAck        RecordType = 12
	RecTaskResult     RecordType = 13
	RecReplayPut      RecordType = 14
	RecAuditPut       RecordType = 15
	RecTaskPrune      RecordType = 16
)

type WALRecord struct {
	LSN     uint64
	Type    RecordType
	Flags   uint16
	Payload []byte
}

// WAL is an append-only, CRC32C-verified, fsync-durable binary write-ahead log.
type WAL struct {
	path           string
	file           *os.File
	lastLSN        uint64
	recordCount    int
	maxRecordBytes int
	disableFSync   bool
	truncatedTail  bool
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	closeErr := d.Close()
	if err != nil {
		return err
	}
	return closeErr
}

// EncodeWALRecord serializes one WAL record with header and Castagnoli CRC32C checksum.
func EncodeWALRecord(rec WALRecord) []byte {
	total := recOverheadBytes + len(rec.Payload)
	buf := make([]byte, total)
	copy(buf[0:4], recMagic[:])
	binary.BigEndian.PutUint64(buf[4:12], rec.LSN)
	binary.BigEndian.PutUint16(buf[12:14], uint16(rec.Type))
	binary.BigEndian.PutUint16(buf[14:16], rec.Flags)
	binary.BigEndian.PutUint32(buf[16:20], uint32(len(rec.Payload)))
	copy(buf[20:20+len(rec.Payload)], rec.Payload)
	crc := crc32.Checksum(buf[4:20+len(rec.Payload)], crcTable)
	binary.BigEndian.PutUint32(buf[20+len(rec.Payload):], crc)
	return buf
}

// OpenWAL opens (or initializes) a WAL file, replays all valid records with LSN > minLSN,
// truncates any torn trailing write safely, and fails explicitly on mid-file corruption.
func OpenWAL(path string, minLSN uint64, maxRecordBytes int, disableFSync bool, onRecord func(WALRecord) error) (*WAL, error) {
	if maxRecordBytes <= 0 {
		maxRecordBytes = 4 << 20
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}

	w := &WAL{
		path:           path,
		file:           f,
		lastLSN:        minLSN,
		maxRecordBytes: maxRecordBytes,
		disableFSync:   disableFSync,
	}

	if info.Size() == 0 {
		if _, err := f.Write(walFileHeader[:]); err != nil {
			_ = f.Close()
			return nil, err
		}
		if !disableFSync {
			if err := f.Sync(); err != nil {
				_ = f.Close()
				return nil, err
			}
			_ = syncDir(filepath.Dir(path))
		}
		return w, nil
	}

	if info.Size() < walHeaderSize {
		_ = f.Close()
		return nil, fmt.Errorf("%w: truncated WAL header", model.ErrCorruptStorage)
	}

	var hdr [walHeaderSize]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: reading WAL header: %v", model.ErrCorruptStorage, err)
	}
	if !bytes.Equal(hdr[:], walFileHeader[:]) {
		_ = f.Close()
		return nil, fmt.Errorf("%w: invalid WAL magic/version", model.ErrCorruptStorage)
	}

	fileSize := info.Size()
	offset := int64(walHeaderSize)
	var prevLSN uint64

	for offset < fileSize {
		rec, nextOffset, torn, err := readWALRecordAt(f, offset, fileSize, maxRecordBytes)
		if err != nil {
			if torn {
				// Crash-safe torn-tail recovery: truncate cleanly back to last committed boundary.
				if truncErr := f.Truncate(offset); truncErr != nil {
					_ = f.Close()
					return nil, fmt.Errorf("truncating torn WAL tail: %w", truncErr)
				}
				if _, seekErr := f.Seek(offset, io.SeekStart); seekErr != nil {
					_ = f.Close()
					return nil, seekErr
				}
				if !disableFSync {
					if syncErr := f.Sync(); syncErr != nil {
						_ = f.Close()
						return nil, syncErr
					}
				}
				w.truncatedTail = true
				break
			}
			_ = f.Close()
			return nil, err
		}
		if prevLSN != 0 && rec.LSN <= prevLSN {
			_ = f.Close()
			return nil, fmt.Errorf("%w: non-monotonic WAL LSN %d <= %d", model.ErrCorruptStorage, rec.LSN, prevLSN)
		}
		prevLSN = rec.LSN
		offset = nextOffset
		w.recordCount++
		if rec.LSN > w.lastLSN {
			w.lastLSN = rec.LSN
		}
		if rec.LSN > minLSN && onRecord != nil {
			if err := onRecord(rec); err != nil {
				_ = f.Close()
				return nil, fmt.Errorf("applying WAL record LSN=%d: %w", rec.LSN, err)
			}
		}
	}

	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		_ = f.Close()
		return nil, err
	}
	return w, nil
}

func readWALRecordAt(f *os.File, offset int64, fileSize int64, maxRecordBytes int) (WALRecord, int64, bool, error) {
	var rec WALRecord
	rem := fileSize - offset
	if rem < recOverheadBytes {
		return rec, offset, true, fmt.Errorf("%w: truncated trailing record header", model.ErrCorruptStorage)
	}

	var hdr [recHeaderSize]byte
	if _, err := f.ReadAt(hdr[:], offset); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return rec, offset, true, err
		}
		return rec, offset, false, err
	}
	if !bytes.Equal(hdr[0:4], recMagic[:]) {
		// If remaining bytes are small or no valid magic exists after this point, treat as torn tail ONLY
		// if there are no later valid record magics; if valid records follow, this is mid-log corruption.
		if !hasLaterRecordMagic(f, offset+4, fileSize) {
			return rec, offset, true, fmt.Errorf("%w: torn tail magic at offset %d", model.ErrCorruptStorage, offset)
		}
		return rec, offset, false, fmt.Errorf("%w: corrupt mid-WAL magic at offset %d", model.ErrCorruptStorage, offset)
	}

	lsn := binary.BigEndian.Uint64(hdr[4:12])
	recType := RecordType(binary.BigEndian.Uint16(hdr[12:14]))
	flags := binary.BigEndian.Uint16(hdr[14:16])
	payloadLen := binary.BigEndian.Uint32(hdr[16:20])
	if int(payloadLen) > maxRecordBytes {
		if !hasLaterRecordMagic(f, offset+recHeaderSize, fileSize) {
			return rec, offset, true, fmt.Errorf("%w: torn tail oversized payload length %d", model.ErrCorruptStorage, payloadLen)
		}
		return rec, offset, false, fmt.Errorf("%w: corrupt WAL payload length %d", model.ErrCorruptStorage, payloadLen)
	}

	totalLen := int64(recOverheadBytes) + int64(payloadLen)
	if offset+totalLen > fileSize {
		// Incomplete record at tail of file -> torn write
		return rec, offset, true, fmt.Errorf("%w: truncated trailing record payload", model.ErrCorruptStorage)
	}

	bodyAndCRC := make([]byte, int(payloadLen)+recTrailerSize)
	if _, err := f.ReadAt(bodyAndCRC, offset+recHeaderSize); err != nil {
		return rec, offset, true, err
	}
	payload := bodyAndCRC[:payloadLen]
	wantCRC := binary.BigEndian.Uint32(bodyAndCRC[payloadLen:])

	h := crc32.New(crcTable)
	_, _ = h.Write(hdr[4:20])
	_, _ = h.Write(payload)
	gotCRC := h.Sum32()
	if gotCRC != wantCRC {
		// If this record ends at exact EOF, a torn write flushed partial payload/CRC; if records follow, mid-log corruption!
		if offset+totalLen == fileSize {
			return rec, offset, true, fmt.Errorf("%w: torn tail CRC mismatch at offset %d", model.ErrCorruptStorage, offset)
		}
		return rec, offset, false, fmt.Errorf("%w: mid-WAL CRC mismatch at offset %d (LSN %d)", model.ErrCorruptStorage, offset, lsn)
	}

	rec = WALRecord{
		LSN:     lsn,
		Type:    recType,
		Flags:   flags,
		Payload: payload,
	}
	return rec, offset + totalLen, false, nil
}

func hasLaterRecordMagic(f *os.File, fromOffset, fileSize int64) bool {
	if fromOffset >= fileSize {
		return false
	}
	scanLen := fileSize - fromOffset
	if scanLen > 64<<10 {
		scanLen = 64 << 10
	}
	buf := make([]byte, scanLen)
	n, _ := f.ReadAt(buf, fromOffset)
	return bytes.Contains(buf[:n], recMagic[:])
}

// Append writes a new record durably to the WAL and returns its LSN and byte size.
func (w *WAL) Append(recType RecordType, payload []byte) (uint64, int, error) {
	if len(payload) > w.maxRecordBytes {
		return 0, 0, fmt.Errorf("%w: WAL payload %d > %d", model.ErrPayloadTooLarge, len(payload), w.maxRecordBytes)
	}
	lsn := w.lastLSN + 1
	raw := EncodeWALRecord(WALRecord{
		LSN:     lsn,
		Type:    recType,
		Payload: payload,
	})
	if _, err := w.file.Write(raw); err != nil {
		return 0, 0, err
	}
	if !w.disableFSync {
		if err := w.file.Sync(); err != nil {
			return 0, 0, err
		}
	}
	w.lastLSN = lsn
	w.recordCount++
	return lsn, len(raw), nil
}

// Reset atomically replaces the WAL file with a fresh empty WAL starting after lastLSN
// (called only AFTER an atomic snapshot covering lastLSN has been fsynced and renamed).
func (w *WAL) Reset(lastLSN uint64) error {
	tmpPath := w.path + ".new"
	nf, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if _, err := nf.Write(walFileHeader[:]); err != nil {
		_ = nf.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if !w.disableFSync {
		if err := nf.Sync(); err != nil {
			_ = nf.Close()
			_ = os.Remove(tmpPath)
			return err
		}
	}
	if err := nf.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := w.file.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, w.path); err != nil {
		return err
	}
	if !w.disableFSync {
		_ = syncDir(filepath.Dir(w.path))
	}
	f, err := os.OpenFile(w.path, os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		_ = f.Close()
		return err
	}
	w.file = f
	w.lastLSN = lastLSN
	w.recordCount = 0
	return nil
}

func (w *WAL) Close() error {
	if w.file == nil {
		return nil
	}
	if !w.disableFSync {
		_ = w.file.Sync()
	}
	err := w.file.Close()
	w.file = nil
	return err
}

func (w *WAL) LastLSN() uint64     { return w.lastLSN }
func (w *WAL) RecordCount() int    { return w.recordCount }
func (w *WAL) TruncatedTail() bool { return w.truncatedTail }

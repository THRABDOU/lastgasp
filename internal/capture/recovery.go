package capture

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/gopacket/pcapgo"
)

// Only the little-endian, single-interface pcapng subset produced by this
// writer is eligible for recovery. Validate lengths before allocating or
// handing any block to the pcapng reader.
func recoverSegment(path string) (diskSegment, bool, error) {
	var seg diskSegment
	partial := strings.HasSuffix(path, ".part")
	f, err := os.Open(path)
	if err != nil {
		return seg, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return seg, false, err
	}
	if info.Size() > MaxSegmentBytes {
		return seg, false, errors.New("capture: oversized disk segment")
	}
	reader := bufio.NewReader(f)
	var block [65568]byte
	var headerSize int64
	for index := 0; ; index++ {
		_, err := io.ReadFull(reader, block[:8])
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return seg, false, err
		}
		kind := binary.LittleEndian.Uint32(block[:4])
		size := int(binary.LittleEndian.Uint32(block[4:8]))
		if size < 12 || size > len(block) || size%4 != 0 || int64(size) > info.Size()-seg.bytes {
			break
		}
		if _, err := io.ReadFull(reader, block[8:size]); err != nil {
			return seg, false, err
		}
		if binary.LittleEndian.Uint32(block[size-4:size]) != uint32(size) {
			break
		}
		switch index {
		case 0:
			if kind != 0x0a0d0d0a || size < 28 || binary.LittleEndian.Uint32(block[8:12]) != 0x1a2b3c4d {
				return seg, false, errors.New("capture: invalid section header")
			}
		case 1:
			if kind != 1 || size < 20 {
				return seg, false, errors.New("capture: invalid interface block")
			}
			headerSize = seg.bytes + int64(size)
		default:
			if kind != 6 || size < 32 || binary.LittleEndian.Uint32(block[8:12]) != 0 {
				return seg, false, errors.New("capture: invalid packet block")
			}
			n := binary.LittleEndian.Uint32(block[20:24])
			if n == 0 || n > 65535 || int((n+3)&^3)+32 != size || n > binary.LittleEndian.Uint32(block[24:28]) {
				return seg, false, errors.New("capture: invalid captured length")
			}
			ns := uint64(binary.LittleEndian.Uint32(block[12:16]))<<32 | uint64(binary.LittleEndian.Uint32(block[16:20]))
			at := time.Unix(0, int64(ns)).UTC()
			if seg.packets == 0 || at.Before(seg.from) {
				seg.from = at
			}
			if seg.packets == 0 || at.After(seg.to) {
				seg.to = at
			}
			seg.packets++
		}
		seg.bytes += int64(size)
	}
	if !partial && seg.bytes != info.Size() {
		return seg, false, fmt.Errorf("capture: damaged finalized segment %s", filepath.Base(path))
	}
	if headerSize == 0 || seg.packets == 0 {
		if !partial {
			return seg, false, errors.New("capture: empty finalized segment")
		}
		if err := f.Close(); err != nil {
			return seg, false, err
		}
		return seg, false, os.Remove(path)
	}
	ng, err := pcapgo.NewNgReader(io.NewSectionReader(f, 0, headerSize), pcapgo.DefaultNgReaderOptions)
	if err != nil {
		return seg, false, err
	}
	iface, err := ng.Interface(0)
	if err != nil {
		return seg, false, err
	}
	seg.iface = iface.Name
	seg.profile = strings.TrimSuffix(iface.Filter, " profile")
	if seg.profile != ProfileNameMinimal && seg.profile != ProfileNameFull {
		return seg, false, errors.New("capture: unrecognized rolling segment profile")
	}
	seg.path = path
	if !partial {
		return seg, strings.HasSuffix(path, ".recovered.pcapng"), nil
	}
	if err := f.Close(); err != nil {
		return seg, false, err
	}
	if err := os.Truncate(path, seg.bytes); err != nil {
		return seg, false, err
	}
	out, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return seg, false, err
	}
	if err := errors.Join(out.Sync(), out.Close()); err != nil {
		return seg, false, err
	}
	seg.path = strings.TrimSuffix(path, ".part") + ".recovered.pcapng"
	if err := publishSegment(path, seg.path); err != nil {
		return seg, false, err
	}
	return seg, true, syncDirectory(filepath.Dir(path))
}

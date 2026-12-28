package capture

import (
	"fmt"
	"io"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// PcapngOptions describes how a capture file is written.
type PcapngOptions struct {
	// Interface is the name of the interface the packets came from.
	Interface string
	// Comment is written into the section header.
	Comment string
	// Application names the writer. Default "lastgasp".
	Application string
	// Filter describes the capture profile in the interface block, so a file
	// opened in Wireshark says what it is.
	Filter string
}

func (o PcapngOptions) withDefaults() PcapngOptions {
	if o.Application == "" {
		o.Application = "lastgasp"
	}
	return o
}

// WritePcapng writes packets as a pcapng file. The file opens in Wireshark
// and in tcpdump: the format is the one everybody already has tools for.
func WritePcapng(w io.Writer, pkts []Packet, opts PcapngOptions) error {
	nw, err := newPcapngWriter(w, opts)
	if err != nil {
		return err
	}
	// A frozen window may span an adapter change. Keep the correct interface
	// ID for each packet instead of attributing the whole window to the first.
	interfaces := map[string]int{opts.Interface: 0, "": 0}
	for _, p := range pkts {
		id, exists := interfaces[p.Iface]
		if !exists {
			id, err = nw.AddInterface(ethernetInterface(p.Iface, opts.Filter))
			if err != nil {
				return fmt.Errorf("capture: add interface: %w", err)
			}
			interfaces[p.Iface] = id
		}
		if err := writePacket(nw, p, id); err != nil {
			return err
		}
	}
	if err := nw.Flush(); err != nil {
		return fmt.Errorf("capture: flush pcapng: %w", err)
	}
	return nil
}

func newPcapngWriter(w io.Writer, opts PcapngOptions) (*pcapgo.NgWriter, error) {
	opts = opts.withDefaults()
	// Build the section and interface headers from explicit fields rather than
	// pcapgo.DefaultNgWriterOptions / DefaultNgInterface: those carry
	// runtime.GOOS and runtime.GOARCH, which would make the file bytes depend
	// on the machine that wrote them. An incident capture is evidence, and the
	// same incident must hash the same everywhere.
	iface := ethernetInterface(opts.Interface, opts.Filter)
	section := pcapgo.NgSectionInfo{
		Application: opts.Application,
		Comment:     opts.Comment,
	}
	nw, err := pcapgo.NewNgWriterInterface(w, iface, pcapgo.NgWriterOptions{SectionInfo: section})
	if err != nil {
		return nil, fmt.Errorf("capture: write pcapng header: %w", err)
	}
	return nw, nil
}

func ethernetInterface(name, filter string) pcapgo.NgInterface {
	return pcapgo.NgInterface{
		Name:                name,
		Filter:              filter,
		Description:         "LastGasp flight recorder capture",
		LinkType:            layers.LinkTypeEthernet,
		SnapLength:          0, // unlimited
		TimestampResolution: 9, // nanoseconds, matching time.Time
	}
}

func writePacket(nw *pcapgo.NgWriter, p Packet, id int) error {
	ci := gopacket.CaptureInfo{
		InterfaceIndex: id,
		Timestamp:      p.At,
		CaptureLength:  len(p.Data),
		Length:         max(p.OrigLen, len(p.Data)),
	}
	if err := nw.WritePacket(ci, p.Data); err != nil {
		return fmt.Errorf("capture: write pcapng packet: %w", err)
	}
	return nil
}

// ReadPcapng reads a pcapng file back into packets. It exists so the writer
// can be checked against an independent reader, and so the bundle reader can
// show the packets of an imported file.
//
// Imported bundles are hostile input and gopacket's ng reader has panicked on
// malformed interface timestamp-resolution options (an if_tsresol exponent
// large enough to overflow its internal divisor to zero). A panic is caught
// and turned into an ordinary parse error so a crafted file can never take
// down a replay, an import or a fuzz worker.
func ReadPcapng(r io.Reader) (out []Packet, err error) {
	err = visitPcapng(r, func(p Packet) {
		out = append(out, p)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func visitPcapng(r io.Reader, visit func(Packet)) (err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("capture: read pcapng: malformed file: %v", rec)
		}
	}()
	nr, err := pcapgo.NewNgReader(r, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		return fmt.Errorf("capture: read pcapng: %w", err)
	}
	for {
		data, ci, err := nr.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("capture: read pcapng packet: %w", err)
		}
		iface, err := nr.Interface(ci.InterfaceIndex)
		if err != nil {
			return fmt.Errorf("capture: read interface: %w", err)
		}
		p := Packet{
			Iface:   iface.Name,
			At:      ci.Timestamp,
			Data:    data,
			OrigLen: ci.Length,
		}
		switch iface.Filter {
		case ProfileNameMinimal + " profile", ProfileNameFull + " profile":
			p.Profile = iface.Filter
		}
		if p.OrigLen < len(p.Data) {
			p.OrigLen = len(p.Data)
		}
		visit(p)
	}
	return nil
}

// PacketSummary is one line of a packet list.
type PacketSummary struct {
	At     time.Time `json:"at"`
	Length int       `json:"length"`
	Kept   int       `json:"kept"`
	Note   string    `json:"note,omitempty"`
	Frame  Frame     `json:"frame"`
}

// Summarize describes a packet in one line: what it was and how much of it
// was kept.
func Summarize(p Packet) PacketSummary {
	f, ok := ParseFrame(p.Data)
	if !ok {
		return PacketSummary{At: p.At, Length: p.OrigLen, Kept: len(p.Data), Note: p.Note}
	}
	return PacketSummary{
		At:     p.At,
		Length: p.OrigLen,
		Kept:   len(p.Data),
		Note:   p.Note,
		Frame:  f,
	}
}

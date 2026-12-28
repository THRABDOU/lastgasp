package watch

import (
	"context"
	"net"
	"net/netip"
	"os"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func platformSnapshot(ctx context.Context) (Snapshot, error) {
	host, _ := os.Hostname()
	s := Snapshot{
		At: time.Now(), Hostname: host, Platform: runtime.GOOS + "/" + runtime.GOARCH,
		Partial: true, Notes: []string{"Windows gateway neighbor state is unavailable."},
	}
	var index uint32
	// IP Helper performs a route lookup without sending a packet.
	_ = windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: [4]byte{1, 1, 1, 1}}, &index)
	size := uint32(15 << 10)
	for attempt := 0; attempt < 3; attempt++ {
		if err := ctx.Err(); err != nil {
			return s, err
		}
		buf := make([]byte, size)
		head := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS, 0, head, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW && size > 0 && size < 16<<20 {
			continue
		}
		if err != nil {
			return s, err
		}
		for adapter := head; adapter != nil; adapter = adapter.Next {
			s.addAdapter(adapter, index)
		}
		return s, nil
	}
	return s, windows.ERROR_BUFFER_OVERFLOW
}

func (s *Snapshot) addAdapter(a *windows.IpAdapterAddresses, index uint32) {
	up := a.OperStatus == windows.IfOperStatusUp
	iface := Iface{
		CaptureID: windows.BytePtrToString(a.AdapterName),
		Name:      windows.UTF16PtrToString(a.FriendlyName), Index: int(a.IfIndex),
		Up: up, Carrier: up, MTU: int(a.Mtu), Loopback: a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK,
		Wireless: a.IfType == windows.IF_TYPE_IEEE80211,
	}
	if a.PhysicalAddressLength <= uint32(len(a.PhysicalAddress)) {
		iface.MAC = net.HardwareAddr(a.PhysicalAddress[:a.PhysicalAddressLength]).String()
	}
	for addr := a.FirstUnicastAddress; addr != nil; addr = addr.Next {
		if ip, ok := netip.AddrFromSlice(addr.Address.IP()); ok {
			if prefix := netip.PrefixFrom(ip, int(addr.OnLinkPrefixLength)); prefix.IsValid() {
				iface.Addrs = append(iface.Addrs, prefix.String())
			}
		}
	}
	s.Interfaces = append(s.Interfaces, iface)
	if index == 0 || a.IfIndex != index || !up {
		return
	}
	s.DefaultRoute = DefaultRoute{Iface: iface.Name, Metric: int(a.Ipv4Metric)}
	for gw := a.FirstGatewayAddress; gw != nil; gw = gw.Next {
		if ip := gw.Address.IP().To4(); ip != nil {
			s.DefaultRoute.Gateway, s.DefaultRoute.HasGateway = ip.String(), true
			break
		}
	}
	for dns := a.FirstDnsServerAddress; dns != nil; dns = dns.Next {
		if ip := dns.Address.IP(); ip != nil {
			s.DNS = append(s.DNS, ip.String())
		}
	}
}

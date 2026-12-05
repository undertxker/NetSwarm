package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ipHelper           = windows.NewLazySystemDLL("iphlpapi.dll")
	getIPForwardTable2 = ipHelper.NewProc("GetIpForwardTable2")
	getIPNetTable2     = ipHelper.NewProc("GetIpNetTable2")
	freeMibTable       = ipHelper.NewProc("FreeMibTable")
	getBestInterfaceEx = ipHelper.NewProc("GetBestInterfaceEx")
	getBestRoute2      = ipHelper.NewProc("GetBestRoute2")
)

// sockaddrInet represents the Windows SOCKADDR_INET union. This app reads its IPv4 member.
type sockaddrInet struct {
	Family  uint16
	Port    uint16
	Address [4]byte
	_       [20]byte
}

type ipAddressPrefix struct {
	Address sockaddrInet
	Length  uint8
	_       [3]byte
}

type routeRow struct {
	InterfaceLUID  uint64
	InterfaceIndex uint32
	Destination    ipAddressPrefix
	NextHop        sockaddrInet
	SitePrefix     uint8
	_              [3]byte
	ValidLifetime  uint32
	Preferred      uint32
	Metric         uint32
	Protocol       uint32
	Flags          [4]uint8
	Age            uint32
	Origin         uint32
}

type neighborRow struct {
	Address        sockaddrInet
	InterfaceIndex uint32
	InterfaceLUID  uint64
	Physical       [32]byte
	PhysicalLength uint32
	State          uint32
	Flags          uint8
	_              [3]byte
	LastReachable  uint32
}

// The Windows IP Helper table layouts below are for 64-bit Windows.
var (
	_ [104 - unsafe.Sizeof(routeRow{})]byte
	_ [unsafe.Sizeof(routeRow{}) - 104]byte
	_ [88 - unsafe.Sizeof(neighborRow{})]byte
	_ [unsafe.Sizeof(neighborRow{}) - 88]byte
)

func (address sockaddrInet) ipv4() netip.Addr {
	if address.Family != windows.AF_INET {
		return netip.Addr{}
	}
	return netip.AddrFrom4(address.Address)
}

func readIPHelperTable[T any](procedure *windows.LazyProc) ([]T, error) {
	type tableLayout struct {
		Count uint32
		Rows  [1]T
	}
	var table *tableLayout
	code, _, _ := procedure.Call(windows.AF_INET, uintptr(unsafe.Pointer(&table)))
	if table != nil {
		defer freeMibTable.Call(uintptr(unsafe.Pointer(table)))
	}
	if code == uintptr(windows.ERROR_NOT_FOUND) || code == uintptr(windows.ERROR_NO_DATA) {
		return nil, nil
	}
	if code != 0 {
		return nil, syscall.Errno(code)
	}
	if table == nil || table.Count == 0 {
		return nil, nil
	}
	return append([]T(nil), unsafe.Slice(&table.Rows[0], int(table.Count))...), nil
}

type windowsAdapter struct {
	Name     string
	Kind     string
	Up       bool
	Networks []netip.Prefix
}

func readWindowsAdapters() (map[uint32]windowsAdapter, error) {
	length := uint32(16384)
	var buffer []byte
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		buffer = make([]byte, length)
		err = windows.GetAdaptersAddresses(windows.AF_INET, 0, 0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0])), &length)
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			break
		}
	}
	if errors.Is(err, windows.ERROR_NO_DATA) {
		return map[uint32]windowsAdapter{}, nil
	}
	if err != nil {
		return nil, err
	}
	adapters := make(map[uint32]windowsAdapter)
	for item := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0])); item != nil; item = item.Next {
		kind := ""
		switch item.IfType {
		case windows.IF_TYPE_ETHERNET_CSMACD:
			kind = "Ethernet"
		case windows.IF_TYPE_IEEE80211:
			kind = "Wi-Fi"
		default:
			continue
		}
		name := windows.UTF16PtrToString(item.FriendlyName)
		if name == "" {
			name = fmt.Sprintf("%s %d", kind, item.IfIndex)
		}
		adapter := windowsAdapter{Name: name, Kind: kind, Up: item.OperStatus == windows.IfOperStatusUp}
		for entry := item.FirstUnicastAddress; entry != nil; entry = entry.Next {
			ip, ok := netip.AddrFromSlice(entry.Address.IP())
			if ok && ip.Is4() && !ip.IsUnspecified() && entry.OnLinkPrefixLength <= 32 {
				// Preferred and deprecated addresses can be selected by the Windows routing table.
				if entry.DadState == 3 || entry.DadState == 4 {
					adapter.Networks = append(adapter.Networks, netip.PrefixFrom(ip, int(entry.OnLinkPrefixLength)))
				}
			}
		}
		adapters[item.IfIndex] = adapter
	}
	runtime.KeepAlive(buffer)
	return adapters, nil
}

type directPath struct {
	Index uint32 `json:"index"`
	Name  string `json:"interface"`
	Kind  string `json:"kind"`
	Local string `json:"source"`
}

func directWindowsPath(host netip.Addr) (directPath, error) {
	adapters, err := readWindowsAdapters()
	if err != nil {
		return directPath{}, fmt.Errorf("не удалось прочитать адаптеры Windows: %w", err)
	}
	var hasNetwork bool
	for _, adapter := range adapters {
		if !adapter.Up {
			continue
		}
		for _, network := range adapter.Networks {
			if network.Addr() == host {
				return directPath{}, fmt.Errorf("%s — IPv4 этого ПК. Укажи адрес роутера", host)
			}
			hasNetwork = hasNetwork || network.Contains(host)
		}
	}
	if !hasNetwork {
		return directPath{}, fmt.Errorf("у активных адаптеров Windows нет IPv4 в подсети %s. Проверь LAN-порт и адрес Ethernet", host)
	}
	destination := sockaddrInet{Family: windows.AF_INET, Address: host.As4()}
	var index uint32
	code, _, _ := getBestInterfaceEx.Call(uintptr(unsafe.Pointer(&destination)), uintptr(unsafe.Pointer(&index)))
	if code != 0 {
		return directPath{}, fmt.Errorf("Windows не выбрала интерфейс для %s: %w", host, syscall.Errno(code))
	}
	adapter, known := adapters[index]
	if !known || !adapter.Up {
		return directPath{}, fmt.Errorf("Windows направляет %s через интерфейс %d. Для настройки нужен прямой маршрут по локальной сети", host, index)
	}
	var route routeRow
	var source sockaddrInet
	code, _, _ = getBestRoute2.Call(0, uintptr(index), 0, uintptr(unsafe.Pointer(&destination)), 0,
		uintptr(unsafe.Pointer(&route)), uintptr(unsafe.Pointer(&source)))
	if code != 0 {
		return directPath{}, fmt.Errorf("не удалось проверить маршрут к %s через %s: %w", host, adapter.Name, syscall.Errno(code))
	}
	if !route.NextHop.ipv4().IsUnspecified() && route.NextHop != (sockaddrInet{}) {
		return directPath{}, fmt.Errorf("Windows направляет %s через шлюз на %s. Проверь кабельную подсеть или адрес маршрутизатора", host, adapter.Name)
	}
	for _, network := range adapter.Networks {
		if network.Addr() == source.ipv4() && network.Contains(host) {
			return directPath{Index: index, Name: adapter.Name, Kind: adapter.Kind, Local: source.ipv4().String()}, nil
		}
	}
	return directPath{}, fmt.Errorf("Windows выбрала %s для %s. На этом интерфейсе нет подходящего IPv4", adapter.Name, host)
}

type lanRecord struct {
	Host         string `json:"host"`
	Name         string `json:"name,omitempty"`
	Interface    string `json:"interface"`
	Role         string `json:"role,omitempty"`
	Source       string `json:"source"`
	Reachability string `json:"reachability,omitempty"`
	MAC          string `json:"mac,omitempty"`
	Vendor       string `json:"vendor,omitempty"`
	MACKind      string `json:"macKind,omitempty"`
	MACPrefix    string `json:"macPrefix,omitempty"`
	MACRegistry  string `json:"macRegistry,omitempty"`
}

func fillMAC(record *lanRecord, address []byte, vendors map[string]string) {
	record.MAC = net.HardwareAddr(address).String()
	if address[0]&2 != 0 {
		record.MACKind = "local"
		return
	}
	digits := strings.ToUpper(hex.EncodeToString(address))
	for _, entry := range []struct {
		digits int
		name   string
	}{{9, "MA-S"}, {7, "MA-M"}, {6, "MA-L"}} {
		prefix := digits[:entry.digits]
		if vendor := vendors[prefix]; vendor != "" {
			record.MACPrefix, record.MACRegistry, record.Vendor = prefix, entry.name, vendor
			return
		}
	}
	record.MACPrefix = digits[:6]
}

func windowsLAN(vendors map[string]string) (map[string]any, error) {
	adapters, err := readWindowsAdapters()
	if err != nil {
		return nil, err
	}
	routes, err := readIPHelperTable[routeRow](getIPForwardTable2)
	if err != nil {
		return nil, err
	}
	neighbors, err := readIPHelperTable[neighborRow](getIPNetTable2)
	if err != nil {
		return nil, err
	}
	records := make([]lanRecord, 0, len(neighbors)+len(adapters))
	network := make([]string, 0, len(adapters))
	local := make(map[netip.Addr]bool)
	gateways := make(map[uint32]map[netip.Addr]bool)
	for index, adapter := range adapters {
		if !adapter.Up {
			continue
		}
		for _, prefix := range adapter.Networks {
			local[prefix.Addr()] = true
			records = append(records, lanRecord{Host: prefix.Addr().String(), Name: "Этот ПК",
				Interface: adapter.Name, Role: "local", Source: "Windows"})
			network = append(network, fmt.Sprintf("%d/%s", index, prefix))
		}
	}
	for _, route := range routes {
		gateway := route.NextHop.ipv4()
		adapter := adapters[route.InterfaceIndex]
		if !adapter.Up || route.Destination.Length != 0 || !gateway.IsValid() || gateway.IsUnspecified() || local[gateway] {
			continue
		}
		if gateways[route.InterfaceIndex] == nil {
			gateways[route.InterfaceIndex] = make(map[netip.Addr]bool)
		}
		if gateways[route.InterfaceIndex][gateway] {
			continue
		}
		gateways[route.InterfaceIndex][gateway] = true
		records = append(records, lanRecord{Host: gateway.String(), Name: "Шлюз Windows",
			Interface: adapter.Name, Role: "gateway", Source: "Маршрутизация"})
		network = append(network, fmt.Sprintf("%d/gateway/%s", route.InterfaceIndex, gateway))
	}
	for _, row := range neighbors {
		host := row.Address.ipv4()
		adapter := adapters[row.InterfaceIndex]
		if !adapter.Up || !(host.IsGlobalUnicast() || host.IsLinkLocalUnicast()) || local[host] ||
			row.PhysicalLength != 6 || row.Physical[0]&1 != 0 || row.Physical == [32]byte{} {
			continue
		}
		record := lanRecord{Host: host.String(), Interface: adapter.Name, Source: "ARP", Reachability: "cached"}
		switch row.State {
		case 0, 1, 4: // Unreachable, incomplete and stale entries are not fresh evidence.
			record.Reachability = "stale"
		case 5: // Reachable
			record.Reachability = "reachable"
		}
		if gateways[row.InterfaceIndex][host] {
			record.Name, record.Role = "Шлюз Windows", "gateway"
		}
		fillMAC(&record, row.Physical[:6], vendors)
		records = append(records, record)
	}
	sort.SliceStable(records, func(i, j int) bool {
		if records[i].Interface == records[j].Interface {
			return records[i].Host < records[j].Host
		}
		return records[i].Interface < records[j].Interface
	})
	sort.Strings(network)
	return map[string]any{"neighbors": records, "networkKey": strings.Join(network, "|")}, nil
}

func windowsSystemExecutable(parts ...string) string {
	return filepath.Join(append([]string{os.Getenv("SystemRoot"), "System32"}, parts...)...)
}

func windowsPing(ctx context.Context, target string) (map[string]any, error) {
	host, err := routerIPv4(target)
	if err != nil {
		return nil, err
	}
	if _, err := directWindowsPath(host); err != nil {
		return nil, err
	}
	deadline, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ping := exec.CommandContext(deadline, windowsSystemExecutable("PING.EXE"), "-4", "-n", "1", "-w", "1400", host.String())
	ping.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	output, err := ping.CombinedOutput()
	if err != nil && !errors.As(err, new(*exec.ExitError)) && deadline.Err() == nil {
		return nil, fmt.Errorf("не удалось запустить ping Windows: %w", err)
	}
	if strings.Contains(strings.ToUpper(string(output)), "TTL=") {
		return map[string]any{"outcome": "reply", "detail": "Windows получила ответ на ping."}, nil
	}
	return map[string]any{"outcome": "noReply", "detail": "Ответа на ping нет."}, nil
}

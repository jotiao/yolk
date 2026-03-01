package main

import (
	"fmt"
	"log"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatalf("Usage: %s <iface>", os.Args[0])
	}
	ifaceName := os.Args[1]

	iface, err := netlink.LinkByName(ifaceName)
	if err != nil {
		log.Fatalf("Could not get interface %s: %v", ifaceName, err)
	}

	spec, err := ebpf.LoadCollectionSpec("xdp_drop.o")
	if err != nil {
		log.Fatalf("Failed to load collection spec: %v", err)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		log.Fatalf("Failed to load collection: %v", err)
	}
	defer coll.Close()

	prog := coll.Programs["drop_all"]
	if prog == nil {
		log.Fatal("Program drop_all not found")
	}

	l, err := link.AttachXDP(link.XDPOptions{
		Program:   prog,
		Interface: iface.Attrs().Index,
		Flags:     link.XDPGenericMode,
	})
	if err != nil {
		log.Fatalf("Failed to attach XDP: %v", err)
	}
	defer l.Close()

	fmt.Printf("XDP program '丢掉你的整个世界' attached to interface %s\n", ifaceName)
	select {} // 阻塞
}

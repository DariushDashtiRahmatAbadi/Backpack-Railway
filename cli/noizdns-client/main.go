// noizdns-client carries local TCP connections through a NoizDNS tunnel (DNSTT's server answers it).
// github.com/anonvector/noizdns ships the client as a library; bprw runs this on the Iran server.
// The stream ends at the server's backend (its SOCKS5 proxy or sshd), so this adds no protocol.
package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"noizdns/mobile"
)

func main() {
	domain := flag.String("domain", "", "tunnel domain")
	pubkey := flag.String("pubkey", "", "server public key (hex)")
	resolvers := flag.String("udp", "", "DNS resolvers, host:port, comma separated")
	listen := flag.String("listen", "127.0.0.1:1080", "local listen address")
	flag.Parse()

	client, err := mobile.NewClient(*resolvers, *domain, *pubkey, *listen)
	if err != nil {
		log.Fatal(err)
	}
	client.SetNoizMode(true)
	if err := client.Start(); err != nil {
		log.Fatal(err)
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	for client.IsRunning() {
		select {
		case <-stop:
			return
		case <-time.After(time.Second):
		}
	}
	log.Fatal("the tunnel stopped")
}

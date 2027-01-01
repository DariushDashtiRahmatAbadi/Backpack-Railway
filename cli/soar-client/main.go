// soar-client is a small SOCKS5 proxy (no authentication, loopback use) over a Soar DNS tunnel.
// github.com/getlantern/soar ships the client only as a library; bprw runs this on the Iran server.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"flag"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/getlantern/soar"
)

func main() {
	zone := flag.String("domain", "", "tunnel domain")
	pubkey := flag.String("pubkey", "", "server public key (base64)")
	resolvers := flag.String("udp", "", "DNS resolvers, host:port, comma separated")
	listen := flag.String("listen", "127.0.0.1:1080", "SOCKS5 listen address")
	forward := flag.String("forward", "", "instead of SOCKS5, carry every connection to this destination")
	flag.Parse()

	key, err := base64.StdEncoding.DecodeString(*pubkey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		log.Fatal("bad -pubkey")
	}
	client, err := soar.NewClient(soar.Config{Zone: *zone, ServerKey: key, Resolvers: strings.Split(*resolvers, ",")})
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go serve(client, conn, *forward)
	}
}

func serve(client *soar.Client, conn net.Conn, forward string) {
	defer conn.Close()
	target := forward
	if target == "" {
		var err error
		if target, err = handshake(conn); err != nil {
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	remote, err := client.DialContext(ctx, "tcp", target)
	if err != nil {
		log.Printf("dial: %v", err)
		return
	}
	defer remote.Close()
	if forward == "" {
		if _, err := conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
			return
		}
	}
	done := make(chan struct{}, 2)
	go func() { io.Copy(remote, conn); done <- struct{}{} }()
	go func() { io.Copy(conn, remote); done <- struct{}{} }()
	<-done
}

// handshake reads a SOCKS5 CONNECT request and returns its destination.
func handshake(c net.Conn) (string, error) {
	buf := make([]byte, 262)
	read := func(n int) ([]byte, error) {
		_, err := io.ReadFull(c, buf[:n])
		return buf[:n], err
	}
	head, err := read(2)
	if err != nil || head[0] != 5 {
		return "", io.ErrUnexpectedEOF
	}
	if _, err := read(int(head[1])); err != nil {
		return "", err
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return "", err
	}
	req, err := read(4)
	if err != nil || req[1] != 1 {
		return "", io.ErrUnexpectedEOF
	}
	var host string
	switch req[3] {
	case 1, 4:
		b, err := read(map[byte]int{1: 4, 4: 16}[req[3]])
		if err != nil {
			return "", err
		}
		host = net.IP(b).String()
	case 3:
		n, err := read(1)
		if err != nil {
			return "", err
		}
		b, err := read(int(n[0]))
		if err != nil {
			return "", err
		}
		host = string(b)
	default:
		return "", io.ErrUnexpectedEOF
	}
	port, err := read(2)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port)))), nil
}

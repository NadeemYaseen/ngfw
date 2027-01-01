// Command ipdr-load sends NAT log messages like those of a busy router to Gencore Central, to
// measure how many it takes (IPDR-12):
//
//	go run ./tools/ipdr-load -to 127.0.0.1:5514 -from 127.0.0.2 -maker juniper -proto tcp -rate 50000 -for 60s
//
// The source address must be registered as a router. Rate 0 sends as fast as possible.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"time"
)

func main() {
	to := flag.String("to", "127.0.0.1:5514", "Central's syslog address")
	from := flag.String("from", "", "source address")
	maker := flag.String("maker", "juniper", "juniper or mikrotik")
	proto := flag.String("proto", "udp", "udp or tcp")
	rate := flag.Int("rate", 20000, "messages a second (0: as fast as possible)")
	dur := flag.Duration("for", 30*time.Second, "how long")
	users := flag.Int("users", 5000, "subscribers")
	flag.Parse()
	d := net.Dialer{}
	if ip := net.ParseIP(*from); ip != nil {
		if d.LocalAddr = net.Addr(&net.UDPAddr{IP: ip}); *proto == "tcp" {
			d.LocalAddr = &net.TCPAddr{IP: ip}
		}
	}
	c, err := d.Dial(*proto, *to)
	if err != nil {
		log.Fatal(err)
	}
	w := bufio.NewWriterSize(c, 64<<10)
	start := time.Now()
	sent := 0
	for time.Since(start) < *dur {
		u := rand.IntN(*users)
		in, pub := fmt.Sprintf("100.64.%d.%d", u>>8, u&255), fmt.Sprintf("203.0.113.%d", u&63)
		dst := fmt.Sprintf("198.51.%d.%d", 100+rand.IntN(4), rand.IntN(256))
		sp, pp := 1024+rand.IntN(60000), 1024+rand.IntN(60000)
		var l string
		if *maker == "mikrotik" {
			l = fmt.Sprintf("<134>Jan  1 10:00:00 mt1 forward: in:<pppoe-user%d> out:wan, connection-state:new,snat proto TCP (SYN), %s:%d->%s:443, NAT (%s:%d->%s:%d)->%s:443, len 60\n", u, in, sp, dst, in, sp, pub, pp, dst)
		} else {
			ses := fmt.Sprintf("%s/%d->%s/443 0x0 junos-https %s/%d->%s/443 0x0 source rule R1 N/A N/A 6 p1 CGN-ZoneIn CGN-ZoneOut %d", in, sp, dst, pub, pp, dst, sent)
			l = "<14>Jan  1 10:00:00 mx1 RT_FLOW: RT_FLOW_SESSION_CREATE_USF: Tag svc-set-name CGN: session created " + ses + " N/A(N/A) ae0.1\n"
			if sent%2 == 1 {
				l = "<14>Jan  1 10:00:00 mx1 RT_FLOW: RT_FLOW_SESSION_CLOSE_USF: Tag svc-set-name CGN: session closed TCP FIN: " + ses + " 10(1000) 12(9000) 30 UNKNOWN UNKNOWN N/A(N/A) ae0.1\n"
			}
		}
		if *proto == "udp" {
			_, err = c.Write([]byte(l))
		} else {
			_, err = w.WriteString(l)
		}
		if err != nil {
			log.Fatalf("after %d messages: %v", sent, err)
		}
		sent++
		if *rate > 0 && sent%(*rate/100+1) == 0 {
			if ahead := time.Duration(sent)*time.Second/time.Duration(*rate) - time.Since(start); ahead > 0 {
				time.Sleep(ahead)
			}
		}
	}
	_ = w.Flush()
	_ = c.Close()
	took := time.Since(start)
	fmt.Printf("%d messages in %s: %.0f a second\n", sent, took.Round(time.Millisecond), float64(sent)/took.Seconds())
}

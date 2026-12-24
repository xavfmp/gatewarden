package tunnel

import (
	"net"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/device"
)

// silence est le temps sans rien recevoir de l'autre bout qui fait déclarer le tunnel
// coupé.
//
// Rien du tout, et pas seulement pas de réponse à l'échange régulier : sur une ligne
// saturée, il attend son tour derrière les données, parfois bien plus longtemps, alors
// que le tunnel va très bien.
const silence = 12 * time.Second

// lively est la connexion de contrôle, lue tant que l'autre bout donne signe de vie.
type lively struct {
	net.Conn
	received func() int64 // octets reçus par le tunnel, quels qu'ils soient
	alive    func()       // appelée à chaque signe de vie
}

// Read attend des données, ou l'échec après silence.
func (l lively) Read(p []byte) (int, error) {
	before, last := l.received(), time.Now()
	for {
		l.SetReadDeadline(time.Now().Add(time.Second))
		n, err := l.Conn.Read(p)
		if n > 0 {
			l.alive()
			return n, nil
		}
		if network, ok := err.(net.Error); !ok || !network.Timeout() {
			return n, err
		}
		if now := l.received(); now != before {
			before, last = now, time.Now()
			l.alive()
		} else if time.Since(last) > silence {
			return 0, err
		}
	}
}

// received compte les octets reçus du pair key, dont WireGuard a vérifié l'origine.
func received(dev *device.Device, key string) int64 {
	text, _ := dev.IpcGet()
	_, text, _ = strings.Cut(text, "public_key="+key+"\n")
	text, _, _ = strings.Cut(text, "public_key=")
	_, text, _ = strings.Cut(text, "\nrx_bytes=")
	value, _, _ := strings.Cut(text, "\n")
	n, _ := strconv.ParseInt(value, 10, 64)
	return n
}

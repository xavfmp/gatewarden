package tunnel

import (
	"errors"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// udpPacket fabrique un paquet IPv4 vers un port fermé : la pile y répond par ICMP, donc
// chaque paquet reçu en fait partir un.
func udpPacket(from, to netip.Addr) []byte {
	p := make([]byte, 28)
	p[0], p[3], p[8], p[9] = 0x45, 28, 64, 17
	copy(p[12:], from.AsSlice())
	copy(p[16:], to.AsSlice())
	sum := uint32(0)
	for i := 0; i < 20; i += 2 {
		sum += uint32(p[i])<<8 | uint32(p[i+1])
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	p[10], p[11] = byte(^sum>>8), byte(^sum)
	p[20], p[21], p[22], p[23], p[25] = 100, 1, 100, 2, 8 // ports, longueur ; sans somme de contrôle
	return p
}

// TestCloseWhileReceiving : fermer le réseau d'un tunnel pendant que des paquets y passent
// ne fait pas tomber le programme, et libère ceux qui lisaient ou écrivaient.
func TestCloseWhileReceiving(t *testing.T) {
	here, there := netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("100.64.0.2")
	dev, _, err := newNetwork(here)
	if err != nil {
		t.Fatal(err)
	}
	if e := <-dev.Events(); e != tun.EventUp {
		t.Fatal(e)
	}
	received := func() error {
		_, err := dev.Write([][]byte{udpPacket(there, here)}, 0)
		return err
	}
	// La pile répond : un lecteur reçoit sa réponse.
	go received()
	buf, sizes := [][]byte{make([]byte, mtu)}, make([]int, 1)
	if n, err := dev.Read(buf, sizes, 0); n != 1 || err != nil || buf[0][9] != 1 {
		t.Fatalf("réponse ICMP attendue : %d %v % x", n, err, buf[0][:sizes[0]])
	}
	// Personne ne lit plus : chaque réponse attend, au moment où tout se ferme.
	var writers sync.WaitGroup
	for range 4 {
		writers.Go(func() { received() })
	}
	time.Sleep(100 * time.Millisecond)
	dev.Close()
	done := make(chan bool)
	go func() {
		writers.Wait()
		_, err := dev.Read(buf, sizes, 0)
		if !errors.Is(err, os.ErrClosed) {
			t.Errorf("lecture après la fermeture : %v", err)
		}
		received()  // sans effet
		dev.Close() // deux fois : sans effet
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("lecture ou écriture bloquée après la fermeture")
	}
}

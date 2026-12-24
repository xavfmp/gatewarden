// Command upstream est le service d'exemple du banc de test : il fournit les
// comportements que le proxy doit laisser passer (envoi, flux, WebSocket, TCP, UDP).
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"time"
)

// websocketGUID est la constante de la RFC 6455 pour calculer Sec-WebSocket-Accept.
const websocketGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// main démarre le serveur HTTP sur :8080, l'écho TCP sur :9000, l'écho UDP sur :9001
// et les mêmes pages en HTTPS, certificat autosigné, sur :8443.
func main() {
	go serveTCPEcho(":9000")
	go serveUDPEcho(":9001")
	go serveTLS(":8443")

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "ok")
	})
	mux.HandleFunc("POST /{$}", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "ok")
	})
	mux.HandleFunc("POST /upload", upload)
	mux.HandleFunc("GET /sse", sse)
	// Renvoie les en-têtes reçus : sert à vérifier ce que le proxy transmet.
	mux.HandleFunc("GET /headers", func(w http.ResponseWriter, r *http.Request) {
		r.Header.Write(w)
	})
	mux.HandleFunc("GET /slow", slow)
	mux.HandleFunc("GET /ws", websocket)
	// Quelle machine répond, et sous quel nom elle a été demandée en TLS.
	mux.HandleFunc("GET /name", func(w http.ResponseWriter, _ *http.Request) {
		name, _ := os.Hostname()
		io.WriteString(w, name)
	})
	mux.HandleFunc("GET /sni", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			io.WriteString(w, r.TLS.ServerName)
		}
	})
	http.Handle("/", mux)
	log.Fatal(http.ListenAndServe(":8080", nil))
}

// serveTLS sert les mêmes pages avec un certificat créé au démarrage.
func serveTLS(addr string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"cible"}, NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{Addr: addr, TLSConfig: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}}
	log.Fatal(server.ListenAndServeTLS("", ""))
}

// upload répond le nombre d'octets reçus.
func upload(w http.ResponseWriter, r *http.Request) {
	n, err := io.Copy(io.Discard, r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	fmt.Fprint(w, n)
}

// sse envoie un événement immédiatement, puis un par seconde pendant 5 s.
func sse(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	for i := 0; i <= 5; i++ {
		fmt.Fprintf(w, "data: %d\n\n", i)
		w.(http.Flusher).Flush()
		if i < 5 {
			time.Sleep(time.Second)
		}
	}
}

// slow envoie 10 morceaux répartis sur 5 s.
func slow(w http.ResponseWriter, _ *http.Request) {
	for i := 0; i < 10; i++ {
		fmt.Fprintf(w, "morceau %d\n", i)
		w.(http.Flusher).Flush()
		time.Sleep(500 * time.Millisecond)
	}
}

// websocket fait la bascule de protocole (101) puis renvoie chaque ligne reçue.
// Les échanges sont des lignes brutes, pas des trames WebSocket : cela suffit
// pour vérifier que le proxy laisse passer une connexion bidirectionnelle.
func websocket(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "upgrade attendu", http.StatusBadRequest)
		return
	}
	conn, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		log.Print(err)
		return
	}
	defer conn.Close()
	sum := sha1.Sum([]byte(key + websocketGUID))
	fmt.Fprintf(buf, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
		base64.StdEncoding.EncodeToString(sum[:]))
	if err := buf.Flush(); err != nil {
		return
	}
	echoLines(conn, buf.Reader)
}

// echoLines renvoie vers w chaque ligne lue dans r, jusqu'à la fermeture.
func echoLines(w io.Writer, r *bufio.Reader) {
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if _, err := io.WriteString(w, line); err != nil {
			return
		}
	}
}

// serveTCPEcho écoute sur addr et renvoie les lignes reçues (test des streams TCP).
func serveTCPEcho(addr string) {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			log.Print(err)
			continue
		}
		go func() {
			defer c.Close()
			echoLines(c, bufio.NewReader(c))
		}()
	}
}

// serveUDPEcho écoute sur addr et renvoie chaque datagramme (test des streams UDP).
func serveUDPEcho(addr string) {
	c, err := net.ListenPacket("udp", addr)
	if err != nil {
		log.Fatal(err)
	}
	buf := make([]byte, 64<<10)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			log.Print(err)
			continue
		}
		if _, err := c.WriteTo(buf[:n], from); err != nil {
			log.Print(err)
		}
	}
}

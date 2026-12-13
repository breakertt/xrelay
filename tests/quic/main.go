// quic-probe checks exact application bytes over QUIC.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"math/big"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	quic "github.com/metacubex/quic-go"
	tls "github.com/metacubex/tls"
)

const timeout = 60 * time.Second

func certificate() (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "xrelay-test"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"xrelay-test"},
	}, nil
}

func echo(stream *quic.Stream) {
	if err := stream.SetDeadline(time.Now().Add(timeout)); err != nil {
		fmt.Fprintln(os.Stderr, "stream deadline:", err)
		return
	}
	if _, err := io.Copy(stream, stream); err != nil {
		fmt.Fprintln(os.Stderr, "stream echo:", err)
		stream.CancelRead(1)
		stream.CancelWrite(1)
		return
	}
	if err := stream.Close(); err != nil {
		fmt.Fprintln(os.Stderr, "stream close:", err)
	}
}

func serveConnection(ctx context.Context, conn *quic.Conn) {
	defer conn.CloseWithError(0, "")
	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		go echo(stream)
	}
}

// The explicit override models an application PMTU configuration change.
func probeConfig() (*quic.Config, error) {
	size := uint64(1280)
	if value := os.Getenv("XRELAY_TEST_PACKET_SIZE"); value != "" {
		parsed, err := strconv.ParseUint(value, 10, 16)
		if err != nil || parsed < 1200 || parsed > 1452 {
			return nil, fmt.Errorf("XRELAY_TEST_PACKET_SIZE must be 1200..1452")
		}
		size = parsed
	}
	return &quic.Config{MaxIdleTimeout: timeout, InitialPacketSize: uint16(size),
		DisablePathMTUDiscovery: os.Getenv("XRELAY_TEST_PACKET_SIZE") != ""}, nil
}

func server(address string) error {
	config, err := certificate()
	if err != nil {
		return err
	}
	transport, err := probeConfig()
	if err != nil {
		return err
	}
	listener, err := quic.ListenAddr(address, config, transport)
	if err != nil {
		return err
	}
	defer listener.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	fmt.Fprintln(os.Stderr, "listening="+listener.Addr().String())
	for {
		conn, err := listener.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go serveConnection(ctx, conn)
	}
}

// The byte pattern is stable across runs and transfer sizes.
func payloadByte(offset int64) byte {
	return byte(uint64(offset)*31 + uint64(offset)/251)
}

type payloadReader struct{ offset int64 }

func (p *payloadReader) Read(data []byte) (int, error) {
	for i := range data {
		data[i] = payloadByte(p.offset + int64(i))
	}
	p.offset += int64(len(data))
	return len(data), nil
}

type verifier struct {
	bytes, expected int64
	hash            hash.Hash
	progress        io.Writer
}

func (v *verifier) Write(data []byte) (int, error) {
	if int64(len(data)) > v.expected-v.bytes {
		return 0, fmt.Errorf("echo exceeds %d bytes", v.expected)
	}
	for i, value := range data {
		if value != payloadByte(v.bytes+int64(i)) {
			return 0, fmt.Errorf("echo differs at byte %d", v.bytes+int64(i))
		}
	}
	_, _ = v.hash.Write(data)
	previous := v.bytes
	v.bytes += int64(len(data))
	if v.progress != nil && v.bytes/(128*1024) > previous/(128*1024) {
		if err := json.NewEncoder(v.progress).Encode(struct {
			Bytes int64 `json:"verified_bytes"`
		}{v.bytes}); err != nil {
			return len(data), err
		}
	}
	return len(data), nil
}

func client(address string, count int64) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	start := time.Now()
	transport, err := probeConfig()
	if err != nil {
		return err
	}
	// This test accepts the temporary certificate. Do not use this setting in production.
	conn, err := quic.DialAddr(ctx, address, &tls.Config{
		InsecureSkipVerify: true, NextProtos: []string{"xrelay-test"},
	}, transport)
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	if err := stream.SetDeadline(deadline); err != nil {
		return err
	}
	sent := make(chan error, 1)
	// Concurrent reads prevent flow control from blocking the echo in both directions.
	go func() {
		_, err := io.CopyN(stream, &payloadReader{}, count)
		if err == nil {
			err = stream.Close()
		}
		sent <- err
	}()
	verified := &verifier{expected: count, hash: sha256.New()}
	if os.Getenv("XRELAY_TEST_PROGRESS") == "1" {
		verified.progress = os.Stderr
	}
	if _, err := io.Copy(verified, stream); err != nil {
		return err
	}
	if err := <-sent; err != nil {
		return err
	}
	if verified.bytes != count {
		return fmt.Errorf("short echo: received %d of %d bytes", verified.bytes, count)
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Bytes     int64   `json:"bytes"`
		SHA256    string  `json:"sha256"`
		ElapsedMS float64 `json:"elapsed_ms"`
	}{verified.bytes, fmt.Sprintf("%x", verified.hash.Sum(nil)), float64(time.Since(start).Microseconds()) / 1000})
}

func run(args []string) error {
	if len(args) == 2 && args[0] == "server" {
		return server(args[1])
	}
	if (len(args) == 2 || len(args) == 3) && args[0] == "client" {
		count := int64(4 * 1024 * 1024)
		if len(args) == 3 {
			var err error
			count, err = strconv.ParseInt(args[2], 10, 64)
			if err != nil || count < 1 {
				return fmt.Errorf("BYTES must be a positive integer")
			}
		}
		return client(args[1], count)
	}
	return fmt.Errorf("usage: quic-probe server LISTEN | client REMOTE [BYTES]")
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

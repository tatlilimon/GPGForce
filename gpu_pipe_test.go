package main

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

// The template served to the GPU must be exactly the fingerprint input of the
// key go-crypto rebuilds from the same seed, or a GPU hit would describe a
// different key than the one saved.
func TestEd25519TemplateMatchesGoCrypto(t *testing.T) {
	src, err := newSeedSource()
	if err != nil {
		t.Fatal(err)
	}
	const created = 1764320000
	for i := uint64(0); i < 5; i++ {
		seed := src.seed(i)
		signer, err := seededSigner(seed)
		if err != nil {
			t.Fatalf("seededSigner(%d): %v", i, err)
		}
		want, err := fingerprintTemplate(signer, created)
		if err != nil {
			t.Fatal(err)
		}
		if got := ed25519Template(seed, created); !bytes.Equal(got, want) {
			t.Errorf("seed %d: template\n got %x\nwant %x", i, got, want)
		}
	}
}

func TestSeedSourceDerivation(t *testing.T) {
	a, _ := newSeedSource()
	b, _ := newSeedSource()
	if !bytes.Equal(a.seed(7), a.seed(7)) {
		t.Error("same index gave different seeds")
	}
	if bytes.Equal(a.seed(7), a.seed(8)) {
		t.Error("different indexes gave the same seed")
	}
	if bytes.Equal(a.seed(7), b.seed(7)) {
		t.Error("different master seeds gave the same seed")
	}
	if n := len(a.seed(0)); n != 32 {
		t.Errorf("seed length %d, want 32", n)
	}
}

// pipeDriver plays the role of gpu/modal_gpu.py.
type pipeDriver struct {
	t   *testing.T
	in  *bufio.Reader
	out io.Writer
}

func (d *pipeDriver) line() string {
	d.t.Helper()
	s, err := d.in.ReadString('\n')
	if err != nil {
		d.t.Fatalf("reading from pipe: %v", err)
	}
	return strings.TrimSuffix(s, "\n")
}

func (d *pipeDriver) send(format string, args ...interface{}) {
	fmt.Fprintf(d.out, format+"\n", args...)
}

func startPipe(t *testing.T, prefix string, maxAgeDays int) (*pipeDriver, chan error, int64, int64) {
	t.Helper()
	newest, oldest, err := creationWindow(time.Now(), maxAgeDays)
	if err != nil {
		t.Fatal(err)
	}
	toGo, fromDriver := io.Pipe()
	fromGo, toDriver := io.Pipe()
	done := make(chan error, 1)
	cfg := pipeConfig{
		prefix: prefix, newest: newest, oldest: oldest,
		id:         identity{name: "Pipe Test", email: "pipe@example.com"},
		passphrase: "pipe-pass",
	}
	go func() {
		done <- runGPUPipe(toGo, toDriver, io.Discard, cfg)
		toDriver.Close()
	}()
	d := &pipeDriver{t: t, in: bufio.NewReader(fromGo), out: fromDriver}
	if got, want := d.line(), fmt.Sprintf("ready %d %d", newest, newest-oldest); got != want {
		t.Fatalf("handshake %q, want %q", got, want)
	}
	return d, done, newest, oldest
}

func (d *pipeDriver) templates(start, n int) [][]byte {
	d.t.Helper()
	d.send("templates %d %d", start, n)
	buf := make([]byte, n*54)
	if _, err := io.ReadFull(d.in, buf); err != nil {
		d.t.Fatalf("reading templates: %v", err)
	}
	out := make([][]byte, n)
	for i := range out {
		out[i] = buf[i*54 : (i+1)*54]
	}
	return out
}

func inTempDir(t *testing.T) {
	t.Helper()
	cwd, _ := os.Getwd()
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(cwd) })
}

func TestGPUPipeFindsAndSavesKey(t *testing.T) {
	inTempDir(t)
	const prefix = "AB"
	d, done, newest, oldest := startPipe(t, prefix, 30)
	tmpls := d.templates(100, 4)

	// Act as the GPU: sweep the second template on the CPU.
	tmpl := append([]byte(nil), tmpls[1]...)
	want := newPrefixMatcher(prefix)
	hitTS := int64(-1)
	for ts := newest; ts > oldest; ts-- {
		binary.BigEndian.PutUint32(tmpl[4:], uint32(ts))
		if sum := sha1.Sum(tmpl); want.match(&sum) {
			hitTS = ts
			break
		}
	}
	if hitTS < 0 {
		t.Fatal("no hit in the window")
	}
	digest := sha1.Sum(tmpl)
	wantFP := strings.ToUpper(hex.EncodeToString(digest[:]))

	d.send("hit %d %d", 101, hitTS)
	if got := d.line(); got != "ok "+wantFP {
		t.Fatalf("hit reply %q, want %q", got, "ok "+wantFP)
	}
	if err := <-done; err != nil {
		t.Fatalf("runGPUPipe: %v", err)
	}
	for _, f := range []string{"keys/AB_private.gpg", "keys/AB_public.gpg"} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("%s not saved: %v", f, err)
		}
	}
}

func TestGPUPipeRejectsBadRequests(t *testing.T) {
	inTempDir(t)
	d, done, newest, oldest := startPipe(t, "ABCDEF", 30)
	d.templates(0, 2)

	for _, req := range []string{
		fmt.Sprintf("hit 0 %d", newest+1), // future creation time
		fmt.Sprintf("hit 0 %d", oldest),   // oldest is exclusive
		fmt.Sprintf("hit 0 %d", newest),   // valid time, but almost surely no prefix match
		"templates 0 99999999",            // too many
		"bogus",
	} {
		d.send("%s", req)
		if got := d.line(); !strings.HasPrefix(got, "err ") {
			t.Errorf("request %q: reply %q, want an err line", req, got)
		}
	}
	if _, err := os.Stat("keys"); err == nil {
		t.Error("keys were saved for a bad hit")
	}
	d.out.(io.Closer).Close()
	if err := <-done; err == nil {
		t.Error("runGPUPipe returned nil after the driver closed the pipe without a hit")
	}
}

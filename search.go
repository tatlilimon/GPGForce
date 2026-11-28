package main

// Vanity fingerprint search.
//
// A v4 OpenPGP fingerprint is SHA-1 over the public key packet:
//
//	0x99 | length (2) | version 4 | creation time (4, big endian) | algorithm | key material
//
// The creation time is part of the hashed data, so one key pair yields a new,
// independent fingerprint for every second we move its creation time back.
// Instead of generating a key pair per attempt, each worker generates one key
// pair, then rewrites the four creation time bytes and hashes again. An attempt
// costs one SHA-1 (a single 64 byte block for Ed25519) instead of a key
// generation. The full OpenPGP entity is built only once, for the match.
//
// The private key material is still random from crypto/rand; only the public
// creation date is chosen.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

const (
	algoEd25519 = "ed25519"
	algoRSA     = "rsa"

	rsaBits = 2048

	// Offset of the 4 byte creation time in the fingerprint input
	// (after 0x99, the 2 byte length and the version byte).
	creationTimeOffset = 4

	// Workers flush their local attempt counter and check for cancellation
	// every this many hashes.
	flushInterval = 1 << 16
)

// prefixMatcher compares a raw SHA-1 digest with a hex prefix at nibble precision.
type prefixMatcher struct {
	whole   []byte // complete leading bytes
	nibble  byte   // trailing half byte, in the high 4 bits
	hasHalf bool   // prefix has an odd number of hex digits
}

// newPrefixMatcher expects a validated hex string of at most 40 digits.
func newPrefixMatcher(prefix string) prefixMatcher {
	var m prefixMatcher
	if len(prefix)%2 == 1 {
		last, _ := hex.DecodeString(prefix[len(prefix)-1:] + "0")
		m.nibble = last[0]
		m.hasHalf = true
		prefix = prefix[:len(prefix)-1]
	}
	m.whole, _ = hex.DecodeString(prefix)
	return m
}

func (m *prefixMatcher) match(d *[20]byte) bool {
	n := len(m.whole)
	if !bytes.Equal(d[:n], m.whole) {
		return false
	}
	return !m.hasHalf || d[n]&0xF0 == m.nibble
}

// expectedAttempts is the mean number of attempts for a prefix of n hex digits.
func expectedAttempts(n int) float64 {
	return math.Pow(16, float64(n))
}

// creationWindow returns the newest (inclusive) and oldest (exclusive) creation
// timestamps a key may get, going back at most maxAgeDays from now.
func creationWindow(now time.Time, maxAgeDays int) (newest, oldest int64, err error) {
	if maxAgeDays < 1 {
		return 0, 0, fmt.Errorf("max age must be at least 1 day, got %d", maxAgeDays)
	}
	newest = now.Unix()
	oldest = newest - int64(maxAgeDays)*86400
	if oldest < 0 {
		return 0, 0, fmt.Errorf("max age of %d days goes back before 1970", maxAgeDays)
	}
	return newest, oldest, nil
}

// keyConfig returns the go-crypto config that produces keys of the given algorithm.
func keyConfig(algo string, now func() time.Time) *packet.Config {
	cfg := &packet.Config{Time: now}
	switch algo {
	case algoEd25519:
		// v4 EdDSA (legacy OID) with a Curve25519 encryption subkey, the key
		// type GnuPG 2.3+ creates by default.
		cfg.Algorithm = packet.PubKeyAlgoEdDSA
		cfg.Curve = packet.Curve25519
	case algoRSA:
		cfg.Algorithm = packet.PubKeyAlgoRSA
		cfg.RSABits = rsaBits
	}
	return cfg
}

// newSigner generates the private key material for a primary key.
func newSigner(algo string) (interface{}, error) {
	switch algo {
	case algoRSA:
		return rsa.GenerateKey(rand.Reader, rsaBits)
	case algoEd25519:
		// go-crypto exposes legacy EdDSA key generation only through NewEntity.
		// The throwaway identity and subkey are cheap next to one key's sweep.
		e, err := openpgp.NewEntity("gpgforce", "", "gpgforce@localhost", keyConfig(algo, time.Now))
		if err != nil {
			return nil, err
		}
		return e.PrivateKey.PrivateKey, nil
	default:
		return nil, fmt.Errorf("unsupported algorithm %q", algo)
	}
}

// fingerprintTemplate returns the bytes hashed into the fingerprint of the
// primary key for signer, created at the given unix time.
func fingerprintTemplate(signer interface{}, created int64) ([]byte, error) {
	pub := packet.NewSignerPrivateKey(time.Unix(created, 0), signer).PublicKey
	var buf bytes.Buffer
	if err := pub.SerializeForHash(&buf); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	// Guard the layout assumptions the sweep depends on.
	if pub.Version != 4 || len(b) < creationTimeOffset+4 || b[0] != 0x99 || b[3] != 4 ||
		int64(binary.BigEndian.Uint32(b[creationTimeOffset:])) != created {
		return nil, fmt.Errorf("unexpected public key packet layout")
	}
	if sum := sha1.Sum(b); !bytes.Equal(sum[:], pub.Fingerprint) {
		return nil, fmt.Errorf("fingerprint input does not reproduce the key fingerprint")
	}
	return b, nil
}

func putCreationTime(buf []byte, ts int64) {
	binary.BigEndian.PutUint32(buf[creationTimeOffset:], uint32(ts))
}

type searchConfig struct {
	prefix  string // uppercase hex, validated
	algo    string
	newest  int64 // newest allowed creation time, inclusive
	oldest  int64 // oldest allowed creation time, exclusive
	workers int
}

// match is a primary key whose fingerprint has the wanted prefix when it is
// created at the given time.
type match struct {
	signer  interface{}
	created time.Time
}

// search runs cfg.workers sweeping workers until one finds a match, ctx is
// cancelled, or a worker fails. attempts is updated while it runs.
func search(ctx context.Context, cfg searchConfig, attempts *uint64) (match, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	m := newPrefixMatcher(cfg.prefix)
	found := make(chan match, 1)
	failed := make(chan error, 1)
	var wg sync.WaitGroup

	for i := 0; i < cfg.workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				signer, err := newSigner(cfg.algo)
				if err != nil {
					select {
					case failed <- fmt.Errorf("key generation failed: %w", err):
					default:
					}
					cancel()
					return
				}
				buf, err := fingerprintTemplate(signer, cfg.newest)
				if err != nil {
					select {
					case failed <- err:
					default:
					}
					cancel()
					return
				}
				if ts, ok := sweep(ctx, buf, &m, cfg.newest, cfg.oldest, attempts); ok {
					select {
					case found <- match{signer: signer, created: time.Unix(ts, 0)}:
					default: // another worker was first
					}
					cancel()
					return
				}
			}
		}()
	}
	wg.Wait()

	select {
	case r := <-found:
		return r, nil
	default:
	}
	select {
	case err := <-failed:
		return match{}, err
	default:
	}
	return match{}, ctx.Err()
}

// sweep hashes buf for every creation time from newest down to oldest
// (exclusive) and returns the first timestamp whose fingerprint matches.
func sweep(ctx context.Context, buf []byte, m *prefixMatcher, newest, oldest int64, attempts *uint64) (int64, bool) {
	var local uint64
	defer func() { atomic.AddUint64(attempts, local) }()
	for ts := newest; ts > oldest; ts-- {
		putCreationTime(buf, ts)
		d := sha1.Sum(buf)
		local++
		if m.match(&d) {
			return ts, true
		}
		if local == flushInterval {
			atomic.AddUint64(attempts, local)
			local = 0
			if ctx.Err() != nil {
				return 0, false
			}
		}
	}
	return 0, false
}

type identity struct {
	name, comment, email string
}

// buildEntity creates the final key: the matched primary key with its chosen
// creation time, a self-signed user ID and a fresh encryption subkey. The
// signatures and the subkey are dated now.
func buildEntity(m match, id identity, algo string) (*openpgp.Entity, error) {
	if id.name == "" || id.email == "" {
		return nil, fmt.Errorf("name and email are required")
	}
	primary := packet.NewSignerPrivateKey(m.created, m.signer)
	e := &openpgp.Entity{
		PrimaryKey: &primary.PublicKey,
		PrivateKey: primary,
		Identities: make(map[string]*openpgp.Identity),
		Subkeys:    []openpgp.Subkey{},
		Signatures: []*packet.Signature{},
	}
	cfg := keyConfig(algo, time.Now)
	if err := e.AddUserId(id.name, id.comment, id.email, cfg); err != nil {
		return nil, err
	}
	if err := e.AddEncryptionSubkey(cfg); err != nil {
		return nil, err
	}
	return e, nil
}

func fingerprintString(e *openpgp.Entity) string {
	return strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint))
}

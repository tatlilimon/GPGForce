package main

// GPU pipe mode (-gpu-pipe), used by gpu/modal_gpu.py.
//
// The GPU only ever sees public data. This process keeps a random master seed
// in memory, derives the Ed25519 seed of key i as HMAC-SHA256(master, i), and
// serves the 54 byte fingerprint inputs (templates) of those keys. When the
// driver reports a hit (key index, creation time), the key is rebuilt from its
// seed, checked and saved like in the CPU search. No secret touches the disk
// before the passphrase-encrypted key file.
//
// Protocol (driver -> gpgforce lines on stdin, replies on stdout):
//
//	(on start)              -> "ready <newest> <count>\n"
//	"templates <start> <n>" -> n*54 raw bytes, templates of keys start..start+n-1
//	                           with creation time <newest>
//	"hit <index> <ts>"      -> "ok <fingerprint>\n" and exit, or "err <reason>\n"
//	anything else           -> "err <reason>\n"

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
)

const (
	ed25519TemplateLen = 54
	maxTemplateBatch   = 1 << 20
)

// OID 1.3.6.1.4.1.11591.15.1 (Ed25519, legacy EdDSA).
var ed25519OID = []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01}

type seedSource struct {
	master [32]byte
}

func newSeedSource() (*seedSource, error) {
	s := &seedSource{}
	if _, err := io.ReadFull(rand.Reader, s.master[:]); err != nil {
		return nil, err
	}
	return s, nil
}

// seed returns the 32 byte Ed25519 seed of key i.
func (s *seedSource) seed(i uint64) []byte {
	mac := hmac.New(sha256.New, s.master[:])
	mac.Write([]byte("gpgforce gpu key seed"))
	var idx [8]byte
	binary.BigEndian.PutUint64(idx[:], i)
	mac.Write(idx[:])
	return mac.Sum(nil)
}

// ed25519Template is the fingerprint input of the v4 EdDSA key with this seed,
// built directly from crypto/ed25519 (much faster than going through go-crypto).
func ed25519Template(seed []byte, created int64) []byte {
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	b := make([]byte, 0, ed25519TemplateLen)
	b = append(b, 0x99, 0x00, 0x33, 0x04) // tag, length 51, version 4
	b = binary.BigEndian.AppendUint32(b, uint32(created))
	b = append(b, 0x16, byte(len(ed25519OID))) // EdDSA (legacy), OID length
	b = append(b, ed25519OID...)
	b = append(b, 0x01, 0x07, 0x40) // MPI of 263 bits: 0x40 prefix + 32 bytes
	return append(b, pub...)
}

// seededSigner builds the go-crypto signer for an Ed25519 seed. go-crypto
// generates the primary key from the first 32 random bytes it reads, so the
// seed goes first; TestEd25519TemplateMatchesGoCrypto guards this.
func seededSigner(seed []byte) (interface{}, error) {
	cfg := keyConfig(algoEd25519, time.Now)
	cfg.Rand = io.MultiReader(bytes.NewReader(seed), rand.Reader)
	e, err := openpgp.NewEntity("gpgforce", "", "gpgforce@localhost", cfg)
	if err != nil {
		return nil, err
	}
	return e.PrivateKey.PrivateKey, nil
}

type pipeConfig struct {
	prefix         string
	newest, oldest int64
	id             identity
	passphrase     string
}

// runGPUPipe serves one search over the protocol above. It returns nil after a
// verified hit was saved, or an error when the driver goes away first.
func runGPUPipe(in io.Reader, out io.Writer, logw io.Writer, cfg pipeConfig) error {
	seeds, err := newSeedSource()
	if err != nil {
		return err
	}
	w := bufio.NewWriter(out)
	reply := func(format string, args ...interface{}) {
		fmt.Fprintf(w, format+"\n", args...)
		w.Flush()
	}
	matcher := newPrefixMatcher(cfg.prefix)

	reply("ready %d %d", cfg.newest, cfg.newest-cfg.oldest)
	sc := bufio.NewScanner(in)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		switch {
		case len(f) == 3 && f[0] == "templates":
			var start, n uint64
			if _, err := fmt.Sscan(f[1], &start); err != nil {
				reply("err bad start")
				continue
			}
			if _, err := fmt.Sscan(f[2], &n); err != nil || n == 0 || n > maxTemplateBatch {
				reply("err batch size must be 1 to %d", maxTemplateBatch)
				continue
			}
			for i := uint64(0); i < n; i++ {
				w.Write(ed25519Template(seeds.seed(start+i), cfg.newest))
			}
			w.Flush()

		case len(f) == 3 && f[0] == "hit":
			var idx uint64
			var ts int64
			_, err1 := fmt.Sscan(f[1], &idx)
			_, err2 := fmt.Sscan(f[2], &ts)
			if err1 != nil || err2 != nil {
				reply("err bad hit")
				continue
			}
			if ts > cfg.newest || ts <= cfg.oldest {
				reply("err creation time %d outside (%d, %d]", ts, cfg.oldest, cfg.newest)
				continue
			}
			seed := seeds.seed(idx)
			tmpl := ed25519Template(seed, ts)
			digest := sha1.Sum(tmpl)
			if !matcher.match(&digest) {
				reply("err key %d at %d does not match the prefix", idx, ts)
				continue
			}
			fp, err := saveGPUHit(seed, ts, cfg)
			if err != nil {
				reply("err %v", err)
				return err
			}
			fmt.Fprintf(logw, "%s Found %s (key %d, created %s)\n", clr(cBold+cGreen, "[OK]"), fp, idx,
				time.Unix(ts, 0).UTC().Format("2006-01-02 15:04:05 MST"))
			reply("ok %s", fp)
			return nil

		default:
			reply("err unknown request")
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return errors.New("driver closed the pipe before a hit")
}

// saveGPUHit rebuilds the matched key from its seed and saves it.
func saveGPUHit(seed []byte, ts int64, cfg pipeConfig) (string, error) {
	signer, err := seededSigner(seed)
	if err != nil {
		return "", err
	}
	// The key go-crypto rebuilt must be the one whose template was hashed.
	got, err := fingerprintTemplate(signer, ts)
	if err != nil {
		return "", err
	}
	if !bytes.Equal(got, ed25519Template(seed, ts)) {
		return "", errors.New("rebuilt key does not match its template")
	}
	e, err := buildEntity(match{signer: signer, created: time.Unix(ts, 0)}, cfg.id, algoEd25519)
	if err != nil {
		return "", err
	}
	fp := fingerprintString(e)
	digest := sha1.Sum(got)
	if fp != strings.ToUpper(hex.EncodeToString(digest[:])) || !strings.HasPrefix(fp, cfg.prefix) {
		return "", fmt.Errorf("built key %s does not match", fp)
	}
	if err := saveKeys(e, cfg.prefix, cfg.passphrase); err != nil {
		return "", err
	}
	return fp, nil
}

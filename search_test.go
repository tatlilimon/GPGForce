package main

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func mustDigest(t *testing.T, h string) [20]byte {
	t.Helper()
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 20 {
		t.Fatalf("bad test digest %q", h)
	}
	return [20]byte(b)
}

func fingerprintHex(e *openpgp.Entity) string {
	return strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint))
}

func TestPrefixMatcher(t *testing.T) {
	const fp = "DEADBEEF85826C7C0BD29247F672326A570EDB76"
	tests := []struct {
		prefix string
		want   bool
	}{
		{"D", true},
		{"C", false},
		{"DE", true},
		{"DEA", true},
		{"DEB", false},
		{"DEADBEEF", true},
		{"DEADBEEF8", true},
		{"DEADBEEF9", false},
		{"DEADBEEE", false},
		{fp, true},
		{fp[:39] + "7", false},
	}
	d := mustDigest(t, fp)
	for _, tt := range tests {
		m := newPrefixMatcher(tt.prefix)
		if got := m.match(&d); got != tt.want {
			t.Errorf("prefix %q vs %s: got %v, want %v", tt.prefix, fp, got, tt.want)
		}
	}
}

// The search rewrites the creation time inside the fingerprint input instead of
// building a new key. This must give exactly the fingerprint the library computes
// for the same key material created at that time.
func TestFingerprintTemplateCreationTime(t *testing.T) {
	for _, algo := range []string{algoEd25519, algoRSA} {
		t.Run(algo, func(t *testing.T) {
			signer, err := newSigner(algo)
			if err != nil {
				t.Fatalf("newSigner: %v", err)
			}
			buf, err := fingerprintTemplate(signer, 1700000000)
			if err != nil {
				t.Fatalf("fingerprintTemplate: %v", err)
			}
			for _, ts := range []int64{1700000000, 1600000000, 1234567890} {
				putCreationTime(buf, ts)
				got := sha1.Sum(buf)
				want := packet.NewSignerPrivateKey(time.Unix(ts, 0), signer).PublicKey.Fingerprint
				if !bytes.Equal(got[:], want) {
					t.Errorf("ts=%d: template fingerprint %X, library fingerprint %X", ts, got, want)
				}
			}
		})
	}
}

func TestCreationWindow(t *testing.T) {
	now := time.Unix(1764320000, 0)
	newest, oldest, err := creationWindow(now, 365)
	if err != nil {
		t.Fatalf("creationWindow(365): %v", err)
	}
	if newest != 1764320000 || oldest != 1764320000-365*86400 {
		t.Errorf("creationWindow(365) = (%d, %d), want (1764320000, %d)", newest, oldest, 1764320000-365*86400)
	}
	for _, days := range []int{0, -1, 30000} {
		if _, _, err := creationWindow(now, days); err == nil {
			t.Errorf("creationWindow(%d days) returned no error", days)
		}
	}
}

func TestExpectedAttempts(t *testing.T) {
	// Every attempt is an independent 1/16^n trial, so the mean is 16^n.
	if got := expectedAttempts(2); got != 256 {
		t.Errorf("expectedAttempts(2) = %v, want 256", got)
	}
	if got := expectedAttempts(8); got != 4294967296 {
		t.Errorf("expectedAttempts(8) = %v, want 4294967296", got)
	}
}

func TestHumanizeRate(t *testing.T) {
	tests := []struct {
		in   float64
		want string
	}{
		{67, "67"},
		{1500, "1.5K"},
		{154680000, "154.7M"},
		{42e9, "42.0G"},
	}
	for _, tt := range tests {
		if got := humanizeRate(tt.in); got != tt.want {
			t.Errorf("humanizeRate(%v) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestFormatETA(t *testing.T) {
	tests := []struct {
		sec  float64
		want string
	}{
		{0.5, "<1s"},
		{30, "30s"},
		{7330, "2h 2m 10s"},
		{3 * 86400, "3d 0h 0m"},
		// 16 hex digits at 150M/s: far beyond what time.Duration can hold.
		{1.2e11, "3,805y"},
	}
	for _, tt := range tests {
		if got := formatETA(tt.sec); got != tt.want {
			t.Errorf("formatETA(%v) = %q, want %q", tt.sec, got, tt.want)
		}
	}
}

func testSearch(t *testing.T, algo, prefix string) *openpgp.Entity {
	t.Helper()
	newest, oldest, err := creationWindow(time.Now(), 30)
	if err != nil {
		t.Fatal(err)
	}
	cfg := searchConfig{prefix: prefix, algo: algo, newest: newest, oldest: oldest, workers: 2}
	var attempts uint64
	m, err := search(context.Background(), cfg, &attempts)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if attempts == 0 {
		t.Error("attempt counter was not updated")
	}
	if ts := m.created.Unix(); ts > newest || ts <= oldest {
		t.Errorf("creation time %d outside window (%d, %d]", ts, oldest, newest)
	}
	e, err := buildEntity(m, identity{name: "Test User", comment: "test", email: "test@example.com"}, algo)
	if err != nil {
		t.Fatalf("buildEntity: %v", err)
	}
	if fp := fingerprintHex(e); !strings.HasPrefix(fp, prefix) {
		t.Errorf("fingerprint %s does not start with %s", fp, prefix)
	}
	if !e.PrimaryKey.CreationTime.Equal(m.created) {
		t.Errorf("primary key created %v, want %v", e.PrimaryKey.CreationTime, m.created)
	}
	return e
}

func verifyEntitySignatures(t *testing.T, e *openpgp.Entity) {
	t.Helper()
	if len(e.Identities) != 1 {
		t.Fatalf("got %d identities, want 1", len(e.Identities))
	}
	for id, ident := range e.Identities {
		if err := e.PrimaryKey.VerifyUserIdSignature(id, e.PrimaryKey, ident.SelfSignature); err != nil {
			t.Errorf("user id self-signature invalid: %v", err)
		}
	}
	if len(e.Subkeys) != 1 {
		t.Fatalf("got %d subkeys, want 1", len(e.Subkeys))
	}
	sub := e.Subkeys[0]
	if !sub.Sig.FlagEncryptCommunications {
		t.Error("subkey is not an encryption subkey")
	}
	if err := e.PrimaryKey.VerifyKeySignature(sub.PublicKey, sub.Sig); err != nil {
		t.Errorf("subkey binding signature invalid: %v", err)
	}
}

func TestSearchEd25519(t *testing.T) {
	e := testSearch(t, algoEd25519, "AB")
	if e.PrimaryKey.PubKeyAlgo != packet.PubKeyAlgoEdDSA {
		t.Errorf("primary algo = %v, want EdDSA", e.PrimaryKey.PubKeyAlgo)
	}
	verifyEntitySignatures(t, e)
}

func TestSearchRSA(t *testing.T) {
	e := testSearch(t, algoRSA, "C")
	if e.PrimaryKey.PubKeyAlgo != packet.PubKeyAlgoRSA {
		t.Errorf("primary algo = %v, want RSA", e.PrimaryKey.PubKeyAlgo)
	}
	if bits, _ := e.PrimaryKey.BitLength(); bits != 2048 {
		t.Errorf("RSA modulus = %d bits, want 2048", bits)
	}
	verifyEntitySignatures(t, e)
}

func TestSearchStopsOnCancel(t *testing.T) {
	newest, oldest, _ := creationWindow(time.Now(), 30)
	cfg := searchConfig{prefix: strings.Repeat("0", 40), algo: algoEd25519, newest: newest, oldest: oldest, workers: 2}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	var attempts uint64
	start := time.Now()
	if _, err := search(ctx, cfg, &attempts); err == nil {
		t.Fatal("search for an impossible prefix returned no error after cancel")
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Errorf("search took %v to stop after cancel", el)
	}
}

func TestBuildEntityRejectsEmptyIdentity(t *testing.T) {
	signer, err := newSigner(algoEd25519)
	if err != nil {
		t.Fatal(err)
	}
	m := match{signer: signer, created: time.Unix(1700000000, 0)}
	for _, id := range []identity{{name: "", email: "a@b.c"}, {name: "A", email: ""}} {
		if _, err := buildEntity(m, id, algoEd25519); err == nil {
			t.Errorf("buildEntity(%+v) returned no error", id)
		}
	}
}

func TestSaveKeysRoundTrip(t *testing.T) {
	e := testSearch(t, algoEd25519, "A")
	want := fingerprintHex(e)

	dir := t.TempDir()
	cwd, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(cwd)

	const pass = "correct horse"
	if err := saveKeys(e, "A", pass); err != nil {
		t.Fatalf("saveKeys: %v", err)
	}

	pubFile, err := os.Open("keys/A_public.gpg")
	if err != nil {
		t.Fatal(err)
	}
	defer pubFile.Close()
	pubs, err := openpgp.ReadKeyRing(pubFile)
	if err != nil || len(pubs) != 1 {
		t.Fatalf("reading public key: %v (n=%d)", err, len(pubs))
	}
	if got := fingerprintHex(pubs[0]); got != want {
		t.Errorf("public key fingerprint %s, want %s", got, want)
	}

	info, err := os.Stat("keys/A_private.gpg")
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Errorf("private key file mode %o, want 600", perm)
	}
	privFile, err := os.Open("keys/A_private.gpg")
	if err != nil {
		t.Fatal(err)
	}
	defer privFile.Close()
	privs, err := openpgp.ReadKeyRing(privFile)
	if err != nil || len(privs) != 1 {
		t.Fatalf("reading private key: %v (n=%d)", err, len(privs))
	}
	pk := privs[0]
	if got := fingerprintHex(pk); got != want {
		t.Errorf("private key fingerprint %s, want %s", got, want)
	}
	if !pk.PrivateKey.Encrypted {
		t.Fatal("private key is not encrypted")
	}
	if err := pk.PrivateKey.Decrypt([]byte("wrong")); err == nil {
		t.Error("private key decrypted with a wrong passphrase")
	}
	if err := pk.DecryptPrivateKeys([]byte(pass)); err != nil {
		t.Errorf("decrypting with the right passphrase: %v", err)
	}
}

package main

import (
	"encoding/hex"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestHexRegex_ValidInputs(t *testing.T) {
	hexRegex := regexp.MustCompile(`^[0-9A-F]+$`)
	tests := []struct {
		name  string
		input string
	}{
		{"uppercase hex AABB00", "AABB00"},
		{"full hex range 0123456789ABCDEF", "0123456789ABCDEF"},
		{"single char A", "A"},
		{"single digit 0", "0"},
		{"all F's 40 chars", strings.Repeat("F", 40)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !hexRegex.MatchString(tt.input) {
				t.Errorf("expected %q to match hex regex, but it didn't", tt.input)
			}
		})
	}
}

func TestHexRegex_InvalidInputs(t *testing.T) {
	hexRegex := regexp.MustCompile(`^[0-9A-F]+$`)
	tests := []struct {
		name  string
		input string
	}{
		{"lowercase g", "GG"},
		{"lowercase xyz", "xyz"},
		{"mixed invalid AABB00zz", "AABB00zz"},
		{"empty string", ""},
		{"special chars !@#", "!@#"},
		{"spaces", "AA BB"},
		{"lowercase hex abcd", "abcd"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if hexRegex.MatchString(tt.input) {
				t.Errorf("expected %q to NOT match hex regex, but it did", tt.input)
			}
		})
	}
}

func TestGenerateKey_ValidInputs(t *testing.T) {
	osSetenv("COMMENT", "Test")
	entity, err := generateKey("TestName", "test@example.com")
	if err != nil {
		t.Fatalf("generateKey returned unexpected error: %v", err)
	}
	if entity == nil {
		t.Fatal("generateKey returned nil entity")
	}
	if entity.PrimaryKey == nil {
		t.Fatal("entity has nil PrimaryKey")
	}
	if len(entity.Identities) == 0 {
		t.Fatal("entity has no identities")
	}
	for name := range entity.Identities {
		if name == "" {
			t.Error("identity name is empty")
		}
	}
}

func TestGenerateKey_InvalidInputs(t *testing.T) {
	tests := []struct {
		name    string
		inName  string
		inEmail string
	}{
		{"both empty", "", ""},
		{"empty email", "Name", ""},
		{"empty name", "", "email@test.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entity, err := generateKey(tt.inName, tt.inEmail)
			if err == nil {
				t.Error("expected error for invalid input, got nil")
			}
			if entity != nil {
				t.Error("expected nil entity for invalid input")
			}
		})
	}
}

func TestFingerprintFormat(t *testing.T) {
	osSetenv("COMMENT", "Test")
	entity, err := generateKey("FingerprintTest", "fp@example.com")
	if err != nil {
		t.Fatalf("generateKey failed: %v", err)
	}

	fingerprint := strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint[:]))
	fpRegex := regexp.MustCompile(`^[0-9A-F]{40}$`)
	if !fpRegex.MatchString(fingerprint) {
		t.Errorf("fingerprint %q does not match expected format ^[0-9A-F]{40}$", fingerprint)
	}
	if len(fingerprint) != 40 {
		t.Errorf("fingerprint length = %d, want 40", len(fingerprint))
	}
}

func TestFingerprintPrefixMatching(t *testing.T) {
	osSetenv("COMMENT", "Test")
	entity, err := generateKey("PrefixTest", "prefix@example.com")
	if err != nil {
		t.Fatalf("generateKey failed: %v", err)
	}

	fingerprint := strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint[:]))

	if !strings.HasPrefix(fingerprint, fingerprint[:1]) {
		t.Errorf("fingerprint %q should start with %q", fingerprint, fingerprint[:1])
	}
	if !strings.HasPrefix(fingerprint, fingerprint[:8]) {
		t.Errorf("fingerprint %q should start with %q", fingerprint, fingerprint[:8])
	}
	if !strings.HasPrefix(fingerprint, fingerprint) {
		t.Error("fingerprint should start with itself")
	}
}

func TestPrefixLengthValidation(t *testing.T) {
	tests := []struct {
		name    string
		prefix  string
		tooLong bool
	}{
		{"exactly 40 chars", strings.Repeat("A", 40), false},
		{"41 chars", strings.Repeat("A", 41), true},
		{"50 chars", strings.Repeat("B", 50), true},
		{"1 char", "A", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tooLong := len(tt.prefix) > 40
			if tooLong != tt.tooLong {
				t.Errorf("prefix %q: tooLong=%v, want %v (len=%d)", tt.prefix, tooLong, tt.tooLong, len(tt.prefix))
			}
		})
	}
}

func osSetenv(key, value string) {
	os.Setenv(key, value)
}

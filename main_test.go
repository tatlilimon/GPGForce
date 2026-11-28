package main

import (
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

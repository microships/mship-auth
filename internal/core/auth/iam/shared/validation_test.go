package shared_test

import (
	"strings"
	"testing"

	"github.com/microships/mship-auth/internal/core/auth"
	"github.com/microships/mship-auth/internal/core/auth/iam/shared"
)

func TestParseEmail(t *testing.T) {
	email, ok := shared.ParseEmail(" Person@EXAMPLE.com ")
	if !ok || email != "person@example.com" {
		t.Fatalf("got %q, %v", email, ok)
	}
	for _, input := range []string{"", "missing-domain", "Person <a@example.com>", strings.Repeat("x", 255) + "@example.com"} {
		if _, ok := shared.ParseEmail(input); ok {
			t.Errorf("accepted %q", input)
		}
	}
}

func TestPasswordLimits(t *testing.T) {
	if shared.ValidNewPassword(strings.Repeat("á", 14)) || !shared.ValidNewPassword(strings.Repeat("á", 15)) {
		t.Fatal("minimum length must count characters")
	}
	if !shared.ValidNewPassword(strings.Repeat("á", 512)) || shared.ValidPasswordInput(strings.Repeat("á", 513)) {
		t.Fatal("maximum length must count bytes")
	}
	if !shared.ValidPasswordInput("short") || shared.ValidPasswordInput("") {
		t.Fatal("unexpected sign-in policy")
	}
}

func TestValidCode(t *testing.T) {
	code := auth.RandomCode(32)
	if !shared.ValidCode(code) {
		t.Fatal("rejected a generated code")
	}
	for _, invalid := range []string{code[:42], code + "=", code[:42] + "!", code[:42] + "B"} {
		if shared.ValidCode(invalid) {
			t.Error("accepted a malformed or noncanonical code")
		}
	}
}

func TestUsernameAndEmailAreUnambiguous(t *testing.T) {
	for _, input := range []string{"a@b.com", "no", "_name", "two words", "hello!", "a/b", "Δεφ", strings.Repeat("a", 33)} {
		if _, ok := shared.ParseUsername(input); ok {
			t.Errorf("accepted username %q", input)
		}
	}
	for input, want := range map[string]string{" Alice_2.3-4 ": "alice_2.3-4", " Person@Example.com ": "person@example.com", "abc": "abc"} {
		got, ok := shared.ParseUserfield(input)
		if !ok || got != want {
			t.Errorf("parse %q returned %q, %v", input, got, ok)
		}
	}
}

package discovery

import (
	"slices"
	"testing"
)

func TestFilterTargetSymbols(t *testing.T) {
	got := FilterTargetSymbols([]string{"SSL_new", "SSL_read_ex", "SSL_free", "SSL_do_handshake", "SSL_accept", "SSL_connect", "SSL_write", "SSL_write"})
	want := []string{"SSL_write", "SSL_read_ex", "SSL_do_handshake", "SSL_accept", "SSL_connect", "SSL_free"}
	if !slices.Equal(got, want) {
		t.Fatalf("FilterTargetSymbols = %v, want %v", got, want)
	}
}

func TestParseProcMapsLine(t *testing.T) {
	valid := "7f1234000000-7f1234050000 r--p 00000000 08:01 12345 /usr/lib/x86_64-linux-gnu/libssl.so.3"
	if got := parseProcMapsLine(valid); got != "/usr/lib/x86_64-linux-gnu/libssl.so.3" {
		t.Fatalf("unexpected parsed path: %q", got)
	}

	withSpaces := "7f1234000000-7f1234050000 r--p 00000000 08:01 12345    /opt/my app/lib/libssl.so.3"
	if got := parseProcMapsLine(withSpaces); got != "/opt/my app/lib/libssl.so.3" {
		t.Fatalf("unexpected path with spaces: %q", got)
	}

	deleted := "7f1234000000-7f1234050000 r--p 00000000 08:01 12345 /usr/lib/libssl.so.3 (deleted)"
	if got := parseProcMapsLine(deleted); got != "" {
		t.Fatalf("expected deleted library to be ignored, got %q", got)
	}

	other := "7f1234000000-7f1234050000 r--p 00000000 08:01 12345 /usr/lib/libc.so.6"
	if got := parseProcMapsLine(other); got != "" {
		t.Fatalf("expected non-libssl to be ignored, got %q", got)
	}
}

func TestInspectOpenSSLSymbols_MissingFile(t *testing.T) {
	if _, err := InspectOpenSSLSymbols("nonexistent-libssl.so.3"); err == nil {
		t.Fatalf("expected error for missing file")
	}
}

package transform

// Truncation-signal tests (CRS review H2): base64 decoding that
// stops early — output cap, padding, invalid character — must
// report what it did not decode, so the caller can score the
// unseen tail instead of silently allowing it.

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestBase64DecodeSignalCap(t *testing.T) {
	// Exactly at the cap: fully decoded, no signal.
	payload := make([]byte, MaxBase64Decoded)
	for i := range payload {
		payload[i] = byte(i)
	}
	out, sig := Base64DecodeWithSignal(base64.StdEncoding.EncodeToString(payload))
	if out != string(payload) || sig.Truncated() {
		t.Fatalf("exact cap: len=%d sig=%+v", len(out), sig)
	}
	// One byte past the cap: truncated and signalled.
	over := append(append([]byte{}, payload...), 'x')
	out, sig = Base64DecodeWithSignal(base64.StdEncoding.EncodeToString(over))
	if len(out) != MaxBase64Decoded || !sig.CapTruncated || sig.Score() < 5 {
		t.Fatalf("over cap: len=%d sig=%+v score=%d", len(out), sig, sig.Score())
	}
	// Filler in front, payload behind the cap: the payload is not
	// in the output, but the cap signal must fire.
	filler := base64.StdEncoding.EncodeToString(
		append(make([]byte, MaxBase64Decoded+4096), []byte("union select")...))
	out, sig = Base64DecodeWithSignal(filler)
	if strings.Contains(out, "union select") {
		t.Fatalf("payload past cap unexpectedly decoded")
	}
	if !sig.CapTruncated {
		t.Fatalf("filler past cap not signalled: %+v", sig)
	}
}

func TestBase64DecodeSignalTail(t *testing.T) {
	cases := []struct {
		in       string
		want     string
		tailDrop bool
	}{
		{"dW5pb24gc2VsZWN0", "union select", false},
		{"dW5pb24=", "union", false},
		{"dW5pb24", "union", false},
		{"QQ===", "A", false},               // excess padding only
		{"!!!", "", false},                  // pure garbage, no payload tail
		{"dW5pb24=trailing", "union", true}, // payload-shaped tail after padding
		{"dW5pb24!garbage", "union", true},  // tail after invalid char
		{"QQ=Q", "A", true},
		{"QQQQQ", "\x41\x04\x10", true}, // lone trailing quantum char dropped
	}
	for _, c := range cases {
		out, sig := Base64DecodeWithSignal(c.in)
		if out != c.want {
			t.Errorf("Base64DecodeWithSignal(%q) = %q, want %q", c.in, out, c.want)
		}
		if sig.TailDropped != c.tailDrop {
			t.Errorf("Base64DecodeWithSignal(%q) TailDropped = %v, want %v",
				c.in, sig.TailDropped, c.tailDrop)
		}
		if sig.CapTruncated {
			t.Errorf("Base64DecodeWithSignal(%q) CapTruncated set", c.in)
		}
		// The plain wrapper must stay byte-identical.
		if got := Base64Decode(c.in); got != out {
			t.Errorf("Base64Decode(%q) = %q, signal variant %q", c.in, got, out)
		}
	}
}

func TestApplyWithSignal(t *testing.T) {
	out, sig, err := ApplyWithSignal("t:base64Decode", "dW5pb24=dW5pb24=")
	if err != nil || out != "union" || !sig.TailDropped {
		t.Fatalf("base64decode: out=%q sig=%+v err=%v", out, sig, err)
	}
	out, sig, err = ApplyWithSignal("t:lowercase", "UNION SELECT")
	if err != nil || out != "union select" || sig.Truncated() || sig.Score() != 0 {
		t.Fatalf("lowercase: out=%q sig=%+v err=%v", out, sig, err)
	}
	if _, _, err := ApplyWithSignal("t:noSuchThing", "x"); err == nil {
		t.Fatal("unknown transformation must error")
	}
	// Signal propagates through a chain.
	out, sig, err = ApplyAllWithSignal(
		[]string{"t:base64Decode", "t:lowercase"}, "dW5pb24=dW5pb24=")
	if err != nil || out != "union" || !sig.TailDropped {
		t.Fatalf("chain: out=%q sig=%+v err=%v", out, sig, err)
	}
	out, sig, err = ApplyAllWithSignal(
		[]string{"t:urlDecodeUni", "t:lowercase"}, "UNION%20SELECT")
	if err != nil || out != "union select" || sig.Truncated() {
		t.Fatalf("clean chain: out=%q sig=%+v err=%v", out, sig, err)
	}
}

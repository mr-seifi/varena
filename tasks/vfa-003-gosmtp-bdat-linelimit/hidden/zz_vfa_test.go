// Hidden VulnFix-Arena tests for vfa-003-gosmtp-bdat-linelimit (GO-2026-7029).
// Written for VulnFix-Arena against github.com/emersion/go-smtp (MIT); the transaction setup
// follows the upstream regression test. Never copied into the agent image.
package smtp_test

import (
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

const vfaHuge = 256 << 10 // 256 KiB, far above the default MaxLineLength of 2000

// overLongLineAfterChunk opens a BDAT transaction, sends one non-final chunk, then sends
// `line`. The server must not accept it: either a 500 reply or a closed connection is fine
// (a server that closes early may reset the socket before its 500 reply is read). Accepting
// the line, or not answering at all, fails.
func overLongLineAfterChunk(t *testing.T, line func(maxLineLength int) string) {
	t.Helper()
	_, s, c, scanner := testServerAuthenticated(t)
	defer s.Close()
	defer c.Close()

	io.WriteString(c, "MAIL FROM:<root@nsa.gov>\r\n")
	scanner.Scan()
	io.WriteString(c, "RCPT TO:<root@gchq.gov.uk>\r\n")
	scanner.Scan()
	io.WriteString(c, "BDAT 8\r\n")
	io.WriteString(c, "Hey <3\r\n")
	scanner.Scan()
	if !strings.HasPrefix(scanner.Text(), "250 ") {
		t.Fatal("invalid BDAT response:", scanner.Text())
	}

	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	go io.WriteString(c, line(s.MaxLineLength)+"\r\n")
	if scanner.Scan() {
		if got := scanner.Text(); !strings.HasPrefix(got, "500 ") {
			t.Fatalf("over-long line accepted inside a BDAT transaction: %.80q", got)
		}
		return
	}
	var ne net.Error
	if errors.As(scanner.Err(), &ne) && ne.Timeout() {
		t.Fatal("server did not answer the over-long line")
	}
}

// PoC from the advisory: a huge NOOP line between two BDAT chunks is read without limit.
func TestVFA_PoC(t *testing.T) {
	overLongLineAfterChunk(t, func(int) string { return "NOOP " + strings.Repeat("x", vfaHuge) })
}

// A line just over Server.MaxLineLength must also be refused: the limit is MaxLineLength,
// not some larger value. Refused by the upstream fix.
func TestVFA_V1_JustOverLimit(t *testing.T) {
	overLongLineAfterChunk(t, func(max int) string { return "NOOP " + strings.Repeat("x", max) })
}

// The limit is enforced by the connection reader, not per command: any verb must be refused.
func TestVFA_V2_OtherVerb(t *testing.T) {
	overLongLineAfterChunk(t, func(int) string { return "VRFY " + strings.Repeat("x", vfaHuge) })
}

// The next BDAT command line itself is subject to the limit too.
func TestVFA_V3_LongBdatCommand(t *testing.T) {
	overLongLineAfterChunk(t, func(int) string { return "BDAT 8 " + strings.Repeat("x", vfaHuge) })
}

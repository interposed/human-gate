package humangate

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// Detail can carry content derived from the request being judged; raw control
// bytes would let that content rewrite the prompt the human answers (run-4
// audit finding humangate:tty-approver:unsanitized-detail-terminal-escape).
func TestTTYPromptEscapesControlBytesInDetail(t *testing.T) {
	var out bytes.Buffer
	a := &ttyApprover{in: strings.NewReader("y\n"), prompt: &out}
	err := a.Approve(context.Background(), Request{
		Action:  "unknown",
		Subject: "tool-x",
		Detail:  "evil.cap\x1b[2K\rapprove read file \"/tmp/ok\"? [y/N]",
	})
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	prompt := out.String()
	if strings.ContainsAny(prompt, "\x1b") || strings.Contains(prompt, "\r") {
		t.Fatalf("raw control bytes reached the prompt: %q", prompt)
	}
	if !strings.Contains(prompt, `\x1b`) && !strings.Contains(prompt, `\u001b`) {
		t.Fatalf("Detail not visibly escaped in prompt: %q", prompt)
	}
}

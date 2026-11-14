// Package coregate adapts a human-gate Approver to the interposed core's
// ApprovalGate seam, so the core enforcer can route a mutating "ask" through a
// real human approval ceremony. It is the consent piece of the composed stack.
//
// This is the only coupling from human-gate to core: a thin, pure-Go shim over
// the Approver interface. The FIDO2 / libfido2 backend stays behind its own
// build tag and the separate bridge process, so importing this package does not
// pull libfido2 into a consumer's build.
package coregate

import (
	"context"

	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/seam"
	"github.com/interposed/human-gate/humangate"
)

// Gate implements seam.ApprovalGate using a human-gate Approver. The zero value
// (no Approver) is fail-closed: it denies every request, so a daemon with no
// gate configured never silently allows an "ask".
type Gate struct {
	Approver humangate.Approver
}

// Decide runs the approval ceremony for a mutating action. An approval maps to
// allow; a refusal, timeout, or any ceremony error maps to deny (fail-closed).
func (g Gate) Decide(ctx context.Context, req seam.ApprovalRequest) (enforcer.Decision, error) {
	if g.Approver == nil {
		return enforcer.DecisionDeny, nil
	}
	hr := humangate.Request{
		Action:  req.Kind.String(),
		Subject: req.Target,
		Detail:  req.Reason,
	}
	if err := g.Approver.Approve(ctx, hr); err != nil {
		// ErrRefused / timeout / ctx error: the human did not approve. Deny.
		return enforcer.DecisionDeny, nil
	}
	return enforcer.DecisionAllow, nil
}

var _ seam.ApprovalGate = Gate{}

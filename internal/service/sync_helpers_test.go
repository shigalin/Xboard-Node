package service

import (
	"context"

	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/model"
)

// handleWSEvent delivers one push event the way the transport does: into
// the node mailbox, followed by the loop's drain.
func (s *Service) handleWSEvent(ctx context.Context, e controlplane.Event) {
	if s.mailbox == nil {
		s.mailbox = controlplane.NewNodeMailbox()
	}
	s.mailbox.MarkReady()
	s.mailbox.Apply(e)
	s.drainMailbox(ctx)
}

// handleWSStatus delivers a connectivity change the same way.
func (s *Service) handleWSStatus(ctx context.Context, status controlplane.StatusChange) {
	if s.mailbox == nil {
		s.mailbox = controlplane.NewNodeMailbox()
	}
	s.mailbox.MarkReady()
	s.mailbox.ApplyStatus(status)
	s.drainMailbox(ctx)
}

// applyUserUpdate runs a pass with a full user list from the panel.
func (s *Service) applyUserUpdate(ctx context.Context, users []model.UserSpec, _ string) {
	b := controlplane.MailboxState{HasUsers: true, Users: users}
	s.syncPass(ctx, syncInput{batch: &b})
}

func (s *Service) applyUserDelta(ctx context.Context, action string, users []model.UserSpec) {
	s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: action, DeltaUsers: users})
}

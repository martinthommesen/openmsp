// Package attachment defines the lifecycle shared by ticket file storage and the control plane.
package attachment

import (
	"errors"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
)

const (
	Pending     = v1.AttachmentUploadStatus_ATTACHMENT_UPLOAD_STATUS_PENDING_UPLOAD
	Verified    = v1.AttachmentUploadStatus_ATTACHMENT_UPLOAD_STATUS_VERIFIED
	Quarantined = v1.AttachmentUploadStatus_ATTACHMENT_UPLOAD_STATUS_QUARANTINED
	Deleting    = v1.AttachmentUploadStatus_ATTACHMENT_UPLOAD_STATUS_PENDING_DELETE

	UploadLifetime   = 15 * time.Minute
	DownloadLifetime = 5 * time.Minute
	OrphanLifetime   = 30 * time.Minute
)

var ErrPendingLimit = errors.New("too many unconfirmed files. Finish existing uploads or try again later")

func CheckPending(actor, tenant int) error {
	if actor >= 16 || tenant >= 128 {
		return ErrPendingLimit
	}
	return nil
}

// The key is independent of the filename and can still be derived after
// erasure. Only the authorized download response includes the display name.
func Key(tenantID, attachmentID string) string {
	return "tenants/" + tenantID + "/attachments/" + attachmentID
}

func CanTransition(from, to v1.AttachmentUploadStatus) bool {
	switch to {
	case Verified, Quarantined:
		return from == Pending
	case Deleting:
		return from == Pending || from == Verified
	default:
		return false
	}
}

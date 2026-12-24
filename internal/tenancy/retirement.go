package tenancy

import (
	"errors"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
)

var (
	ErrDirectoryClosed = errors.New("the tenant directory is closed for offboarding")
	ErrProtectedTenant = errors.New("the provider root tenant cannot be retired")
	ErrForensicHold    = errors.New("a forensic hold prevents tenant key destruction")
)

func CheckDirectory(status v1.TenantStatus) error {
	if status != v1.TenantStatus_TENANT_STATUS_ACTIVE && status != v1.TenantStatus_TENANT_STATUS_SUSPENDED {
		return ErrDirectoryClosed
	}
	return nil
}

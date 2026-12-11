package directory

import (
	"context"

	"github.com/skenzeriq/activediq/internal/modules/directory/api"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
)

// objectPending answers the object page reads (M2a-F4, spec directory-object-page.md) that are in the contract
// ahead of their implementation: the object read landed in S2 and the history read in S3; the member read lands in S5. Until
// then they answer 501 not-implemented rather than a made-up object, which a client would read as "no such
// object". S5 deletes the method it replaces, and the file with it.
type objectPending struct{}

func (objectPending) ListDirectoryGroupMembers(context.Context, api.ListDirectoryGroupMembersInput) (api.ListDirectoryGroupMembersOutput, error) {
	return nil, apitypes.NotImplemented("not available yet (group members, M2a-F4 S5)")
}

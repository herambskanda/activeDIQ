package directory

import (
	"context"

	"github.com/skenzeriq/activediq/internal/modules/directory/api"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
)

// objectPending answers the object page reads (M2a-F4, spec directory-object-page.md) that are in the contract
// ahead of their implementation: the object read lands in slice S2 and the history and member reads in S3. Until
// then they answer 501 not-implemented rather than a made-up object, which a client would read as "no such
// object". S2 and S3 delete the methods they replace, and the file when the last one goes.
type objectPending struct{}

func (objectPending) GetDirectoryObject(context.Context, api.GetDirectoryObjectInput) (api.GetDirectoryObjectOutput, error) {
	return nil, apitypes.NotImplemented("not available yet (object read, M2a-F4 S2)")
}

func (objectPending) ListDirectoryObjectHistory(context.Context, api.ListDirectoryObjectHistoryInput) (api.ListDirectoryObjectHistoryOutput, error) {
	return nil, apitypes.NotImplemented("not available yet (object history, M2a-F4 S3)")
}

func (objectPending) ListDirectoryGroupMembers(context.Context, api.ListDirectoryGroupMembersInput) (api.ListDirectoryGroupMembersOutput, error) {
	return nil, apitypes.NotImplemented("not available yet (group members, M2a-F4 S2)")
}

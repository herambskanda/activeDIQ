package read

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"sort"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/provider"
	"github.com/skenzeriq/activediq/internal/directory/attr/filetime"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// schemaChunkBytes bounds one DescribeSchema chunk (well under gRPC's default 4 MiB message size).
const schemaChunkBytes = 256 << 10

// schemaFingerprintPrefix versions the fingerprint algorithm: a change to the mapping below or to the
// hash input must bump it so every caller re-fetches.
const schemaFingerprintPrefix = "sch1:"

// loadSchema reads the forest's attribute schema through the provider and maps it to the wire form,
// sorted by name (the DC's page order is not stable). The fingerprint is a hash over exactly the
// messages DescribeSchema serves, so it changes when anything a caller sees changes — and is the same
// value Describe reports. Reading the schema is bounded (a few thousand small objects, paged); it is
// buffered because the fingerprint covers all of it and the chunks carry it.
func (h *Handler) loadSchema(ctx context.Context) ([]*connectorv1.AttributeSchema, string, error) {
	sd, ok := h.prov.(provider.SchemaDescriber)
	if !ok {
		return nil, "", errNoSchema
	}
	var attrs []*connectorv1.AttributeSchema
	err := sd.SchemaAttributes(ctx, func(page []ad.SchemaAttribute) error {
		for _, a := range page {
			attrs = append(attrs, attributeSchemaOf(a))
		}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	sort.SliceStable(attrs, func(i, j int) bool {
		return strings.ToLower(attrs[i].LdapDisplayName) < strings.ToLower(attrs[j].LdapDisplayName)
	})
	hs := sha256.New()
	var n [4]byte
	for _, a := range attrs {
		b, err := proto.MarshalOptions{Deterministic: true}.Marshal(a)
		if err != nil {
			return nil, "", err
		}
		binary.BigEndian.PutUint32(n[:], uint32(len(b)))
		hs.Write(n[:])
		hs.Write(b)
	}
	return attrs, schemaFingerprintPrefix + hex.EncodeToString(hs.Sum(nil)), nil
}

// DescribeSchema streams the forest's attribute schema in chunks, the last one marked last
// (connector-contract §9.1). When the caller's fingerprint is current the stream is one empty chunk
// with last set.
func (h *Handler) DescribeSchema(ctx context.Context, req *connectorv1.DescribeSchemaRequest, st grpc.ServerStreamingServer[connectorv1.DescribeSchemaResponse]) error {
	if _, ok := h.prov.(provider.SchemaDescriber); !ok || !h.supported() {
		return refuse(connectorv1.ErrorCode_ERROR_CODE_CAPABILITY_UNSUPPORTED, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "schema not supported")
	}
	if req.GetConnection().GetConnectionId() == "" || req.GetConnection().GetDirectoryIdentity() == nil {
		return invalidDescribe("connection")
	}
	if !proto.Equal(req.GetConnection().GetDirectoryIdentity(), h.prov.Identity()) {
		return refuse(connectorv1.ErrorCode_ERROR_CODE_DIRECTORY_IDENTITY_MISMATCH, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "directory identity mismatch")
	}
	before, err := h.bound(ctx, nil)
	if err != nil {
		return err
	}
	attrs, fp, err := h.loadSchema(ctx)
	if err != nil {
		return mapAD(err, before)
	}
	// The schema must come from the DC it was asked of, as for Read.
	if _, err := h.bound(ctx, before.GetDsaGuid()); err != nil {
		return err
	}
	if cur := req.GetIfFingerprintDiffersFrom(); cur != "" && cur == fp {
		return st.Send(&connectorv1.DescribeSchemaResponse{SchemaFingerprint: fp, Last: true})
	}
	chunk := &connectorv1.DescribeSchemaResponse{SchemaFingerprint: fp}
	size := 0
	for _, a := range attrs {
		sz := proto.Size(a) + 2
		if len(chunk.Attributes) > 0 && size+sz > schemaChunkBytes {
			if err := st.Send(chunk); err != nil {
				return err
			}
			chunk, size = &connectorv1.DescribeSchemaResponse{SchemaFingerprint: fp}, 0
		}
		chunk.Attributes = append(chunk.Attributes, a)
		size += sz
	}
	chunk.Last = true
	return st.Send(chunk)
}

func attributeSchemaOf(a ad.SchemaAttribute) *connectorv1.AttributeSchema {
	out := &connectorv1.AttributeSchema{
		LdapDisplayName:    a.Name,
		AttributeSyntaxOid: a.SyntaxOID,
		OmSyntax:           a.OMSyntax,
		Kind:               kindOfSchema(a),
		SingleValued:       a.SingleValued,
		Constructed:        a.Constructed(),
		Indexed:            a.Indexed(),
		InGlobalCatalog:    a.GC,
		Secret:             a.Secret,
		SearchFlags:        a.SearchFlags,
		SystemFlags:        a.SystemFlags,
	}
	if a.HasLinkID {
		id := uint32(a.LinkID)
		out.LinkId = &id
		// Even link ids are the forward half of a pair; odd ones are the back-links (memberOf).
		out.Linked = a.LinkID%2 == 0
	}
	return out
}

// kindOfSchema maps the attribute's syntax to the value kind its values decode to (MS-ADTS §3.1.1.2.2.2
// syntax table). An unknown syntax is UNSPECIFIED rather than guessed.
func kindOfSchema(a ad.SchemaAttribute) connectorv1.ValueKind {
	switch strings.ToLower(a.Name) {
	case "objectguid":
		return connectorv1.ValueKind_VALUE_KIND_GUID
	case "ntsecuritydescriptor":
		return connectorv1.ValueKind_VALUE_KIND_SECURITY_DESCRIPTOR
	}
	switch a.SyntaxOID {
	case "2.5.5.8":
		return connectorv1.ValueKind_VALUE_KIND_BOOLEAN
	case "2.5.5.9":
		return connectorv1.ValueKind_VALUE_KIND_INT32
	case "2.5.5.16":
		if _, err := filetime.FieldFor(a.Name); err == nil {
			return connectorv1.ValueKind_VALUE_KIND_FILETIME
		}
		return connectorv1.ValueKind_VALUE_KIND_INT64
	case "2.5.5.1":
		return connectorv1.ValueKind_VALUE_KIND_DN
	case "2.5.5.17":
		return connectorv1.ValueKind_VALUE_KIND_SID
	case "2.5.5.11":
		return connectorv1.ValueKind_VALUE_KIND_GENERALIZED_TIME
	case "2.5.5.15":
		return connectorv1.ValueKind_VALUE_KIND_SECURITY_DESCRIPTOR
	case "2.5.5.10":
		return connectorv1.ValueKind_VALUE_KIND_OCTETS
	case "2.5.5.2", "2.5.5.3", "2.5.5.4", "2.5.5.5", "2.5.5.6", "2.5.5.7", "2.5.5.12", "2.5.5.13", "2.5.5.14":
		return connectorv1.ValueKind_VALUE_KIND_TEXT
	}
	return connectorv1.ValueKind_VALUE_KIND_UNSPECIFIED
}

var errNoSchema = errors.New("read: provider has no schema facet")

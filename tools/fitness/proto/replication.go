package main

import (
	"strconv"
	"strings"

	"github.com/bufbuild/protocompile/linker"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// RX5 (connector-contract "Fitness functions added in v1.3", T-1724): the ReadReplicationStatus
// request stays closed. §5.6 rules 3 and 9; contract rules 1, 2, 4 and 5.
//
//	the request has no string, bytes or Dn field, no google.protobuf.Any, and no bool named like a
//	binary or raw switch (there is no way to ask for the binary form or for repsFrom/repsTo);
//	ReplicationAttribute is exactly its five values with their numbers;
//	ReadReplicationStatus is a server-streaming RPC of the Connector service;
//	OPERATION_READ_REPLICATION_STATUS is 9;
//	the Connector service has exactly ten RPCs (the reserved_test.go count).
//
// The rules start from the package activediq.connector.v1; a tree that has the package but not the
// request message fails, so deleting replication.proto cannot make RX5 pass vacuously.
const connectorPkg = protoreflect.FullName("activediq.connector.v1")

var replicationAttribute = map[string]int32{
	"REPLICATION_ATTRIBUTE_UNSPECIFIED":         0,
	"REPLICATION_ATTRIBUTE_INBOUND_NEIGHBORS":   1,
	"REPLICATION_ATTRIBUTE_PENDING_OPS":         2,
	"REPLICATION_ATTRIBUTE_CONNECTION_FAILURES": 3,
	"REPLICATION_ATTRIBUTE_LINK_FAILURES":       4,
}

// RequireReplication reports RX5 when the tree has no package activediq.connector.v1: without it
// every RX5 rule would pass vacuously.
func RequireReplication(files linker.Files) []Violation {
	if hasConnectorPackage(files) {
		return nil
	}
	return []Violation{{"RX5", "proto", "the proto tree has no package activediq.connector.v1; the ReadReplicationStatus contract must exist"}}
}

func hasConnectorPackage(files linker.Files) bool {
	for _, f := range files {
		if f.Package() == connectorPkg {
			return true
		}
	}
	return false
}

func lintReplication(files linker.Files) []Violation {
	if !hasConnectorPackage(files) {
		return nil
	}
	var vs []Violation
	v := func(pos, msg string) { vs = append(vs, Violation{"RX5", pos, msg}) }
	var req protoreflect.MessageDescriptor
	var attr protoreflect.EnumDescriptor
	var ops protoreflect.EnumDescriptor
	var svc protoreflect.ServiceDescriptor
	for _, f := range files {
		if f.Package() != connectorPkg {
			continue
		}
		if m := f.Messages().ByName("ReadReplicationStatusRequest"); m != nil {
			req = m
		}
		if e := f.Enums().ByName("ReplicationAttribute"); e != nil {
			attr = e
		}
		if e := f.Enums().ByName("Operation"); e != nil {
			ops = e
		}
		if s := f.Services().ByName("Connector"); s != nil {
			svc = s
		}
	}
	if req == nil {
		v("activediq.connector.v1", "message ReadReplicationStatusRequest is missing")
	} else {
		fields := req.Fields()
		for i := 0; i < fields.Len(); i++ {
			fd := fields.Get(i)
			p := string(req.FullName()) + "." + string(fd.Name())
			l := strings.ToLower(string(fd.Name()))
			switch {
			case fd.Kind() == protoreflect.StringKind || fd.Kind() == protoreflect.BytesKind:
				v(p, "the request has a "+fd.Kind().String()+" field; the attribute set is a closed enum and partitions are GUID messages (§5.6 rule 3)")
			case fd.Message() != nil && fd.Message().FullName() == "google.protobuf.Any":
				v(p, "the request has an Any field")
			case fd.Message() != nil && fd.Message().Name() == "Dn":
				v(p, "the request has a Dn field; partitions are NC GUIDs, never a DN (rule 1)")
			case fd.Kind() == protoreflect.BoolKind && (strings.Contains(l, "binary") || strings.Contains(l, "raw") || strings.Contains(l, "xml") || strings.Contains(l, "reps")):
				v(p, "the request has a bool that selects the binary or raw form; there is no such switch (rule 3)")
			}
		}
	}
	if attr == nil {
		v("activediq.connector.v1", "enum ReplicationAttribute is missing")
	} else {
		seen := map[string]bool{}
		vals := attr.Values()
		for i := 0; i < vals.Len(); i++ {
			name, num := string(vals.Get(i).Name()), int32(vals.Get(i).Number())
			want, ok := replicationAttribute[name]
			switch {
			case !ok:
				v(string(vals.Get(i).FullName()), "ReplicationAttribute gained a value; a new value is a contract_minor bump and a spec (rule 12)")
			case want != num:
				v(string(vals.Get(i).FullName()), "ReplicationAttribute value renumbered")
			default:
				seen[name] = true
			}
		}
		for n := range replicationAttribute {
			if !seen[n] {
				v(string(attr.FullName()), "ReplicationAttribute lost the value "+n+" (or it reuses a number)")
			}
		}
	}
	if ops == nil {
		v("activediq.connector.v1", "enum Operation is missing")
	} else if ov := ops.Values().ByName("OPERATION_READ_REPLICATION_STATUS"); ov == nil || ov.Number() != 9 {
		v(string(ops.FullName()), "OPERATION_READ_REPLICATION_STATUS must exist and be 9")
	}
	if svc == nil {
		v("activediq.connector.v1", "service Connector is missing")
	} else {
		if svc.Methods().Len() != 10 {
			v(string(svc.FullName()), "the Connector service must have exactly ten RPCs (reserved_test.go), it has "+strconv.Itoa(svc.Methods().Len()))
		}
		m := svc.Methods().ByName("ReadReplicationStatus")
		switch {
		case m == nil:
			v(string(svc.FullName()), "RPC ReadReplicationStatus is missing")
		case m.IsStreamingClient() || !m.IsStreamingServer():
			v(string(m.FullName()), "ReadReplicationStatus must be server-streaming")
		case req != nil && m.Input().FullName() != req.FullName():
			v(string(m.FullName()), "ReadReplicationStatus must take ReadReplicationStatusRequest")
		}
	}
	return vs
}

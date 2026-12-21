package connection

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

const verificationColumns = `id, connection_id, credential_id, kind, requested_by, started_at, completed_at,
	observed_identity, check_list_version, outcomes, verdict, findings_digest, enabled_families`

func scanVerification(r scanner) (Verification, error) {
	var v Verification
	var id, conn, cred, kind, ident, verdict string
	var outcomes []byte
	var asked []int16
	if err := r.Scan(&id, &conn, &cred, &kind, &v.RequestedBy, &v.StartedAt, &v.CompletedAt,
		&ident, &v.CheckListVersion, &outcomes, &verdict, &v.FindingsDigest, &asked); err != nil {
		return Verification{}, err
	}
	raw := map[string]string{}
	if err := json.Unmarshal(outcomes, &raw); err != nil {
		return Verification{}, fmt.Errorf("outcomes: %w", err)
	}
	v.Outcomes = make(map[Check]Outcome, len(raw))
	for c, o := range raw {
		v.Outcomes[Check(c)] = Outcome(o)
	}
	for _, f := range asked {
		v.EnabledFamilies = append(v.EnabledFamilies, connectorv1.RightsFamily(f))
	}
	v.ID, v.ConnectionID, v.CredentialID = VerificationID(id), ID(conn), CredentialID(cred)
	v.Kind, v.ObservedIdentity, v.Verdict = VerificationKind(kind), DirectoryIdentity(ident), Verdict(verdict)
	return v, nil
}

// RecordVerification inserts a completed run with its findings (DM-24.I1) and, in the same
// transaction, moves the connection's verification pointer (DM-10.I8): last_verification_id names
// this run, and verified_at is its completion time on a pass and empty otherwise, so a refusal after
// a pass leaves nothing to activate on. completed_at is the connection's next ordering stamp, so the
// run, an override and a retirement of one connection are strictly ordered (DM-10.I13).
//
// It does not change the lifecycle state: the caller decides that from the run (I10).
//
// A credential_change run (spec FR-21) verifies a candidate credential, so n.CredentialID differs from
// the connection's. It needs an active or suspended connection and, to swap, a pass that read the
// connection's own directory identity. A pass swaps credential_id and moves the pointer in this
// transaction; any other verdict records the evidence and leaves the pointer, verified_at and
// credential_id as they were, because the old credential stays in use (DM-10.I8). Retiring the old
// DM-11 row (DM-11.I5) belongs to the credential port, which calls in after this returns.
func (Store) RecordVerification(ctx context.Context, tx store.Tx, n NewVerification) (Verification, error) {
	if err := n.validate(); err != nil {
		return Verification{}, err
	}
	cur, stamp, err := lock(ctx, tx, n.ConnectionID)
	if err != nil {
		return Verification{}, err
	}
	change := n.Kind == KindCredentialChange
	if change != (cur.CredentialID != n.CredentialID) {
		return Verification{}, fmt.Errorf("%w: a run verifies the connection's own credential, and only a credential_change run verifies another", ErrInvalid)
	}
	if cur.State.Terminal() || cur.State == StateDecommissioning {
		return Verification{}, fmt.Errorf("%w: a %s connection is not verified", ErrIllegalTransition, cur.State)
	}
	if change && cur.State != StateActive && cur.State != StateSuspended {
		return Verification{}, fmt.Errorf("%w: a credential of a %s connection is edited, not changed", ErrIllegalTransition, cur.State)
	}
	swap := change && n.Verdict == VerdictPass
	if swap && n.ObservedIdentity != cur.DirectoryIdentity {
		return Verification{}, fmt.Errorf("%w: the new credential must reach the same directory identity", ErrInvalid)
	}
	if n.Verdict == VerdictPass && !passComplete(cur.Kind, n.Outcomes) {
		return Verification{}, fmt.Errorf("%w: a pass verdict needs an answered identity, over-privilege and read-sufficiency check", ErrInvalid)
	}
	started := n.StartedAt
	if started.After(stamp) {
		started = stamp // a skewed caller clock cannot put the start after the completion
	}
	outcomes := make(map[string]string, len(n.Outcomes))
	for c, o := range n.Outcomes {
		outcomes[string(c)] = string(o)
	}
	ob, err := json.Marshal(outcomes, json.Deterministic(true))
	if err != nil {
		return Verification{}, fmt.Errorf("connection: record verification: %w", err)
	}
	fps := make([]string, len(n.Findings))
	for i, f := range n.Findings {
		fps[i] = f.Fingerprint
	}
	asked := make([]int16, len(n.EnabledFamilies))
	for i, f := range n.EnabledFamilies {
		asked[i] = int16(f)
	}
	salt := newSalt()
	row := tx.QueryRow(ctx, `INSERT INTO public.connection_verifications
		(tenant_id, id, connection_id, credential_id, kind, requested_by, started_at, completed_at,
		 observed_identity, check_list_version, outcomes, verdict, digest_salt, findings_digest, enabled_families)
		VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7,
		 $8, $9, $10::jsonb, $11, $12, $13, $14::smallint[])
		RETURNING `+verificationColumns,
		string(n.ID), string(n.ConnectionID), string(n.CredentialID), string(n.Kind), n.RequestedBy, started, stamp,
		string(n.ObservedIdentity), n.CheckListVersion, string(ob), string(n.Verdict), salt, findingsDigest(salt, fps), asked)
	v, err := scanVerification(row)
	if err != nil {
		return Verification{}, fmt.Errorf("connection: record verification: %w", err)
	}
	if len(n.Findings) > 0 {
		if err := insertFindings(ctx, tx, n.ID, n.Findings); err != nil {
			return Verification{}, err
		}
	}
	if err := insertJudged(ctx, tx, n, stamp); err != nil {
		return Verification{}, err
	}
	var rows int64
	if change && !swap {
		// The old credential stays in use: only the ordering stamp moves (DM-10.I8, I13).
		tag, e := tx.Exec(ctx, `UPDATE public.connections SET last_stamp_at = $2, updated_at = now() WHERE id = $1::uuid`,
			string(n.ConnectionID), stamp)
		rows, err = tag.RowsAffected(), e
	} else {
		var verifiedAt *time.Time
		if n.Verdict == VerdictPass {
			verifiedAt = &stamp
		}
		tag, e := tx.Exec(ctx, `UPDATE public.connections SET credential_id = $5::uuid, last_verification_id = $2::uuid,
			verified_at = $3, last_stamp_at = $4, updated_at = now() WHERE id = $1::uuid`,
			string(n.ConnectionID), string(n.ID), verifiedAt, stamp, string(n.CredentialID))
		rows, err = tag.RowsAffected(), e
	}
	if err != nil || rows != 1 {
		return Verification{}, fmt.Errorf("connection: record verification: moving the pointer: %w", errOrNoRow(err))
	}
	v.Findings = append([]Finding(nil), n.Findings...)
	v.Evidence = append([]FamilyEvidence(nil), n.Evidence...)
	v.Roots = append([]RootEvaluation(nil), n.Roots...)
	return v, nil
}

func errOrNoRow(err error) error {
	if err != nil {
		return err
	}
	return ErrNotFound
}

// insertJudged stores a run's family evidence and root outcomes.
func insertJudged(ctx context.Context, tx store.Tx, n NewVerification, at time.Time) error {
	if len(n.Evidence) > 0 {
		fam, root := make([]int16, len(n.Evidence)), make([]string, len(n.Evidence))
		for i, e := range n.Evidence {
			fam[i], root[i] = int16(e.Family), e.Root
		}
		if _, err := tx.Exec(ctx, `INSERT INTO public.connection_verification_evidence
			(tenant_id, verification_id, family, root_guid, checked_at)
			SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, f, r, $4
			FROM unnest($2::smallint[], $3::text[]) AS t(f, r)`, string(n.ID), fam, root, at); err != nil {
			return fmt.Errorf("connection: record family evidence: %w", err)
		}
	}
	if len(n.Roots) > 0 {
		root, out := make([]string, len(n.Roots)), make([]string, len(n.Roots))
		for i, r := range n.Roots {
			root[i], out[i] = r.Root, string(r.Outcome)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO public.connection_verification_roots
			(tenant_id, verification_id, root_guid, outcome)
			SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, r, o
			FROM unnest($2::text[], $3::text[]) AS t(r, o)`, string(n.ID), root, out); err != nil {
			return fmt.Errorf("connection: record root outcomes: %w", err)
		}
	}
	return nil
}

func loadJudged(ctx context.Context, tx store.Tx, v *Verification) error {
	rows, err := tx.Query(ctx, `SELECT family, root_guid FROM public.connection_verification_evidence
		WHERE verification_id = $1::uuid ORDER BY family, root_guid`, string(v.ID))
	if err != nil {
		return fmt.Errorf("connection: family evidence: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var f int16
		var e FamilyEvidence
		if err := rows.Scan(&f, &e.Root); err != nil {
			return fmt.Errorf("connection: family evidence: %w", err)
		}
		e.Family = connectorv1.RightsFamily(f)
		v.Evidence = append(v.Evidence, e)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("connection: family evidence: %w", err)
	}
	rows.Close()
	rr, err := tx.Query(ctx, `SELECT root_guid, outcome FROM public.connection_verification_roots
		WHERE verification_id = $1::uuid ORDER BY root_guid`, string(v.ID))
	if err != nil {
		return fmt.Errorf("connection: root outcomes: %w", err)
	}
	defer rr.Close()
	for rr.Next() {
		var r RootEvaluation
		var o string
		if err := rr.Scan(&r.Root, &o); err != nil {
			return fmt.Errorf("connection: root outcomes: %w", err)
		}
		r.Outcome = RootOutcome(o)
		v.Roots = append(v.Roots, r)
	}
	if err := rr.Err(); err != nil {
		return fmt.Errorf("connection: root outcomes: %w", err)
	}
	return nil
}

// insertFindings stores a run's findings in one statement. Parameterised arrays, never text built
// from the values.
func insertFindings(ctx context.Context, tx store.Tx, id VerificationID, fs []Finding) error {
	n := len(fs)
	ord, chk, code, kind, sev := make([]int32, n), make([]string, n), make([]string, n), make([]string, n), make([]string, n)
	obj, sid, qual, fp := make([]string, n), make([]string, n), make([]string, n), make([]string, n)
	fam := make([]int16, n)
	for i, f := range fs {
		ord[i], chk[i], code[i], kind[i], sev[i] = int32(i), string(f.Check), f.Code, string(f.Kind), string(f.Severity)
		obj[i], sid[i], qual[i], fp[i] = f.ObjectGUID, f.ObjectDomainSID, f.Qualifier, f.Fingerprint
		fam[i] = int16(f.Family)
	}
	_, err := tx.Exec(ctx, `INSERT INTO public.connection_verification_findings
		(tenant_id, verification_id, ordinal, check_name, code, kind, severity, object_guid, object_domain_sid, qualifier, fingerprint, family)
		SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, o, c, cd, k, s, g, d, q, f, fam
		FROM unnest($2::int[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::smallint[])
		  AS t(o, c, cd, k, s, g, d, q, f, fam)`,
		string(id), ord, chk, code, kind, sev, obj, sid, qual, fp, fam)
	if err != nil {
		return fmt.Errorf("connection: record findings: %w", err)
	}
	return nil
}

func loadFindings(ctx context.Context, tx store.Tx, id VerificationID) ([]Finding, error) {
	rows, err := tx.Query(ctx, `SELECT check_name, code, kind, severity, object_guid, object_domain_sid, qualifier, fingerprint, family
		FROM public.connection_verification_findings WHERE verification_id = $1::uuid ORDER BY ordinal LIMIT $2`, string(id), maxFindings)
	if err != nil {
		return nil, fmt.Errorf("connection: findings: %w", err)
	}
	defer rows.Close()
	var out []Finding
	for rows.Next() {
		var f Finding
		var chk, kind, sev string
		var fam int16
		if err := rows.Scan(&chk, &f.Code, &kind, &sev, &f.ObjectGUID, &f.ObjectDomainSID, &f.Qualifier, &f.Fingerprint, &fam); err != nil {
			return nil, fmt.Errorf("connection: findings: %w", err)
		}
		f.Check, f.Kind, f.Severity = Check(chk), FindingKind(kind), Severity(sev)
		f.Family = connectorv1.RightsFamily(fam)
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("connection: findings: %w", err)
	}
	return out, nil
}

// GetVerification returns one run of a connection, with its findings when withFindings. Findings
// enumerate Tier-0 exposure (FR-16): the caller passes true only for an account that may start a
// verification on the connection. The tenant is the transaction's.
func (Store) GetVerification(ctx context.Context, tx store.Tx, conn ID, id VerificationID, withFindings bool) (Verification, error) {
	if err := requireTenant(ctx, tx); err != nil {
		return Verification{}, err
	}
	if _, err := ParseID(string(conn)); err != nil {
		return Verification{}, err
	}
	if _, err := ParseVerificationID(string(id)); err != nil {
		return Verification{}, err
	}
	return getVerification(ctx, tx, conn, id, withFindings)
}

func getVerification(ctx context.Context, tx store.Tx, conn ID, id VerificationID, withFindings bool) (Verification, error) {
	v, err := scanVerification(tx.QueryRow(ctx, `SELECT `+verificationColumns+` FROM public.connection_verifications
		WHERE connection_id = $1::uuid AND id = $2::uuid`, string(conn), string(id)))
	if store.IsNoRows(err) {
		return Verification{}, ErrVerificationNotFound
	}
	if err != nil {
		return Verification{}, fmt.Errorf("connection: get verification: %w", err)
	}
	if withFindings {
		if v.Findings, err = loadFindings(ctx, tx, v.ID); err != nil {
			return Verification{}, err
		}
		if err := loadJudged(ctx, tx, &v); err != nil {
			return Verification{}, err
		}
	}
	return v, nil
}

// FindingCount returns how many findings a run has, for the readers who may see counts only.
func (Store) FindingCount(ctx context.Context, tx store.Tx, id VerificationID) (int, error) {
	if err := requireTenant(ctx, tx); err != nil {
		return 0, err
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.connection_verification_findings WHERE verification_id = $1::uuid`, string(id)).Scan(&n); err != nil {
		return 0, fmt.Errorf("connection: finding count: %w", err)
	}
	return n, nil
}

package library_test

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/modules/reports/library"
	"github.com/skenzeriq/activediq/internal/platform/report"
)

// specRow is one row of reports-2a 6.2 for a shipped report, as the spec table words it. Columns are the
// registry column that shows each spec column. Deviations are the places the shipped definition differs
// from the table today, each with the ticket that closes it; a deviation not listed here fails the test.
type specRow struct {
	id         string
	title      string
	category   report.Category
	dataset    report.DatasetID
	presets    map[string][]string // preset ID -> ME names
	columns    []string
	deviations []string
	// filters is, per preset, the columns the preset's filter reads, sorted: the "Default filters" cell of the
	// 6.2 row says which attributes each preset constrains. Only the batch-2 rows state it.
	filters map[string][]string
	// subject is "<kind>:<column>" for the reports that require objects (GRP-02, GRP-03).
	subject string
	// version is the newest shipped version (0: 1).
	version int
	// subjectPreset limits subject to one preset of the report (the others take no subjects), when set.
	subjectPreset string
}

var specRows = []specRow{
	{id: "usr-01", title: "Users", category: report.CategoryUsers, dataset: "inventory.users",
		presets: map[string][]string{"all": {"All Users"}, "enabled": {"Enabled Users"}, "disabled": {"Disabled Users"}, "without_manager": {"Users Without Managers"}, "recently_created": {"Recently Created Users"}},
		// Name, Logon name, UPN, Status, Domain, OU path, Manager, Created
		columns: []string{"display_name", "sam_account_name", "user_principal_name", "enabled", "domain", "ou_path", "manager_name", "when_created"},
		version: 2},
	{id: "usr-02", title: "Account expiry", category: report.CategoryUsers, dataset: "inventory.users",
		presets: map[string][]string{"expired": {"Account Expired Users"}, "recently_expired": {"Recently Account Expired Users"},
			"soon": {"Soon-to-expire User Accounts"}, "never": {"Account Never Expires Users"}},
		// Name, Logon name, Domain, OU path, Account expires, Days to / since expiry, Status
		columns: []string{"display_name", "sam_account_name", "domain", "ou_path", "account_expires", "days_to_account_expiry", "enabled"},
		version: 2},
	{id: "usr-03", title: "Logon activity", category: report.CategoryUsers, dataset: "inventory.users",
		presets: map[string][]string{"inactive": {"Inactive Users"}, "recent": {"Recently Logged on Users"}, "never": {"Users Never Logged On"}},
		// Name, Logon name, Domain, OU path, Last logon (replicated), Days since, Created, Status, Probable service account
		columns: []string{"display_name", "sam_account_name", "domain", "ou_path", "last_logon_timestamp", "days_since_logon", "when_created", "enabled",
			"probable_service_account", "probable_service_account_reason"},
		version:    3,
		deviations: []string{"adds the service-account reason column (spec 6.7: every flagged row shows its reason)"}},
	{id: "usr-04", title: "Real last logon", category: report.CategoryUsers, dataset: "inventory.users",
		presets: map[string][]string{"real": {"Real Last Logon"}},
		// Name, Logon name, Domain, OU path, Real last logon, From DC, DC coverage, Days since, Status
		columns:    []string{"display_name", "sam_account_name", "domain", "dn", "real_last_logon", "real_logon_dc", "dc_coverage", "days_since_real_logon", "enabled"},
		filters:    map[string][]string{"real": {"enabled"}},
		deviations: []string{"OU path is shown by the dn column (T-1041)", "read live from every DC (T-0971): a partial answer is labelled and the value is a lower bound"}},
	{id: "pwd-03", title: "Recent logon failures", category: report.CategoryPasswords, dataset: "inventory.users",
		presets: map[string][]string{"recent": {"Recent Logon Failures"}},
		// Name, Logon name, Domain, OU path, Last failed logon, From DC, Failures on that DC, DC coverage
		columns:    []string{"display_name", "sam_account_name", "domain", "dn", "last_failed_logon", "failed_logon_dc", "failures_on_dc", "dc_coverage"},
		filters:    map[string][]string{"recent": {"last_failed_logon"}},
		deviations: []string{"OU path is shown by the dn column (T-1041)", "badPwdCount is per DC: the count at the DC of the latest failure, never a sum"}},
	{id: "usr-05", title: "Locked-out users", category: report.CategoryUsers, dataset: "inventory.users",
		presets: map[string][]string{"locked_out": {"Locked-out Users"}},
		// Name, Logon name, Domain, OU path, Locked out since, Lockout ends, Policy source, Data as of
		columns: []string{"display_name", "sam_account_name", "domain", "ou_path", "lockout_time", "lockout_ends_at", "policy_source", "observed_at"},
		version: 2},

	// ---- batch 2 (T-0962)
	{id: "pwd-01", title: "Password status", category: report.CategoryPasswords, dataset: "inventory.users",
		presets: map[string][]string{"expired": {"Password Expired Users"}, "soon": {"Soon-to-expire User Passwords"},
			"never": {"Users with Password Never Expires"}, "must_change": {"Users with Change Password at Next Logon"}},
		// Name, Logon name, Domain, OU path, Password last set, Password expires, Password state, Policy source, Status, Probable service account
		columns: []string{"display_name", "sam_account_name", "domain", "dn", "pwd_last_set", "password_expires_at", "password_state", "policy_source", "enabled",
			"probable_service_account", "probable_service_account_reason"},
		filters:    map[string][]string{"expired": {"password_state"}, "soon": {"password_expires_at", "password_state"}, "never": {"password_state"}, "must_change": {"password_state"}},
		deviations: []string{"OU path is shown by the dn column (T-1041)", "adds the service-account reason column (spec 6.7: every flagged row shows its reason)"}},
	{id: "pwd-02", title: "Password age", category: report.CategoryPasswords, dataset: "inventory.users",
		presets: map[string][]string{"changed": {"Password Changed Users"}, "unchanged": {"Password Unchanged Users"}},
		// Name, Logon name, Domain, OU path, Password last set, Days since, Status
		columns:    []string{"display_name", "sam_account_name", "domain", "dn", "pwd_last_set", "days_since_password_set", "enabled"},
		filters:    map[string][]string{"changed": {"pwd_last_set"}, "unchanged": {"enabled", "pwd_last_set", "pwd_set_recorded", "when_created"}},
		deviations: []string{"OU path is shown by the dn column (T-1041)", "Unchanged also lists enabled accounts whose pwdLastSet is 0 and that were created before the threshold (never changed)"}},
	// ---- batch 4 (T-1107)
	{id: "pwd-04", title: "Password change blocked", category: report.CategoryPasswords, dataset: "inventory.users",
		presets: map[string][]string{"blocked": {"Users with Cannot Change Password"}},
		// Name, Logon name, Domain, OU path, Password change right, Status, Password state, Probable service account, Descriptor as of
		columns: []string{"display_name", "sam_account_name", "domain", "dn", "password_change_right", "enabled", "password_state",
			"probable_service_account", "probable_service_account_reason", "descriptor_as_of"},
		filters: map[string][]string{"blocked": {"password_change_right"}},
		deviations: []string{"OU path is shown by the dn column (T-1041)", "adds the service-account reason column (spec 6.7: every flagged row shows its reason)",
			"the preset also selects Not confirmed users so the locked not_confirmed group counts them in the header; they are never listed"}},
	// ---- batch 5 (T-1110)
	{id: "usr-06", title: "User changes", category: report.CategoryUsers, dataset: "inventory.object_changes",
		presets: map[string][]string{"modified": {"Recently Modified Users"}, "deleted": {"Recently Deleted Users"}},
		columns: []string{"name", "sam_account_name", "domain", "dn", "change_kind", "attributes_changed", "observed_at", "basis"},
		filters: map[string][]string{"modified": {"change_kind", "object_kind", "observed_at"}, "deleted": {"change_kind", "object_kind", "observed_at"}},
		deviations: []string{"OU path is shown by the dn column (T-1041)", "Changed at and Deleted at are the observed time (Basis: observed): the dataset has no originating time yet",
			"credential-event, permissions-changed and membership change kinds, Restorable until and the Observed-at-versus-Changed-at pair wait for the DM-18 metadata ingest"}},
	{id: "grp-05", title: "Group changes", category: report.CategoryGroups, dataset: "inventory.object_changes",
		presets: map[string][]string{"modified": {"Recently Modified Groups"}, "deleted": {"Recently Deleted Groups"}},
		columns: []string{"name", "domain", "dn", "change_kind", "attributes_changed", "observed_at", "basis"},
		filters: map[string][]string{"modified": {"change_kind", "object_kind", "observed_at"}, "deleted": {"change_kind", "object_kind", "observed_at"}},
		deviations: []string{"OU path is shown by the dn column (T-1041)", "Changed at and Deleted at are the observed time (Basis: observed): the dataset has no originating time yet",
			"credential-event, permissions-changed and membership change kinds, Restorable until and the Observed-at-versus-Changed-at pair wait for the DM-18 metadata ingest"}},
	{id: "cmp-03", title: "Computer changes", category: report.CategoryComputers, dataset: "inventory.object_changes",
		presets: map[string][]string{"modified": {"Recently Modified Computers"}, "deleted": {"Recently Deleted Computers"}},
		columns: []string{"name", "sam_account_name", "domain", "dn", "change_kind", "attributes_changed", "observed_at", "basis"},
		filters: map[string][]string{"modified": {"change_kind", "object_kind", "observed_at"}, "deleted": {"change_kind", "object_kind", "observed_at"}},
		deviations: []string{"OU path is shown by the dn column (T-1041)", "Changed at and Deleted at are the observed time (Basis: observed): the dataset has no originating time yet",
			"credential-event, permissions-changed and membership change kinds, Restorable until and the Observed-at-versus-Changed-at pair wait for the DM-18 metadata ingest"}},
	{id: "ctc-02", title: "Contact changes", category: report.CategoryContacts, dataset: "inventory.object_changes",
		presets: map[string][]string{"modified": {"Recently Modified Contacts"}, "deleted": {"Recently Deleted Contacts"}},
		columns: []string{"name", "domain", "dn", "change_kind", "attributes_changed", "observed_at", "basis"},
		filters: map[string][]string{"modified": {"change_kind", "object_kind", "observed_at"}, "deleted": {"change_kind", "object_kind", "observed_at"}},
		deviations: []string{"OU path is shown by the dn column (T-1041)", "Changed at and Deleted at are the observed time (Basis: observed): the dataset has no originating time yet",
			"credential-event, permissions-changed and membership change kinds, Restorable until and the Observed-at-versus-Changed-at pair wait for the DM-18 metadata ingest"}},
	{id: "ou-02", title: "OU changes", category: report.CategoryOUs, dataset: "inventory.object_changes",
		presets: map[string][]string{"modified": {"Recently Modified OUs"}, "deleted": {}},
		columns: []string{"name", "domain", "dn", "change_kind", "attributes_changed", "observed_at", "basis"},
		filters: map[string][]string{"modified": {"change_kind", "object_kind", "observed_at"}, "deleted": {"change_kind", "object_kind", "observed_at"}},
		deviations: []string{"OU path is shown by the dn column (T-1041)", "Changed at and Deleted at are the observed time (Basis: observed): the dataset has no originating time yet",
			"credential-event, permissions-changed and membership change kinds, Restorable until and the Observed-at-versus-Changed-at pair wait for the DM-18 metadata ingest"}},
	// ---- batch 6 (T-1112)
	{id: "usr-07", title: "Sign-in and access settings", category: report.CategoryUsers, dataset: "inventory.users",
		presets: map[string][]string{"dialin_allow": {"Dial-in Allow Access"}, "dialin_deny": {"Dial-in Deny Access"}, "smartcard": {"Smart Card Enabled Users"},
			"logon_hours": {"Logon Hour Based Report"}},
		// Name, Logon name, Domain, OU path, Dial-in access, Status
		columns: []string{"display_name", "sam_account_name", "domain", "dn", "dialin_allowed", "enabled"},
		filters: map[string][]string{"dialin_allow": {"dialin_allowed"}, "dialin_deny": {"dialin_allowed"}, "smartcard": {"smartcard_required"}, "logon_hours": {"logon_hours_restricted"}},
		deviations: []string{"OU path is shown by the dn column (T-1041)", "Permitted hours is the 168-bit logon_hours text; the mode, days, hours and time-zone parameters wait for T-2206",
			"without-presets list only users whose sync observed the attribute as absent (read marker, T-2216); a denied attribute still looks absent until T-2220: header caveat user_attribute_absent_or_unread"}},
	{id: "usr-08", title: "Profile settings", category: report.CategoryUsers, dataset: "inventory.users",
		presets: map[string][]string{"photo_with": {"Photo Based Reports"}, "photo_without": nil, "script_with": {"Users With Logon Script"}, "script_without": {"Users Without Logon Script"}},
		// Name, Logon name, Domain, OU path, Has photo, Status
		columns:    []string{"display_name", "sam_account_name", "domain", "dn", "has_photo", "enabled"},
		filters:    map[string][]string{"photo_with": {"has_photo"}, "photo_without": {"has_photo"}, "script_with": {"logon_script"}, "script_without": {"logon_script"}},
		deviations: []string{"OU path is shown by the dn column (T-1041)", "without-presets list only users whose sync observed the attribute as absent (read marker, T-2216); a denied attribute still looks absent until T-2220: header caveat user_attribute_absent_or_unread"}},
	{id: "usr-09", title: "Skype for Business / Lync", category: report.CategoryUsers, dataset: "inventory.users",
		presets:    map[string][]string{"enabled": {"Skype for Business/Lync Enabled Users"}, "disabled": {"Skype for Business/Lync Disabled Users"}},
		columns:    []string{"display_name", "sam_account_name", "domain", "dn", "skype_enabled", "enabled"},
		filters:    map[string][]string{"enabled": {"skype_enabled"}, "disabled": {"skype_enabled"}},
		deviations: []string{"OU path is shown by the dn column (T-1041)", "the 'Schema extension not present' header waits for schema detection (T-2207): header caveat skype_schema_not_checked"}},
	{id: "usr-11", title: "Attribute completeness", category: report.CategoryUsers, dataset: "inventory.users",
		presets: map[string][]string{"empty_mail": {"Users With Empty Attributes"}, "empty_employee_id": nil, "empty_department": nil, "empty_title": nil, "empty_company": nil,
			"empty_telephone_number": nil, "empty_mobile": nil, "empty_description": nil, "empty_manager": nil},
		columns: []string{"display_name", "sam_account_name", "domain", "dn", "mail", "enabled"},
		filters: map[string][]string{"empty_mail": {"mail"}, "empty_employee_id": {"employee_id"}, "empty_department": {"department"}, "empty_title": {"title"}, "empty_company": {"company"},
			"empty_telephone_number": {"telephone_number"}, "empty_mobile": {"mobile"}, "empty_description": {"description"}, "empty_manager": {"manager"}},
		deviations: []string{"OU path is shown by the dn column (T-1041)", "one preset per attribute of the closed list instead of a picker, and no any/all of several (T-2209)",
			"Users With Duplicate Attributes is a pending crosswalk name until the engine has a duplicate count (T-2205)", "display name is not in the list yet: it has no stored empty state"}},
	// ---- batch 7 (T-1113)
	{id: "usr-12", title: "Managers", category: report.CategoryUsers, dataset: "inventory.users",
		presets: map[string][]string{"all_managers": {"All Managers"}, "manager_based": {"Manager Based Users"}},
		// Name, Logon name, Domain, OU path, Direct reports (n), Status
		columns: []string{"display_name", "sam_account_name", "domain", "dn", "direct_reports", "enabled"},
		filters: map[string][]string{"all_managers": {"direct_reports"}, "manager_based": nil}, subject: "user:manager_guid", subjectPreset: "manager_based",
		deviations: []string{"OU path is shown by the dn column (T-1041)", "Manager Based Users shows the manager's name in place of the direct-report count",
			"direct reports only: indirect reports wait for a later enhancement (manager chains may cycle)"}},
	{id: "usr-13", title: "Users in more than one group", category: report.CategoryUsers, dataset: "inventory.users",
		presets: map[string][]string{"more_than_one": {"Users in More than One Group"}, "with_primary": nil, "effective": nil},
		// Name, Logon name, Domain, OU path, Groups (n), Member of (list), Status
		columns: []string{"display_name", "sam_account_name", "domain", "dn", "group_count", "enabled"},
		filters: map[string][]string{"more_than_one": {"group_count"}, "with_primary": {"group_count_with_primary"}, "effective": {"group_count_effective"}},
		deviations: []string{"OU path is shown by the dn column (T-1041)", "the two switches are presets: primary group counted, and nested groups plus the primary group counted (nested without the primary group is not offered)",
			"the Member of list (first 5 with +n) is not a column yet: Groups for Users (GRP-03) lists the groups of the users named (follow-up ticket)"}},
	{id: "grp-06", title: "Users only in Domain Users", category: report.CategoryGroups, dataset: "inventory.users",
		presets: map[string][]string{"only_domain_users": {"Users Only Members of Domain Users Group"}},
		// Name, Logon name, Domain, OU path, Primary group, Created, Last logon (replicated), Status
		columns:    []string{"display_name", "sam_account_name", "domain", "dn", "primary_group", "when_created", "last_logon_timestamp", "enabled"},
		filters:    map[string][]string{"only_domain_users": {"only_primary_group", "primary_group_id"}},
		deviations: []string{"OU path is shown by the dn column (T-1041)", "the header listing the domains covered is the covered_domains caveat"}},
	{id: "cmp-04", title: "Computers with duplicate attributes", category: report.CategoryComputers, dataset: "inventory.computers",
		presets: map[string][]string{"dns_host_name": {"Computers with Duplicate Attributes"}},
		// Name, DNS name, Domain, OU path, the chosen value, Duplicate count, Status, Created
		columns: []string{"name", "dns_host_name", "domain", "dn", "dns_host_name_count", "enabled", "when_created"},
		filters: map[string][]string{"dns_host_name": {"dns_host_name_count"}},
		deviations: []string{"OU path is shown by the dn column (T-1041)", "the chosen value and the DNS name are the same column for the DNS host name choice",
			"the service principal name choice waits for the stored SPN values (follow-up ticket): the sync keeps only whether an SPN exists"}},
	{id: "grp-01", title: "Groups", category: report.CategoryGroups, dataset: "inventory.groups",
		presets: map[string][]string{"all": {"All Groups"}, "security": {"Security Groups"}, "distribution": {"Distribution Groups"}, "type_scope": {"Group Type and Scope"},
			"no_members": {"Groups Without Members"}, "managed": {"Managed Groups"}, "unmanaged": {"Unmanaged Groups"}, "top": {"Top N Big Groups"},
			"recently_created": {"Recently Created Groups"}},
		// Name, Domain, OU path, Type, Scope, Direct members, Effective members, Managed by, Created
		columns: []string{"name", "domain", "dn", "group_type", "group_scope", "direct_members", "effective_members", "managed_by", "when_created"},
		filters: map[string][]string{"all": nil, "security": {"group_type"}, "distribution": {"group_type"}, "type_scope": nil, "no_members": {"has_members"},
			"managed": {"has_manager"}, "unmanaged": {"has_manager"}, "top": nil, "recently_created": {"when_created"}},
		deviations: []string{"OU path is shown by the dn column (T-1041)"}},
	{id: "grp-02", title: "Group members", category: report.CategoryGroups, dataset: "inventory.group_members",
		presets: map[string][]string{"members": {"Group Members"}, "detailed": {"Detailed Group Members"}, "users": {"Users in Groups"}},
		// Group, Member, Member type, Domain, OU path, Status, Membership kind, Via
		columns: []string{"group_name", "member_name", "member_kind", "member_domain", "member_dn", "member_enabled", "edge_kind", "via_path", "finding"},
		filters: map[string][]string{"members": {"depth"}, "detailed": nil, "users": {"finding", "member_kind"}},
		subject: "group:group_guid",
		deviations: []string{"OU path is shown by the member's dn column (T-1041)", "adds the Finding column: a cycle, a group too large to expand and a nesting cut are rows that need their sentence (spec 6.6)",
			"Users in Groups also lists the finding rows, so a user-only list is never silently incomplete"}},
	{id: "grp-03", title: "Groups for users", category: report.CategoryGroups, dataset: "inventory.group_members",
		presets: map[string][]string{"groups_for_users": {"Groups for Users"}},
		// User, Group, Group type, Group scope, Membership kind, Via
		columns: []string{"member_name", "group_name", "group_type", "group_scope", "edge_kind", "via_path"},
		filters: map[string][]string{"groups_for_users": nil}, subject: "user:member_guid",
		deviations: []string{"the effective, primary-group-inclusive rule is the dataset's: every closure row of the user"}},
	{id: "grp-04", title: "Not in any group", category: report.CategoryGroups, dataset: "inventory.principals",
		presets: map[string][]string{"users": {"Users Not in Groups"}, "computers": {"Computers Not in Groups"}},
		// Name, Domain, OU path, Primary group, Status, Created, Last logon (replicated)
		columns: []string{"name", "domain", "dn", "primary_group", "enabled", "when_created", "last_logon_timestamp"},
		filters: map[string][]string{"users": {"in_other_groups", "object_kind"}, "computers": {"in_other_groups", "object_kind"}},
		deviations: []string{"the dataset is inventory.principals (users and computers in one registered dataset) because a definition holds one dataset and the preset chooses the kind",
			"OU path is shown by the dn column (T-1041)"}},
	{id: "cmp-01", title: "Computers", category: report.CategoryComputers, dataset: "inventory.computers",
		presets: map[string][]string{"all": {"All computers"}, "enabled": {"Enabled Computers"}, "disabled": {"Disabled Computers"}, "workstation": {"Workstation Computers"},
			"domain_controller": {"Domain Controllers"}, "delegation": {"Computers Trusted for Delegation"}, "os": {"OS based computers"}, "recently_created": {"Recently Created Computers"}},
		// Name, DNS name, Domain, OU path, Type, Operating system, OS version, Status, Delegation, Created
		columns: []string{"name", "dns_host_name", "domain", "dn", "computer_type", "operating_system", "operating_system_version", "enabled", "delegation", "when_created"},
		filters: map[string][]string{"all": nil, "enabled": {"enabled"}, "disabled": {"enabled"}, "workstation": {"computer_type"}, "domain_controller": {"computer_type"},
			"delegation": {"delegation"}, "os": {"operating_system"}, "recently_created": {"when_created"}},
		deviations: []string{"OU path is shown by the dn column (T-1041)",
			"OS based computers lists the computers that report an operating system, grouped by it; narrowing to one name is the grid filter (a text parameter kind does not exist)"}},
	{id: "cmp-02", title: "Computer activity", category: report.CategoryComputers, dataset: "inventory.computers",
		presets: map[string][]string{"inactive": {"Inactive computers"}, "active": {"Active Computers"}},
		// Name, DNS name, Domain, OU path, Operating system, Last activity, Activity source, Days since, Status, Created
		columns:    []string{"name", "dns_host_name", "domain", "dn", "operating_system", "last_activity", "activity_source", "days_since_activity", "enabled", "when_created"},
		filters:    map[string][]string{"inactive": {"enabled", "last_activity"}, "active": {"last_activity"}},
		deviations: []string{"OU path is shown by the dn column (T-1041)", "gMSA objects are counted in the header; cluster objects wait for the servicePrincipalName values (follow-up ticket)"}},
	{id: "ou-01", title: "Organizational units", category: report.CategoryOUs, dataset: "inventory.ous",
		presets: map[string][]string{"all": {"All OUs"}, "empty": {"Empty OUs"}, "users_only": {"Users-Only OUs"}, "computers_only": {"Computers-Only OUs"}, "recently_created": {"Recently Created OUs"}},
		// Name, Domain, Path, Users, Computers, Groups, Other objects, Objects in subtree, Created
		columns: []string{"name", "domain", "dn", "subtree_users", "subtree_computers", "subtree_groups", "subtree_other", "subtree_objects", "when_created"},
		filters: map[string][]string{"all": nil, "empty": {"subtree_computers", "subtree_groups", "subtree_other", "subtree_users"},
			"users_only": {"subtree_computers", "subtree_groups", "subtree_other", "subtree_users"}, "computers_only": {"subtree_computers", "subtree_groups", "subtree_other", "subtree_users"},
			"recently_created": {"when_created"}},
		deviations: []string{"Users, Computers, Groups and Other count the whole subtree, the same set the Empty, Users-only and Computers-only filters test"}},
	{id: "ctc-01", title: "Contacts", category: report.CategoryContacts, dataset: "inventory.contacts",
		presets: map[string][]string{"all": {"All Contacts"}, "mail_enabled": {"Mail Enabled Contacts"}, "recently_created": {"Recently Created Contacts"}},
		// Name, E-mail, Domain, OU path, Created
		columns:    []string{"name", "mail", "domain", "dn", "when_created"},
		filters:    map[string][]string{"all": nil, "mail_enabled": {"mail"}, "recently_created": {"when_created"}},
		deviations: []string{"OU path is shown by the dn column (T-1041)"}},
}

// reports_library_matches_spec (AC-01): each batch-1 report has the ID, category, dataset, presets and
// default columns of the 6.2 row.
func Test_reports_library_matches_spec(t *testing.T) {
	l := shipped(t)
	items := l.List()
	// 16 reports in the spec; USR-04 and PWD-03 are the per-DC pair (B8, T-0971).
	if len(items) != len(specRows) {
		t.Fatalf("library lists %d reports, want %d", len(items), len(specRows))
	}
	byID := map[string]report.Definition{}
	for _, it := range items {
		byID[string(it.Def.ID)] = it.Def
	}
	for _, row := range specRows {
		d, ok := byID[row.id]
		if !ok {
			t.Errorf("%s is not in the library", row.id)
			continue
		}
		if d.Title != row.title || d.Category != row.category || d.Dataset != row.dataset || d.Version != max(row.version, 1) {
			t.Errorf("%s: got %s %q %s %s v%d", row.id, d.ID, d.Title, d.Category, d.Dataset, d.Version)
		}
		if got := d.Columns; !slices.Equal(got, toCols(row.columns)) {
			t.Errorf("%s: columns %v, want %v", row.id, got, row.columns)
		}
		if len(d.Presets) != len(row.presets) {
			t.Errorf("%s: %d presets, want %d", row.id, len(d.Presets), len(row.presets))
		}
		for pid, names := range row.presets {
			p, ok := d.Preset(pid)
			if !ok || !slices.Equal(p.Names, names) {
				t.Errorf("%s/%s: names %v, want %v", row.id, pid, p.Names, names)
			}
			if row.filters != nil {
				want, stated := row.filters[pid]
				if !stated {
					t.Errorf("%s/%s: the spec row states no filter columns for this preset", row.id, pid)
				}
				// The read-state guard (T-2216, T-1112 AC2) is not a spec filter column: it only keeps a
				// user whose attribute was never read from being listed as lacking it.
				got := slices.DeleteFunc(filterColumns(p.Where), func(c string) bool { return strings.HasSuffix(c, "_read_state") })
				if !slices.Equal(got, want) {
					t.Errorf("%s/%s: the filter reads %v, the spec row says %v", row.id, pid, got, want)
				}
			}
			wantSubject := row.subject
			if row.subjectPreset != "" && row.subjectPreset != pid {
				wantSubject = ""
			}
			switch {
			case wantSubject == "" && p.Requires != nil:
				t.Errorf("%s/%s requires subjects", row.id, pid)
			case wantSubject != "" && (p.Requires == nil || p.Requires.Kind+":"+string(p.Requires.Column) != wantSubject):
				t.Errorf("%s/%s: subjects %+v, want %s", row.id, pid, p.Requires, wantSubject)
			}
		}
	}
	// The crosswalk answers every ME name of 6.2: 54.
	if n := len(l.Names()); n != 80 {
		t.Errorf("crosswalk lists %d names, spec 6.2 says 54 plus the second slice (1 PWD-04, 9 batch 5, 11 batch 6, 5 batch 7)", n)
	}
}

// filterColumns lists, sorted and once each, the columns an expression reads.
func filterColumns(e report.Expr) []string {
	set := map[string]bool{}
	var walk func(report.Expr)
	walk = func(e report.Expr) {
		switch x := e.(type) {
		case report.And:
			for _, t := range x.Terms {
				walk(t)
			}
		case report.Or:
			for _, t := range x.Terms {
				walk(t)
			}
		case report.Not:
			walk(x.Term)
		case report.Cmp:
			set[string(x.Column)] = true
		}
	}
	if e != nil {
		walk(e)
	}
	var out []string
	for c := range set {
		out = append(out, c)
	}
	slices.Sort(out)
	return out
}

func toCols(s []string) []report.ColumnID {
	out := make([]report.ColumnID, len(s))
	for i, c := range s {
		out[i] = report.ColumnID(c)
	}
	return out
}

// Default filters of 6.2/6.4/6.7 and the E2 and AC-16 rules, read from the definitions.
func Test_reports_library_default_filters(t *testing.T) {
	l := shipped(t)
	d3, _ := l.Definition("usr-03", 0)
	p, _ := d3.Def.Preset("") // the default preset opens without Generate (FR-04)
	if p.ID != "inactive" {
		t.Fatalf("default preset of usr-03 is %s", p.ID)
	}
	var svc, sync *report.HiddenGroup
	for i := range p.Hidden {
		switch p.Hidden[i].ID {
		case "service_accounts":
			svc = &p.Hidden[i]
		case "sync_off":
			sync = &p.Hidden[i]
		}
	}
	if svc == nil || svc.Locked || sync == nil || !sync.Locked {
		t.Fatalf("hidden groups: service %+v, sync %+v", svc, sync)
	}
	// 90 days default, 30-day floor (spec 6.4).
	for _, c := range []struct {
		days int64
		code report.Code
	}{{29, report.CodeBelowFloor}, {7, report.CodeBelowFloor}} {
		_, err := report.Resolve(d3.Def, "inactive", report.RunParams{Params: map[string]report.ParamValue{"days": report.DaysP(c.days)}}, d3.Dataset)
		if got, _ := report.CodeOf(err); got != c.code {
			t.Errorf("days=%d: %v, want %s", c.days, err, c.code)
		}
	}
	if _, err := report.Resolve(d3.Def, "inactive", report.RunParams{Params: map[string]report.ParamValue{"days": report.DaysP(30)}}, d3.Dataset); err != nil {
		t.Errorf("days=30: %v", err)
	}
	// AC-16: the sync-off group cannot be shown; the service-account group can.
	if _, err := report.Resolve(d3.Def, "inactive", report.RunParams{ShowHidden: []string{"sync_off"}}, d3.Dataset); err == nil {
		t.Error("sync_off was shown")
	}
	q, err := report.Resolve(d3.Def, "inactive", report.RunParams{ShowHidden: []string{"service_accounts"}}, d3.Dataset)
	if err != nil || len(q.Hidden) != 3 || q.Hidden[0].ID != "sync_off" || !q.Hidden[1].Listed || !q.Hidden[2].Listed {
		t.Errorf("show service accounts: %v %+v", err, q.Hidden)
	}
}

// reports_search_by_me_name (AC-02).
func Test_reports_search_by_me_name(t *testing.T) {
	l := shipped(t)
	m, ok := l.Resolve("Recently Logged on Users")
	if !ok || m.Report != "usr-03" || m.Preset != "recent" || !m.Available || !slices.Equal(m.AlsoKnownAs, []string{"Recently Logged on Users"}) {
		t.Fatalf("resolve: %+v", m)
	}
	hits := l.Search("recently logged on users", 5)
	if len(hits) == 0 || hits[0].Report != "usr-03" || hits[0].Preset != "recent" || hits[0].Score != 100 {
		t.Fatalf("search: %+v", hits)
	}
	// Spelling does not matter: ME writes Locked-Out Users in one place.
	for _, q := range []string{"Locked-Out Users", "locked out users", "  LOCKED-out   users "} {
		if m, ok := l.Resolve(q); !ok || m.Report != "usr-05" || m.Preset != "locked_out" {
			t.Errorf("%q: %+v", q, m)
		}
	}
	// A prefix and a title finds the report; the title hit opens the default preset.
	if h := l.Search("logon act", 5); len(h) == 0 || h[0].Report != "usr-03" || h[0].Name != "" || h[0].Preset != "inactive" {
		t.Errorf("title search: %+v", h)
	}
	// Names of reports that ship later still answer, honestly (USR-04 shipped with T-0971).
	if m, ok := l.Resolve("Real Last Logon"); !ok || m.Report != "usr-04" || !m.Available || m.Preset != "real" {
		t.Errorf("per-DC report: %+v", m)
	}
	// A shipped report whose preset waits for data says why.
	if m, ok := l.Resolve("Users Without Managers"); !ok || m.Report != "usr-01" || !m.Available || m.Preset != "without_manager" || m.Pending != "" {
		t.Errorf("pending: %+v", m)
	}
	if _, ok := l.Resolve("nonsense"); ok {
		t.Error("resolved nonsense")
	}
	if len(l.Search("   ", 5)) != 0 || len(l.Search("zzzzzz", 5)) != 0 {
		t.Error("empty results expected")
	}
	// Every name in the crosswalk resolves to itself.
	for _, n := range l.Names() {
		if m, ok := l.Resolve(n); !ok || m.Name != n {
			t.Errorf("%q does not resolve to itself: %+v", n, m)
		}
	}
}

// AC-03: a shipped definition is immutable. The loader refuses an edited file, an unlisted file and a
// removed one; the catalogue answers by (ID, version) with the file's SHA-256 so a run can record it.
func Test_reports_library_is_immutable(t *testing.T) {
	reg := registry(t)
	opt := library.Options{Datasets: inventory.Datasets(), Registry: reg}
	fresh := func() fstest.MapFS {
		m := fstest.MapFS{}
		files, err := fs.Glob(library.Shipped(), "*.json")
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range append(files, "LOCK", "crosswalk.tsv") {
			b, err := fsReadFile(n)
			if err != nil {
				t.Fatal(err)
			}
			m[n] = &fstest.MapFile{Data: b}
		}
		return m
	}
	if _, err := library.Load(fresh(), opt); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	// T-1485 shipped usr-03 v2 (it keeps dn); T-1478's OU-path swap is v3, so v2 stays as it was shipped.
	v2, _ := fsReadFile("usr-03.v2.json")
	if got := fmt.Sprintf("%x", sha256.Sum256(v2)); got != "2748a01dd4bcee3e27b91482d42fd0ef2af52ca6bc24cb9c7602315959315460" || !strings.Contains(string(v2), `"dn"`) {
		t.Errorf("usr-03 v2 changed after it shipped: %s", got)
	}
	edit := fresh()
	edit["usr-01.v1.json"].Data = append(edit["usr-01.v1.json"].Data, ' ')
	if _, err := library.Load(edit, opt); err == nil || !strings.Contains(err.Error(), "changed since it was locked") {
		t.Errorf("edited file: %v", err)
	}
	unlisted := fresh()
	unlisted["usr-04.v2.json"] = &fstest.MapFile{Data: unlisted["usr-04.v1.json"].Data}
	if _, err := library.Load(unlisted, opt); err == nil || !strings.Contains(err.Error(), "not listed in LOCK") {
		t.Errorf("unlisted file: %v", err)
	}
	gone := fresh()
	delete(gone, "usr-05.v1.json")
	if _, err := library.Load(gone, opt); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Errorf("removed file: %v", err)
	}
	noLock := fresh()
	delete(noLock, "LOCK")
	if _, err := library.Load(noLock, opt); err == nil {
		t.Error("no LOCK")
	}
	l := shipped(t)
	d, ok := l.Definition("usr-02", 1)
	d0, _ := l.Definition("usr-02", 0)
	d2, _ := l.Definition("usr-02", 2)
	// v1 stays as shipped (the dn column); the newest is v2 (T-1478).
	if !ok || d.Def.Version != 1 || d2.Def.Version != 2 || d2.SHA256 != d0.SHA256 || d.SHA256 == d0.SHA256 || d.SHA256 == ([32]byte{}) ||
		!slices.Contains(d.Def.Columns, "dn") || slices.Contains(d.Def.Columns, "ou_path") {
		t.Errorf("definition: %+v", d)
	}
	for _, c := range []struct {
		id string
		v  int
	}{{"usr-02", 3}, {"usr-04", 2}, {"usr-02", -1}, {"nope", 0}, {"USR-02", 0}} {
		if _, ok := l.Definition(c.id, c.v); ok {
			t.Errorf("Definition(%q, %d) found", c.id, c.v)
		}
	}
}

// A strict decoder: an unknown member, a wrong file name and a column the dataset lacks stop start-up.
func Test_reports_library_refuses_broken_definitions(t *testing.T) {
	good, _ := fsReadFile("usr-05.v1.json")
	cases := map[string]func(string) string{
		"unknown member":  func(s string) string { return strings.Replace(s, `"version": 1,`, `"version": 1, "sql": "x",`, 1) },
		"unknown column":  func(s string) string { return strings.Replace(s, `"policy_source"`, `"password_hash"`, 1) },
		"unknown dataset": func(s string) string { return strings.Replace(s, `inventory.users`, `inventory.nothing`, 1) },
		"wrong version":   func(s string) string { return strings.Replace(s, `"version": 1,`, `"version": 2,`, 1) },
		"bad operator":    func(s string) string { return strings.Replace(s, `"op": "eq"`, `"op": "regex"`, 1) },
	}
	for name, mutate := range cases {
		body := []byte(mutate(string(good)))
		m := fstest.MapFS{
			"usr-05.v1.json": &fstest.MapFile{Data: body},
			"crosswalk.tsv":  &fstest.MapFile{Data: []byte("Locked-out Users\tusr-05\tLocked-out users\tlocked_out\t\n")},
		}
		m["LOCK"] = &fstest.MapFile{Data: []byte(lockOf("usr-05.v1.json", body))}
		if _, err := library.Load(m, library.Options{Datasets: inventory.Datasets(), Registry: registry(t)}); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
}

// The crosswalk and the presets must agree, both ways.
func Test_reports_library_crosswalk_must_match_presets(t *testing.T) {
	good, _ := fsReadFile("usr-05.v1.json")
	lock := lockOf("usr-05.v1.json", good)
	for name, tsv := range map[string]string{
		"preset name missing from crosswalk": "Other Name\tusr-05\tLocked-out users\tlocked_out\t\n",
		"unknown preset":                     "Locked-out Users\tusr-05\tLocked-out users\tnope\t\n",
		"wrong title":                        "Locked-out Users\tusr-05\tLocked Out\tlocked_out\t\n",
		"duplicate name":                     "Locked-out Users\tusr-05\tLocked-out users\tlocked_out\t\nLocked-Out Users\tusr-05\tLocked-out users\tlocked_out\t\n",
		"unshipped with a preset":            "Locked-out Users\tusr-05\tLocked-out users\tlocked_out\t\nSome Name\tusr-99\tSome title\tsome\t\n",
	} {
		m := fstest.MapFS{"usr-05.v1.json": {Data: good}, "LOCK": {Data: []byte(lock)}, "crosswalk.tsv": {Data: []byte(tsv)}}
		if _, err := library.Load(m, library.Options{Datasets: inventory.Datasets(), Registry: registry(t)}); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
}

// AC-S05 (T-1107): PWD-04 filters on the stored inventory.users state only. It has no per-DC stage, so no
// descriptor is read when it runs, and the filter reads nothing but password_change_right.
func Test_reports_library_pwd04_reads_the_stored_state_only(t *testing.T) {
	d, ok := shipped(t).Definition("pwd-04", 0)
	if !ok {
		t.Fatal("pwd-04 is not in the library")
	}
	if d.Def.PerDC != nil {
		t.Error("pwd-04 has a per-DC stage: a descriptor would be read at run time")
	}
	for _, p := range d.Def.Presets {
		if got := filterColumns(p.Where); !slices.Equal(got, []string{"password_change_right"}) {
			t.Errorf("preset %s filters on %v, want only password_change_right", p.ID, got)
		}
		var nc *report.HiddenGroup
		for i := range p.Hidden {
			if p.Hidden[i].ID == "not_confirmed" {
				nc = &p.Hidden[i]
			}
		}
		if nc == nil || !nc.Locked {
			t.Errorf("preset %s has no locked not_confirmed group: unreadable users would not be counted", p.ID)
		}
	}
}

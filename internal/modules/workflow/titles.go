package workflow

import (
	"slices"
	"strings"
)

// actionTitles names each Action as people read it. An Action's Descriptor carries no title, so the names
// of the kinds a Request can have are kept here, where the API encodes them.
var actionTitles = map[string]string{
	"ad.computer.resetAccount":               "Reset computer account",
	"ad.group.addMember":                     "Add group member",
	"ad.group.nestGroup":                     "Nest group",
	"ad.group.removeMember":                  "Remove group member",
	"ad.user.create":                         "Create user",
	"ad.user.delete":                         "Delete user",
	"ad.user.disable":                        "Disable user",
	"ad.user.enable":                         "Enable user",
	"ad.user.move":                           "Move user",
	"ad.user.rename":                         "Rename user",
	"ad.user.resetPassword":                  "Reset password",
	"ad.user.restore":                        "Restore deleted user",
	"ad.user.unlock":                         "Unlock account",
	"ad.user.update":                         "Change user",
	"agentfleet.keyset.rotate":               "Rotate agent signing keys",
	"agentfleet.policy.edit":                 "Change agent policy",
	"compliance.hold.release":                "Release legal hold",
	"compliance.hold.set":                    "Set legal hold",
	"connections.connection.create":          "Add directory connection",
	"connections.connector_token.issue":      "Issue connector token",
	"connections.correlation.reconfirm":      "Reconfirm account correlation",
	"connections.hybrid_link.confirm":        "Confirm hybrid link",
	"connections.hybrid_link.declare":        "Declare hybrid link",
	"connections.hybrid_link.remove":         "Remove hybrid link",
	"connections.mass_delete.acknowledge":    "Acknowledge mass deletion",
	"connections.tier0_override.acknowledge": "Acknowledge Tier-0 override",
	"delegation.assignment.grant":            "Grant role",
	"delegation.assignment.revoke":           "Revoke role",
	"delegation.role.create":                 "Create role",
	"delegation.role.update":                 "Change role",
	"inventory.tier0_designation.set":        "Set Tier-0 designation",
	"migration.fidelity.record":              "Record migration fidelity",
	"migration.job.abort":                    "Abort migration job",
	"migration.job.submit":                   "Submit migration job",
	"migration.project.create":               "Create migration project",
	"notify.settings.credentials.set":        "Set mail server sign-in",
	"notify.settings.update":                 "Change mail settings",
	"reports.retention.set":                  "Change report retention",
	"reports.schedule.create":                "Create report schedule",
	"reports.schedule.delete":                "Delete report schedule",
	"reports.schedule.pause":                 "Pause report schedule",
	"reports.schedule.reassign":              "Reassign report schedule",
	"reports.schedule.restore":               "Restore report schedule",
	"reports.schedule.resume":                "Resume report schedule",
	"reports.schedule.update":                "Change report schedule",
}

// actionTitle is the title of an Action; one without a title here is shown by its id, never a guess.
func actionTitle(id string) string {
	if t, ok := actionTitles[id]; ok {
		return t
	}
	return id
}

// kindsTitled lists the Action ids whose title holds text, so a search for the kind on screen finds it.
func kindsTitled(text string) []string {
	out := []string{}
	for id, t := range actionTitles {
		if strings.Contains(strings.ToLower(t), strings.ToLower(text)) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

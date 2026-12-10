// Package confine is the launcher stage of a confined child process (ADR-0002 parser-process amendment):
// the half of the Linux sandbox that has to run inside the new namespaces, before the child's own binary.
// The parent (the importer's parser host) re-executes itself with StageArg in new user, pid, network,
// mount, IPC and UTS namespaces and its cgroup; Stage confines that process and executes the child.
// Windows confines a child from outside at its creation, so there Stage does nothing.
package confine

// StageArg, as the first argument, selects the launcher stage; the second is the child binary's path.
const StageArg = "activediq-confine"

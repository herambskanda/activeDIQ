// Package connector is the root of the connector (blueprint §5.3): the only place that imports
// directory protocol and Graph libraries and the only place that unseals directory credentials
// (ADR-0002 rule 3). Subpackages: tier0 (computed tier0 set; Entra half E1-E5), graph (read-only
// Microsoft Graph client, app-only certificate auth), credential (DM-11 port: the tenant on a job's
// context selects its Entra certificate and builds the only product graph client), graph/graphtest (in-process fake Graph for
// tests), rights (the VerifyConnection rights check: AD half, threat-model §6.5, with the shrink
// baseline; Entra half: §6.6) and write (the Plan/Apply handlers, the write gate and the
// independent Tier-0 guard, contract §8; no write call may exist in this tree outside write/ops).
package connector

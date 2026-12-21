package directory

import (
	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
)

// Services is the set of directory services handed to every server module: the inventory's read
// API, the connector client, and the connection registry with its credential port (ADR-0003
// rule 4).
//
// It grows one field per directory service, never per
// module: a field's type must be declared in a directory package listed in the blueprint
// catalogue (§5.2). Because this package is a directory service for the import matrix, agent
// modules and the connector can never import it.
type Services struct {
	// Connection is the connection registry (DM-10), the only writer of connections.
	Connection *connection.Registry
	// Lifecycle is the verify and activate service, bound after Boot (it needs the sync kernel).
	Lifecycle *connection.LateService
	// Credentials binds a new connection to its credential row; the composition root implements it over
	// the sealed store, which modules cannot import. Nil refuses a create.
	Credentials connection.CredentialRefs
	// Roots reads a candidate managed root live (connections module). Nil until the composition root
	// wires a connector transport; every root is then refused.
	Roots connection.RootProbe
	// Inventory is the read API over the collected store (sync watermarks, freshness). Nil until wired.
	Inventory *inventory.Reader
	// AccountReader and AccountWriter are the connector's account read and write halves (ad module).
	// Nil until the composition root wires a connector transport; the ad Actions then refuse every
	// Plan and Apply instead of running without the directory.
	AccountReader client.AccountReader
	AccountWriter client.AccountWriter
	// ObjectReader is the live object read of the user lifecycle Actions (ad module); the writes go
	// through AccountWriter. Nil until wired, and the Actions then refuse every Plan.
	ObjectReader client.ObjectReader
	// Source is the connector endpoint source and Reads the live object read over it (directory module:
	// user search). Nil until the composition root wires a connector transport; the module then mounts no
	// routes.
	Source client.ConnectorSource
	Reads  client.Reads
	// PerDC is the per-DC read and DC count of the per-DC reports (USR-04, PWD-03); the reports module
	// sets run.Service.PerDC and PerDCDCs from it. Nil until wired; a per-DC run then fails
	// connection_unavailable.
	PerDC *client.ConnectorPerDC
}

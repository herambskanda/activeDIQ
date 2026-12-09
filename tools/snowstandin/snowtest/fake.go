// Package snowtest is a local stand-in for the part of ServiceNow the ITSM adapter calls (spec e2-10 section 6b).
// It is NOT ServiceNow: every shape it answers is assumed until a recorded contract run proves it. It answers only
// the endpoints, parameters, operators and fields listed there; anything else is a 400 unsupported_by_standin, so
// the adapter cannot drift onto behaviour the stand-in never offered. Not shipped: tests import it, and
// tools/snowstandin serves it for the lab (fitness case itsm_standin_not_shipped).
package snowtest

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sync"
	"time"
)

// Label names the stand-in wherever a person can see it (AC-38).
const Label = "Local stand-in for ServiceNow, not ServiceNow"

// TimeLayout is the sys_updated_on layout, UTC, second granularity (unverified, contract checks C3 and C10).
const TimeLayout = "2006-01-02 15:04:05"

// IntegrationUser is what sys_updated_by reads after a PATCH made with the OAuth client.
const IntegrationUser = "standin.integration"

// User is a sys_user record.
type User struct {
	SysID          string `json:"sys_id"`
	UserName       string `json:"user_name"`
	Email          string `json:"email"`
	EmployeeNumber string `json:"employee_number"`
}

// CatalogItem is a sc_cat_item record.
type CatalogItem struct {
	SysID  string `json:"sys_id"`
	Name   string `json:"name"`
	Active bool   `json:"active"`
}

// Variable types a catalog variable can have in the stand-in.
const (
	VarString    = "string"
	VarReference = "reference"
	VarChoice    = "choice"
	VarBoolean   = "boolean"
	VarMultiRow  = "multi_row"
)

// varTypeCodes are the item_option_new.type codes served (unverified, contract check C4).
var varTypeCodes = map[string]string{VarString: "6", VarReference: "8", VarChoice: "5", VarBoolean: "7", VarMultiRow: "multi_row"}

// Variable is one catalog variable answer. Display is the choice label or the referenced record's name.
type Variable struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Value   string `json:"value"`
	Display string `json:"display"`
}

// Ticket is a catalog request item (sc_req_item) with its parent request's requested_for and its variables.
type Ticket struct {
	SysID        string     `json:"sys_id"`
	Number       string     `json:"number"`
	CatItem      string     `json:"cat_item"`
	Request      string     `json:"request"`
	RequestedFor string     `json:"requested_for"`
	OpenedBy     string     `json:"opened_by"`
	State        string     `json:"state"`
	Approval     string     `json:"approval"`
	Active       bool       `json:"active"`
	Variables    []Variable `json:"variables"`
	UpdatedOn    time.Time  `json:"updated_on"`
	UpdatedBy    string     `json:"updated_by"`
}

// JournalEntry is one work note.
type JournalEntry struct {
	At   time.Time `json:"at"`
	By   string    `json:"by"`
	Text string    `json:"text"`
}

// states are the sc_req_item state values a PATCH may set (unverified, contract check C7).
var states = []string{"-5", "1", "2", "3", "4", "7"}

var sysIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Fake holds the stand-in's records. All methods are safe for concurrent use.
type Fake struct {
	mu       sync.Mutex
	clientID string
	secret   string

	revoked  bool
	tokenTTL time.Duration
	fixed    time.Time // zero: the wall clock
	tokens   map[string]time.Time
	faults   []*Fault

	users   map[string]User
	catalog map[string]CatalogItem
	tickets map[string]*Ticket
	journal map[string][]JournalEntry
	numbers int
}

// New returns an empty stand-in that accepts one OAuth client.
func New(clientID, secret string) *Fake {
	f := &Fake{clientID: clientID, secret: secret}
	f.reset()
	return f
}

// Reset drops every record, token and fault, restores the client and returns to the wall clock.
func (f *Fake) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reset()
}

func (f *Fake) reset() {
	f.revoked, f.tokenTTL, f.fixed, f.numbers, f.faults = false, 30*time.Minute, time.Time{}, 0, nil
	f.tokens = map[string]time.Time{}
	f.users, f.catalog = map[string]User{}, map[string]CatalogItem{}
	f.tickets, f.journal = map[string]*Ticket{}, map[string][]JournalEntry{}
}

func (f *Fake) now() time.Time {
	if f.fixed.IsZero() {
		return time.Now().UTC().Truncate(time.Second)
	}
	return f.fixed
}

// SetClock freezes the stand-in clock at t.
func (f *Fake) SetClock(t time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fixed = t.UTC().Truncate(time.Second)
}

// Advance moves the stand-in clock forward and leaves it frozen.
func (f *Fake) Advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fixed = f.now().Add(d).Truncate(time.Second)
}

// Now reads the stand-in clock.
func (f *Fake) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now()
}

// SetTokenTTL sets the lifetime of tokens issued from now on.
func (f *Fake) SetTokenTTL(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokenTTL = d
}

// RevokeClient revokes the OAuth client and every token issued to it.
func (f *Fake) RevokeClient() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked, f.tokens = true, map[string]time.Time{}
}

func checkID(name, id string, required bool) error {
	if (id == "" && !required) || sysIDRe.MatchString(id) {
		return nil
	}
	return fmt.Errorf("snowtest: %s must be 32 lower-case hex characters", name)
}

func newID() string {
	b := make([]byte, 16)
	rand.Read(b) // never fails (crypto/rand)
	return hex.EncodeToString(b)
}

// derivedID is a stable sys_id for records the stand-in derives from a ticket (variables and their links).
func derivedID(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%d:%s", len(p), p)
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// PutUser creates or replaces a user.
func (f *Fake) PutUser(u User) error {
	if err := checkID("sys_id", u.SysID, true); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.users[u.SysID] = u
	return nil
}

// PutCatalogItem creates or replaces a catalog item.
func (f *Fake) PutCatalogItem(c CatalogItem) error {
	if err := checkID("sys_id", c.SysID, true); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.catalog[c.SysID] = c
	return nil
}

func validateTicket(t *Ticket) error {
	err := errors.Join(checkID("sys_id", t.SysID, true), checkID("cat_item", t.CatItem, true), checkID("request", t.Request, true),
		checkID("requested_for", t.RequestedFor, false), checkID("opened_by", t.OpenedBy, false))
	if err != nil {
		return err
	}
	if !slices.Contains(states, t.State) {
		return fmt.Errorf("snowtest: unknown state %q", t.State)
	}
	for _, v := range t.Variables {
		if _, ok := varTypeCodes[v.Type]; !ok || v.Name == "" {
			return fmt.Errorf("snowtest: variable needs a name and a known type, got %q %q", v.Name, v.Type)
		}
	}
	return nil
}

// scriptedUser is who a ticket created or edited outside the integration reads as.
const scriptedUser = "standin.user"

// CreateTicket adds a ticket stamped with the stand-in clock. Empty SysID, Number, Request, State and
// Approval are filled in. It returns the ticket's sys_id.
func (f *Fake) CreateTicket(t Ticket) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if t.SysID == "" {
		t.SysID = newID()
	}
	if t.Request == "" {
		t.Request = derivedID("sc_request", t.SysID)
	}
	if t.State == "" {
		t.State = "1"
	}
	if t.Approval == "" {
		t.Approval = "not requested"
	}
	if t.UpdatedBy == "" {
		t.UpdatedBy = scriptedUser
	}
	if err := validateTicket(&t); err != nil {
		return "", err
	}
	if _, ok := f.tickets[t.SysID]; ok {
		return "", errors.New("snowtest: a ticket with this sys_id exists")
	}
	if t.Number == "" {
		f.numbers++
		t.Number = fmt.Sprintf("RITM%07d", f.numbers)
	}
	t.UpdatedOn, t.Variables = f.now(), slices.Clone(t.Variables)
	f.tickets[t.SysID] = &t
	return t.SysID, nil
}

// UpdateTicket edits a ticket as a ServiceNow user would, and stamps sys_updated_on.
func (f *Fake) UpdateTicket(sysID string, edit func(*Ticket)) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	old, ok := f.tickets[sysID]
	if !ok {
		return errors.New("snowtest: no such ticket")
	}
	t := *old
	t.Variables = slices.Clone(old.Variables)
	t.UpdatedBy = scriptedUser // edit may name another user
	edit(&t)
	t.SysID, t.UpdatedOn = sysID, f.now()
	if err := validateTicket(&t); err != nil {
		return err
	}
	f.tickets[sysID] = &t
	return nil
}

// Ticket returns a copy of a ticket.
func (f *Fake) Ticket(sysID string) (Ticket, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.tickets[sysID]
	if !ok {
		return Ticket{}, false
	}
	c := *t
	c.Variables = slices.Clone(t.Variables)
	return c, true
}

// Journal returns the work notes of a ticket, oldest first.
func (f *Fake) Journal(sysID string) []JournalEntry {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.journal[sysID])
}

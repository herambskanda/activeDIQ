package main

import (
	"strings"
	"testing"
)

// A15 fixtures (T-0976, ADR-0004 rule 14). Each one starts from a valid Action family, users.account
// (create and update, with a preview twin each and the undo pair), and breaks one clause.
func init() { fixtures = append(fixtures, a15Fixtures...) }

const usersFile = "api/openapi/modules/users.yaml"

const a15Header = `          headers:
            ActiveDIQ-Operation-Id:
              required: true
              schema: {type: string}
`

const a15Shared = `components:
  parameters:
    OperationId:
      name: operationId
      in: path
      required: true
      schema: {type: string}
  schemas:
    OperationPreview: {type: object}
    OperationRef: {type: object}
    OperationUndoRequest: {type: object}
`

const a15Paths = `  /accounts:
    post:
      operationId: createAccount
      tags: [users]
      x-permission: users.write
      x-activediq-action: users.account.create
      x-activediq-stability: stable
      x-activediq-limits: {class: write, maxBodyBytes: 4096}
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: modules/users.yaml#/components/schemas/AccountWrite
      responses:
        "201":
          description: created
` + a15Header + `          content:
            application/json:
              schema:
                $ref: modules/users.yaml#/components/schemas/Name
        "202":
          description: held
` + a15Header + `          content:
            application/json:
              schema:
                $ref: shared/operation.yaml#/components/schemas/OperationRef
  /accounts/previews/create:
    post:
      operationId: previewCreateAccount
      tags: [users]
      x-permission: users.write
      x-activediq-stability: stable
      x-activediq-limits: {class: read, maxBodyBytes: 4096}
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: modules/users.yaml#/components/schemas/AccountWrite
      responses:
        "200":
          description: preview
          content:
            application/json:
              schema:
                $ref: shared/operation.yaml#/components/schemas/OperationPreview
  /accounts/{accountId}:
    put:
      operationId: updateAccount
      tags: [users]
      x-permission: users.write
      x-activediq-action: users.account.update
      x-activediq-stability: stable
      x-activediq-limits: {class: write, maxBodyBytes: 4096}
      parameters:
        - {name: accountId, in: path, required: true, schema: {type: string}}
        - {name: If-Match, in: header, required: true, schema: {type: string}}
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: modules/users.yaml#/components/schemas/AccountWrite
      responses:
        "200":
          description: updated
` + a15Header + `          content:
            application/json:
              schema:
                $ref: modules/users.yaml#/components/schemas/Name
        "202":
          description: held
` + a15Header + `          content:
            application/json:
              schema:
                $ref: shared/operation.yaml#/components/schemas/OperationRef
  /accounts/{accountId}/previews/update:
    post:
      operationId: previewUpdateAccount
      tags: [users]
      x-permission: users.write
      x-activediq-stability: stable
      x-activediq-limits: {class: read, maxBodyBytes: 4096}
      parameters:
        - {name: accountId, in: path, required: true, schema: {type: string}}
        - {name: If-Match, in: header, required: true, schema: {type: string}}
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: modules/users.yaml#/components/schemas/AccountWrite
      responses:
        "200":
          description: preview
          content:
            application/json:
              schema:
                $ref: shared/operation.yaml#/components/schemas/OperationPreview
  /accounts/operations/{operationId}/undo:
    post:
      operationId: undoAccountOperation
      tags: [users]
      x-permission: users.write
      x-activediq-stability: stable
      x-activediq-limits: {class: write, maxBodyBytes: 4096}
      parameters:
        - $ref: shared/operation.yaml#/components/parameters/OperationId
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: shared/operation.yaml#/components/schemas/OperationUndoRequest
      responses:
        "200":
          description: undone
` + a15Header + `          content:
            application/json:
              schema:
                $ref: shared/operation.yaml#/components/schemas/OperationRef
        "202":
          description: held
` + a15Header + `          content:
            application/json:
              schema:
                $ref: shared/operation.yaml#/components/schemas/OperationRef
  /accounts/operations/{operationId}/previews/undo:
    post:
      operationId: previewUndoAccountOperation
      tags: [users]
      x-permission: users.write
      x-activediq-stability: stable
      x-activediq-limits: {class: read}
      parameters:
        - $ref: shared/operation.yaml#/components/parameters/OperationId
      responses:
        "200":
          description: preview
          content:
            application/json:
              schema:
                $ref: shared/operation.yaml#/components/schemas/OperationPreview
`

// withActions adds the valid Action family to the base tree.
func withActions(f map[string]string) map[string]string {
	repl(f, usersFile, "components:\n  schemas:\n    User:", a15Paths+"components:\n  schemas:\n    AccountWrite:\n      type: object\n    User:")
	f["api/openapi/shared/operation.yaml"] = a15Shared
	return f
}

// a15 builds a fixture mutation: the valid family, then one edit of users.yaml.
func a15(old, new string) func(map[string]string) {
	return func(f map[string]string) { repl(withActions(f), usersFile, old, new) }
}

// cut removes the whole operation whose path line is p (up to the next path line).
func cut(path string) func(map[string]string) {
	return func(f map[string]string) {
		withActions(f)
		s := f[usersFile]
		i := strings.Index(s, "  "+path+":\n")
		if i < 0 {
			panic("fixture is stale: no path " + path)
		}
		j := strings.Index(s[i+1:], "\n  /")
		k := strings.Index(s[i+1:], "\ncomponents:")
		end := i + 1 + k
		if j >= 0 && i+1+j < end {
			end = i + 1 + j
		}
		f[usersFile] = s[:i] + s[end+1:]
	}
}

func in(path, old, new string) func(map[string]string) {
	return func(f map[string]string) {
		withActions(f)
		s := f[usersFile]
		i := strings.Index(s, "  "+path+":\n")
		if i < 0 {
			panic("fixture is stale: no path " + path)
		}
		rest := s[i:]
		if !strings.Contains(rest, old) {
			panic("fixture is stale: " + path + " lacks " + old)
		}
		f[usersFile] = s[:i] + strings.Replace(rest, old, new, 1)
	}
}

var a15Fixtures = []fixture{
	// Clause 1: the preview twin.
	{"preview twin missing", "A15", cut("/accounts/{accountId}/previews/update"), usersFile, "has no preview twin POST /accounts/{accountId}/previews/update"},
	{"create's preview twin missing", "A15", cut("/accounts/previews/create"), usersFile, "has no preview twin POST /accounts/previews/create"},
	{"preview twin mis-named", "A15", in("/accounts/previews/create", "previewCreateAccount", "dryRunCreateAccount"), usersFile, "is named previewCreateAccount"},
	{"preview twin in another tag", "A15", in("/accounts/previews/create", "tags: [users]", "tags: [platform.jobs]"), usersFile, "tag [platform.jobs] differs"},
	{"preview twin with another permission", "A15", in("/accounts/previews/create", "x-permission: users.write", "x-permission: users.read"), usersFile, `x-permission "users.read" differs`},
	{"preview twin with other path parameters", "A15", in("/accounts/{accountId}/previews/update", "{name: accountId, in: path, required: true, schema: {type: string}}", "{name: accountId, in: path, required: true, schema: {type: integer}}"), usersFile, "path parameters differ"},
	{"preview twin without If-Match", "A15", in("/accounts/{accountId}/previews/update", "        - {name: If-Match, in: header, required: true, schema: {type: string}}\n", ""), usersFile, "If-Match differs"},
	{"preview twin with another body schema", "A15", in("/accounts/previews/create", "AccountWrite", "Name"), usersFile, "request body schema differs"},
	{"preview twin without a body", "A15", in("/accounts/previews/create", "      requestBody:\n        required: true\n        content:\n          application/json:\n            schema:\n              $ref: modules/users.yaml#/components/schemas/AccountWrite\n", ""), usersFile, "request body schema differs"},
	{"preview twin that is not read class", "A15", in("/accounts/previews/create", "class: read", "class: write"), usersFile, "it is read"},
	{"preview twin not answering 200 OperationPreview", "A15", in("/accounts/previews/create", "OperationPreview", "Name"), usersFile, "does not answer the shared OperationPreview"},
	{"preview twin answering 201", "A15", in("/accounts/previews/create", `"200"`, `"201"`), usersFile, "does not answer 200 with the shared OperationPreview"},

	// Clause 2: the operation handle and 202.
	{"write 2xx without the operation header", "A15", in("/accounts/{accountId}", "          headers:\n            ActiveDIQ-Operation-Id:\n              required: true\n              schema: {type: string}\n", ""), usersFile, "lacks the required ActiveDIQ-Operation-Id header"},
	{"write header not required", "A15", in("/accounts", "required: true\n              schema: {type: string}", "required: false\n              schema: {type: string}"), usersFile, "lacks the required ActiveDIQ-Operation-Id header"},
	{"write without a 202", "A15", in("/accounts", "        \"202\":\n          description: held\n"+a15Header+"          content:\n            application/json:\n              schema:\n                $ref: shared/operation.yaml#/components/schemas/OperationRef\n", ""), usersFile, "declares 202 OperationRef"},
	{"write 202 that is not OperationRef", "A15", in("/accounts", "OperationRef", "Name"), usersFile, "202 does not answer the shared OperationRef"},
	{"Action ID that is not an Action ID", "A15", in("/accounts", "users.account.create", "Create"), usersFile, "is not an Action ID"},
	{"Action on a GET", "A15", func(f map[string]string) {
		repl(withActions(f), usersFile, "      operationId: listUsers\n", "      operationId: listUsers\n      x-activediq-action: users.account.list\n")
	}, usersFile, "an Action-backed operation is a write"},
	{"one Action on two writes", "A15", in("/accounts/{accountId}", "users.account.update", "users.account.create"), usersFile, "one Action, one write"},

	// Clause 3: the family undo pair.
	{"undo missing", "A15", cut("/accounts/operations/{operationId}/undo"), usersFile, "has no undo POST /accounts/operations/{operationId}/undo"},
	{"undo preview missing", "A15", cut("/accounts/operations/{operationId}/previews/undo"), usersFile, "has no undo preview POST /accounts/operations/{operationId}/previews/undo"},
	{"undo bound to another permission", "A15", in("/accounts/operations/{operationId}/undo", "x-permission: users.write", "x-permission: authenticated"), usersFile, "is not the base permission of family users.account"},
	{"undo preview bound to another permission", "A15", in("/accounts/operations/{operationId}/previews/undo", "x-permission: users.write", "x-permission: users.read"), usersFile, "is not the base permission of family users.account"},
	{"undo with its own body schema", "A15", in("/accounts/operations/{operationId}/undo", "OperationUndoRequest", "AccountWrite"), usersFile, "not the shared OperationUndoRequest"},
	{"undo answering a non-shared schema", "A15", in("/accounts/operations/{operationId}/undo", `"200":
          description: undone
`+a15Header+`          content:
            application/json:
              schema:
                $ref: shared/operation.yaml#/components/schemas/OperationRef`, `"200":
          description: undone
`+a15Header+`          content:
            application/json:
              schema:
                $ref: modules/users.yaml#/components/schemas/Name`), usersFile, "200 does not answer the shared OperationRef"},
	{"undo 200 without the operation header", "A15", in("/accounts/operations/{operationId}/undo", "          description: undone\n"+a15Header, "          description: undone\n"), usersFile, "an undo can itself be undone"},
	{"undo without a 202", "A15", in("/accounts/operations/{operationId}/undo", `"202"`, `"203"`), usersFile, "declares 202 OperationRef"},
	{"undo with its own operationId parameter", "A15", in("/accounts/operations/{operationId}/undo", "        - $ref: shared/operation.yaml#/components/parameters/OperationId\n", "        - {name: operationId, in: path, required: true, schema: {type: string}}\n"), usersFile, "is not the shared shared/operation.yaml#/components/parameters/OperationId"},
	{"undo preview answering a non-shared schema", "A15", in("/accounts/operations/{operationId}/previews/undo", "OperationPreview", "Name"), usersFile, "does not answer the shared OperationPreview"},
	{"undo preview with a body", "A15", in("/accounts/operations/{operationId}/previews/undo", "      responses:", "      requestBody:\n        content:\n          application/json:\n            schema:\n              $ref: shared/operation.yaml#/components/schemas/OperationUndoRequest\n      responses:"), usersFile, "has no request body"},
	{"undo in another tag", "A15", in("/accounts/operations/{operationId}/undo", "tags: [users]", "tags: [platform.jobs]"), usersFile, "is served by tag users"},
	{"family without a create or update", "A15", func(f map[string]string) {
		repl(withActions(f), usersFile, "components:\n  schemas:\n    AccountWrite:", "  /teams/{teamId}/rotate:\n    post:\n      operationId: rotateTeam\n      tags: [users]\n      x-permission: users.write\n      x-activediq-action: users.team.rotate\n      x-activediq-stability: stable\ncomponents:\n  schemas:\n    AccountWrite:")
	}, usersFile, "neither a create nor an update"},

	// Per-module copies of the pipeline's shapes.
	{"module-owned Operation schema", "A15", a15("    AccountWrite:\n", "    OperationPreviewCopy:\n      type: object\n    AccountWrite:\n"), usersFile, "declared outside shared/operation.yaml"},
}

func TestA15AcceptsAValidActionFamily(t *testing.T) {
	rep, err := Run(write(t, withActions(base())), map[string]bool{"A15": true})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range rep.Violations {
		t.Errorf("the valid family must pass: %s", v)
	}
}

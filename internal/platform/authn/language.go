package authn

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/text/language"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// KindAccountLanguageChanged records a change of the account's language preference (T-2051). The event
// carries the action and the new tag, never anything else about the account.
const KindAccountLanguageChanged audit.Kind = "authn.account.language_changed"

// ErrInvalidLanguage: the value is not a usable BCP 47 language tag.
var ErrInvalidLanguage = errors.New("authn: invalid language tag")

// languageShape is the shape the migration's check also enforces: a primary subtag and up to six more.
var languageShape = regexp.MustCompile(`^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8}){0,6}$`)

// CanonicalLanguage parses a BCP 47 tag (RFC 5646) and returns it in canonical case ("pt-br" becomes
// "pt-BR"). It refuses a malformed tag, the undetermined tag "und", and private-use or grandfathered
// tags, none of which can name a console language. The text is parsed, never interpolated anywhere.
func CanonicalLanguage(s string) (string, error) {
	if len(s) < 2 || len(s) > 35 || !languageShape.MatchString(s) {
		return "", ErrInvalidLanguage
	}
	t, err := language.Parse(s)
	if err != nil || t == language.Und {
		return "", ErrInvalidLanguage
	}
	c := t.String()
	if len(c) > 35 || !languageShape.MatchString(c) || strings.HasPrefix(strings.ToLower(c), "x-") {
		return "", ErrInvalidLanguage
	}
	return c, nil
}

// SetLanguage sets the account's language preference, or clears it when lang is empty. A non-empty lang
// is canonicalised first and refused with ErrInvalidLanguage when it is not a usable tag. Setting the value
// the account already has changes nothing and emits no event. The change and its authn.account.language_changed
// event commit together; by is the real actor. A deleted account is ErrAccountNotFound.
func (s *Accounts) SetLanguage(ctx context.Context, t tenant.ID, id, lang string, by authority.Chain) error {
	if t.IsZero() || !uuidRe.MatchString(id) || by.Validate() != nil {
		return ErrInvalidInput
	}
	if lang != "" {
		c, err := CanonicalLanguage(lang)
		if err != nil {
			return err
		}
		lang = c
	}
	err := s.db.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		cur, err := scanAccount(t, tx.QueryRow(ctx, `SELECT `+accountCols+` FROM public.authn_accounts WHERE tenant_id = $1 AND id = $2::uuid FOR UPDATE`, t.String(), id))
		if err != nil {
			return err
		}
		if cur.State == AccountDeleted {
			return ErrAccountNotFound
		}
		if cur.Language == lang {
			return nil
		}
		now, err := s.sessions.now(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE public.authn_accounts SET language = $3, updated_at = $4 WHERE tenant_id = $1 AND id = $2::uuid`,
			t.String(), id, nilIfEmpty(lang), now); err != nil {
			return err
		}
		details := []audit.Detail{{Key: "action", Value: "clear"}}
		if lang != "" {
			details = []audit.Detail{{Key: "action", Value: "set"}, {Key: "language", Value: lang}}
		}
		return s.emit(ctx, tx, now, id, KindAccountLanguageChanged, fmt.Sprintf("language.%d", now.UnixNano()), by, details[0].Value, details)
	})
	switch {
	case err == nil, errors.Is(err, ErrInvalidLanguage), errors.Is(err, ErrAccountNotFound):
		return err
	case store.IsNoRows(err):
		return ErrAccountNotFound
	}
	return fmt.Errorf("authn: set account language: %w", err)
}

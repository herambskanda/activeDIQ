package htmlx

import (
	"bytes"
	"html/template"
	"regexp"
)

var reContentID = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,200}$`)

// MailBody is the HTML part of a message that shows text and one inline image. The text and the
// alternative text are data and go through the template engine's escaping; the only value that is
// declared trusted is the image's "cid:" reference, built here from a Content-ID the caller made of
// letters, digits, ".", "_", "-" and "@" (anything else is refused). It returns an error for any other
// Content-ID, so a recipient-visible URL never comes from data.
func MailBody(title, text, contentID, alt string) (string, error) {
	if !reContentID.MatchString(contentID) {
		return "", errContentID
	}
	var b bytes.Buffer
	err := tpl.ExecuteTemplate(&b, "mailbody", struct {
		Title, Text, Alt string
		Src              template.URL
	}{title, text, alt, template.URL("cid:" + contentID)})
	return b.String(), err
}

type htmlxError string

func (e htmlxError) Error() string { return string(e) }

const errContentID = htmlxError("htmlx: content id must be letters, digits, '.', '_', '-' or '@'")

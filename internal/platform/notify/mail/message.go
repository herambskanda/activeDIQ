package mail

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"image/png"
	"mime/multipart"
	"mime/quotedprintable"
	"net/textproto"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/skenzeriq/activediq/internal/platform/htmlx"
	"github.com/skenzeriq/activediq/internal/platform/httpx"
	"github.com/skenzeriq/activediq/internal/platform/notify/mailaddr"
)

// Size limits of one message. The message is built in memory, so these bound it.
const (
	MaxSubject     = 255
	MaxBody        = 1 << 20
	MaxAttachments = 20
	MaxMessage     = 25 << 20
	// MaxChartBytes and MaxChartPixels are the chart renderer's limits (chartimg, ADR-0014 decision 8).
	MaxChartBytes  = 4 << 20
	MaxChartWidth  = 2400
	MaxChartHeight = 1600
)

// Attachment is one file of a message.
type Attachment struct {
	// Filename is a base name, mapped by httpx (control and path characters become "_"); the
	// extension and the media type come from Format, never from the name.
	Filename string
	// Format is httpx.CSV, XLSX or PDF. Any other value refuses the message.
	Format httpx.Format
	Data   []byte
}

// Message is one message to one recipient. Every header value is built here from validated parts;
// nothing the caller supplies is written into a header verbatim.
type Message struct {
	From, To    mailaddr.Address
	Subject     string // one line, no CR, LF or NUL
	Text        string // UTF-8 plain text
	Attachments []Attachment
	// Chart, when not empty, is a PNG shown inline in the message (ADR-0014 decision 6): the message
	// becomes multipart/alternative of the text and a multipart/related HTML part whose <img> points at
	// the PNG by Content-ID. There is no attachment fallback; an image that is not a PNG within
	// MaxChartPixels is refused. ChartAlt is its alternative text (the chart's text description).
	Chart    []byte
	ChartAlt string
	// At is the Date header. The zero value takes time.Now.
	At time.Time
}

// build returns the RFC 5322 message and its Message-ID (with brackets).
func (m Message) build() (raw []byte, messageID string, err error) {
	if m.From.IsZero() || m.To.IsZero() {
		return nil, "", badMessage("sender and recipient are required")
	}
	if len(m.Subject) > MaxSubject || strings.ContainsAny(m.Subject, "\r\n\x00") || !utf8.ValidString(m.Subject) {
		return nil, "", badMessage("subject must be one valid line")
	}
	if len(m.Text) > MaxBody || !utf8.ValidString(m.Text) || strings.ContainsRune(m.Text, 0) {
		return nil, "", badMessage("body must be valid UTF-8 text")
	}
	if len(m.Attachments) > MaxAttachments {
		return nil, "", badMessage("too many attachments")
	}
	if err := m.checkChart(); err != nil {
		return nil, "", err
	}
	total := len(m.Text) + len(m.Chart)
	for _, a := range m.Attachments {
		total += len(a.Data)
	}
	if total > MaxMessage {
		return nil, "", badMessage("message too large")
	}
	var idb [16]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return nil, "", fmt.Errorf("mail: message id: %w", err)
	}
	messageID = "<" + hex.EncodeToString(idb[:]) + "@" + m.From.Domain() + ">"
	at := m.At
	if at.IsZero() {
		at = time.Now()
	}

	var buf bytes.Buffer
	hdr := func(k, v string) { buf.WriteString(k + ": " + v + "\r\n") }
	hdr("From", m.From.String())
	hdr("To", m.To.String())
	hdr("Subject", encodeSubject(m.Subject))
	hdr("Date", at.UTC().Format(time.RFC1123Z))
	hdr("Message-ID", messageID)
	hdr("MIME-Version", "1.0")
	hdr("Auto-Submitted", "auto-generated")

	if len(m.Attachments) == 0 && len(m.Chart) == 0 {
		hdr("Content-Type", `text/plain; charset="utf-8"`)
		hdr("Content-Transfer-Encoding", "quoted-printable")
		buf.WriteString("\r\n")
		if err := writeQP(&buf, m.Text); err != nil {
			return nil, "", err
		}
		return buf.Bytes(), messageID, nil
	}

	mw := multipart.NewWriter(&buf)
	if len(m.Attachments) == 0 { // chart only: the body is the message
		hdr("Content-Type", "multipart/alternative; boundary="+mw.Boundary())
		buf.WriteString("\r\n")
		if err := m.writeAlternative(mw, messageID); err != nil {
			return nil, "", err
		}
		if err := mw.Close(); err != nil {
			return nil, "", err
		}
		return normalizeCRLF(buf.Bytes()), messageID, nil
	}
	hdr("Content-Type", "multipart/mixed; boundary="+mw.Boundary())
	buf.WriteString("\r\n")
	if len(m.Chart) > 0 {
		if err := nestedPart(mw, "alternative", func(aw *multipart.Writer) error { return m.writeAlternative(aw, messageID) }); err != nil {
			return nil, "", err
		}
	} else {
		th := textproto.MIMEHeader{}
		th.Set("Content-Type", `text/plain; charset="utf-8"`)
		th.Set("Content-Transfer-Encoding", "quoted-printable")
		pw, err := mw.CreatePart(th)
		if err != nil {
			return nil, "", err
		}
		if err := writeQP(pw, m.Text); err != nil {
			return nil, "", err
		}
	}
	for _, a := range m.Attachments {
		if a.Format == httpx.PNG { // charts are inline (Message.Chart); there is no attachment fallback
			return nil, "", badMessage("a chart image is not an attachment: use Message.Chart")
		}
		ah := textproto.MIMEHeader{}
		if err := httpx.PartHeaders(ah, a.Filename, a.Format); err != nil {
			return nil, "", badMessage("attachment format is not supported")
		}
		ah.Set("Content-Transfer-Encoding", "base64")
		w, err := mw.CreatePart(ah)
		if err != nil {
			return nil, "", err
		}
		enc := base64.StdEncoding.EncodeToString(a.Data)
		for len(enc) > 76 {
			_, _ = w.Write([]byte(enc[:76] + "\r\n"))
			enc = enc[76:]
		}
		_, _ = w.Write([]byte(enc + "\r\n"))
	}
	if err := mw.Close(); err != nil {
		return nil, "", err
	}
	return normalizeCRLF(buf.Bytes()), messageID, nil
}

func writeQP(w interface{ Write([]byte) (int, error) }, s string) error {
	qp := quotedprintable.NewWriter(w)
	if _, err := qp.Write([]byte(strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n"))); err != nil {
		return err
	}
	return qp.Close()
}

// normalizeCRLF makes every line end CRLF; multipart.Writer writes bare LF.
func normalizeCRLF(b []byte) []byte {
	b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	return bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n"))
}

// checkChart refuses a chart that is not a PNG within the renderer's limits. It reads the header
// only; the bytes are never decoded to pixels here.
func (m Message) checkChart() error {
	if len(m.Chart) == 0 {
		return nil
	}
	if len(m.Chart) > MaxChartBytes {
		return badMessage("chart image is too large")
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(m.Chart))
	if err != nil || cfg.Width < 1 || cfg.Height < 1 || cfg.Width > MaxChartWidth || cfg.Height > MaxChartHeight {
		return badMessage("chart image must be a PNG of at most 2400 x 1600 pixels")
	}
	if len(m.ChartAlt) > MaxBody || !utf8.ValidString(m.ChartAlt) {
		return badMessage("chart description must be valid UTF-8 text")
	}
	return nil
}

// nestedPart writes one multipart child of mw whose own parts are written by fill.
func nestedPart(mw *multipart.Writer, subtype string, fill func(*multipart.Writer) error) error {
	boundary := multipart.NewWriter(nil).Boundary() // a fresh random boundary
	h := textproto.MIMEHeader{}
	h.Set("Content-Type", "multipart/"+subtype+"; boundary="+boundary)
	pw, err := mw.CreatePart(h)
	if err != nil {
		return err
	}
	w := multipart.NewWriter(pw)
	if err := w.SetBoundary(boundary); err != nil {
		return err
	}
	if err := fill(w); err != nil {
		return err
	}
	return w.Close()
}

// writeAlternative writes the plain-text part, then the HTML part with its inline chart. The HTML is
// built by htmlx.MailBody (html/template), so no recipient-visible markup comes from data.
func (m Message) writeAlternative(w *multipart.Writer, messageID string) error {
	th := textproto.MIMEHeader{}
	th.Set("Content-Type", `text/plain; charset="utf-8"`)
	th.Set("Content-Transfer-Encoding", "quoted-printable")
	pw, err := w.CreatePart(th)
	if err != nil {
		return err
	}
	if err := writeQP(pw, m.Text); err != nil {
		return err
	}
	cid := "chart-" + strings.Trim(messageID, "<>")
	return nestedPart(w, "related", func(rw *multipart.Writer) error {
		hh := textproto.MIMEHeader{}
		hh.Set("Content-Type", `text/html; charset="utf-8"`)
		hh.Set("Content-Transfer-Encoding", "quoted-printable")
		hw, err := rw.CreatePart(hh)
		if err != nil {
			return err
		}
		page, err := htmlx.MailBody(m.Subject, m.Text, cid, m.ChartAlt)
		if err != nil {
			return err
		}
		if err := writeQP(hw, page); err != nil {
			return err
		}
		ih := textproto.MIMEHeader{}
		ih.Set("Content-Type", "image/png")
		ih.Set("Content-Transfer-Encoding", "base64")
		ih.Set("Content-ID", "<"+cid+">")
		iw, err := rw.CreatePart(ih)
		if err != nil {
			return err
		}
		enc := base64.StdEncoding.EncodeToString(m.Chart)
		for len(enc) > 76 {
			_, _ = iw.Write([]byte(enc[:76] + "\r\n"))
			enc = enc[76:]
		}
		_, err = iw.Write([]byte(enc + "\r\n"))
		return err
	})
}

// encodeSubject RFC 2047 B-encodes the Subject unconditionally (safe-primitives 12.6 rule 2, EM-06).
// mime.QEncoding.Encode passes plain ASCII through, so a typed "=?utf-8?b?...?=" would reach the
// client as a real encoded-word. Each word stays within 75 octets (RFC 2047 s2) and is cut on a
// rune boundary; words are folded with CRLF SP.
func encodeSubject(s string) string {
	const chunk = 45 // 45 octets -> 60 base64 chars; "=?utf-8?b?" + "?=" brings the word to 72
	if s == "" {
		return ""
	}
	var words []string
	for len(s) > 0 {
		n := chunk
		if n > len(s) {
			n = len(s)
		}
		for n < len(s) && !utf8.RuneStart(s[n]) {
			n--
		}
		words = append(words, "=?utf-8?b?"+base64.StdEncoding.EncodeToString([]byte(s[:n]))+"?=")
		s = s[n:]
	}
	return strings.Join(words, "\r\n ")
}

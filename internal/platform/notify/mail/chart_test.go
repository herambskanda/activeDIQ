package mail_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/chartimg"
	"github.com/skenzeriq/activediq/internal/platform/httpx"
	nm "github.com/skenzeriq/activediq/internal/platform/notify/mail"
	"github.com/skenzeriq/activediq/internal/platform/notify/mailtest"
	"github.com/skenzeriq/activediq/internal/platform/notify/settings"
)

type part struct {
	ctype, cid, disp, cte string
	body                  []byte
}

// walk flattens a MIME tree into its leaf parts, in order, and records every multipart type seen.
func walk(t *testing.T, header map[string][]string, r io.Reader, kinds *[]string) []part {
	t.Helper()
	get := func(k string) string {
		if v := header[k]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	mt, params, err := mime.ParseMediaType(get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(mt, "multipart/") {
		*kinds = append(*kinds, mt)
		var out []part
		mr := multipart.NewReader(r, params["boundary"])
		for {
			p, err := mr.NextRawPart()
			if err == io.EOF {
				return out
			}
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, walk(t, p.Header, p, kinds)...)
		}
	}
	raw, _ := io.ReadAll(r)
	switch strings.ToLower(get("Content-Transfer-Encoding")) {
	case "base64":
		raw, err = base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(raw)), ""))
	case "quoted-printable":
		raw, err = io.ReadAll(quotedprintable.NewReader(bytes.NewReader(raw)))
	}
	if err != nil {
		t.Fatal(err)
	}
	return []part{{ctype: mt, cid: get("Content-Id"), disp: get("Content-Disposition"), cte: get("Content-Transfer-Encoding"), body: raw}}
}

func sendChart(t *testing.T, m nm.Message) (parts []part, kinds []string) {
	t.Helper()
	srv := mailtest.Start(t, mailtest.Plain)
	if _, err := sender(t, srv).Send(context.Background(), relay(srv, settings.Plaintext), m); err != nil {
		t.Fatal(err)
	}
	got := srv.Messages()
	if len(got) != 1 {
		t.Fatalf("messages = %d", len(got))
	}
	msg, err := mail.ReadMessage(bytes.NewReader(got[0].Data))
	if err != nil {
		t.Fatal(err)
	}
	return walk(t, msg.Header, msg.Body, &kinds), kinds
}

func renderChart(t *testing.T) []byte {
	t.Helper()
	b, err := chartimg.RenderPNG(context.Background(), chartimg.Spec{Kind: chartimg.Bar, Title: "Users per department",
		Labels: []string{"Finance", "IT"}, Values: []int64{412, 977}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Acceptance 2: a scheduled mail with a chart carries an inline PNG and no attachment fallback.
func TestChartIsInlineNotAttached(t *testing.T) {
	png := renderChart(t)
	m := msg(t, "bob@ok.example")
	m.Text = "Users per department <b>412</b> & more"
	m.Chart, m.ChartAlt = png, `Bar chart "Users": Finance: 412.`
	parts, kinds := sendChart(t, m)
	if strings.Join(kinds, ",") != "multipart/alternative,multipart/related" {
		t.Fatalf("structure %v", kinds)
	}
	var img *part
	var html string
	for i, p := range parts {
		switch p.ctype {
		case "image/png":
			img = &parts[i]
		case "text/html":
			html = string(p.body)
		}
		if strings.HasPrefix(p.disp, "attachment") {
			t.Fatalf("part %s is an attachment", p.ctype)
		}
	}
	if img == nil || !bytes.Equal(img.body, png) {
		t.Fatal("inline PNG missing or altered")
	}
	if img.disp != "" || img.cid == "" { // Content-ID only: not an attachment, no disposition
		t.Fatalf("disposition %q cid %q", img.disp, img.cid)
	}
	cid := strings.Trim(img.cid, "<>")
	if !strings.Contains(html, `src="cid:`+cid+`"`) {
		t.Fatalf("html does not reference the image: %s", html)
	}
	if strings.Contains(html, "<b>412</b>") || !strings.Contains(html, "&lt;b&gt;412&lt;/b&gt; &amp; more") {
		t.Fatalf("text not escaped in html: %s", html)
	}
	if !strings.Contains(html, `alt="Bar chart &#34;Users&#34;: Finance: 412."`) {
		t.Fatalf("alt not escaped: %s", html)
	}
	if parts[0].ctype != "text/plain" || !strings.Contains(string(parts[0].body), "<b>412</b>") {
		t.Fatal("plain part missing or altered")
	}
}

func TestChartWithAttachmentKeepsBoth(t *testing.T) {
	png := renderChart(t)
	m := msg(t, "bob@ok.example")
	m.Chart = png
	m.Attachments = []nm.Attachment{{Filename: "r", Format: httpx.CSV, Data: []byte("a,b\n1,2\n")}}
	parts, kinds := sendChart(t, m)
	if strings.Join(kinds, ",") != "multipart/mixed,multipart/alternative,multipart/related" {
		t.Fatalf("structure %v", kinds)
	}
	var csv, img bool
	for _, p := range parts {
		csv = csv || (p.ctype == "text/csv" && strings.HasPrefix(p.disp, "attachment"))
		img = img || (p.ctype == "image/png" && p.cid != "" && p.disp == "")
	}
	if !csv || !img {
		t.Fatalf("csv attached %v, png inline %v", csv, img)
	}
}

func TestNoChartKeepsOldShape(t *testing.T) {
	parts, kinds := sendChart(t, msg(t, "bob@ok.example"))
	if len(kinds) != 0 || len(parts) != 1 || parts[0].ctype != "text/plain" {
		t.Fatalf("kinds %v parts %d", kinds, len(parts))
	}
}

func TestChartRefusals(t *testing.T) {
	srv := mailtest.Start(t, mailtest.Plain)
	s := sender(t, srv)
	png := renderChart(t)
	big, _ := chartimg.RenderPNG(context.Background(), chartimg.Spec{Kind: chartimg.Bar, Width: 2400, Height: 1600})
	huge := append(append([]byte(nil), big...), make([]byte, 5<<20)...)
	for name, edit := range map[string]func(*nm.Message){
		"not a png":       func(m *nm.Message) { m.Chart = []byte("GIF89a....") },
		"truncated png":   func(m *nm.Message) { m.Chart = png[:20] },
		"too many bytes":  func(m *nm.Message) { m.Chart = huge },
		"png attachment":  func(m *nm.Message) { m.Attachments = []nm.Attachment{{Filename: "c", Format: httpx.PNG, Data: png}} },
		"bad description": func(m *nm.Message) { m.Chart, m.ChartAlt = png, "\xff" },
	} {
		m := msg(t, "bob@ok.example")
		edit(&m)
		_, err := s.Send(context.Background(), relay(srv, settings.Plaintext), m)
		var me *nm.Error
		if !errors.As(err, &me) || me.Code != nm.CodeBadMessage {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if len(srv.RcptAttempts()) != 0 {
		t.Fatal("a refused message reached the relay")
	}
}

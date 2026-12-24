package mailer

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"testing"
	"time"
)

func TestFormatAttachments(t *testing.T) {
	cfg := Config{From: "fw@example.com", To: []string{"a@example.com", "b@example.com"}}
	m := Message{Subject: "Weekly report: Büro\r\nBcc: x@evil", Body: "Hello\nthere", Time: time.Unix(0, 0),
		Attachments: []Attachment{
			{Name: "r\"1.pdf", ContentType: "application/pdf", Data: bytes.Repeat([]byte{0, 1, 2, 255}, 100)},
			{Name: "c.csv", ContentType: "text/csv", Data: []byte("a,b\n1,2\n")},
		}}
	msg, err := mail.ReadMessage(bytes.NewReader(Format(cfg, m)))
	if err != nil {
		t.Fatal(err)
	}
	if msg.Header.Get("Bcc") != "" {
		t.Fatal("header injected through the subject")
	}
	if s, _ := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject")); s != "Weekly report: Büro  Bcc: x@evil" {
		t.Fatalf("subject %q", s)
	}
	mt, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/mixed" {
		t.Fatalf("content type %q %v", mt, err)
	}
	r := multipart.NewReader(msg.Body, params["boundary"])
	var parts []string
	for {
		p, err := r.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(p)
		parts = append(parts, p.FileName()+"|"+p.Header.Get("Content-Transfer-Encoding")+"|"+string(b[:min(len(b), 12)]))
	}
	if len(parts) != 3 || parts[0] != "||Hello\r\nthere" || parts[1] != "r1.pdf|base64|AAEC/wABAv8A" || parts[2] != "c.csv|base64|YSxiCjEsMgo=" {
		t.Fatalf("parts %q", parts)
	}
}

func TestFormatPlain(t *testing.T) {
	b := Format(Config{From: "f@x", To: []string{"t@x"}}, Message{Subject: "s", Body: "a\nb"})
	msg, err := mail.ReadMessage(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(msg.Body)
	if msg.Header.Get("Content-Type") != "text/plain; charset=utf-8" || string(body) != "a\r\nb\r\n" {
		t.Fatalf("%s", b)
	}
}

// Package mailer sends notification and report mail (plain text, optionally with attachments) over SMTP with STARTTLS or implicit TLS,
// shared by Central alerting (CEN-07) and appliance notifications (AGT-12).
package mailer

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

// Config configures SMTP delivery.
type Config struct {
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	From     string   `json:"from"`
	To       []string `json:"to"`
	Username string   `json:"username,omitempty"`
	TLS      string   `json:"tls,omitempty"` // starttls (default) | implicit | none (localhost only)
}

// Message is one mail.
type Message struct {
	Subject     string
	Body        string
	Time        time.Time
	Attachments []Attachment
}

// Attachment is a file sent with a message (reports, TEL-15).
type Attachment struct {
	Name        string // file name; line breaks and quotes are removed
	ContentType string // e.g. application/pdf
	Data        []byte
}

// HeaderSafe removes line breaks so a value cannot inject headers.
func HeaderSafe(s string) string { return strings.NewReplacer("\r", " ", "\n", " ").Replace(s) }

// Validate checks a configuration (the password is checked by the server).
func Validate(cfg Config) error {
	switch {
	case cfg.Host == "":
		return errors.New("host is required")
	case cfg.Port < 1 || cfg.Port > 65535:
		return errors.New("port out of range")
	case cfg.From == "" || !strings.Contains(cfg.From, "@") || HeaderSafe(cfg.From) != cfg.From:
		return errors.New("from must be an e-mail address")
	case len(cfg.To) == 0:
		return errors.New("at least one recipient is required")
	}
	for _, to := range cfg.To {
		if !strings.Contains(to, "@") || HeaderSafe(to) != to {
			return fmt.Errorf("recipient %q is not an e-mail address", to)
		}
	}
	switch cfg.TLS {
	case "", "starttls", "implicit":
	case "none":
		if h := strings.ToLower(cfg.Host); h != "localhost" && h != "127.0.0.1" && h != "::1" {
			return errors.New("tls none is only allowed to a local relay")
		}
	default:
		return fmt.Errorf("tls must be starttls, implicit or none")
	}
	return nil
}

// Send delivers m to every recipient.
func Send(ctx context.Context, cfg Config, password string, m Message) error {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	d := net.Dialer{Timeout: 15 * time.Second}
	tc := &tls.Config{ServerName: cfg.Host, MinVersion: tls.VersionTLS12}
	var conn net.Conn
	var err error
	if cfg.TLS == "implicit" {
		conn, err = (&tls.Dialer{NetDialer: &d, Config: tc}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	c, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if cfg.TLS == "" || cfg.TLS == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("smtp server does not offer STARTTLS")
		}
		if err := c.StartTLS(tc); err != nil {
			return err
		}
	}
	if cfg.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", cfg.Username, password, cfg.Host)); err != nil {
			return err
		}
	}
	if err := c.Mail(cfg.From); err != nil {
		return err
	}
	for _, to := range cfg.To {
		if err := c.Rcpt(to); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(Format(cfg, m)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// Format renders m as an RFC 5322 message: plain text, or multipart/mixed with base64
// attachments.
func Format(cfg Config, m Message) []byte {
	if m.Time.IsZero() {
		m.Time = time.Now()
	}
	var msg bytes.Buffer
	subject := HeaderSafe(m.Subject)
	if !isASCII(subject) {
		subject = mime.QEncoding.Encode("utf-8", subject)
	}
	fmt.Fprintf(&msg, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\n",
		HeaderSafe(cfg.From), HeaderSafe(strings.Join(cfg.To, ", ")), subject, m.Time.Format(time.RFC1123Z))
	body := strings.ReplaceAll(strings.ReplaceAll(m.Body, "\r\n", "\n"), "\n", "\r\n") + "\r\n"
	if len(m.Attachments) == 0 {
		msg.WriteString("Content-Type: text/plain; charset=utf-8\r\n\r\n")
		msg.WriteString(body)
		return msg.Bytes()
	}
	mw := multipart.NewWriter(&msg)
	fmt.Fprintf(&msg, "Content-Type: multipart/mixed; boundary=%q\r\n\r\n", mw.Boundary())
	pw, _ := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8"}})
	_, _ = io.WriteString(pw, body)
	for _, a := range m.Attachments {
		name := strings.NewReplacer("\r", "", "\n", "", `"`, "", "\\", "").Replace(a.Name)
		ct := a.ContentType
		if ct == "" {
			ct = "application/octet-stream"
		}
		h := textproto.MIMEHeader{
			"Content-Type":              {mime.FormatMediaType(ct, map[string]string{"name": name})},
			"Content-Disposition":       {mime.FormatMediaType("attachment", map[string]string{"filename": name})},
			"Content-Transfer-Encoding": {"base64"},
		}
		pw, _ := mw.CreatePart(h)
		enc := base64.StdEncoding.EncodeToString(a.Data)
		for len(enc) > 76 {
			_, _ = io.WriteString(pw, enc[:76]+"\r\n")
			enc = enc[76:]
		}
		_, _ = io.WriteString(pw, enc+"\r\n")
	}
	_ = mw.Close()
	return msg.Bytes()
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// Package mailer sends plain-text notification mail over SMTP with STARTTLS or implicit TLS,
// shared by Central alerting (CEN-07) and appliance notifications (AGT-12).
package mailer

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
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
	Subject string
	Body    string
	Time    time.Time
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
	if m.Time.IsZero() {
		m.Time = time.Now()
	}
	var msg strings.Builder
	fmt.Fprintf(&msg, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n",
		cfg.From, strings.Join(cfg.To, ", "), HeaderSafe(m.Subject), m.Time.Format(time.RFC1123Z))
	msg.WriteString(strings.ReplaceAll(strings.ReplaceAll(m.Body, "\r\n", "\n"), "\n", "\r\n"))
	msg.WriteString("\r\n")
	if _, err := w.Write([]byte(msg.String())); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

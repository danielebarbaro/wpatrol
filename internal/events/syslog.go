//go:build !windows && !plan9

package events

import (
	"encoding/json"
	"log/syslog"
)

// Syslog sends every event to the local syslog (and so to journald) as a
// JSON message with the tag wpatrol, at a priority that follows the
// severity.
type Syslog struct {
	// Dial is replaced in tests.
	Dial func() (*syslog.Writer, error)
}

func (s Syslog) Write(events []Event) error {
	dial := s.Dial
	if dial == nil {
		dial = func() (*syslog.Writer, error) { return syslog.New(syslog.LOG_INFO|syslog.LOG_DAEMON, "wpatrol") }
	}
	w, err := dial()
	if err != nil {
		return err
	}
	defer w.Close()
	for _, e := range events {
		// Syslog messages are best kept short.
		if len(e.Message) > 2000 {
			cut := 2000
			for cut > 0 && e.Message[cut]&0xC0 == 0x80 {
				cut-- // not inside a UTF-8 sequence
			}
			e.Message = e.Message[:cut] + "…"
		}
		data, err := json.Marshal(e)
		if err != nil {
			return err
		}
		msg := string(data)
		switch {
		case e.Event == "finding.new" && e.Severity == "critical":
			err = w.Crit(msg)
		case e.Event == "finding.new" && e.Severity == "high":
			err = w.Err(msg)
		case e.Event == "finding.new" && e.Severity == "medium", e.Event == "unchecked.new":
			err = w.Warning(msg)
		case e.Event == "finding.new":
			err = w.Notice(msg)
		default:
			err = w.Info(msg)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

package schedule

import (
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// The vulnerability feed is refreshed by its own hourly job, apart from
// the scans: Wordfence allows one download every 30 minutes per API key,
// and servers sharing a key scan at the same times. Each server runs the
// job at its own minute, derived from its machine ID, so that servers
// spread over the hour without any configuration. The job only downloads
// when the copy is a day old, so most runs do nothing.
const (
	feedServiceFile = "/etc/systemd/system/wpatrol-feed.service"
	feedTimerFile   = "/etc/systemd/system/wpatrol-feed.timer"
	feedTimer       = "wpatrol-feed.timer"
	// FeedCommand is what the job runs.
	FeedCommand = "vulnerabilities update --quiet"
)

// FeedMinute is the minute of the hour this machine refreshes the feed at:
// a hash of /etc/machine-id (of the host name without it), stable across
// reinstalls and different from server to server.
func FeedMinute(root string) int {
	id, err := os.ReadFile(filepath.Join(root, "/etc/machine-id"))
	if err != nil || len(strings.TrimSpace(string(id))) == 0 {
		h, _ := os.Hostname()
		id = []byte(h)
	}
	f := fnv.New32a()
	f.Write([]byte(strings.TrimSpace(string(id))))
	return int(f.Sum32() % 60)
}

// FeedServiceUnit refreshes the feed once; it needs the network and the
// state directory, nothing else.
func FeedServiceUnit(o Options) string {
	return `# Installed by "wpatrol schedule install". Changes are overwritten on reinstall.
[Unit]
Description=wpatrol: refresh the vulnerability feed
Documentation=https://github.com/encodia/wpatrol
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=` + o.Binary + ` ` + FeedCommand + `
TimeoutStartSec=20min
Nice=19
IOSchedulingClass=idle
MemoryMax=256M
StateDirectory=wpatrol
StateDirectoryMode=0700
UMask=0077
` + hardening
}

// FeedTimerUnit runs the refresh every hour at this machine's minute.
func FeedTimerUnit(o Options) string {
	return fmt.Sprintf(`# Installed by "wpatrol schedule install". Changes are overwritten on reinstall.
[Unit]
Description=Refresh the wpatrol vulnerability feed hourly (minute %02d of this server)

[Timer]
OnCalendar=*-*-* *:%02d:00
AccuracySec=1min

[Install]
WantedBy=timers.target
`, o.FeedMinute, o.FeedMinute)
}

var (
	reTimerTimes = regexp.MustCompile(`(?m)^OnCalendar=\*-\*-\* (\d\d:\d\d):00(?: (\S+))?$`)
	reCronTimes  = regexp.MustCompile(`(?m)^# Daily scan at ([0-9:, ]+?)(?: \(([^)]+)\))?\.$`)
)

// parseInstalled reads the times and time zone of an installed schedule
// from the timer unit or from the comment of a cron entry.
func parseInstalled(text string) ([]string, string, bool) {
	if m := reTimerTimes.FindAllStringSubmatch(text, -1); len(m) > 0 {
		var times []string
		for _, x := range m {
			times = append(times, x[1])
		}
		return times, m[0][2], true
	}
	if m := reCronTimes.FindStringSubmatch(text); m != nil {
		zone := m[2]
		if zone == "server time" {
			zone = ""
		}
		return strings.Split(m[1], ", "), zone, true
	}
	return nil, "", false
}

// Current returns the times and time zone of the schedule installed for
// root (systemd or cron), so that reinstalling keeps them.
func Current(root string) ([]string, string, bool) {
	for _, f := range []string{timerFile, cronFile} {
		if data, err := os.ReadFile(filepath.Join(root, f)); err == nil {
			if t, z, ok := parseInstalled(string(data)); ok {
				return t, z, true
			}
		}
	}
	return nil, "", false
}

// CurrentUser is Current for the user's crontab.
func CurrentUser() ([]string, string, bool) {
	cur, err := Crontab.Read()
	if err != nil {
		return nil, "", false
	}
	return parseInstalled(cur)
}

// FeedJobInstalled reports whether the hourly refresh is scheduled: scans
// then leave the download to it.
func FeedJobInstalled(root string, user bool) bool {
	if user {
		cur, err := Crontab.Read()
		return err == nil && strings.Contains(cur, FeedCommand)
	}
	if _, err := os.Stat(filepath.Join(root, feedTimerFile)); err == nil {
		return true
	}
	data, err := os.ReadFile(filepath.Join(root, cronFile))
	return err == nil && strings.Contains(string(data), FeedCommand)
}

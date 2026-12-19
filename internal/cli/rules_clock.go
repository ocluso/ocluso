package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
)

// The clock. Anything running as an admin user can change the Mac's clock or
// its time zone, and so move a closed period. ocluso can't stop that, but it
// leaves a trace: a jump of the wall clock against a clock that only counts
// up (it goes on through sleep, and starts again at boot) of more than two
// minutes is logged, and so is a change of the system's time zone.
//
// Checked where a rule with times is decided, and by the app's sweep every
// minute.

const clockJump = 2 * time.Minute

func clockFile() string { return filepath.Join(config.Dir(), "rules-clock.json") }

type clockState struct {
	Wall time.Time     `json:"wall"`
	Up   time.Duration `json:"up"`   // the counting clock then
	Zone string        `json:"zone"` // the system's time zone then
}

// clockCheck logs a clock jump or a change of the zone since the last check.
func (a *App) clockCheck() {
	up, ok := upTime()
	if !ok {
		return
	}
	now := a.ruleNow()
	zone := ""
	if z, err := a.ruleZone(); err == nil {
		zone = z.Name
	}
	var old clockState
	b, err := os.ReadFile(clockFile())
	had := err == nil && json.Unmarshal(b, &old) == nil && !old.Wall.IsZero()
	if had && up >= old.Up { // a smaller count means the Mac started again
		want := old.Wall.Add(up - old.Up)
		if d := now.Sub(want); d > clockJump || d < -clockJump {
			a.audit(audit.Entry{Event: "clock", Via: "rules", Result: fmt.Sprintf("the clock jumped by %s: it said %s, and should have said %s",
				d.Round(time.Second), now.Local().Format("2 Jan 15:04:05"), want.Local().Format("2 Jan 15:04:05"))})
		}
	}
	if had && old.Zone != "" && zone != "" && old.Zone != zone {
		a.audit(audit.Entry{Event: "clock", Via: "rules", Result: fmt.Sprintf("the system's time zone changed from %s to %s", old.Zone, zone)})
	}
	if had && now.Sub(old.Wall).Abs() < 20*time.Second && old.Zone == zone {
		return // checked a moment ago
	}
	nb, _ := json.Marshal(clockState{Wall: now, Up: up, Zone: zone})
	if config.EnsureDir() == nil {
		tmp := clockFile() + ".tmp"
		if os.WriteFile(tmp, nb, 0o600) == nil {
			_ = os.Rename(tmp, clockFile())
		}
	}
}

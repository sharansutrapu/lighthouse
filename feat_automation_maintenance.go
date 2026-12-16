package main

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"lighthouse/alerts"
	"lighthouse/cluster"
	"lighthouse/db"

	"github.com/moby/moby/client"
)

// Maintenance windows are read by three consumers: alerts (SuppressAlerts),
// the operation pipeline for automation and schedules (HoldAutomation) and the
// future update pipeline (HoldUpdates, see UpdatesHeld).

const (
	maintenanceMaxWindows = 200
	// maintenanceSystemSubject is how alerts name host-level events.
	maintenanceSystemSubject = "System"
)

func init() {
	alerts.MaintenanceCheck = maintenanceSuppressesAlerts
	RegisterOpGuard(maintenanceOpGuard)
}

// autoActiveWindow is a maintenance window with the stretch of it that is in force.
type autoActiveWindow struct {
	Window MaintenanceWindow
	Start  time.Time
	End    time.Time
}

// span reports whether the window is in force at `at` and when that stretch
// begins and ends. A recurring window is read in its own time zone.
func (w *MaintenanceWindow) span(at time.Time) (time.Time, time.Time, bool) {
	if !w.Recurring {
		if w.StartsAt == nil || w.EndsAt == nil || at.Before(*w.StartsAt) || !at.Before(*w.EndsAt) {
			return time.Time{}, time.Time{}, false
		}
		return *w.StartsAt, *w.EndsAt, true
	}
	c, err := parseCronExpr(w.CronExpr)
	if err != nil || w.DurationMinutes <= 0 {
		return time.Time{}, time.Time{}, false
	}
	loc, err := cronLoadZone(w.Timezone)
	if err != nil {
		return time.Time{}, time.Time{}, false
	}
	length := time.Duration(w.DurationMinutes) * time.Minute
	// The occurrence in force is the first one that starts after at-length: it
	// is the only candidate, because occurrences are at least `length` apart.
	start := c.next(at.Add(-length), loc)
	if start.IsZero() || start.After(at) {
		return time.Time{}, time.Time{}, false
	}
	return start, start.Add(length), true
}

// appliesTo reports whether the window covers a subject: a container name (or
// "System" for host-level alerts) and its environment label, when known.
func (w *MaintenanceWindow) appliesTo(subject, env string) bool {
	switch w.ScopeKind {
	case maintScopeAll:
		return true
	case maintScopePattern:
		re, err := regexp.Compile(w.Pattern)
		return err == nil && re.MatchString(subject)
	case maintScopeEnv:
		return env != "" && strings.EqualFold(env, w.Pattern)
	}
	return false
}

// loadMaintenanceWindows reads the stored windows.
func loadMaintenanceWindows() []MaintenanceWindow {
	if db.GormDB == nil {
		return nil
	}
	var windows []MaintenanceWindow
	if err := db.GormDB.Order("id").Limit(maintenanceMaxWindows).Find(&windows).Error; err != nil {
		return nil
	}
	return windows
}

// windowsInForce picks the windows in force at the given time, whatever they
// cover, the one ending last first.
func windowsInForce(windows []MaintenanceWindow, at time.Time) []autoActiveWindow {
	var active []autoActiveWindow
	for _, w := range windows {
		if start, end, ok := w.span(at); ok {
			active = append(active, autoActiveWindow{Window: w, Start: start, End: end})
		}
	}
	sort.SliceStable(active, func(i, j int) bool { return active[i].End.After(active[j].End) })
	return active
}

// maintenanceWindowsAt lists every window in force at the given time.
func maintenanceWindowsAt(at time.Time) []autoActiveWindow {
	return windowsInForce(loadMaintenanceWindows(), at)
}

// maintenanceHoldIn finds, among windows that are already loaded, the one in
// force at `at` that holds automation for the subject. The backtest evaluates
// many moments against one read of the table.
func maintenanceHoldIn(windows []MaintenanceWindow, subject, env string, at time.Time) *autoActiveWindow {
	for _, aw := range windowsInForce(windows, at) {
		if aw.Window.HoldAutomation && aw.Window.appliesTo(subject, env) {
			held := aw
			return &held
		}
	}
	return nil
}

// maintenanceFor finds the window in force that covers the subject and
// satisfies want (nil accepts any).
func maintenanceFor(subject, env string, at time.Time, want func(*MaintenanceWindow) bool) *autoActiveWindow {
	for _, aw := range maintenanceWindowsAt(at) {
		w := aw.Window
		if (want == nil || want(&w)) && w.appliesTo(subject, env) {
			return &aw
		}
	}
	return nil
}

// ActiveMaintenance returns the maintenance window that covers subject at the
// given time. The subject is a container name; host-level alerts use "System".
// Windows scoped by environment match through the label last seen on the
// container. The result depends only on the stored windows and the arguments.
func ActiveMaintenance(subject string, at time.Time) (*MaintenanceWindow, bool) {
	aw := maintenanceFor(subject, autoEnvOf(subject), at, nil)
	if aw == nil {
		return nil, false
	}
	w := aw.Window
	return &w, true
}

// UpdatesHeld reports whether a maintenance window that holds updates covers
// the subject right now; the update pipeline calls it before applying anything.
func UpdatesHeld(subject string) (*MaintenanceWindow, bool) {
	aw := maintenanceFor(subject, autoEnvOf(subject), time.Now(), func(w *MaintenanceWindow) bool { return w.HoldUpdates })
	if aw == nil {
		return nil, false
	}
	w := aw.Window
	return &w, true
}

// maintenanceSuppressesAlerts is installed as alerts.MaintenanceCheck.
func maintenanceSuppressesAlerts(subject string) bool {
	return maintenanceFor(subject, autoEnvOf(subject), time.Now(), func(w *MaintenanceWindow) bool { return w.SuppressAlerts }) != nil
}

// maintenanceOpGuard holds back automation and schedules while a window that
// holds automation covers what the operation touches. People are only warned:
// they may well be the ones doing the maintenance. AI agents (ActorMCP) act
// for a person in a live session and are treated like one.
func maintenanceOpGuard(oc OpContext, op Operation) []Finding {
	switch oc.Actor.Kind {
	case ActorAutomation, ActorSchedule, ActorUser:
	default:
		return nil
	}
	var holding []autoActiveWindow
	for _, aw := range maintenanceWindowsAt(time.Now()) {
		if aw.Window.HoldAutomation {
			holding = append(holding, aw)
		}
	}
	if len(holding) == 0 {
		return nil
	}
	subject, env := maintenanceSubjectFor(oc, holding)
	for _, aw := range holding {
		if !aw.Window.appliesTo(subject, env) {
			continue
		}
		until := aw.End.UTC().Format("2006-01-02 15:04 MST")
		if oc.Actor.Kind == ActorUser {
			return []Finding{{Severity: SeverityWarn, Code: "maintenance_window", Message: fmt.Sprintf("Maintenance window %q is in force until %s.", aw.Window.Name, until)}}
		}
		return []Finding{{Severity: SeverityBlock, Code: "maintenance_window", Overridable: true,
			Message: fmt.Sprintf("Maintenance window %q is in force until %s; automation is on hold.", aw.Window.Name, until)}}
	}
	return nil
}

// maintenanceSubjectFor names what an operation touches. Windows that cover
// everything need no lookup; scoped ones need the container's real name and
// environment, which the parameter (an ID or a name) does not give.
func maintenanceSubjectFor(oc OpContext, holding []autoActiveWindow) (subject, env string) {
	if id := oc.Params["container"]; id != "" {
		subject = id
		scoped := false
		for _, aw := range holding {
			scoped = scoped || aw.Window.ScopeKind != maintScopeAll
		}
		if !scoped {
			return subject, ""
		}
		if LighthouseMode == "hub" {
			if _, name, _, ok := cluster.FindSpokeContainer(id); ok {
				return name, ""
			}
		}
		if oc.Cli != nil && isValidContainerID(id) {
			ctx := oc.Ctx
			if ctx == nil {
				ctx = context.Background()
			}
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			if insp, err := oc.Cli.ContainerInspect(ctx, id, client.ContainerInspectOptions{}); err == nil {
				subject = strings.TrimPrefix(insp.Container.Name, "/")
				if insp.Container.Config != nil {
					env = insp.Container.Config.Labels[automationEnvLabel]
				}
			}
		}
		return subject, env
	}
	if stack := oc.Params["stack"]; stack != "" {
		return stack, ""
	}
	return maintenanceSystemSubject, ""
}

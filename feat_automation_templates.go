package main

// Rule templates are starting points for the "new rule" wizard. Each carries
// an ordinary rule definition (the body POST /api/automation/rules accepts), so
// choosing one just pre-fills the form. A rule created from a template still
// starts in dry-run, belongs to the person who saves it and runs with their
// permissions.

type autoTemplate struct {
	ID      string      `json:"id"`
	Title   string      `json:"title"`
	Summary string      `json:"summary"`
	Details []string    `json:"details"`
	Rule    ruleRequest `json:"rule"`
}

func automationTemplates() []autoTemplate {
	return []autoTemplate{
		{
			ID:      "autoheal-unhealthy",
			Title:   "Autoheal unhealthy containers",
			Summary: "Restart a container whose health check keeps failing.",
			Details: []string{
				"Acts on containers that have a health check and have been unhealthy for 3 minutes in a row.",
				"Restarts the container, then waits at least 10 minutes before trying again.",
				"When the restarts do not help (3 in a row), the rule stops and asks a person to take over.",
			},
			Rule: ruleRequest{
				Name: "Autoheal unhealthy containers", TriggerType: trigUnhealthyFor, TriggerParams: autoTriggerParams{Minutes: 3},
				OpID: "container.restart", Params: map[string]string{"container": "{{container}}"},
				CooldownSeconds: 600, MaxAttemptsPerHour: 3, BreakerThreshold: 3,
			},
		},
		{
			ID:      "restart-after-oom",
			Title:   "Restart after out-of-memory",
			Summary: "Restart a container the kernel killed for exceeding its memory limit, and flag the cause.",
			Details: []string{
				"Acts when Docker reports that a container was killed for running out of memory.",
				"Restarts it and adds an item to the attention list suggesting a higher memory limit, because a restart alone only hides the cause.",
				"When it keeps happening (3 restarts that did not help), the rule stops and asks a person to take over.",
			},
			Rule: ruleRequest{
				Name: "Restart after out-of-memory", TriggerType: trigOOM,
				OpID: "container.restart", Params: map[string]string{"container": "{{container}}"},
				NotifyHuman:     true,
				NotifyMessage:   "The container ran out of memory. Restarting only hides the cause: raise its memory limit or look for a leak.",
				CooldownSeconds: 300, MaxAttemptsPerHour: 3, BreakerThreshold: 3,
			},
		},
		{
			ID:      "clean-disk-85",
			Title:   "Clean up at 85 % disk",
			Summary: "Remove unused dangling images when the host disk is 85 % full.",
			Details: []string{
				"Checks the disk of the host LightHouse runs on every 30 seconds.",
				"Removes untagged images that no container uses. A dry run lists exactly which ones; images any container uses are never touched.",
				"Needs the right to remove things. When two clean-ups do not bring the disk down, the rule stops and asks a person to take over.",
			},
			Rule: ruleRequest{
				Name: "Clean up at 85 % disk", TriggerType: trigDiskHigh, TriggerParams: autoTriggerParams{Percent: 85},
				OpID:            "image.prune_dangling",
				CooldownSeconds: 6 * 60 * 60, MaxAttemptsPerHour: 2, BreakerThreshold: 2,
			},
		},
		{
			ID:      "restart-loop-escalate",
			Title:   "Restart loop: escalate",
			Summary: "Tell a person when a container keeps dying, instead of restarting it yet again.",
			Details: []string{
				"Acts when a container dies 3 times within 10 minutes. Stops you asked for (docker stop) are not counted.",
				"Only notifies: it adds an item to the attention list and sends an alert. It never restarts anything.",
			},
			Rule: ruleRequest{
				Name: "Restart loop: escalate", TriggerType: trigRestartLoop, TriggerParams: autoTriggerParams{Deaths: 3, WindowMinutes: 10},
				NotifyHuman:     true,
				NotifyMessage:   "Automatic restarts do not fix a crash loop. Check the container's logs.",
				CooldownSeconds: 1800, MaxAttemptsPerHour: 3, BreakerThreshold: 3,
			},
		},
	}
}

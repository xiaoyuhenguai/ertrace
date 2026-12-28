//go:build linux

package collect

import "time"

// Collectors lists the Linux collectors in execution order with their
// individual time budgets. Modules run one at a time to keep the host load low.
func Collectors() []Collector {
	return []Collector{
		{Name: "system", Timeout: 40 * time.Second, Run: CollectSystem},
		{Name: "processes", Timeout: 120 * time.Second, Run: CollectProcesses},
		{Name: "network", Timeout: 45 * time.Second, Run: CollectNetwork},
		{Name: "sessions", Timeout: 20 * time.Second, Run: CollectSessions},
		{Name: "accounts", Timeout: 30 * time.Second, Run: CollectAccounts},
		{Name: "persistence", Timeout: 120 * time.Second, Run: CollectPersistence},
		{Name: "kernel", Timeout: 60 * time.Second, Run: CollectKernel},
		{Name: "files", Timeout: 180 * time.Second, Run: CollectFiles},
		{Name: "web", Timeout: 180 * time.Second, Run: CollectWeb},
		{Name: "events", Timeout: 180 * time.Second, Run: CollectEvents},
		{Name: "history", Timeout: 30 * time.Second, Run: CollectHistory},
	}
}

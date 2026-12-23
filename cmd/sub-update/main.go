// Command sub-update refreshes the server list from the subscription and
// applies it through the router rebuild.
package main

import (
	"flag"
	"fmt"
	"os"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/config"
	"vpn-agent/internal/plugins"
	"vpn-agent/internal/router"
	"vpn-agent/internal/subscription"
)

func main() { os.Exit(run()) }

// run returns the exit code so that the deferred lock release executes.
func run() int {
	if err := plugins.RegisterAll(); err != nil {
		return fail(err)
	}
	dryRun := flag.Bool("dry-run", false, "fetch and stage the server list, but replace nothing and restart nothing")
	force := flag.Bool("force", false, "take an address rotation at once, whatever the age of the list")
	flag.Parse()
	if appdir.NeedRoot(*dryRun) {
		if err := appdir.Elevate(); err != nil {
			return fail(err)
		}
	}

	paths, err := appdir.New()
	if err != nil {
		return fail(err)
	}
	if !*dryRun {
		appdir.TouchLog(paths.SubLog)
	}
	release, err := paths.Lock()
	if err != nil {
		return fail(err)
	}
	defer release()
	if err := subscription.Update(paths, subscription.Options{DryRun: *dryRun, Force: *force}, os.Stdout, os.Stderr); err != nil {
		return fail(err)
	}
	if *dryRun {
		return 0
	}
	// Новый список мог перенумеровать теги: до следующего vpn-select
	// (до 10 минут) роутер без пина живёт на leastPing-балансере, который
	// раскидывает соединения одного сайта по разным адресам. Выбор
	// перезапускается немедленно, окно сжимается до секунд.
	if selectAgent := config.Get().Agent("select").Label; router.Installed(selectAgent) {
		if _, err := router.Restart(selectAgent); err != nil {
			fmt.Fprintln(os.Stderr, "sub-update: vpn-select не перезапущен:", err)
		}
	}
	return 0
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "sub-update:", err)
	return 1
}

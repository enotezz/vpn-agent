package ctl

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/config"
	"vpn-agent/internal/hosts"
	"vpn-agent/internal/slice"
)

// AddHosts adds the domains to the hosts list — above the managed section of
// vpn-sense, each with the day and the «vpnctl» mark — and applies the config
// the files build now: a rules-only change is switched in without a restart,
// a router that is down or an API that refuses sends it down the restart. An
// apply failure puts the previous hosts back; a dry run writes nothing and
// starts nothing. Entries the list already carries are reported and change
// nothing. The caller has run the command through appdir.NeedRoot and
// appdir.Elevate; the lock of the live directory is taken here.
func AddHosts(paths *appdir.Paths, w io.Writer, entries []string, dryRun bool) error {
	release, err := paths.Lock()
	if err != nil {
		return err
	}
	defer release()

	old, err := os.ReadFile(paths.Hosts)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	next, added, present, err := hosts.Add(string(old), time.Now(), entries...)
	if err != nil {
		return err
	}
	for _, e := range present {
		fmt.Fprintf(w, "%s: уже в hosts\n", e)
	}
	if len(added) == 0 {
		return nil
	}
	if dryRun {
		for _, e := range added {
			fmt.Fprintf(w, "%s: будет добавлено\n", e)
		}
		return nil
	}
	before, err := appdir.Take(paths.Hosts)
	if err != nil {
		return err
	}
	if err := appdir.WriteAtomic(paths.Hosts, []byte(next), os.FileMode(config.Get().Files.HostsMode)); err != nil {
		return err
	}
	if err := slice.Apply(paths, slice.Options{}, w, os.Stderr); err != nil {
		if restore := before.Restore(); restore != nil {
			return fmt.Errorf("%w (к тому же не удалось откатить %s: %v)", err, paths.Hosts, restore)
		}
		note := "конфиг не применён, hosts откачен"
		switch {
		case errors.Is(err, slice.ErrRejected):
			note = "конфиг не принят, hosts откачен"
		case errors.Is(err, slice.ErrNotApplied):
			note = "роутер не поднялся на новом конфиге, hosts откачен"
		}
		return fmt.Errorf("%s: %w", note, err)
	}
	for _, e := range added {
		fmt.Fprintf(w, "%s: добавлено\n", e)
	}
	return nil
}

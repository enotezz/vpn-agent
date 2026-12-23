package plugin

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"vpn-agent/internal/appdir"
)

// FlagSet is the flag set of a subcommand, whose usage is its text and whose
// output is the command's stderr.
func FlagSet(c Context, name, usage string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	fs.SetOutput(c.Stderr)
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage) }
	return fs
}

// Dispatch runs `vpnctl args`: the command the registry carries; without
// arguments the helper's usage, or the registry's commands where there is
// no helper; an unknown command is the line people grep for, naming the
// helper's help or, without one, what the registry has. The codes are the
// commands' own: 0, 1 for a failure, 2 for a wrong use.
func Dispatch(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		if h, ok := activeHelper(); ok {
			h.Usage(stdout)
			return 0
		}
		fmt.Fprintf(stdout, "Команды: %s\n", strings.Join(commandNames(), ", "))
		return 0
	}
	name := args[0]
	if name == "-h" || name == "--help" {
		name = "help"
	}
	if cmd, ok := FindCommand(name); ok {
		return cmd.Run(Context{Args: args[1:], Stdout: stdout, Stderr: stderr})
	}
	if _, ok := activeHelper(); ok {
		fmt.Fprintf(stderr, "vpnctl: нет команды %q (см. vpnctl help)\n", name)
	} else {
		fmt.Fprintf(stderr, "vpnctl: нет команды %q; команды: %s\n", name, strings.Join(commandNames(), ", "))
	}
	return 2
}

// Fail prints an error the way every command does and returns the code of a
// failure.
func Fail(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, "vpnctl:", err)
	return 1
}

// activeHelper is the helper plugin the live directory runs; none when the
// directory cannot be resolved or the build carries no helper.
func activeHelper() (Helper, bool) {
	paths, err := appdir.New()
	if err != nil {
		return nil, false
	}
	m, ok := ReadActive(paths, nil).Of(KindHelp)
	if !ok {
		return nil, false
	}
	h, ok := m.Impl.(Helper)
	return h, ok
}

func commandNames() []string {
	var names []string
	for _, c := range Commands() {
		names = append(names, c.Name)
	}
	return names
}

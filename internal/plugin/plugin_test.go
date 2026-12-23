package plugin

import (
	"errors"
	"slices"
	"testing"
)

// decider is a plugin of the kind every test of the registry needs.
func decider(name string, def bool) Manifest {
	return Manifest{Name: name, Kind: KindDecider, Default: def, Summary: name}
}

func TestAddRejectsDuplicateName(t *testing.T) {
	t.Cleanup(Override(decider("first", true)))
	err := Add(decider("first", false))
	if !errors.Is(err, ErrDuplicateName) {
		t.Fatalf("Add of a second plugin named first = %v, want ErrDuplicateName", err)
	}
}

func TestAddRejectsSecondDefault(t *testing.T) {
	t.Cleanup(Override(decider("first", true)))
	err := Add(decider("second", true))
	if !errors.Is(err, ErrSecondDefault) {
		t.Fatalf("Add of a second default of select-server = %v, want ErrSecondDefault", err)
	}
}

func TestAddAcceptsOneDefaultPerKind(t *testing.T) {
	t.Cleanup(Override(decider("first", true)))
	if err := Add(Manifest{Name: "helper", Kind: KindHelp, Default: true}); err != nil {
		t.Fatalf("Add of a default of another kind = %v, want none", err)
	}
}

func TestCommandsAreSortedByName(t *testing.T) {
	t.Cleanup(Override(
		Manifest{Name: "zeta", Commands: []Command{{Name: "status"}, {Name: "list"}}},
		Manifest{Name: "alpha", Commands: []Command{{Name: "add"}}},
	))
	var names []string
	for _, c := range Commands() {
		names = append(names, c.Name)
	}
	if want := []string{"add", "list", "status"}; !slices.Equal(names, want) {
		t.Fatalf("Commands() = %v, want %v", names, want)
	}
	if c, ok := FindCommand("list"); !ok || c.Name != "list" {
		t.Fatalf("FindCommand(list) = %q, %v", c.Name, ok)
	}
	if _, ok := FindCommand("nosuch"); ok {
		t.Fatal("FindCommand(nosuch) found a command")
	}
}

func TestConsumersAreJobsThatUseTheKind(t *testing.T) {
	t.Cleanup(Override(
		decider("d", true),
		Manifest{Name: "select", Kind: KindJob, Uses: []Kind{KindDecider, KindObservatory}},
		Manifest{Name: "sense", Kind: KindJob, Uses: []Kind{KindObservatory}},
		Manifest{Name: "not-a-job", Kind: KindHelp, Uses: []Kind{KindDecider}},
	))
	var names []string
	for _, m := range Consumers(KindDecider) {
		names = append(names, m.Name)
	}
	if want := []string{"select"}; !slices.Equal(names, want) {
		t.Fatalf("Consumers(select-server) = %v, want %v", names, want)
	}
}

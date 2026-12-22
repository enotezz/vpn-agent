package sense

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStateRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sense-state.json")
	st := empty()
	e := st.entry("example.com")
	e.Ticks, e.Verdict, e.Last = 2, verdictRestricted, "2026-12-22T10:00:00Z"
	if err := st.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	e = got.Domains["example.com"]
	if e == nil || e.Ticks != 2 || e.Verdict != verdictRestricted {
		t.Errorf("round trip потерял запись: %+v", got.Domains)
	}
}

func TestStateMissingIsEmpty(t *testing.T) {
	st, err := Load(filepath.Join(t.TempDir(), "absent.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Domains) != 0 {
		t.Errorf("отсутствующий файл — пустое состояние, а не %v", st.Domains)
	}
}

func TestStateCorruptIsError(t *testing.T) {
	// Тихий сброс тиков перевёрнул бы домены, которые пользователь удалил из
	// секции нарочно: битый файл — ошибка, а не пустое состояние.
	path := filepath.Join(t.TempDir(), "sense-state.json")
	os.WriteFile(path, []byte("{не json"), 0o600)
	if _, err := Load(path); err == nil {
		t.Error("битый state должен быть ошибкой")
	}
}

func TestFlippedSorted(t *testing.T) {
	st := empty()
	for _, h := range []string{"z.example", "a.example", "m.example"} {
		e := st.entry(h)
		e.Flipped = true
	}
	st.entry("plain.example") // не перевёрнут
	got := st.flipped()
	want := []string{"a.example", "m.example", "z.example"}
	if len(got) != len(want) {
		t.Fatalf("flipped() = %v, хочется %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("flipped()[%d] = %s, хочется %s", i, got[i], want[i])
		}
	}
}

func TestCooling(t *testing.T) {
	now := time.Now()
	fresh := &Entry{Ticks: 0, Verdict: verdictOK, Last: now.Add(-time.Hour).UTC().Format(time.RFC3339)}
	if !fresh.cooling(now, HealthyCooldown) {
		t.Error("свежий ok-вердикт должен держать кулдаун")
	}
	old := &Entry{Ticks: 0, Verdict: verdictOK, Last: now.Add(-2 * HealthyCooldown).UTC().Format(time.RFC3339)}
	if old.cooling(now, HealthyCooldown) {
		t.Error("протухший ok-вердикт не должен держать кулдаун")
	}
	restricted := &Entry{Ticks: 1, Verdict: verdictRestricted, Last: fresh.Last}
	if restricted.cooling(now, HealthyCooldown) {
		t.Error("ограниченный домен проверяется каждый тик, без кулдауна")
	}
	var absent *Entry
	if absent.cooling(now, HealthyCooldown) {
		t.Error("нет записи — нет кулдауна")
	}
	// A streak that went silent must not hold a probe slot every tick: the
	// cooldown of the last verdict applies with Ticks > 0 too, unless the
	// last verdict is itself restricted.
	stalled := &Entry{Ticks: 2, Verdict: verdictSilent, Last: fresh.Last}
	if !stalled.cooling(now, SilentCooldown) {
		t.Error("ограниченная серия, ставшая тихой, должна охлаждаться")
	}
	// A timeout an hour ago is past its short clock; one a minute ago is not.
	stalled.Verdict = verdictTimeout
	if stalled.cooling(now, TimeoutCooldown) {
		t.Error("часовой давности таймаут охлаждается, хотя его часы — полчаса")
	}
	stalled.Last = now.Add(-time.Minute).UTC().Format(time.RFC3339)
	if !stalled.cooling(now, TimeoutCooldown) {
		t.Error("свежий таймаут должен охлаждаться")
	}
	// A timestamp in the future (the clock jumped) never cools.
	ahead := &Entry{Verdict: verdictSilent, Last: now.Add(time.Hour).UTC().Format(time.RFC3339)}
	if ahead.cooling(now, HealthyCooldown) {
		t.Error("будущая метка держит кулдаун")
	}
}

func TestRecentlySwept(t *testing.T) {
	now := time.Now()
	e := &Entry{}
	if e.recentlySwept(now, time.Hour) {
		t.Error("без перебора кулдауна нет")
	}
	e.Shopped = now.Add(-2 * time.Minute).UTC().Format(time.RFC3339)
	if !e.recentlySwept(now, time.Hour) || e.recentlySwept(now, time.Minute) {
		t.Error("кулдаун не по возрасту последнего перебора")
	}
	e.Shopped = now.Add(time.Hour).UTC().Format(time.RFC3339)
	if e.recentlySwept(now, time.Hour) {
		t.Error("перебор «в будущем» держит кулдаун")
	}
	var absent *Entry
	if absent.recentlySwept(now, time.Hour) {
		t.Error("нет записи — нет и кулдауна")
	}
}

func TestRecentlyWarped(t *testing.T) {
	// Часы WARP — отдельные от часов перебора: пустой перебор не держит
	// вопрос к туннелю, и наоборот.
	now := time.Now()
	e := &Entry{Shopped: now.Add(-time.Minute).UTC().Format(time.RFC3339)}
	if e.recentlyWarped(now, time.Hour) {
		t.Error("WARP ещё не спрашивали — кулдауна нет")
	}
	e.Warped = now.Add(-2 * time.Minute).UTC().Format(time.RFC3339)
	if !e.recentlyWarped(now, time.Hour) || e.recentlyWarped(now, time.Minute) {
		t.Error("кулдаун не по возрасту последнего вопроса к WARP")
	}
	e.Shopped = ""
	if !e.recentlyWarped(now, time.Hour) {
		t.Error("сброс перебора стёр часы WARP")
	}
	e.Warped = now.Add(time.Hour).UTC().Format(time.RFC3339)
	if e.recentlyWarped(now, time.Hour) {
		t.Error("вопрос к WARP «в будущем» держит кулдаун")
	}
	var absent *Entry
	if absent.recentlyWarped(now, time.Hour) {
		t.Error("нет записи — нет и кулдауна")
	}
}

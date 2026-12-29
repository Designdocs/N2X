package conf

import (
	"testing"
	"time"
)

func TestScheduledRestartDefaultsAndOverrides(t *testing.T) {
	for _, tt := range []struct {
		name     string
		settings map[string]any
		want     ScheduledRestartConfig
	}{
		{"legacy stays off", nil, ScheduledRestartConfig{IntervalDays: 3, StartTime: "03:00", EndTime: "05:00", Timezone: MaintenanceTimezone}},
		{"explicitly enable", map[string]any{"Enabled": true}, ScheduledRestartConfig{Enabled: true, IntervalDays: 3, StartTime: "03:00", EndTime: "05:00", Timezone: MaintenanceTimezone}},
		{"custom", map[string]any{"Enabled": true, "IntervalDays": 7, "StartTime": "01:30", "EndTime": "02:45", "Timezone": "Asia/Shanghai"}, ScheduledRestartConfig{Enabled: true, IntervalDays: 7, StartTime: "01:30", EndTime: "02:45", Timezone: "Asia/Shanghai"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			doc := validDoc()
			if tt.settings != nil {
				doc["ScheduledRestart"] = tt.settings
			}
			c, err := LoadValidated(writeDoc(t, doc), ValidateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if c.ScheduledRestart != tt.want {
				t.Fatalf("schedule = %+v, want %+v", c.ScheduledRestart, tt.want)
			}
		})
	}
}

func TestScheduledRestartUsesShanghaiDawnForLegacySettings(t *testing.T) {
	for _, zone := range []string{"", "Local", "America/Los_Angeles"} {
		c := ScheduledRestartConfig{Enabled: true, StartTime: "20:00", EndTime: "22:00", Timezone: zone}
		location, err := c.Location()
		if err != nil {
			t.Fatal(err)
		}
		at := time.Date(2026, 11, 7, 19, 30, 0, 0, time.UTC).In(location)
		if at.Weekday() != time.Sunday || at.Hour() != 3 || at.Minute() != 30 {
			t.Fatalf("legacy timezone %q scheduled against %s", zone, at)
		}
		start, end, err := c.MaintenanceWindow()
		if err != nil || start != 3*time.Hour || end != 5*time.Hour {
			t.Fatalf("legacy daytime window = %v–%v, err %v", start, end, err)
		}
	}
	c := ScheduledRestartConfig{Enabled: true, StartTime: "01:30", EndTime: "02:45", Timezone: MaintenanceTimezone}
	start, end, err := c.MaintenanceWindow()
	if err != nil || start != 90*time.Minute || end != 165*time.Minute {
		t.Fatalf("custom dawn window = %v–%v, err %v", start, end, err)
	}
}

func TestScheduledRestartRejectsInvalidConfig(t *testing.T) {
	for _, tt := range []struct {
		settings map[string]any
		path     string
	}{
		{map[string]any{"IntervalDays": 0}, "ScheduledRestart.IntervalDays"},
		{map[string]any{"IntervalDays": -1}, "ScheduledRestart.IntervalDays"},
		{map[string]any{"IntervalDays": 3651}, "ScheduledRestart.IntervalDays"},
		{map[string]any{"IntervalDays": 1.5}, "ScheduledRestart.IntervalDays"},
		{map[string]any{"StartTime": "3:00"}, "ScheduledRestart.StartTime"},
		{map[string]any{"StartTime": "24:00"}, "ScheduledRestart.StartTime"},
		{map[string]any{"EndTime": "05:60"}, "ScheduledRestart.EndTime"},
		{map[string]any{"EndTime": "03:00"}, "ScheduledRestart.EndTime"},
		{map[string]any{"StartTime": "23:00", "EndTime": "02:00"}, "ScheduledRestart.EndTime"},
		{map[string]any{"Timezone": "Unknown/Zone"}, "ScheduledRestart.Timezone"},
		{map[string]any{"Enable": true}, "ScheduledRestart.Enable"},
	} {
		doc := validDoc()
		doc["ScheduledRestart"] = tt.settings
		_, err := LoadValidated(writeDoc(t, doc), ValidateOptions{})
		assertIssue(t, err, tt.path)
	}
}

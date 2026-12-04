package api_test

import "testing"

func TestScheduleAPI(t *testing.T) {
	e, token := newAPI(t)
	alice, carol, dave := token("alice"), token("carol"), token("dave")
	const path = "/api/schedules"
	body := map[string]any{"bot": "order-sre", "minutes": 4, "instruction": "巡检"}
	var created struct{ ID string }
	if code := e.call(t, alice, "POST", path, body, nil); code != 400 {
		t.Fatalf("short interval: %d", code)
	}
	body["minutes"] = 5
	if code := e.call(t, dave, "POST", path, body, nil); code != 404 {
		t.Fatalf("invisible bot: %d", code)
	}
	if code := e.call(t, alice, "POST", path, body, &created); code != 201 || created.ID == "" {
		t.Fatalf("create: %d %+v", code, created)
	}
	control := path + "/" + created.ID + "/control"
	if code := e.call(t, carol, "POST", control, map[string]string{"action": "pause"}, nil); code != 404 {
		t.Fatalf("foreign control: %d", code)
	}
	var rows struct{ Schedules []struct{ Enabled bool } }
	if code := e.call(t, carol, "GET", path, nil, &rows); code != 200 || len(rows.Schedules) != 0 {
		t.Fatalf("foreign listing: %d %+v", code, rows)
	}
	for _, action := range []string{"pause", "resume", "delete"} {
		if code := e.call(t, alice, "POST", control, map[string]string{"action": action}, nil); code != 200 {
			t.Fatalf("%s: %d", action, code)
		}
		if code := e.call(t, alice, "GET", path, nil, &rows); code != 200 {
			t.Fatal(code)
		}
		if action == "delete" {
			if len(rows.Schedules) != 0 {
				t.Fatal("not deleted")
			}
		} else if len(rows.Schedules) != 1 || rows.Schedules[0].Enabled != (action == "resume") {
			t.Fatalf("%s: %+v", action, rows)
		}
	}
}

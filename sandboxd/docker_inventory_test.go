package sandboxd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDockerInventory(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1.43/containers/json":
			if r.URL.Query().Has("filters") {
				t.Error("container inventory must not filter labels")
			}
			if r.URL.Query().Get("all") != "true" {
				t.Error("containers query must include stopped containers")
			}
			fmt.Fprint(w, `[{"Id":"abc","State":"paused","Created":1700000000,"Labels":{"io.warden.container_uid":"ctr-1","io.warden.schema":"v2"},"Mounts":[{"Type":"volume","Name":"vol-1","Source":"/var/lib/docker/volumes/vol-1","Destination":"/workspace"}]},{"Id":"foreign","State":"running","Created":1700000001,"Labels":{},"Mounts":[{"Type":"volume","Name":"vol-1","Destination":"/data"}]}]`)
		case "/v1.43/volumes":
			var filters map[string][]string
			if err := json.Unmarshal([]byte(r.URL.Query().Get("filters")), &filters); err != nil || len(filters["label"]) != 1 || filters["label"][0] != "io.warden.sandbox=1" {
				t.Errorf("invalid volume filter: %q (%v)", r.URL.RawQuery, err)
			}
			fmt.Fprint(w, `{"Volumes":[{"Name":"vol-1","CreatedAt":"2023-11-14T22:13:20Z","Labels":{"io.warden.container_uid":"ctr-1"}}],"Warnings":null}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	d := &docker{http: &http.Client{Transport: rewriteTransport{base: server.URL}}}
	containers, err := d.listContainers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(containers) != 2 || containers[0].ID != "abc" || containers[0].State != "paused" || containers[0].Created.Unix() != 1700000000 || containers[0].Labels["io.warden.schema"] != "v2" || len(containers[0].Mounts) != 1 || containers[0].Mounts[0].Name != "vol-1" || containers[0].Mounts[0].Destination != "/workspace" {
		t.Fatalf("containers: %+v", containers)
	}
	if containers[1].ID != "foreign" || containers[1].State != "running" || len(containers[1].Labels) != 0 || len(containers[1].Mounts) != 1 || containers[1].Mounts[0].Name != "vol-1" {
		t.Fatalf("missing unlabelled volume consumer: %+v", containers[1])
	}
	volumes, err := d.listVolumes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(volumes) != 1 || volumes[0].Name != "vol-1" || volumes[0].Created.Unix() != 1700000000 || volumes[0].Labels["io.warden.container_uid"] != "ctr-1" {
		t.Fatalf("volumes: %+v", volumes)
	}
}

func TestDockerInventoryErrors(t *testing.T) {
	cases := []struct {
		name, body string
		status     int
		volume     bool
	}{
		{"http error", "daemon unavailable", 503, false},
		{"malformed json", "{", 200, false},
		{"missing container time", `[{"Id":"abc"}]`, 200, false},
		{"invalid volume time", `{"Volumes":[{"Name":"vol","CreatedAt":"bad"}]}`, 200, true},
		{"volume warnings", `{"Volumes":[],"Warnings":["partial inventory"]}`, 200, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(tc.status); fmt.Fprint(w, tc.body) }))
			defer server.Close()
			d := &docker{http: &http.Client{Transport: rewriteTransport{base: server.URL}, Timeout: time.Second}}
			var err error
			if tc.volume {
				_, err = d.listVolumes(context.Background())
			} else {
				_, err = d.listContainers(context.Background())
			}
			if err == nil {
				t.Fatal("expected error")
			}
			if tc.status == 503 && !strings.Contains(err.Error(), "503") {
				t.Fatalf("missing status: %v", err)
			}
		})
	}
}

func TestDockerInspectVolume(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1.43/volumes/vol-1":
			fmt.Fprint(w, `{"Name":"vol-1","CreatedAt":"2023-11-14T22:13:20Z","Labels":{"io.warden.container_uid":"ctr-1"}}`)
		default:
			http.Error(w, `{"message":"no such volume"}`, http.StatusNotFound)
		}
	}))
	defer server.Close()
	d := &docker{http: &http.Client{Transport: rewriteTransport{base: server.URL}}}
	v, err := d.inspectVolume(context.Background(), "vol-1")
	if err != nil || v.Name != "vol-1" || v.Labels["io.warden.container_uid"] != "ctr-1" || v.Created.IsZero() {
		t.Fatalf("volume=%+v err=%v", v, err)
	}
	if _, err = d.inspectVolume(context.Background(), "missing"); !IsDockerNotFound(err) {
		t.Fatalf("missing volume err=%v", err)
	}
}

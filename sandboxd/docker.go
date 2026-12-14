package sandboxd

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type dockerClient interface {
	create(context.Context, string, map[string]any) (string, error)
	start(context.Context, string) error
	remove(context.Context, string) error
	removeVolume(context.Context, string) error
	createVolume(context.Context, string, map[string]string) error
	inspectVolume(context.Context, string) (dockerVolume, error)
	pause(context.Context, string) error
	unpause(context.Context, string) error
	kill(context.Context, string) error
	putArchive(context.Context, string, string, io.Reader) error
	stats(context.Context, string) (statsResult, error)
	exec(context.Context, string, []string, time.Duration, int) (*execOutput, error)
	engineInfo(context.Context) (string, error)
	listContainers(context.Context) ([]dockerContainer, error)
	inspectContainer(context.Context, string) (dockerContainer, error)
	listVolumes(context.Context) ([]dockerVolume, error)
}

type dockerMount struct {
	Type        string `json:"Type"`
	Name        string `json:"Name"`
	Source      string `json:"Source"`
	Destination string `json:"Destination"`
}

type dockerContainer struct {
	State   string
	ID      string
	Created time.Time
	Labels  map[string]string
	Mounts  []dockerMount
}

type dockerVolume struct {
	Name    string
	Created time.Time
	Labels  map[string]string
}

// docker is a minimal Docker Engine API client over the local Unix socket.
type docker struct {
	http *http.Client
}

func newDocker(socket string) *docker {
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}}
	return &docker{http: &http.Client{Transport: tr}}
}

func (d *docker) do(ctx context.Context, method, path string, body io.Reader, ctype string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, "http://docker/v1.43"+path, body)
	if err != nil {
		return nil, err
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	return d.http.Do(req)
}

type dockerHTTPError struct {
	method, path string
	status       int
	body         string
}

func (e *dockerHTTPError) Error() string {
	return fmt.Sprintf("docker %s %s: %d %s", e.method, e.path, e.status, e.body)
}

// IsDeterministicDockerError reports whether Docker returned a client error.
func IsDeterministicDockerError(err error) bool {
	var response *dockerHTTPError
	return errors.As(err, &response) && response.status >= 400 && response.status < 500
}

// IsDockerNotFound reports whether Docker returned HTTP 404.
func IsDockerNotFound(err error) bool {
	var response *dockerHTTPError
	return errors.As(err, &response) && response.status == http.StatusNotFound
}

func (d *docker) json(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	ctype := ""
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body, ctype = bytes.NewReader(b), "application/json"
	}
	resp, err := d.do(ctx, method, path, body, ctype)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode >= 300 {
		return &dockerHTTPError{method: method, path: path, status: resp.StatusCode, body: strings.TrimSpace(string(data))}
	}
	if err != nil {
		return fmt.Errorf("docker %s %s: read response: %w", method, path, err)
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

func (d *docker) engineInfo(ctx context.Context) (string, error) {
	var info struct {
		ID string `json:"ID"`
	}
	if err := d.json(ctx, "GET", "/info", nil, &info); err != nil {
		return "", fmt.Errorf("docker engine info: %w", err)
	}
	if strings.TrimSpace(info.ID) == "" {
		return "", fmt.Errorf("docker engine info: missing engine ID")
	}
	return info.ID, nil
}

func (d *docker) listContainers(ctx context.Context) ([]dockerContainer, error) {
	var entries []struct {
		ID      string            `json:"Id"`
		State   string            `json:"State"`
		Created int64             `json:"Created"`
		Labels  map[string]string `json:"Labels"`
		Mounts  []dockerMount     `json:"Mounts"`
	}
	if err := d.json(ctx, "GET", "/containers/json?all=true", nil, &entries); err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	result := make([]dockerContainer, 0, len(entries))
	for _, entry := range entries {
		if entry.Created <= 0 {
			return nil, fmt.Errorf("container %q: invalid creation timestamp", entry.ID)
		}
		result = append(result, dockerContainer{ID: entry.ID, State: entry.State, Created: time.Unix(entry.Created, 0), Labels: entry.Labels, Mounts: entry.Mounts})
	}
	return result, nil
}

// inspectContainer reads one container by ID, including its labels and mounts.
func (d *docker) inspectContainer(ctx context.Context, id string) (dockerContainer, error) {
	if id == "" {
		return dockerContainer{}, &dockerHTTPError{status: http.StatusNotFound}
	}
	var out struct {
		ID      string `json:"Id"`
		Created string `json:"Created"`
		State   struct {
			Status string `json:"Status"`
		} `json:"State"`
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
		Mounts []dockerMount `json:"Mounts"`
	}
	if err := d.json(ctx, "GET", "/containers/"+url.PathEscape(id)+"/json", nil, &out); err != nil {
		return dockerContainer{}, err
	}
	created, _ := time.Parse(time.RFC3339Nano, out.Created)
	return dockerContainer{ID: out.ID, State: out.State.Status, Created: created, Labels: out.Config.Labels, Mounts: out.Mounts}, nil
}

func (d *docker) listVolumes(ctx context.Context) ([]dockerVolume, error) {
	var response struct {
		Volumes []struct {
			Name    string            `json:"Name"`
			Created string            `json:"CreatedAt"`
			Labels  map[string]string `json:"Labels"`
		} `json:"Volumes"`
		Warnings []string `json:"Warnings"`
	}
	filters := url.QueryEscape(`{"label":["io.warden.sandbox=1"]}`)
	if err := d.json(ctx, "GET", "/volumes?filters="+filters, nil, &response); err != nil {
		return nil, fmt.Errorf("list volumes: %w", err)
	}
	if len(response.Warnings) > 0 {
		return nil, fmt.Errorf("list volumes: Docker warnings: %s", strings.Join(response.Warnings, "; "))
	}
	result := make([]dockerVolume, 0, len(response.Volumes))
	for _, entry := range response.Volumes {
		created, err := time.Parse(time.RFC3339Nano, entry.Created)
		if err != nil || created.IsZero() {
			return nil, fmt.Errorf("volume %q: invalid creation timestamp %q", entry.Name, entry.Created)
		}
		result = append(result, dockerVolume{Name: entry.Name, Created: created, Labels: entry.Labels})
	}
	return result, nil
}

var _ dockerClient = (*docker)(nil)

// containerSpec builds the S1 hardened container configuration.
func containerSpec(image, volume string, l Limits, labels map[string]string) map[string]any {
	return map[string]any{
		"Image":           image,
		"User":            "10001:10001",
		"WorkingDir":      "/workspace",
		"Labels":          labels,
		"NetworkDisabled": true,
		"Env":             []string{"HOME=/tmp", "TMPDIR=/tmp"},
		"HostConfig": map[string]any{
			"NetworkMode":    "none",
			"ReadonlyRootfs": true,
			"CapDrop":        []string{"ALL"},
			"SecurityOpt":    []string{"no-new-privileges:true"},
			"Privileged":     false,
			"PidsLimit":      l.Pids,
			"Memory":         int64(l.MemoryMB) << 20,
			"MemorySwap":     int64(l.MemoryMB) << 20,
			"NanoCpus":       int64(l.CPUs * 1e9),
			"Tmpfs":          map[string]string{"/tmp": fmt.Sprintf("rw,nosuid,nodev,size=%dm", l.TmpMB)},
			"Mounts": []map[string]any{{
				"Type": "volume", "Source": volume, "Target": "/workspace",
			}},
			"IpcMode":    "private",
			"Init":       false,
			"AutoRemove": false,
			"LogConfig":  map[string]any{"Type": "none"},
		},
	}
}

func (d *docker) create(ctx context.Context, name string, spec map[string]any) (string, error) {
	var out struct{ Id string }
	if err := d.json(ctx, "POST", "/containers/create?name="+url.QueryEscape(name), spec, &out); err != nil {
		return "", err
	}
	return out.Id, nil
}

func (d *docker) start(ctx context.Context, id string) error {
	return d.json(ctx, "POST", "/containers/"+id+"/start", nil, nil)
}

func ignoreDockerNotFound(err error) error {
	if IsDockerNotFound(err) {
		return nil
	}
	return err
}

func (d *docker) remove(ctx context.Context, id string) error {
	return ignoreDockerNotFound(d.json(ctx, "DELETE", "/containers/"+id+"?force=true&v=true", nil, nil))
}

func (d *docker) removeVolume(ctx context.Context, name string) error {
	return ignoreDockerNotFound(d.json(ctx, "DELETE", "/volumes/"+url.PathEscape(name)+"?force=true", nil, nil))
}

func (d *docker) createVolume(ctx context.Context, name string, labels map[string]string) error {
	return d.json(ctx, "POST", "/volumes/create", map[string]any{"Name": name, "Labels": labels}, nil)
}

func (d *docker) inspectVolume(ctx context.Context, name string) (dockerVolume, error) {
	var out struct {
		Name    string            `json:"Name"`
		Created string            `json:"CreatedAt"`
		Labels  map[string]string `json:"Labels"`
	}
	if err := d.json(ctx, "GET", "/volumes/"+url.PathEscape(name), nil, &out); err != nil {
		return dockerVolume{}, err
	}
	created, _ := time.Parse(time.RFC3339Nano, out.Created)
	return dockerVolume{Name: out.Name, Created: created, Labels: out.Labels}, nil
}

func (d *docker) pause(ctx context.Context, id string) error {
	return d.json(ctx, "POST", "/containers/"+id+"/pause", nil, nil)
}

func (d *docker) unpause(ctx context.Context, id string) error {
	return d.json(ctx, "POST", "/containers/"+id+"/unpause", nil, nil)
}

func (d *docker) kill(ctx context.Context, id string) error {
	return d.json(ctx, "POST", "/containers/"+id+"/kill", nil, nil)
}

func (d *docker) putArchive(ctx context.Context, id, path string, tar io.Reader) error {
	archivePath := "/containers/" + id + "/archive?path=" + url.QueryEscape(path)
	resp, err := d.do(ctx, "PUT", archivePath, tar, "application/x-tar")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return &dockerHTTPError{method: "PUT", path: archivePath, status: resp.StatusCode, body: strings.TrimSpace(string(b))}
	}
	return nil
}

type statsResult struct {
	MemoryStats struct {
		Usage uint64 `json:"usage"`
		Limit uint64 `json:"limit"`
	} `json:"memory_stats"`
	PidsStats struct {
		Current uint64 `json:"current"`
	} `json:"pids_stats"`
	CPUStats struct {
		CPUUsage struct {
			TotalUsage uint64 `json:"total_usage"`
		} `json:"cpu_usage"`
	} `json:"cpu_stats"`
}

func (d *docker) stats(ctx context.Context, id string) (statsResult, error) {
	var s statsResult
	err := d.json(ctx, "GET", "/containers/"+id+"/stats?stream=false&one-shot=true", nil, &s)
	return s, err
}

type execOutput struct {
	ExitCode int
	Stdout   []byte
	Stderr   []byte
	Events   [][3]any // asciinema v2 events
	TimedOut bool
	Trunc    bool
}

// exec runs cmd inside the container, demultiplexing the stream and recording a cast.
func (d *docker) exec(ctx context.Context, id string, cmd []string, timeout time.Duration, maxOut int) (*execOutput, error) {
	var created struct{ Id string }
	if err := d.json(ctx, "POST", "/containers/"+id+"/exec", map[string]any{
		"AttachStdout": true, "AttachStderr": true, "Cmd": cmd, "WorkingDir": "/workspace", "User": "10001:10001",
	}, &created); err != nil {
		return nil, err
	}
	ectx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	b, _ := json.Marshal(map[string]any{"Detach": false, "Tty": false})
	resp, err := d.do(ectx, "POST", "/exec/"+created.Id+"/start", bytes.NewReader(b), "application/json")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, &dockerHTTPError{method: "POST", path: "/exec/" + created.Id + "/start", status: resp.StatusCode, body: strings.TrimSpace(string(b))}
	}
	out := &execOutput{}
	start := time.Now()
	hdr := make([]byte, 8)
	for {
		if _, err := io.ReadFull(resp.Body, hdr); err != nil {
			if ectx.Err() != nil && ctx.Err() == nil {
				out.TimedOut = true
			}
			break
		}
		n := binary.BigEndian.Uint32(hdr[4:])
		chunk := make([]byte, n)
		if _, err := io.ReadFull(resp.Body, chunk); err != nil {
			break
		}
		if len(out.Stdout)+len(out.Stderr) >= maxOut {
			out.Trunc = true
			continue
		}
		out.Events = append(out.Events, [3]any{time.Since(start).Seconds(), "o", string(chunk)})
		if hdr[0] == 2 {
			out.Stderr = append(out.Stderr, chunk...)
		} else {
			out.Stdout = append(out.Stdout, chunk...)
		}
	}
	if out.TimedOut {
		out.ExitCode = 124
		return out, nil
	}
	var inspect struct {
		Running  bool
		ExitCode int
	}
	for i := 0; i < 50; i++ {
		if err := d.json(ctx, "GET", "/exec/"+created.Id+"/json", nil, &inspect); err != nil {
			return nil, err
		}
		if !inspect.Running {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	out.ExitCode = inspect.ExitCode
	return out, nil
}

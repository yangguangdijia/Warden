package sandboxd

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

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
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("docker %s %s: %d %s", method, path, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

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

func (d *docker) remove(ctx context.Context, id string) error {
	return d.json(ctx, "DELETE", "/containers/"+id+"?force=true&v=true", nil, nil)
}

func (d *docker) removeVolume(ctx context.Context, name string) error {
	return d.json(ctx, "DELETE", "/volumes/"+url.PathEscape(name)+"?force=true", nil, nil)
}

func (d *docker) createVolume(ctx context.Context, name string, labels map[string]string) error {
	return d.json(ctx, "POST", "/volumes/create", map[string]any{"Name": name, "Labels": labels}, nil)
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
	resp, err := d.do(ctx, "PUT", "/containers/"+id+"/archive?path="+url.QueryEscape(path), tar, "application/x-tar")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("docker archive: %d %s", resp.StatusCode, strings.TrimSpace(string(b)))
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

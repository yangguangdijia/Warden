package doctor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/yangguangdijia/warden/core/modelgw"
)

func TestProbeModelUsesProtocol(t *testing.T) {
	var path, key, bearer string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, key, bearer = r.URL.Path, r.Header.Get("X-Api-Key"), r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"data":[{"id":"claude-x"}]}`))
	}))
	defer srv.Close()
	ps, err := modelgw.ParseProviders(`[{"protocol":"anthropic","baseURL":"` + srv.URL + `/v1","model":"claude-x","tier":"small","apiKey":"k-123"}]`)
	if err != nil {
		t.Fatal(err)
	}
	if err := probeModel(context.Background(), ps[0]); err != nil || path != "/v1/models" || key != "k-123" || bearer != "" {
		t.Fatalf("err=%v path=%s key=%q bearer=%q", err, path, key, bearer)
	}
}

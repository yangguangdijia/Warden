package sandboxd

import (
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"testing"

	"github.com/yangguangdijia/warden/internal/audit"
)

type retryMarkerStore struct {
	ownershipStore
	markers []bool
	fail    bool
}

func (s *retryMarkerStore) SetDeleteRetryable(_ context.Context, _, _, _ string, value bool) error {
	s.markers = append(s.markers, value)
	if s.fail {
		return errors.New("storage unavailable")
	}
	return nil
}

func (*retryMarkerStore) PrepareDelete(context.Context, string, string, string, audit.Entry) error {
	return nil
}
func (*retryMarkerStore) MarkDestroyedAndAudit(context.Context, string, string, string) error {
	return nil
}
func (*retryMarkerStore) TransferPooledForDeletion(context.Context, string, string, string, string) (bool, error) {
	return true, nil
}

func TestDeleteDockerCallRetryMarker(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want []bool
	}{
		{"success", nil, []bool{false}},
		{"client response", &dockerHTTPError{status: http.StatusConflict}, []bool{false, true}},
		{"server response", &dockerHTTPError{status: http.StatusInternalServerError}, []bool{false}},
		{"eof", io.EOF, []bool{false}},
		{"timeout", context.DeadlineExceeded, []bool{false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := &retryMarkerStore{}
			s := &Server{store: st, engineID: "engine", daemonID: "daemon"}
			called := false
			err := s.deleteDockerCall(context.Background(), &ownershipRecord{ContainerUID: "uid"}, func() error { called = true; return tc.err })
			if !called || !errors.Is(err, tc.err) || !reflect.DeepEqual(st.markers, tc.want) {
				t.Fatalf("called=%t err=%v markers=%v", called, err, st.markers)
			}
		})
	}
}

func TestDeleteDockerCallFailsClosedOnMarkerError(t *testing.T) {
	st := &retryMarkerStore{fail: true}
	s := &Server{store: st, engineID: "engine", daemonID: "daemon"}
	called := false
	err := s.deleteDockerCall(context.Background(), &ownershipRecord{ContainerUID: "uid"}, func() error { called = true; return nil })
	if err == nil || called {
		t.Fatalf("called=%t err=%v", called, err)
	}
}

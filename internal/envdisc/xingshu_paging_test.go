package envdisc

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// xsHostPages emulates a server that limits responses to one item per page.
type xsHostPages struct {
	Fetcher
	hostPage func(int) (int, string)
	calls    int
}

func (f *xsHostPages) Get(_ context.Context, path, query string) (int, []byte, error) {
	switch path {
	case "/api/v1/hosts":
		q, _ := url.ParseQuery(query)
		page, _ := strconv.Atoi(q.Get("page"))
		f.calls++
		if page != f.calls || q.Get("size") != "200" {
			return 0, nil, fmt.Errorf("unexpected request %s", query)
		}
		status, data := f.hostPage(page)
		return status, []byte(`{"code":0,"data":` + data + `}`), nil
	case "/api/v1/oncall/current":
		return 200, []byte(`{"code":0,"data":{"items":[]}}`), nil
	default:
		return 200, []byte(`{"code":0,"data":[]}`), nil
	}
}

func TestXingshuHostPagination(t *testing.T) {
	one := func(page, total int) string {
		return fmt.Sprintf(`{"items":[{"id":%d,"name":"host-%d"}],"total":%d,"page":%d,"page_size":1}`, page, page, total, page)
	}
	for _, tc := range []struct {
		name              string
		total, calls, got int
		last              string
		wantErr           string
	}{
		{"short page followed by more", 3, 3, 3, "", ""},
		{"empty complete", 0, 1, 0, `{"items":[],"total":0}`, ""},
		{"last page at cap", 50, 50, 50, "", ""},
		{"truncated at cap", 51, 50, 50, "", "50 页上限"},
		{"early empty page", 3, 2, 1, `{"items":[],"total":3}`, "空页"},
		{"server unavailable", 2, 1, 0, "503", "503"},
		{"server fails after first page", 2, 2, 1, "503", "503"},
		{"total changed", 3, 2, 1, one(2, 2), "总数不一致"},
		{"repeated page", 2, 2, 1, one(1, 2), "分页数据无效"},
		{"overlap without page number", 2, 2, 1, `{"items":[{"id":1}],"total":2}`, "重复的主机 ID"},
		{"invalid host", 1, 1, 0, `{"items":[null],"total":1}`, "无效"},
		{"null response", 0, 1, 0, `null`, "分页数据无效"},
		{"missing items", 0, 1, 0, `{"total":0}`, "分页数据无效"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &xsHostPages{hostPage: func(page int) (int, string) {
				if page == tc.calls && tc.last != "" {
					if tc.last == "503" {
						return 503, "null"
					}
					return 200, tc.last
				}
				return 200, one(page, tc.total)
			}}
			res := (xingshuSource{}).Discover(context.Background(), f, Conn{Name: "xs"})
			if f.calls != tc.calls || len(res.Resources) != tc.got {
				t.Fatalf("pages=%d hosts=%d errors=%v", f.calls, len(res.Resources), res.Errors)
			}
			for i, r := range res.Resources {
				if r.ExternalID != fmt.Sprintf("host/%d", i+1) {
					t.Fatalf("unexpected result %d: %+v", i, r)
				}
			}
			if tc.wantErr == "" && len(res.Errors) != 0 || tc.wantErr != "" &&
				(len(res.Errors) != 1 || !strings.Contains(res.Errors[0], tc.wantErr) || !strings.Contains(res.Errors[0], "/api/v1/hosts")) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, res.Errors)
			}
		})
	}
}

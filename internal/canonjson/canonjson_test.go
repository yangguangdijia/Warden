package canonjson

import "testing"

func TestCanonicalizeEquivalentDocuments(t *testing.T) {
	a := []byte(`{ "b": [1, 2.0, {"y":1,"x":2}], "a": "<x>", "c": 1e2 }`)
	b := []byte(`{"c":100,"a":"<x>","b":[1,2,{"x":2,"y":1}]}`)
	ca, err := Canonicalize(a)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := Canonicalize(b)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":"<x>","b":[1,2,{"x":2,"y":1}],"c":100}`
	if string(ca) != want || string(cb) != want {
		t.Fatalf("canonical mismatch:\n%s\n%s", ca, cb)
	}
}

func TestArrayOrderIsPreserved(t *testing.T) {
	x, _ := Digest([]string{"a", "b"})
	y, _ := Digest([]string{"b", "a"})
	if x == y {
		t.Fatal("array order must be significant")
	}
	if got := SortedSet([]string{" b", "a", "b", ""}); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("SortedSet = %v", got)
	}
	if SortedSet(nil) != nil {
		t.Fatal("nil must stay nil")
	}
}

func TestStructAndMapDigestAgree(t *testing.T) {
	type s struct {
		Z int    `json:"z"`
		A string `json:"a"`
	}
	d1, _ := Digest(s{Z: 1, A: "q"})
	d2, _ := Digest(map[string]any{"a": "q", "z": 1})
	if d1 != d2 {
		t.Fatal("struct field order must not affect digest")
	}
	if _, err := Canonicalize([]byte(`{"a":1} {}`)); err == nil {
		t.Fatal("trailing data must be rejected")
	}
}

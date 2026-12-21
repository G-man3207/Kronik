// Unit tests for the parts of the SDK that make no host calls: go test .

package kronik

import (
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"

	"go.bytecodealliance.org/cm"
	httpclient "kronik.dev/sdk/internal/wit/kronik/actor/http-client"
	"kronik.dev/sdk/internal/wit/kronik/actor/sql"
	"kronik.dev/sdk/internal/wit/kronik/actor/types"
)

func TestExplainTopic(t *testing.T) {
	for msg, want := range map[string]string{
		"CAPABILITY_NOT_GRANTED: http:api.example.com": "CAPABILITY_NOT_GRANTED",
		"DDL is only allowed in migrate":               "fallback",
		"http: bad url":                                "fallback",
		"":                                             "fallback",
	} {
		if got := explainTopic(msg, "fallback"); got != want {
			t.Errorf("explainTopic(%q) = %q, want %q", msg, got, want)
		}
	}
}

func TestHostErrors(t *testing.T) {
	denied := hostError("fetch", "denied", "CAPABILITY_NOT_GRANTED: http:x.example", nil)
	if denied.Kind != "fetch.denied" || denied.Error() != "HTTP request denied: CAPABILITY_NOT_GRANTED: http:x.example (see `kronik explain CAPABILITY_NOT_GRANTED`)" {
		t.Errorf("denied: %q %q", denied.Kind, denied.Error())
	}
	e := sql.SQLErrorTooLarge()
	if got := sqlError(&e).Error(); got != "SQL value or database over its size limit (see `kronik explain sql-state`)" {
		t.Errorf("too-large: %q", got)
	}
	if got := hostError("call", "not-found", "", nil).Topic; got != "ACTOR_NOT_FOUND" {
		t.Errorf("not-found topic %q", got)
	}
	if got := revealError("CAPABILITY_NOT_GRANTED: secret-reveal:stripe").Error(); got != "revealing the secret failed: CAPABILITY_NOT_GRANTED: secret-reveal:stripe (see `kronik explain CAPABILITY_NOT_GRANTED`)" {
		t.Errorf("reveal: %q", got)
	}
	if got := hostError("crypto", "boom", "", nil).Error(); got != "crypto failed: boom (see `kronik explain effect`)" {
		t.Errorf("unknown: %q", got)
	}
	if !IsRejected(Rejected("no")) || IsRejected(denied) {
		t.Error("IsRejected")
	}
}

func TestSQLValues(t *testing.T) {
	params := []any{nil, true, 7, int64(-3), uint8(2), 2.5, "t", []byte{1}}
	want := []sql.SQLValue{
		sql.SQLValueNull(), sql.SQLValueInteger(1), sql.SQLValueInteger(7), sql.SQLValueInteger(-3),
		sql.SQLValueInteger(2), sql.SQLValueReal(2.5), sql.SQLValueText("t"), sql.SQLValueBlob(cm.ToList([]byte{1})),
	}
	for i, p := range params {
		got, err := toSQL(p)
		if err != nil || got.String() != want[i].String() || !reflect.DeepEqual(fromSQL(got), fromSQL(want[i])) {
			t.Errorf("toSQL(%#v) = %v, %v", p, got, err)
		}
	}
	for _, bad := range []any{struct{}{}, uint64(1) << 63} {
		if _, err := toSQL(bad); err == nil || !strings.Contains(err.Error(), "not a SQL parameter") || !strings.Contains(err.Error(), "kronik explain sql-state") {
			t.Errorf("toSQL(%#v): %v", bad, err)
		}
	}
	rows := &SQLRows{Columns: []string{"id", "title", "done"}, raw: []cm.List[sql.SQLValue]{
		cm.ToList([]sql.SQLValue{sql.SQLValueInteger(1), sql.SQLValueText("milk"), sql.SQLValueNull()}),
		cm.ToList([]sql.SQLValue{sql.SQLValueInteger(2), sql.SQLValueText("eggs"), sql.SQLValueInteger(1)}),
	}}
	if rows.Len() != 2 {
		t.Fatal("Len")
	}
	first, ok := rows.First()
	j, err := toJSON(first)
	if !ok || err != nil || string(j) != `{"id":1,"title":"milk","done":null}` {
		t.Errorf("first row %s %v", j, err)
	}
	if v, ok := rows.Rows()[1].Get("title"); !ok || v != "eggs" {
		t.Errorf("Get title = %v", v)
	}
}

func TestDuplicateSQLColumns(t *testing.T) {
	row := toRow([]string{"id", "id", "ID", "note", "note"}, []sql.SQLValue{
		sql.SQLValueInteger(1), sql.SQLValueInteger(2), sql.SQLValueInteger(3),
		sql.SQLValueNull(), sql.SQLValueInteger(4),
	})
	if id, ok := row.Get("id"); !ok || id != int64(1) {
		t.Errorf("Get id = %v, %v", id, ok)
	}
	if note, ok := row.Get("note"); !ok || note != nil {
		t.Errorf("Get note = %v, %v", note, ok)
	}
	if row.Values[1] != int64(2) || row.Values[4] != int64(4) {
		t.Errorf("positional values = %v", row.Values)
	}
	if got, err := toJSON(row); err != nil || string(got) != `{"id":1,"ID":3,"note":null}` {
		t.Errorf("row JSON = %s, %v", got, err)
	}
}

// The statements are the same in every SDK's tests, so the four keep agreeing.
func TestHasOrderBy(t *testing.T) {
	for _, s := range []string{
		"SELECT * FROM notes ORDER BY id",
		"select id from notes order\n  by created desc",
		"SELECT id FROM (SELECT id FROM t) ORDER /* c */ BY id",
		"SELECT id FROM t ORDER -- c\nBY id",
		`SELECT 'order by', "order by" FROM t ORDER BY id`,
		`SELECT x FROM t /* ' */ ORDER BY id`,
		`SELECT "/*" FROM t ORDER BY id`,
		"SELECT x FROM t -- don't\nORDER BY id",
	} {
		if !hasOrderBy(s) {
			t.Errorf("no ORDER BY found in %q", s)
		}
	}
	for _, s := range []string{
		"SELECT * FROM notes",
		"SELECT * FROM notes WHERE title = 'order by'",
		"SELECT 'ORDER BY' FROM t",
		`SELECT "order", by FROM t`,
		`SELECT "order" by FROM t`,
		"SELECT [order], `by` FROM t",
		"SELECT x FROM t -- ORDER BY x",
		"SELECT 1 /* ORDER BY */",
		"SELECT recorder, bypass, orderby FROM t",
		"SELECT 'it''s' ORDER_BY FROM t",
		"SELECT or/* c */der BY x",
		"SELECT 'unclosed ORDER BY",
		"SELECT x FROM t /* unclosed ORDER BY",
	} {
		if hasOrderBy(s) {
			t.Errorf("ORDER BY found in %q", s)
		}
	}
}

func TestBodiesAndRequests(t *testing.T) {
	if _, ct, _ := encodeBody("hi"); ct != "text/plain; charset=utf-8" {
		t.Error(ct)
	}
	if b, ct, _ := encodeBody(map[string]string{"a": "<&>"}); ct != "application/json" || string(b) != `{"a":"<&>"}` {
		t.Error(ct, string(b))
	}
	var v any
	if err := decodeJSON([]byte("{"), &v, "the body", "message"); err == nil || !strings.Contains(err.Error(), "the body is not the expected JSON") || !strings.HasSuffix(err.Error(), "(see `kronik explain message`)") {
		t.Errorf("bad JSON: %v", err)
	}
	req := newRequest(&types.HTTPRequest{
		Method: "GET", Path: "/notes/alice", Query: "after=7&q=a+b%2Fc",
		Params:  cm.ToList([][2]string{{"key", "alice"}}),
		Headers: cm.ToList([]types.Header{{Name: "Content-Type", Value: "application/json"}}),
		Body:    types.HTTPBodyInline(cm.ToList([]byte(`{"x":1}`))),
	}, nil)
	if k, _ := req.Param("key"); k != "alice" {
		t.Error("param")
	}
	if a, _ := req.QueryParam("after"); a != "7" {
		t.Error("after")
	}
	if q, _ := req.QueryParam("q"); q != "a b/c" {
		t.Error("q", q)
	}
	if _, ok := req.QueryParam("nope"); ok {
		t.Error("nope")
	}
	if h, _ := req.Header("content-type"); h != "application/json" {
		t.Error("header")
	}
	var x struct{ X int }
	if err := req.JSON(&x); err != nil || x.X != 1 {
		t.Error("json", err)
	}
	out, err := (&FetchRequest{
		Method:  "POST",
		URL:     "https://api.example.com/charges",
		Headers: []FetchHeader{{Name: "authorization", Secret: Secret{"stripe"}.Header("")}},
		Body:    map[string]int{"amount": 100},
	}).wit()
	if err != nil {
		t.Fatal(err)
	}
	headers := out.Headers.Slice()
	if len(headers) != 2 || *headers[0].Value.Secret() != (httpclient.SecretTemplate{Name: "stripe", Template: "Bearer {}"}) ||
		headers[1].Name != "content-type" || *headers[1].Value.Text() != "application/json" {
		t.Errorf("headers %v", headers)
	}
	if string(out.Body.Inline().Slice()) != `{"amount":100}` {
		t.Error("body")
	}
	typed, err := (&FetchRequest{
		Method:  "POST",
		URL:     "https://api.example.com/items",
		Headers: []FetchHeader{{Name: "Content-Type", Value: "application/vnd.api+json"}},
		Body:    map[string]int{"n": 1},
	}).wit()
	if h := typed.Headers.Slice(); err != nil || len(h) != 1 || *h[0].Value.Text() != "application/vnd.api+json" {
		t.Errorf("an explicit content-type stays alone: %v %v", h, err)
	}
}

func TestQueryParamContract(t *testing.T) {
	req := func(query string) *Request {
		return newRequest(&types.HTTPRequest{
			Method: "GET", Path: "/", Query: query,
			Params:  cm.ToList([][2]string{}),
			Headers: cm.ToList([]types.Header{}),
			Body:    types.HTTPBodyInline(cm.ToList([]byte{})),
		}, nil)
	}
	cases := []struct {
		query, name, want string
		ok                bool
	}{
		{"q=a+b%2Fc", "q", "a b/c", true},
		{"x=%zz%4", "x", "%zz%4", true},
		{"q=%ff", "q", "", false},
		{"flag", "flag", "", true},
		{"redir=http://x.com/p;jsessionid=1", "redir", "http://x.com/p;jsessionid=1", true},
		{"ok=1&q=%ff", "ok", "1", true},
		{"ok=1&q=%ff", "q", "", false},
	}
	for _, c := range cases {
		got, ok := req(c.query).QueryParam(c.name)
		if ok != c.ok || got != c.want {
			t.Errorf("QueryParam(%q) %q = %q, %v; want %q, %v", c.query, c.name, got, ok, c.want, c.ok)
		}
	}
}

func TestDescribe(t *testing.T) {
	a := &Actor{Kind: "counter", SchemaVersion: 1, Routes: []Route{{"GET", "/c/{key}"}}}
	m := a.describe()
	if m.Kind != "counter" || m.SchemaVersion != 1 || m.Routes.Len() != 1 || m.Routes.Slice()[0].Pattern != "/c/{key}" || m.Capabilities.Len() != 0 {
		t.Errorf("manifest %+v", m)
	}
}

func TestHandleErrors(t *testing.T) {
	a := &Actor{Kind: "x", Message: func(m *Message, ctx *Ctx) (Output, error) {
		switch m.Name {
		case "reject":
			return Output{}, Rejected("no")
		case "panic":
			var p map[string]int
			p["x"] = 1
		}
		return Output{}, newError("json", "bad", "", "message", nil)
	}}
	for name, want := range map[string]string{
		"reject": "rejected(no)",
		"panic":  "failed(panic: assignment to entry in nil map)",
		"fail":   "failed(bad (see `kronik explain message`))",
	} {
		res := a.handle(types.InputMessage(types.Incoming{Msg: types.Message{Name: name}}))
		e := res.Err()
		if e == nil {
			t.Fatalf("%s: no error", name)
		}
		got := e.String()
		if s := e.Rejected(); s != nil {
			got += "(" + *s + ")"
		} else {
			got += "(" + *e.Failed() + ")"
		}
		if got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

func TestUnhandledInputIsRejected(t *testing.T) {
	res := (&Actor{Kind: "x"}).handle(types.InputHTTP(types.HTTPRequest{}))
	if e := res.Err(); e == nil || e.Rejected() == nil || *e.Rejected() != "actor type x does not handle HTTP requests: give the kronik.Actor an HTTP func (see `kronik explain actor`)" {
		t.Errorf("unhandled: %v", res)
	}
}

func TestBlobBodiesAreReadLazilyAndOnce(t *testing.T) {
	ref := types.BlobRef{Hash: "b3:" + strings.Repeat("ab", 32), Size: 7}
	reads := 0
	read := func(b BlobRef) ([]byte, error) {
		reads++
		if b.Hash != ref.Hash || b.Size != 7 {
			t.Errorf("read %+v", b)
		}
		return []byte(`{"x":2}`), nil
	}
	req := newRequest(&types.HTTPRequest{Method: "POST", Path: "/p", Body: types.HTTPBodyBlob(ref)}, read)
	b, ok := req.Blob()
	if !ok || b.Size != 7 || reads != 0 {
		t.Fatalf("blob %+v %v, %d reads", b, ok, reads)
	}
	var x struct{ X int }
	if err := req.JSON(&x); err != nil || x.X != 2 {
		t.Fatal("json", err)
	}
	if body, err := req.Body(); err != nil || string(body) != `{"x":2}` || reads != 1 {
		t.Fatalf("body %q %v, %d reads", body, err, reads)
	}
	inline := newRequest(&types.HTTPRequest{Body: types.HTTPBodyInline(cm.ToList([]byte("hi")))}, read)
	if _, ok := inline.Blob(); ok {
		t.Error("an inline body is not a blob")
	}
	if body, _ := inline.Body(); string(body) != "hi" || reads != 1 {
		t.Error("inline body", string(body))
	}
	if _, err := newRequest(&types.HTTPRequest{Body: types.HTTPBodyBlob(ref)}, nil).Body(); err == nil || !strings.Contains(err.Error(), "is a blob") {
		t.Error("no reader", err)
	}
	res := newFetchResponse(200, nil, types.HTTPBodyBlob(ref), func(BlobRef) ([]byte, error) { return []byte("ok"), nil })
	if text, err := res.Text(); err != nil || text != "ok" {
		t.Error("response", text, err)
	}
	if b, ok := res.Blob(); !ok || b.Hash != ref.Hash {
		t.Error("response blob")
	}
}

// A blob's size is a uint64 and a wasm32 guest's int has 32 bits: a body
// that no slice can hold fails before any read, rather than read as its
// size's low bits. scripts/ci.sh sdks also runs this with GOARCH=386.
func TestABlobBodyLargerThanAnIntFails(t *testing.T) {
	for _, size := range []uint64{1 << 31, 1 << 32, 1<<32 + 100, math.MaxUint64} {
		if size <= math.MaxInt {
			continue // a 64-bit int holds it: reading it would allocate it
		}
		body, err := readBlob(BlobRef{Hash: "b3:" + strings.Repeat("ab", 32), Size: size})
		var e *Error
		if !errors.As(err, &e) || e.Kind != "blob.too-large" || body != nil {
			t.Errorf("size %d: %d bytes, %v", size, len(body), err)
		}
	}
}

func TestBlobFetchBodiesAndResponses(t *testing.T) {
	blob := BlobRef{Hash: "b3:" + strings.Repeat("cd", 32), Size: 9}
	w, err := (&FetchRequest{Method: "PUT", URL: "https://x.example/up", BodyBlob: &blob}).wit()
	if err != nil {
		t.Fatal(err)
	}
	if b := w.Body.Blob(); b == nil || b.Hash != blob.Hash || b.Size != 9 {
		t.Fatalf("body %+v", w.Body)
	}
	headers := w.Headers.Slice()
	if len(headers) != 1 || headers[0].Name != "content-type" || *headers[0].Value.Text() != "application/octet-stream" {
		t.Errorf("headers %+v", headers)
	}
	typed, _ := (&FetchRequest{URL: "https://x.example/up", Headers: []FetchHeader{{Name: "Content-Type", Value: "application/pdf"}}, BodyBlob: &blob}).wit()
	if len(typed.Headers.Slice()) != 1 {
		t.Error("an explicit content-type stays alone")
	}
	if _, err := (&FetchRequest{URL: "https://x.example/", Body: "x", BodyBlob: &blob}).wit(); err == nil {
		t.Error("Body and BodyBlob together")
	}
	out := BlobResponse(200, blob, "")
	resp := out.wit.HTTP()
	if resp == nil || resp.Status != 200 || resp.Body.Blob() == nil || resp.Headers.Slice()[0].Value != "application/octet-stream" {
		t.Errorf("blob response %+v", out.wit)
	}
}

func TestBlobErrorsNameTheirCodes(t *testing.T) {
	for tag, topic := range map[string]string{"not-held": "BLOB_NOT_HELD", "quota-exceeded": "BLOB_QUOTA_EXCEEDED", "erased": "SUBJECT_ERASED", "invalid": "blob"} {
		if e := hostError("blob", tag, "", nil); e.Topic != topic || e.Kind != "blob."+tag {
			t.Errorf("%s: %+v", tag, e)
		}
	}
}

// M26: messages carry blobs both ways.
func TestMessagesCarryBlobs(t *testing.T) {
	a := BlobRef{Hash: "b3:" + strings.Repeat("aa", 32), Size: 5}
	b := BlobRef{Hash: "b3s:" + strings.Repeat("bb", 32), Size: 1 << 21}
	w, err := OutgoingMessage{Name: "shared", Body: "img-1", Blobs: []BlobRef{a, b}}.wit()
	if err != nil {
		t.Fatal(err)
	}
	if got := w.Blobs.Slice(); len(got) != 2 || got[0] != a.wit() || got[1] != b.wit() {
		t.Fatalf("blobs %+v", got)
	}
	if string(w.Body.Slice()) != "img-1" || w.ContentType != "text/plain; charset=utf-8" {
		t.Errorf("body %q %q", w.Body.Slice(), w.ContentType)
	}
	// No blobs: the zero list, whose nil pointer is aligned. An empty list
	// with a pointer that is not (TinyGo's zero-size allocations) traps in
	// the host: "list pointer is not aligned".
	if none, _ := (OutgoingMessage{Name: "tick"}).wit(); none.Blobs.Len() != 0 || none.Blobs.Data() != nil {
		t.Errorf("a message without blobs has the zero list, not %d at %p", none.Blobs.Len(), none.Blobs.Data())
	}
	m := newMessage(&w, nil)
	if !reflect.DeepEqual(m.Blobs, []BlobRef{a, b}) {
		t.Errorf("incoming %+v", m.Blobs)
	}
	plain := types.Message{Name: "tick"}
	if newMessage(&plain, nil).Blobs != nil {
		t.Error("a message without blobs has none")
	}
}

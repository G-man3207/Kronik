//go:build kronikhost

// The testkit's API against a real test host (`kronik test-host`), with the
// cases every SDK's testkit runs (../testdata/testhost-api.json). They need
// a kronik binary in KRONIK_BIN: scripts/ci.sh sdks runs them with -tags
// kronikhost after it builds one.
package kronik_test

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"kronik.dev/sdk/testkit"
)

func TestAPIRequestsAnswerAsTheSharedFixtureSays(t *testing.T) {
	raw, err := os.ReadFile("../testdata/testhost-api.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct {
			Request struct {
				Method, Path, Query string
				Body                any
			}
			Answer testkit.APIAnswer
		}
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	host := testkit.Start(t, testkit.Options{NoDir: true})
	for _, c := range fixture.Cases {
		r := c.Request
		got := host.APIWithQuery(r.Method, r.Path, r.Query, r.Body)
		var gotBody, wantBody any
		if err := json.Unmarshal(got.Body, &gotBody); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(c.Answer.Body, &wantBody); err != nil {
			t.Fatal(err)
		}
		if got.Status != c.Answer.Status || !reflect.DeepEqual(gotBody, wantBody) {
			t.Errorf("%s %s %q: %d %s, want %d %s", r.Method, r.Path, r.Query, got.Status, got.Body, c.Answer.Status, c.Answer.Body)
		}
	}
}

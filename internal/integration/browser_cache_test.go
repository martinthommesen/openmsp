package integration

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
)

func checkSharedBrowserCache(t *testing.T, ctx context.Context, podA, podB *httptest.Server, authA, authB connect.ClientOption, tokenA string) {
	t.Helper()
	a := openmspv1connect.NewSyncServiceClient(podA.Client(), podA.URL, authA)
	b := openmspv1connect.NewSyncServiceClient(podB.Client(), podB.URL, authB)
	issue := func(client openmspv1connect.SyncServiceClient, tab string) []byte {
		res, err := client.IssueBrowserCacheSessionKey(ctx, connect.NewRequest(&v1.IssueBrowserCacheSessionKeyRequest{BrowserDeviceFingerprint: tab}))
		if err != nil {
			t.Errorf("issue browser key for %s: %v", tab, err)
			return nil
		}
		return res.Msg.Aes256GcmKeyMaterial
	}
	// Simultaneous first readers must use the same JetStream KV winner.
	both := func() []byte {
		t.Helper()
		var left, right []byte
		var group sync.WaitGroup
		group.Go(func() { left = issue(a, "tab-a") })
		group.Go(func() { right = issue(b, "tab-b") })
		group.Wait()
		if len(left) != 32 || !bytes.Equal(left, right) {
			t.Fatal("the two pods did not return the same 32-byte browser key")
		}
		return left
	}
	before := both()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, podA.URL+"/auth/logout", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tokenA)
	res, err := podA.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("logout on first pod returned %s", res.Status)
	}
	if bytes.Equal(before, both()) {
		t.Fatal("signing out on the first pod did not rotate the shared browser key")
	}
}

package gateway

import (
	"bytes"
	"io"
	"net/http/httptest"
	"testing"
)

func TestBufferedBodyLimitWithLengthHint(t *testing.T) {
	for _, n := range []int{0, 1, 511, 512, 1024, 1025, 128 << 10, 128<<10 + 1} {
		for _, length := range []int64{-1, 0, 1, int64(n), 1024, 1 << 35} {
			for _, limit := range []int64{1024, 128<<10 + 1} {
				body := bytes.Repeat([]byte{7}, n)
				r := httptest.NewRequest("POST", "/upload", bytes.NewReader(body))
				r.ContentLength = length
				got, err := readRequestBody(r, limit)
				if int64(n) > limit {
					if err == nil || got != nil {
						t.Fatalf("oversize body %d accepted for length %d limit %d", n, length, limit)
					}
				} else if err != nil || !bytes.Equal(body, got) {
					t.Fatalf("read %d of %d, hint %d limit %d, err %v", len(got), n, length, limit, err)
				}
			}
		}
	}
}

func TestPooledUploadAndClose(t *testing.T) {
	for _, n := range []int{1, 2048, 2049, 16384, 16385, 65536, 65537} {
		for _, hint := range []int64{0, -1, int64(n), 1, 65536} {
			body := bytes.Repeat([]byte("X"), n)
			r := httptest.NewRequest("POST", "/upload", bytes.NewReader(body))
			r.ContentLength = hint
			b, u, err := readUpload(r, 65536)
			if n > 65536 {
				if err == nil || b != nil || u != nil {
					t.Fatalf("accepted %d bytes with hint %d", n, hint)
				}
				continue
			}
			if err != nil || !bytes.Equal(body, b) {
				t.Fatal(n, hint, err)
			}
			if u != nil {
				got, err := io.ReadAll(u)
				if err != nil || !bytes.Equal(got, body) {
					t.Fatal("forwarded body")
				}
				u.Close()
				u.Close()
				if _, err := u.Read(make([]byte, 1)); err != io.EOF {
					t.Fatal(err)
				}
			}
		}
	}
}

func TestUploadEarlyResponse(t *testing.T) {
	for range 64 {
		r := httptest.NewRequest("POST", "/upload", bytes.NewReader(make([]byte, 65536)))
		_, u, err := readUpload(r, 65536)
		if err != nil || u == nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { defer close(done); _, _ = io.Copy(io.Discard, u) }()
		u.Close()
		<-done
	}
}

// Keep all streams open after the first chunk. This makes reuse of any
// in-flight upload observable as corruption or an early EOF.
func TestSlowConcurrentUploads(t *testing.T) {
	const streams = 32
	ready := make(chan struct{}, streams)
	release := make(chan struct{})
	done := make(chan bool, streams)
	for i := range streams {
		go func() {
			body := bytes.Repeat([]byte{byte(i + 1)}, 65536)
			reader, writer := io.Pipe()
			r := httptest.NewRequest("POST", "/upload", reader)
			r.ContentLength = int64(len(body))
			go func() {
				_, err := writer.Write(body[:1024])
				ready <- struct{}{}
				<-release
				if err == nil {
					_, err = writer.Write(body[1024:])
				}
				writer.CloseWithError(err)
			}()
			b, u, err := readUpload(r, 65536)
			if err != nil || u == nil {
				done <- false
				return
			}
			forwarded, err := io.ReadAll(u)
			valid := err == nil && bytes.Equal(body, b) && bytes.Equal(forwarded, body)
			u.Close()
			done <- valid
		}()
	}
	for range streams {
		<-ready
	}
	close(release)
	for range streams {
		if !<-done {
			t.Error("wrong body after concurrent upload")
		}
	}
}

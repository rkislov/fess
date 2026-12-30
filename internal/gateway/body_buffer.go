package gateway

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"sync"
)

// Bound the retained buffer sizes. A Content-Length hint never overrides
// the scanner limit, including on a stream with more data than advertised.
var bodyPools = [...]sync.Pool{
	{New: func() any { return bytes.NewBuffer(make([]byte, 0, 2048+bytes.MinRead)) }},
	{New: func() any { return bytes.NewBuffer(make([]byte, 0, 16384+bytes.MinRead)) }},
	{New: func() any { return bytes.NewBuffer(make([]byte, 0, 65536+bytes.MinRead)) }},
}

// A transport may still be reading an upload when the upstream responds
// early. Serialize that last read with release, including error paths.
type bufferedUpload struct {
	mu       sync.Mutex
	reader   bytes.Reader
	buf      *bytes.Buffer
	pool     *sync.Pool
	capacity int
}

func (u *bufferedUpload) Read(b []byte) (int, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.reader.Read(b)
}

func (u *bufferedUpload) Close() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.reader.Reset(nil)
	if u.buf != nil && u.pool != nil && u.buf.Cap() == u.capacity {
		u.buf.Reset()
		u.pool.Put(u.buf)
	}
	u.buf = nil
	return nil
}

func readUpload(r *http.Request, maxBytes int64) ([]byte, *bufferedUpload, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil, nil
	}
	if maxBytes <= 0 {
		maxBytes = 32 << 20
	}
	if r.ContentLength <= 0 || r.ContentLength > 65536 || r.ContentLength > maxBytes {
		b, err := readRequestBody(r, maxBytes)
		return b, nil, err
	}
	defer r.Body.Close()
	i := 0
	if r.ContentLength > 16384 {
		i = 2
	} else if r.ContentLength > 2048 {
		i = 1
	}
	pool := &bodyPools[i]
	buf := pool.Get().(*bytes.Buffer)
	u := &bufferedUpload{buf: buf, pool: pool, capacity: buf.Cap()}
	_, err := buf.ReadFrom(io.LimitReader(r.Body, maxBytes+1))
	if err == nil && int64(buf.Len()) > maxBytes {
		err = fmt.Errorf("request body exceeds max_bytes (%d)", maxBytes)
	}
	if err != nil {
		u.Close()
		return nil, nil, err
	}
	u.reader.Reset(buf.Bytes())
	return buf.Bytes(), u, nil
}

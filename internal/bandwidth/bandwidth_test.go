package bandwidth

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestReaderAndWriterFollowTheCap(t *testing.T) {
	t.Cleanup(func() { SetMbps(0) })
	payload := bytes.Repeat([]byte("x"), 3<<20)

	// Unlimited: no waiting at all.
	SetMbps(0)
	start := time.Now()
	n, err := io.Copy(io.Discard, Reader(context.Background(), bytes.NewReader(payload)))
	require.NoError(t, err)
	require.EqualValues(t, len(payload), n)
	require.Less(t, time.Since(start), 200*time.Millisecond)

	// 16 Mbps = 2 MB/s: 3 MiB, less the 1 MiB burst, takes about a second.
	SetMbps(16)
	require.EqualValues(t, 16, Mbps())
	limiter.AllowN(time.Now(), burst) // start from an empty bucket
	start = time.Now()
	var out bytes.Buffer
	n, err = io.Copy(Writer(context.Background(), &out), bytes.NewReader(payload))
	require.NoError(t, err)
	require.EqualValues(t, len(payload), n)
	require.Equal(t, payload, out.Bytes())
	elapsed := time.Since(start)
	require.Greater(t, elapsed, 1200*time.Millisecond)
	require.Less(t, elapsed, 3*time.Second)
}

func TestReaderStopsWhenCancelled(t *testing.T) {
	t.Cleanup(func() { SetMbps(0) })
	SetMbps(1)
	limiter.AllowN(time.Now(), burst)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := io.Copy(io.Discard, Reader(ctx, bytes.NewReader(bytes.Repeat([]byte("x"), 1<<20))))
	require.Error(t, err)
}

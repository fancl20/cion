package scionrpc

import (
	"io"
	"sync"

	"connectrpc.com/connect"
	"connectrpc.com/connect/v2/connectgzip"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/golang/snappy"
)

// snappyName is the encoding token of snappy's stream format.
const snappyName = "snappy"

// compressMinBytes is the smallest message the channel compresses: a
// smaller one takes about one of the channel's 1200-byte packets
// compressed or not.
const compressMinBytes = 1024

// HandlerCompressionV1 returns the option a connect v1 handler of the
// channel takes: snappy offered beside connect's default gzip, and messages
// under compressMinBytes sent uncompressed. A handler answers in the first
// encoding its client lists that it supports. The handlers given one
// option share its pools.
func HandlerCompressionV1() connect.HandlerOption {
	return connect.WithHandlerOptions(
		connect.WithCompression(snappyName, newSnappyReaderV1, newSnappyWriterV1),
		connect.WithCompressMinBytes(compressMinBytes),
	)
}

// ClientCompressionV1 returns the option a connect v1 client of the channel
// takes: snappy accepted beside connect's default gzip, and messages under
// compressMinBytes sent uncompressed. A client lists the encoding
// registered last first, so it asks for snappy, then gzip. The clients
// given one option share its pools.
func ClientCompressionV1() connect.ClientOption {
	return connect.WithClientOptions(
		connect.WithAcceptCompression(snappyName, newSnappyReaderV1, newSnappyWriterV1),
		connect.WithCompressMinBytes(compressMinBytes),
	)
}

// CompressionV2 returns the options a connect v2 mount or transport of the
// channel takes: snappy preferred to gzip, and messages under
// compressMinBytes sent uncompressed. Each call builds pools of its own.
func CompressionV2() []connecthttp.Option {
	return []connecthttp.Option{
		connecthttp.WithCompressors(&snappyCompressor{}, connectgzip.New()),
		connecthttp.WithCompressMinBytes(compressMinBytes),
	}
}

// newSnappyWriterV1 returns a stream writer for connect v1's pools, which
// point it at each message before use.
func newSnappyWriterV1() connect.Compressor {
	return snappy.NewBufferedWriter(nil)
}

// newSnappyReaderV1 returns a stream reader for connect v1's pools, which
// point it at each message before use.
func newSnappyReaderV1() connect.Decompressor {
	return snappyReaderV1{snappy.NewReader(nil)}
}

// snappyReaderV1 is a stream reader with the methods connect v1's
// decompressor adds.
type snappyReaderV1 struct{ *snappy.Reader }

// Reset points the reader at src.
func (r snappyReaderV1) Reset(src io.Reader) error {
	r.Reader.Reset(src)
	return nil
}

// Close releases nothing: connect v1's pools keep the reader for its next
// message.
func (snappyReaderV1) Close() error { return nil }

// snappyCompressor is the snappy stream codec for connect v2. It pools its
// writers and readers, each back in its pool once closed.
type snappyCompressor struct {
	writers sync.Pool
	readers sync.Pool
}

// Name returns the codec's encoding token.
func (*snappyCompressor) Name() string { return snappyName }

// Compress returns a pooled writer pointed at dst.
func (c *snappyCompressor) Compress(dst io.Writer) (io.WriteCloser, error) {
	w, ok := c.writers.Get().(*snappyWriter)
	if !ok {
		w = &snappyWriter{Writer: snappy.NewBufferedWriter(nil), pool: &c.writers}
	}
	w.Reset(dst)
	return w, nil
}

// Decompress returns a pooled reader pointed at src.
func (c *snappyCompressor) Decompress(src io.Reader) (io.ReadCloser, error) {
	r, ok := c.readers.Get().(*snappyReader)
	if !ok {
		r = &snappyReader{Reader: snappy.NewReader(nil), pool: &c.readers}
	}
	r.Reset(src)
	return r, nil
}

// snappyWriter is a stream writer of a snappyCompressor's pool.
type snappyWriter struct {
	*snappy.Writer
	pool *sync.Pool
}

// Close flushes the stream and returns the writer to its pool, pointed at
// nothing. A reset clears a failed write's error, so a writer that failed
// returns too.
func (w *snappyWriter) Close() error {
	err := w.Writer.Close()
	w.Reset(nil)
	w.pool.Put(w)
	return err
}

// snappyReader is a stream reader of a snappyCompressor's pool.
type snappyReader struct {
	*snappy.Reader
	pool *sync.Pool
}

// Close returns the reader to its pool, pointed at nothing.
func (r *snappyReader) Close() error {
	r.Reset(nil)
	r.pool.Put(r)
	return nil
}

package hostrpc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"net"
	"sync"

	"homeos/internal/manifest"
	minecraftremote "homeos/internal/minecraft/remote"
)

const (
	maxMinecraftTransferStreamHeaderBytes = 16 << 10
	maxMinecraftTransferStreamFooterBytes = 2048
	maxMinecraftTransferStreamFrameBytes  = 1 << 20
	minecraftTransferFrameCiphertext      = byte(1)
	minecraftTransferFrameFooter          = byte(2)
)

type minecraftTransferStreamFooter struct {
	OK               bool   `json:"ok"`
	ArchiveBytes     uint64 `json:"archiveBytes"`
	ArchiveSHA256    string `json:"archiveSha256"`
	CiphertextBytes  uint64 `json:"ciphertextBytes"`
	CiphertextSHA256 string `json:"ciphertextSha256"`
}

// minecraftTransferFrameWriter turns age ciphertext into bounded typed frames.
// The success footer is emitted only after the plaintext archive has been
// completely consumed, authenticated by its expected size/digest, and age has
// closed successfully.
type minecraftTransferFrameWriter struct {
	connection net.Conn
	hasher     hash.Hash
	ciphertext uint64
	finished   bool
}

func (w *minecraftTransferFrameWriter) Write(data []byte) (int, error) {
	if w == nil || w.connection == nil || w.finished {
		return 0, errors.New("Minecraft transfer stream writer is closed")
	}
	if len(data) == 0 {
		return 0, nil
	}
	maximum := uint64(minecraftremote.MaxEncryptedTransferBytes)
	if w.ciphertext > maximum || uint64(len(data)) > maximum-w.ciphertext {
		return 0, minecraftremote.ErrTransferTooLarge
	}
	written := 0
	for written < len(data) {
		end := min(written+maxMinecraftTransferStreamFrameBytes, len(data))
		if err := writeMinecraftTransferFrame(w.connection, minecraftTransferFrameCiphertext, data[written:end]); err != nil {
			return written, err
		}
		_, _ = w.hasher.Write(data[written:end])
		w.ciphertext += uint64(end - written)
		written = end
	}
	return len(data), nil
}

func (w *minecraftTransferFrameWriter) finish(archiveBytes uint64, archiveSHA256 string, expectedArchiveBytes uint64, expectedArchiveSHA256 string) (uint64, string, error) {
	if w == nil || w.connection == nil || w.finished || archiveBytes == 0 || archiveBytes != expectedArchiveBytes ||
		archiveSHA256 != expectedArchiveSHA256 || w.ciphertext == 0 || w.ciphertext > uint64(minecraftremote.MaxEncryptedTransferBytes) {
		return 0, "", errors.New("Minecraft transfer stream source did not match its signed manifest")
	}
	digest := hex.EncodeToString(w.hasher.Sum(nil))
	footer := minecraftTransferStreamFooter{OK: true, ArchiveBytes: archiveBytes, ArchiveSHA256: archiveSHA256,
		CiphertextBytes: w.ciphertext, CiphertextSHA256: digest}
	encoded, err := json.Marshal(footer)
	if err != nil || len(encoded) == 0 || len(encoded) > maxMinecraftTransferStreamFooterBytes {
		return 0, "", errors.New("Minecraft transfer stream footer could not be encoded")
	}
	if err := writeMinecraftTransferFrame(w.connection, minecraftTransferFrameFooter, encoded); err != nil {
		return 0, "", errors.New("Minecraft transfer stream footer could not be written")
	}
	w.finished = true
	return w.ciphertext, digest, nil
}

func newMinecraftTransferFrameWriter(connection net.Conn) *minecraftTransferFrameWriter {
	return &minecraftTransferFrameWriter{connection: connection, hasher: sha256.New()}
}

func writeMinecraftTransferStreamHeader(connection net.Conn, response Response) error {
	encoded, err := json.Marshal(response)
	if err != nil || len(encoded) == 0 || len(encoded) > maxMinecraftTransferStreamHeaderBytes {
		return errors.New("Minecraft transfer stream header is invalid")
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(encoded)))
	if err := writeMinecraftTransferStreamFull(connection, size[:]); err != nil {
		return err
	}
	return writeMinecraftTransferStreamFull(connection, encoded)
}

func readMinecraftTransferStreamHeader(reader io.Reader, requestID string) (Response, error) {
	var size [4]byte
	if _, err := io.ReadFull(reader, size[:]); err != nil {
		return Response{}, errors.New("Minecraft transfer stream header is incomplete")
	}
	length := binary.BigEndian.Uint32(size[:])
	if length == 0 || length > maxMinecraftTransferStreamHeaderBytes {
		return Response{}, errors.New("Minecraft transfer stream header length is invalid")
	}
	data := make([]byte, int(length))
	if _, err := io.ReadFull(reader, data); err != nil || manifest.ValidateJSON(data) != nil {
		clear(data)
		return Response{}, errors.New("Minecraft transfer stream header JSON is invalid")
	}
	defer clear(data)
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var response Response
	if err := decoder.Decode(&response); err != nil || decoder.Decode(new(any)) != io.EOF || response.Version != ProtocolVersion || response.RequestID != requestID {
		return Response{}, errors.New("Minecraft transfer stream header does not match its request")
	}
	return response, nil
}

// minecraftTransferFrameReader yields ciphertext frames while independently
// hashing them. EOF is reported only after a valid success footer and socket
// EOF; a truncated stream can never look like a complete artifact.
type minecraftTransferFrameReader struct {
	reader        *io.LimitedReader
	connection    net.Conn
	manifest      minecraftremote.TransferManifest
	backup        MinecraftPlacementBackupResult
	current       []byte
	hasher        hash.Hash
	ciphertext    uint64
	done          bool
	closed        bool
	terminalError error
	cancel        context.CancelFunc
	watchDone     chan struct{}
	closeOnce     sync.Once
}

func newMinecraftTransferFrameReader(connection net.Conn, manifest minecraftremote.TransferManifest,
	backup MinecraftPlacementBackupResult) *minecraftTransferFrameReader {
	return &minecraftTransferFrameReader{reader: &io.LimitedReader{R: connection, N: minecraftTransferFramedBodyLimit()},
		connection: connection, manifest: manifest, backup: backup, hasher: sha256.New()}
}

func (r *minecraftTransferFrameReader) Read(output []byte) (int, error) {
	if r == nil || r.closed {
		return 0, errors.New("Minecraft transfer stream is closed")
	}
	if len(output) == 0 {
		return 0, nil
	}
	for len(r.current) == 0 && !r.done && r.terminalError == nil {
		r.readNextFrame()
	}
	if r.terminalError != nil {
		return 0, r.terminalError
	}
	if len(r.current) > 0 {
		count := copy(output, r.current)
		clear(r.current[:count])
		r.current = r.current[count:]
		return count, nil
	}
	return 0, io.EOF
}

func (r *minecraftTransferFrameReader) readNextFrame() {
	var kind [1]byte
	if _, err := io.ReadFull(r.reader, kind[:]); err != nil {
		r.fail(errors.New("Minecraft transfer stream ended before its success footer"))
		return
	}
	var size [4]byte
	if _, err := io.ReadFull(r.reader, size[:]); err != nil {
		r.fail(errors.New("Minecraft transfer stream frame length is truncated"))
		return
	}
	length := binary.BigEndian.Uint32(size[:])
	switch kind[0] {
	case minecraftTransferFrameCiphertext:
		maximum := uint64(minecraftremote.MaxEncryptedTransferBytes)
		if length == 0 || length > maxMinecraftTransferStreamFrameBytes || r.ciphertext > maximum || uint64(length) > maximum-r.ciphertext {
			r.fail(errors.New("Minecraft transfer ciphertext frame exceeds its limit"))
			return
		}
		frame := make([]byte, int(length))
		if _, err := io.ReadFull(r.reader, frame); err != nil {
			clear(frame)
			r.fail(errors.New("Minecraft transfer ciphertext frame is truncated"))
			return
		}
		_, _ = r.hasher.Write(frame)
		r.ciphertext += uint64(length)
		r.current = frame
	case minecraftTransferFrameFooter:
		if length == 0 || length > maxMinecraftTransferStreamFooterBytes {
			r.fail(errors.New("Minecraft transfer footer exceeds its limit"))
			return
		}
		data := make([]byte, int(length))
		if _, err := io.ReadFull(r.reader, data); err != nil || manifest.ValidateJSON(data) != nil {
			clear(data)
			r.fail(errors.New("Minecraft transfer footer JSON is invalid"))
			return
		}
		var footer minecraftTransferStreamFooter
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		decodeErr := decoder.Decode(&footer)
		if decodeErr == nil {
			decodeErr = decoder.Decode(new(any))
			if decodeErr == io.EOF {
				decodeErr = nil
			}
		}
		clear(data)
		actualDigest := hex.EncodeToString(r.hasher.Sum(nil))
		if decodeErr != nil || !footer.OK || footer.ArchiveBytes != r.backup.SizeBytes || footer.ArchiveSHA256 != r.backup.SHA256 ||
			footer.ArchiveBytes != r.manifest.ArchiveBytes || footer.ArchiveSHA256 != r.manifest.ArchiveSHA256 ||
			r.backup.ProfileID != r.manifest.ProfileID || r.backup.HearthsideBuild != r.manifest.HearthsideBuild ||
			r.backup.Family != r.manifest.SoftwareFamily || r.backup.GameVersion != r.manifest.GameVersion ||
			r.backup.SoftwareVersion != r.manifest.SoftwareVersion ||
			footer.CiphertextBytes != r.ciphertext || footer.CiphertextBytes == 0 || footer.CiphertextBytes > uint64(minecraftremote.MaxEncryptedTransferBytes) ||
			footer.CiphertextSHA256 != actualDigest || !minecraftTransferDigestMatches(footer.CiphertextSHA256) {
			r.fail(errors.New("Minecraft transfer footer does not match streamed ciphertext"))
			return
		}
		var trailing [1]byte
		count, err := r.connection.Read(trailing[:])
		if count != 0 || err != io.EOF {
			r.fail(errors.New("Minecraft transfer stream contains bytes after its footer"))
			return
		}
		r.done = true
		r.releaseContext()
	default:
		r.fail(errors.New("Minecraft transfer stream frame type is invalid"))
	}
}

func (r *minecraftTransferFrameReader) fail(err error) {
	if r.terminalError == nil {
		r.terminalError = err
		clear(r.current)
		r.current = nil
	}
}

func (r *minecraftTransferFrameReader) Close() error {
	if r == nil || r.closed {
		return nil
	}
	r.closed = true
	clear(r.current)
	r.current = nil
	r.releaseContext()
	return r.connection.Close()
}

func (r *minecraftTransferFrameReader) releaseContext() {
	r.closeOnce.Do(func() {
		if r.watchDone != nil {
			close(r.watchDone)
		}
		if r.cancel != nil {
			r.cancel()
		}
	})
}

func writeMinecraftTransferFrame(connection net.Conn, kind byte, data []byte) error {
	if len(data) == 0 ||
		(kind == minecraftTransferFrameCiphertext && len(data) > maxMinecraftTransferStreamFrameBytes) ||
		(kind == minecraftTransferFrameFooter && len(data) > maxMinecraftTransferStreamFooterBytes) ||
		(kind != minecraftTransferFrameCiphertext && kind != minecraftTransferFrameFooter) {
		return errors.New("Minecraft transfer stream frame length is invalid")
	}
	header := [5]byte{kind, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(header[1:], uint32(len(data)))
	if err := writeMinecraftTransferStreamFull(connection, header[:]); err != nil {
		return err
	}
	return writeMinecraftTransferStreamFull(connection, data)
}

func writeMinecraftTransferStreamFull(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		count, err := writer.Write(data)
		if err != nil {
			return err
		}
		if count <= 0 || count > len(data) {
			return io.ErrShortWrite
		}
		data = data[count:]
	}
	return nil
}

func minecraftTransferDigestMatches(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(decoded) == value
}

func minecraftTransferFramedBodyLimit() int64 {
	maxCiphertext := minecraftremote.MaxEncryptedTransferBytes
	frameCount := (maxCiphertext + maxMinecraftTransferStreamFrameBytes - 1) / maxMinecraftTransferStreamFrameBytes
	return maxCiphertext + frameCount*5 + maxMinecraftTransferStreamFooterBytes + 5
}

var _ io.ReadCloser = (*minecraftTransferFrameReader)(nil)
var _ io.Writer = (*minecraftTransferFrameWriter)(nil)

package runnerclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

type transferDownloadTestOptions struct {
	wrongPin                   bool
	manifestSignature          string
	manifestBody               func([]byte) []byte
	manifestCacheControl       []string
	manifestContentType        []string
	manifestContentEncoding    []string
	manifestContentTypeOptions []string
	manifestStatus             int
	chunkBody                  func(uint64, []byte) []byte
	chunkCacheControl          []string
	chunkContentType           []string
	chunkContentEncoding       []string
	chunkContentTypeOptions    []string
	chunkStatus                int
	chunkContentLength         func(uint64, int) int
	advertisedDigest           string
	manifestDestination        string
	manifestRecipient          string
	manifestTransferID         string
	manifestUnknownField       bool
	manifestDuplicateField     bool
	manifestOversized          bool
}

type transferDownloadFixture struct {
	now             time.Time
	transferID      string
	runnerPublic    ed25519.PublicKey
	runnerPrivate   ed25519.PrivateKey
	transferPublic  ed25519.PublicKey
	transferPrivate ed25519.PrivateKey
	identity        Identity
	manifest        minecraftremote.TransferManifest
	signature       string
	ciphertext      []byte
	responseDigest  string
	requests        []string
}

func TestDownloadMinecraftTransferStreamsVerifiedCiphertext(t *testing.T) {
	fixture := newTransferDownloadFixture(t)
	var output bytes.Buffer
	result, err := runTransferDownload(t, fixture, transferDownloadTestOptions{}, fixture.identity, &output)
	if err != nil {
		t.Fatalf("DownloadMinecraftTransfer() error = %v", err)
	}
	if !bytes.Equal(output.Bytes(), fixture.ciphertext) {
		t.Fatal("download wrote bytes other than the ciphertext chunk payloads")
	}
	if result.TransferID != fixture.transferID || result.Manifest != fixture.manifest || result.Signature != fixture.signature ||
		result.CiphertextBytes != uint64(len(fixture.ciphertext)) || result.CiphertextSHA256 != fixture.responseDigest || result.ChunkCount != 2 {
		t.Fatalf("download result = %#v", result)
	}
	if len(fixture.requests) != 3 || len(fixture.requests) != uniqueRequestCount(fixture.requests) {
		t.Fatalf("GET requests or unique request IDs = %v", fixture.requests)
	}
}

func TestDownloadMinecraftTransferRejectsInvalidInputBeforeNetwork(t *testing.T) {
	for _, test := range []struct {
		name       string
		transferID string
		nilWriter  bool
	}{
		{name: "query in transfer ID", transferID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa?x=1"},
		{name: "uppercase transfer ID", transferID: strings.Repeat("A", 32)},
		{name: "nil destination", transferID: strings.Repeat("a", 32), nilWriter: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newTransferDownloadFixture(t)
			var output bytes.Buffer
			var dst io.Writer = &output
			if test.nilWriter {
				dst = nil
			}
			_, err := runTransferDownload(t, fixture, transferDownloadTestOptions{}, fixture.identity, dst, test.transferID)
			if !errors.Is(err, ErrControlUnavailable) || len(fixture.requests) != 0 || output.Len() != 0 {
				t.Fatalf("error=%v requests=%d bytes=%d", err, len(fixture.requests), output.Len())
			}
		})
	}
}

func TestDownloadMinecraftTransferRejectsUnpinnedOrInvalidManifest(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*transferDownloadFixture, *transferDownloadTestOptions, *Identity)
	}{
		{name: "bad signature", mutate: func(_ *transferDownloadFixture, options *transferDownloadTestOptions, _ *Identity) {
			options.manifestSignature = strings.Repeat("A", 86)
		}},
		{name: "wrong pinned transfer key", mutate: func(_ *transferDownloadFixture, options *transferDownloadTestOptions, _ *Identity) {
			options.wrongPin = true
		}},
		{name: "destination mismatch", mutate: func(fixture *transferDownloadFixture, _ *transferDownloadTestOptions, _ *Identity) {
			fixture.manifest.DestinationID = "runner-other"
			fixture.signature = resignTransferDownloadManifest(t, fixture)
		}},
		{name: "recipient mismatch", mutate: func(fixture *transferDownloadFixture, _ *transferDownloadTestOptions, _ *Identity) {
			fixture.manifest.RecipientKeyID = strings.Repeat("d", 32)
			fixture.signature = resignTransferDownloadManifest(t, fixture)
		}},
		{name: "invalid runner recipient binding signature", mutate: func(_ *transferDownloadFixture, _ *transferDownloadTestOptions, identity *Identity) {
			identity.AgeBindingSignature = strings.Repeat("A", 86)
		}},
		{name: "transfer id mismatch", mutate: func(_ *transferDownloadFixture, options *transferDownloadTestOptions, _ *Identity) {
			options.manifestTransferID = strings.Repeat("b", 32)
		}},
		{name: "unknown field", mutate: func(_ *transferDownloadFixture, options *transferDownloadTestOptions, _ *Identity) {
			options.manifestUnknownField = true
		}},
		{name: "duplicate field", mutate: func(_ *transferDownloadFixture, options *transferDownloadTestOptions, _ *Identity) {
			options.manifestDuplicateField = true
		}},
		{name: "oversized manifest body", mutate: func(_ *transferDownloadFixture, options *transferDownloadTestOptions, _ *Identity) {
			options.manifestOversized = true
		}},
		{name: "unavailable transfer pin", mutate: func(_ *transferDownloadFixture, _ *transferDownloadTestOptions, identity *Identity) {
			identity.transferSigningKeyID = ""
			clear(identity.transferSigningPublicKey)
			identity.transferSigningPublicKey = nil
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newTransferDownloadFixture(t)
			options := transferDownloadTestOptions{}
			identity := fixture.identity
			test.mutate(fixture, &options, &identity)
			var output bytes.Buffer
			_, err := runTransferDownload(t, fixture, options, identity, &output)
			if !errors.Is(err, ErrControlUnavailable) || output.Len() != 0 {
				t.Fatalf("error=%v bytes=%d", err, output.Len())
			}
		})
	}
}

func TestDownloadMinecraftTransferRejectsManifestResponseHeaders(t *testing.T) {
	for _, test := range []struct {
		name  string
		apply func(*transferDownloadTestOptions)
	}{
		{name: "missing no-store", apply: func(value *transferDownloadTestOptions) { value.manifestCacheControl = []string{""} }},
		{name: "wrong no-store", apply: func(value *transferDownloadTestOptions) { value.manifestCacheControl = []string{"no-cache"} }},
		{name: "duplicate no-store", apply: func(value *transferDownloadTestOptions) {
			value.manifestCacheControl = []string{"private, no-store", "private, no-store"}
		}},
		{name: "wrong content type", apply: func(value *transferDownloadTestOptions) { value.manifestContentType = []string{"text/plain"} }},
		{name: "duplicate content type", apply: func(value *transferDownloadTestOptions) {
			value.manifestContentType = []string{minecraftTransferManifestResponseContentType, minecraftTransferManifestResponseContentType}
		}},
		{name: "missing nosniff", apply: func(value *transferDownloadTestOptions) { value.manifestContentTypeOptions = []string{""} }},
		{name: "compressed response", apply: func(value *transferDownloadTestOptions) { value.manifestContentEncoding = []string{"gzip"} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newTransferDownloadFixture(t)
			options := transferDownloadTestOptions{}
			test.apply(&options)
			var output bytes.Buffer
			_, err := runTransferDownload(t, fixture, options, fixture.identity, &output)
			if !errors.Is(err, ErrControlUnavailable) || output.Len() != 0 {
				t.Fatalf("error=%v bytes=%d", err, output.Len())
			}
		})
	}
}

func TestDownloadMinecraftTransferRejectsChunkResponseHeadersAndFrames(t *testing.T) {
	for _, test := range []struct {
		name  string
		apply func(*transferDownloadTestOptions)
	}{
		{name: "missing no-store", apply: func(value *transferDownloadTestOptions) { value.chunkCacheControl = []string{""} }},
		{name: "wrong content type", apply: func(value *transferDownloadTestOptions) {
			value.chunkContentType = []string{"application/octet-stream"}
		}},
		{name: "duplicate content type", apply: func(value *transferDownloadTestOptions) {
			value.chunkContentType = []string{minecraftTransferChunkContentType, minecraftTransferChunkContentType}
		}},
		{name: "missing nosniff", apply: func(value *transferDownloadTestOptions) { value.chunkContentTypeOptions = []string{""} }},
		{name: "compressed response", apply: func(value *transferDownloadTestOptions) { value.chunkContentEncoding = []string{"gzip"} }},
		{name: "truncated frame", apply: func(value *transferDownloadTestOptions) {
			value.chunkBody = func(_ uint64, data []byte) []byte { return data[:len(data)-1] }
		}},
		{name: "tampered chunk digest", apply: func(value *transferDownloadTestOptions) {
			value.chunkBody = func(_ uint64, data []byte) []byte {
				result := append([]byte(nil), data...)
				result[75] ^= 1
				return result
			}
		}},
		{name: "wrong frame index", apply: func(value *transferDownloadTestOptions) {
			value.chunkBody = func(_ uint64, data []byte) []byte {
				result := append([]byte(nil), data...)
				result[23] ^= 1
				return result
			}
		}},
		{name: "wrong content length", apply: func(value *transferDownloadTestOptions) {
			value.chunkContentLength = func(_ uint64, expected int) int { return expected - 1 }
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newTransferDownloadFixture(t)
			options := transferDownloadTestOptions{}
			test.apply(&options)
			var output bytes.Buffer
			_, err := runTransferDownload(t, fixture, options, fixture.identity, &output)
			if !errors.Is(err, ErrControlUnavailable) {
				t.Fatalf("error = %v, want ErrControlUnavailable", err)
			}
		})
	}
}

func TestDownloadMinecraftTransferRejectsWholeCiphertextDigestMismatch(t *testing.T) {
	fixture := newTransferDownloadFixture(t)
	options := transferDownloadTestOptions{advertisedDigest: strings.Repeat("0", 64)}
	var output bytes.Buffer
	_, err := runTransferDownload(t, fixture, options, fixture.identity, &output)
	if !errors.Is(err, ErrControlUnavailable) || !bytes.Equal(output.Bytes(), fixture.ciphertext) {
		t.Fatalf("error=%v bytes=%d; a valid-frame aggregate mismatch may leave ciphertext in disposable staging", err, output.Len())
	}
}

func TestDownloadMinecraftTransferRejectsInvalidRequestResponseAndWriterFailures(t *testing.T) {
	t.Run("request contains an unexpected query", func(t *testing.T) {
		fixture := newTransferDownloadFixture(t)
		var output bytes.Buffer
		_, err := runTransferDownload(t, fixture, transferDownloadTestOptions{}, fixture.identity, &output,
			fixture.transferID+"?unexpected=1")
		if !errors.Is(err, ErrControlUnavailable) || len(fixture.requests) != 0 {
			t.Fatalf("error=%v requests=%v", err, fixture.requests)
		}
	})
	t.Run("non-success status", func(t *testing.T) {
		fixture := newTransferDownloadFixture(t)
		options := transferDownloadTestOptions{manifestStatus: http.StatusNotFound}
		var output bytes.Buffer
		_, err := runTransferDownload(t, fixture, options, fixture.identity, &output)
		if !errors.Is(err, ErrControlUnavailable) || output.Len() != 0 {
			t.Fatalf("error=%v bytes=%d", err, output.Len())
		}
	})
	t.Run("writer failure", func(t *testing.T) {
		fixture := newTransferDownloadFixture(t)
		_, err := runTransferDownload(t, fixture, transferDownloadTestOptions{}, fixture.identity, failingTransferWriter{}, "")
		if !errors.Is(err, ErrControlUnavailable) {
			t.Fatalf("error = %v, want ErrControlUnavailable", err)
		}
	})
	t.Run("cancelled context", func(t *testing.T) {
		fixture := newTransferDownloadFixture(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		var output bytes.Buffer
		_, err := runTransferDownloadWithContext(t, fixture, transferDownloadTestOptions{}, fixture.identity,
			&output, fixture.transferID, ctx)
		if !errors.Is(err, ErrControlUnavailable) || len(fixture.requests) != 0 || output.Len() != 0 {
			t.Fatalf("error=%v requests=%d bytes=%d", err, len(fixture.requests), output.Len())
		}
	})
}

type failingTransferWriter struct{}

func (failingTransferWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func newTransferDownloadFixture(t *testing.T) *transferDownloadFixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	runnerPublic, runnerPrivate, identity := controlTestIdentity(t, "https://unused.invalid")
	runnerAge, err := minecraftremote.GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer runnerAge.Clear()
	identity.AgeBinding, err = minecraftremote.NewAgeRecipientBinding(identity.RunnerID, runnerAge.KeyID(), runnerAge.Recipient(), runnerPublic)
	if err != nil {
		t.Fatal(err)
	}
	identity.AgeBindingSignature, err = minecraftremote.SignAgeRecipientBinding(identity.AgeBinding, runnerPrivate)
	if err != nil {
		t.Fatal(err)
	}
	identity.ageIdentity = runnerAge.SecretIdentity()
	transferPublic, transferPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity.transferSigningKeyID = minecraftremote.Ed25519KeyID(transferPublic)
	identity.transferSigningPublicKey = append(ed25519.PublicKey(nil), transferPublic...)
	transferID := strings.Repeat("a", 32)
	ciphertext := make([]byte, int(minecraftremote.TransferChunkSize)+31)
	for index := range ciphertext {
		ciphertext[index] = byte(index*31 + 7)
	}
	digest := sha256.Sum256(ciphertext)
	manifestDigest := sha256.Sum256([]byte("verified plaintext archive digest"))
	manifestValue := minecraftremote.TransferManifest{
		Version: minecraftremote.TransferManifestVersion, ManifestID: transferID, OwnerID: "owner-test", ProfileID: "home-main",
		SourceID: "local", DestinationID: identity.RunnerID, Direction: "local-to-remote", Epoch: 3,
		HearthsideBuild: "1.4.0", SoftwareFamily: "paper", GameVersion: "1.21.1", SoftwareVersion: "1.21.1",
		JavaMajor: 25, LaunchKind: "jar", Entrypoint: "server.jar", EntrypointSHA256: func() string {
			digest := sha256.Sum256([]byte("verified server entrypoint"))
			return hex.EncodeToString(digest[:])
		}(),
		JobID: strings.Repeat("b", 32), BackupID: strings.Repeat("c", 32), ArchiveBytes: 983040,
		ArchiveSHA256: hex.EncodeToString(manifestDigest[:]), RecipientKeyID: runnerAge.KeyID(), Recipient: runnerAge.Recipient(),
		TransferSigningKeyID: identity.transferSigningKeyID, CreatedAtUnix: now.Unix(),
	}
	signature, err := minecraftremote.SignTransferManifest(manifestValue, transferPrivate)
	if err != nil {
		t.Fatal(err)
	}
	return &transferDownloadFixture{now: now, transferID: transferID, runnerPublic: runnerPublic,
		runnerPrivate: append(ed25519.PrivateKey(nil), runnerPrivate...), transferPublic: transferPublic,
		transferPrivate: transferPrivate, identity: identity, manifest: manifestValue, signature: signature,
		ciphertext: ciphertext, responseDigest: hex.EncodeToString(digest[:])}
}

func runTransferDownload(t *testing.T, fixture *transferDownloadFixture, options transferDownloadTestOptions,
	identity Identity, dst io.Writer, transferIDs ...string) (MinecraftTransferDownloadResult, error) {
	t.Helper()
	transferID := fixture.transferID
	if len(transferIDs) > 1 {
		t.Fatalf("unexpected transfer ID arguments: %d", len(transferIDs))
	}
	if len(transferIDs) == 1 {
		transferID = transferIDs[0]
	}
	return runTransferDownloadWithContext(t, fixture, options, identity, dst, transferID, context.Background())
}

func runTransferDownloadWithContext(t *testing.T, fixture *transferDownloadFixture, options transferDownloadTestOptions,
	identity Identity, dst io.Writer, transferID string, ctx context.Context) (MinecraftTransferDownloadResult, error) {
	t.Helper()
	origin := "https://unused.invalid"
	identity.Origin = origin
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/minecraft/runner/runner-test/transfers/{transferID}/manifest", func(w http.ResponseWriter, r *http.Request) {
		if !validTransferDownloadTestRequest(fixture, r, minecraftTransferManifestContentType) {
			http.Error(w, "invalid signed bodyless GET", http.StatusBadRequest)
			return
		}
		body := transferDownloadManifestJSON(t, fixture, options)
		setTransferDownloadHeaders(w, "Cache-Control", options.manifestCacheControl, "private, no-store")
		setTransferDownloadHeaders(w, "Content-Type", options.manifestContentType, minecraftTransferManifestResponseContentType)
		setTransferDownloadHeaders(w, "Content-Encoding", options.manifestContentEncoding, "")
		setTransferDownloadHeaders(w, "X-Content-Type-Options", options.manifestContentTypeOptions, "nosniff")
		status := options.manifestStatus
		if status == 0 {
			status = http.StatusOK
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(status)
		_, _ = w.Write(body)
	})
	mux.HandleFunc("GET /api/v1/minecraft/runner/runner-test/transfers/{transferID}/chunks/{index}", func(w http.ResponseWriter, r *http.Request) {
		if !validTransferDownloadTestRequest(fixture, r, minecraftTransferChunkContentType) {
			http.Error(w, "invalid signed bodyless GET", http.StatusBadRequest)
			return
		}
		index, err := strconv.ParseUint(r.PathValue("index"), 10, 32)
		if err != nil {
			http.Error(w, "invalid index", http.StatusBadRequest)
			return
		}
		frame := transferDownloadFrame(t, fixture, options, index)
		if options.chunkBody != nil {
			frame = options.chunkBody(index, frame)
		}
		setTransferDownloadHeaders(w, "Cache-Control", options.chunkCacheControl, "private, no-store")
		setTransferDownloadHeaders(w, "Content-Type", options.chunkContentType, minecraftTransferChunkContentType)
		setTransferDownloadHeaders(w, "Content-Encoding", options.chunkContentEncoding, "")
		setTransferDownloadHeaders(w, "X-Content-Type-Options", options.chunkContentTypeOptions, "nosniff")
		status := options.chunkStatus
		if status == 0 {
			status = http.StatusOK
		}
		contentLength := len(frame)
		if options.chunkContentLength != nil {
			contentLength = options.chunkContentLength(index, len(frame))
		}
		w.Header().Set("Content-Length", strconv.Itoa(contentLength))
		w.WriteHeader(status)
		_, _ = w.Write(frame)
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	identity.Origin = server.URL
	if options.wrongPin {
		wrongPublic, _, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		identity.transferSigningPublicKey = wrongPublic
		identity.transferSigningKeyID = minecraftremote.Ed25519KeyID(wrongPublic)
	}
	client, err := newTestTransferControlClient(t, identity, fixture.runnerPrivate, server, fixture.now)
	if err != nil {
		return MinecraftTransferDownloadResult{}, err
	}
	defer client.Close()
	return client.DownloadMinecraftTransfer(ctx, transferID, dst)
}

func newTestTransferControlClient(t *testing.T, identity Identity, runnerPrivate ed25519.PrivateKey,
	server *httptest.Server, now time.Time) (*ControlClient, error) {
	t.Helper()
	identity.signingPrivateKey = append(ed25519.PrivateKey(nil), runnerPrivate...)
	return NewControlClient(identity, ControlOptions{TrustedRoots: tlsRoots(t, server), Now: func() time.Time { return now }})
}

func validTransferDownloadTestRequest(fixture *transferDownloadFixture, r *http.Request, accept string) bool {
	if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 ||
		len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Type")) != 0 ||
		len(r.Header.Values("Content-Encoding")) != 0 || r.Header.Get("Accept") != accept ||
		r.Header.Get("Accept-Encoding") != "identity" || verifySignedTestRequest(r, nil, fixture.runnerPublic, fixture.now) != nil {
		return false
	}
	if r.Body != nil {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1))
		if err != nil || len(body) != 0 {
			return false
		}
	}
	fixture.requests = append(fixture.requests, r.Header.Get("X-HomeOS-Request-ID"))
	return true
}

func transferDownloadManifestJSON(t *testing.T, fixture *transferDownloadFixture, options transferDownloadTestOptions) []byte {
	t.Helper()
	manifestValue := fixture.manifest
	if options.manifestDestination != "" {
		manifestValue.DestinationID = options.manifestDestination
	}
	if options.manifestRecipient != "" {
		manifestValue.Recipient = options.manifestRecipient
	}
	manifestID := fixture.transferID
	if options.manifestTransferID != "" {
		manifestID = options.manifestTransferID
	}
	signature := fixture.signature
	if options.manifestSignature != "" {
		signature = options.manifestSignature
	}
	digest := fixture.responseDigest
	if options.advertisedDigest != "" {
		digest = options.advertisedDigest
	}
	response := minecraftTransferManifestResponse{TransferID: manifestID, Manifest: manifestValue, Signature: signature,
		CiphertextBytes: uint64(len(fixture.ciphertext)), CiphertextSHA256: digest,
		ChunkCount: (uint64(len(fixture.ciphertext)) + minecraftremote.TransferChunkSize - 1) / minecraftremote.TransferChunkSize}
	body, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	if options.manifestUnknownField {
		body = append(body[:len(body)-1], []byte(`,"unknown":true}`)...)
	}
	if options.manifestDuplicateField {
		body = append(body[:len(body)-1], []byte(`,"transferId":"`+fixture.transferID+`"}`)...)
	}
	if options.manifestOversized {
		body = append(body, bytes.Repeat([]byte{' '}, maxMinecraftTransferManifestBytes+1)...)
	}
	if options.manifestBody != nil {
		body = options.manifestBody(body)
	}
	return body
}

func resignTransferDownloadManifest(t *testing.T, fixture *transferDownloadFixture) string {
	t.Helper()
	signature, err := minecraftremote.SignTransferManifest(fixture.manifest, fixture.transferPrivate)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

func transferDownloadFrame(t *testing.T, fixture *transferDownloadFixture, options transferDownloadTestOptions, index uint64) []byte {
	t.Helper()
	start := index * minecraftremote.TransferChunkSize
	if start >= uint64(len(fixture.ciphertext)) {
		t.Fatal("test requested chunk outside ciphertext")
	}
	end := start + minecraftremote.TransferChunkSize
	if end > uint64(len(fixture.ciphertext)) {
		end = uint64(len(fixture.ciphertext))
	}
	digest := fixture.responseDigest
	if options.advertisedDigest != "" {
		digest = options.advertisedDigest
	}
	data := append([]byte(nil), fixture.ciphertext[int(start):int(end)]...)
	chunkDigest := sha256.Sum256(data)
	frame, err := minecraftremote.EncodeTransferChunk(minecraftremote.TransferChunkFrame{
		TransferID: fixture.transferID, Index: uint32(index), Offset: start, TotalBytes: uint64(len(fixture.ciphertext)),
		TotalSHA256: digest, ChunkSHA256: hex.EncodeToString(chunkDigest[:]), Data: data,
	})
	clear(data)
	if err != nil {
		t.Fatal(err)
	}
	return frame
}

func setTransferDownloadHeaders(w http.ResponseWriter, name string, configured []string, fallback string) {
	if configured == nil {
		if fallback != "" {
			w.Header().Set(name, fallback)
		}
		return
	}
	for _, value := range configured {
		if value != "" {
			w.Header().Add(name, value)
		}
	}
}

func uniqueRequestCount(values []string) int {
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		seen[value] = struct{}{}
	}
	return len(seen)
}

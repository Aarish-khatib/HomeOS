package runnerclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"regexp"
	"strconv"

	minecraftremote "homeos/internal/minecraft/remote"
)

const (
	minecraftTransferManifestPath                = "/api/v1/minecraft/runner/"
	minecraftTransferChunkContentType            = "application/vnd.homeos.minecraft-transfer-chunk"
	minecraftTransferManifestContentType         = "application/json"
	minecraftTransferManifestResponseContentType = "application/json; charset=utf-8"
	maxMinecraftTransferManifestBytes            = 16 << 10
)

var controlTransferIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// MinecraftTransferDownloadResult reports the signed archive identity and the
// verified ciphertext written to the caller's private staging writer. The
// writer can contain partial ciphertext when this method returns an error; the
// caller must discard that staging object on every error.
type MinecraftTransferDownloadResult struct {
	TransferID       string                           `json:"transferId"`
	Manifest         minecraftremote.TransferManifest `json:"manifest"`
	Signature        string                           `json:"signature"`
	CiphertextBytes  uint64                           `json:"ciphertextBytes"`
	CiphertextSHA256 string                           `json:"ciphertextSHA256"`
	ChunkCount       uint64                           `json:"chunkCount"`
}

type minecraftTransferManifestResponse struct {
	TransferID       string                           `json:"transferId"`
	Manifest         minecraftremote.TransferManifest `json:"manifest"`
	Signature        string                           `json:"signature"`
	CiphertextBytes  uint64                           `json:"ciphertextBytes"`
	CiphertextSHA256 string                           `json:"ciphertextSHA256"`
	ChunkCount       uint64                           `json:"chunkCount"`
}

// DownloadMinecraftTransfer verifies a HomeOS-signed local-to-runner manifest,
// then streams only authenticated ciphertext chunk payloads into dst. The
// caller must provide a private staging writer and discard its contents on
// error because earlier valid chunks may already have been written.
func (c *ControlClient) DownloadMinecraftTransfer(ctx context.Context, transferID string, dst io.Writer) (MinecraftTransferDownloadResult, error) {
	if c == nil || ctx == nil || dst == nil || !controlTransferIDPattern.MatchString(transferID) {
		return MinecraftTransferDownloadResult{}, ErrControlUnavailable
	}
	transferKey, transferKeyID, ok := c.transferSigningPinCopy()
	if !ok {
		return MinecraftTransferDownloadResult{}, ErrControlUnavailable
	}
	defer clear(transferKey)
	if !c.validRunnerTransferRecipientBinding() {
		return MinecraftTransferDownloadResult{}, ErrControlUnavailable
	}
	if err := ctx.Err(); err != nil {
		return MinecraftTransferDownloadResult{}, ErrControlUnavailable
	}

	response, err := c.getMinecraftTransferManifest(ctx, transferID, transferKey, transferKeyID)
	if err != nil {
		return MinecraftTransferDownloadResult{}, ErrControlUnavailable
	}
	return c.downloadMinecraftTransferChunks(ctx, transferID, response, dst)
}

func (c *ControlClient) getMinecraftTransferManifest(ctx context.Context, transferID string,
	transferKey ed25519.PublicKey, transferKeyID string) (minecraftTransferManifestResponse, error) {
	if c == nil || ctx == nil || !controlTransferIDPattern.MatchString(transferID) ||
		len(transferKey) != ed25519.PublicKeySize || transferKeyID != minecraftremote.Ed25519KeyID(transferKey) {
		return minecraftTransferManifestResponse{}, ErrControlUnavailable
	}
	basePath := minecraftTransferManifestPath + c.identity.RunnerID + "/transfers/" + transferID
	manifestBody, err := c.getSignedTransferResponse(ctx, basePath+"/manifest", minecraftTransferManifestContentType,
		maxMinecraftTransferManifestBytes, false, 0)
	if err != nil {
		return minecraftTransferManifestResponse{}, ErrControlUnavailable
	}
	defer clear(manifestBody)
	var response minecraftTransferManifestResponse
	if decodeControlJSON(manifestBody, &response) != nil ||
		!c.validMinecraftTransferManifest(response, transferID, transferKey, transferKeyID) {
		return minecraftTransferManifestResponse{}, ErrControlUnavailable
	}
	return response, nil
}

func (c *ControlClient) downloadMinecraftTransferChunks(ctx context.Context, transferID string,
	response minecraftTransferManifestResponse, dst io.Writer) (MinecraftTransferDownloadResult, error) {
	if c == nil || ctx == nil || dst == nil || !controlTransferIDPattern.MatchString(transferID) ||
		!c.validRunnerTransferRecipientBinding() {
		return MinecraftTransferDownloadResult{}, ErrControlUnavailable
	}
	transferKey, transferKeyID, ok := c.transferSigningPinCopy()
	if !ok {
		return MinecraftTransferDownloadResult{}, ErrControlUnavailable
	}
	defer clear(transferKey)
	if !c.validMinecraftTransferManifest(response, transferID, transferKey, transferKeyID) {
		return MinecraftTransferDownloadResult{}, ErrControlUnavailable
	}

	basePath := minecraftTransferManifestPath + c.identity.RunnerID + "/transfers/" + transferID
	hasher := sha256.New()
	var received uint64
	for index := uint64(0); index < response.ChunkCount; index++ {
		if err := ctx.Err(); err != nil {
			return MinecraftTransferDownloadResult{}, ErrControlUnavailable
		}
		chunkPath := basePath + "/chunks/" + strconv.FormatUint(index, 10)
		frameBytes, err := c.getSignedTransferResponse(ctx, chunkPath, minecraftTransferChunkContentType,
			minecraftremote.MaxTransferChunkFrameBytes, true, expectedTransferFrameBytes(response.CiphertextBytes, index))
		if err != nil {
			return MinecraftTransferDownloadResult{}, ErrControlUnavailable
		}
		frame, decodeErr := minecraftremote.DecodeTransferChunk(frameBytes, transferID,
			response.CiphertextBytes, response.CiphertextSHA256, minecraftremote.MaxEncryptedTransferBytes)
		clear(frameBytes)
		if decodeErr != nil || uint64(frame.Index) != index || frame.Offset != index*minecraftremote.TransferChunkSize {
			clear(frame.Data)
			return MinecraftTransferDownloadResult{}, ErrControlUnavailable
		}
		if err := writeTransferCiphertext(dst, frame.Data); err != nil {
			clear(frame.Data)
			return MinecraftTransferDownloadResult{}, ErrControlUnavailable
		}
		_, _ = hasher.Write(frame.Data)
		received += uint64(len(frame.Data))
		clear(frame.Data)
	}
	actualDigest := hex.EncodeToString(hasher.Sum(nil))
	if err := ctx.Err(); err != nil || received != response.CiphertextBytes ||
		minecraftremote.ValidateCompletedTransfer(response.CiphertextBytes, response.CiphertextSHA256, actualDigest, received) != nil {
		return MinecraftTransferDownloadResult{}, ErrControlUnavailable
	}
	return MinecraftTransferDownloadResult{
		TransferID: response.TransferID, Manifest: response.Manifest, Signature: response.Signature,
		CiphertextBytes: response.CiphertextBytes, CiphertextSHA256: response.CiphertextSHA256,
		ChunkCount: response.ChunkCount,
	}, nil
}

func (c *ControlClient) transferSigningPinCopy() (ed25519.PublicKey, string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || len(c.transferSigningPublicKey) != ed25519.PublicKeySize ||
		c.transferSigningKeyID != minecraftremote.Ed25519KeyID(c.transferSigningPublicKey) {
		return nil, "", false
	}
	return append(ed25519.PublicKey(nil), c.transferSigningPublicKey...), c.transferSigningKeyID, true
}

func (c *ControlClient) validRunnerTransferRecipientBinding() bool {
	if c == nil || len(c.identity.signingPublicKey) != ed25519.PublicKeySize {
		return false
	}
	binding := c.identity.AgeBinding
	return binding.EntityID == c.identity.RunnerID &&
		binding.SigningKeyID == minecraftremote.Ed25519KeyID(c.identity.signingPublicKey) &&
		minecraftremote.VerifyAgeRecipientBinding(binding, c.identity.AgeBindingSignature, c.identity.signingPublicKey) == nil
}

func (c *ControlClient) validMinecraftTransferManifest(response minecraftTransferManifestResponse,
	transferID string, transferKey ed25519.PublicKey, transferKeyID string) bool {
	if response.TransferID != transferID || response.Manifest.ManifestID != transferID ||
		response.Manifest.SourceID != "local" || response.Manifest.DestinationID != c.identity.RunnerID ||
		response.Manifest.Direction != "local-to-remote" ||
		response.Manifest.RecipientKeyID != c.identity.AgeBinding.RecipientKeyID ||
		response.Manifest.Recipient != c.identity.AgeBinding.Recipient ||
		response.Manifest.TransferSigningKeyID != transferKeyID || len(transferKey) != ed25519.PublicKeySize ||
		response.CiphertextBytes == 0 || response.CiphertextBytes > uint64(minecraftremote.MaxEncryptedTransferBytes) ||
		!isCanonicalTransferDigest(response.CiphertextSHA256) {
		return false
	}
	maximumCiphertextBytes, err := minecraftremote.MaxEncryptedArchiveSize(response.Manifest.ArchiveBytes)
	if err != nil || response.CiphertextBytes < response.Manifest.ArchiveBytes || response.CiphertextBytes > maximumCiphertextBytes {
		return false
	}
	expectedChunkCount := (response.CiphertextBytes + minecraftremote.TransferChunkSize - 1) / minecraftremote.TransferChunkSize
	if response.ChunkCount != expectedChunkCount || response.ChunkCount == 0 ||
		response.ChunkCount > uint64(^uint32(0))+1 {
		return false
	}
	if minecraftremote.ValidateTransferManifest(response.Manifest) != nil ||
		minecraftremote.VerifyTransferManifest(response.Manifest, response.Signature, transferKey, response.Manifest) != nil {
		return false
	}
	return true
}

func (c *ControlClient) getSignedTransferResponse(ctx context.Context, escapedPath, accept string, maxBytes int,
	chunk bool, expectedLength int) ([]byte, error) {
	if c == nil || ctx == nil || maxBytes <= 0 || !validControlPath(escapedPath) ||
		(accept != minecraftTransferManifestContentType && accept != minecraftTransferChunkContentType) ||
		(chunk && (accept != minecraftTransferChunkContentType || expectedLength < minecraftTransferFrameHeaderBytes)) ||
		(!chunk && accept != minecraftTransferManifestContentType) {
		return nil, ErrControlUnavailable
	}
	key, ok := c.privateKeyCopy()
	if !ok {
		return nil, ErrControlUnavailable
	}
	defer clear(key)
	now := c.now().UTC()
	issuedAt := now.Unix()
	if issuedAt <= 0 {
		return nil, ErrControlUnavailable
	}
	requestIDBytes := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, requestIDBytes); err != nil {
		clear(requestIDBytes)
		return nil, ErrControlUnavailable
	}
	requestID := hex.EncodeToString(requestIDBytes)
	clear(requestIDBytes)
	signature, err := minecraftremote.SignRequest(minecraftremote.Request{
		Method: http.MethodGet, EscapedPath: escapedPath, QueryPresent: false, Timestamp: issuedAt,
		RequestID: requestID,
	}, key)
	if err != nil {
		return nil, ErrControlUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.identity.Origin+escapedPath, nil)
	if err != nil || request.Body != nil || request.ContentLength != 0 {
		return nil, ErrControlUnavailable
	}
	request.Header.Set("Accept", accept)
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("X-HomeOS-Request-ID", requestID)
	request.Header.Set("X-HomeOS-Timestamp", strconv.FormatInt(issuedAt, 10))
	request.Header.Set("X-HomeOS-Runner-Signature", string(signature))
	response, err := c.client.Do(request)
	if err != nil {
		return nil, ErrControlUnavailable
	}
	defer response.Body.Close()
	responseContentType := accept
	if !chunk {
		responseContentType = minecraftTransferManifestResponseContentType
	}
	if response.StatusCode != http.StatusOK || !hasExactResponseHeader(response.Header, "Cache-Control", "private, no-store") ||
		!hasExactResponseHeader(response.Header, "Content-Type", responseContentType) || len(response.Header.Values("Content-Encoding")) != 0 {
		return nil, ErrControlUnavailable
	}
	if !hasExactResponseHeader(response.Header, "X-Content-Type-Options", "nosniff") {
		return nil, ErrControlUnavailable
	}
	if response.ContentLength > int64(maxBytes) || (chunk && response.ContentLength != int64(expectedLength)) {
		return nil, ErrControlUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(maxBytes)+1))
	if err != nil || len(body) == 0 || len(body) > maxBytes || (chunk && len(body) != expectedLength) {
		clear(body)
		return nil, ErrControlUnavailable
	}
	return body, nil
}

func hasExactResponseHeader(header http.Header, name, expected string) bool {
	values := header.Values(name)
	return len(values) == 1 && values[0] == expected
}

func expectedTransferFrameBytes(ciphertextBytes, index uint64) int {
	if ciphertextBytes == 0 || index > (ciphertextBytes-1)/minecraftremote.TransferChunkSize {
		return 0
	}
	remaining := ciphertextBytes - index*minecraftremote.TransferChunkSize
	dataBytes := minecraftremote.TransferChunkSize
	if remaining < dataBytes {
		dataBytes = remaining
	}
	return minecraftTransferFrameHeaderBytes + int(dataBytes)
}

const minecraftTransferFrameHeaderBytes = minecraftremote.MaxTransferChunkFrameBytes - int(minecraftremote.TransferChunkSize)

func isCanonicalTransferDigest(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || hex.EncodeToString(decoded) != value {
		return false
	}
	clear(decoded)
	return true
}

func writeTransferCiphertext(dst io.Writer, data []byte) error {
	if dst == nil || len(data) == 0 {
		return ErrControlUnavailable
	}
	for len(data) > 0 {
		written, err := dst.Write(data)
		if written < 0 || written > len(data) {
			return ErrControlUnavailable
		}
		data = data[written:]
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

package remote

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
)

const (
	TransferChunkSize         uint64 = 1 << 20
	AgeStreamChunkBytes       uint64 = 64 << 10
	AgeStreamTagBytes         uint64 = 16
	MaxAgeHeaderBytes         uint64 = 64 << 10
	MaxEncryptedTransferBytes int64  = MaxTransferArchiveBytes +
		((MaxTransferArchiveBytes+int64(AgeStreamChunkBytes)-1)/int64(AgeStreamChunkBytes))*int64(AgeStreamTagBytes) + int64(MaxAgeHeaderBytes)
	TransferChunkProtocol      uint32 = 1
	MaxTransferChunkFrameBytes        = int(TransferChunkSize) + transferChunkHeaderBytes
	transferChunkDataOffset           = 4 + 16 + 4 + 8 + 8 + 32 + 4 + 32
	transferChunkHeaderBytes          = transferChunkDataOffset
)

var ErrInvalidTransferChunk = errors.New("Minecraft transfer chunk is invalid")

// TransferChunkFrame describes one piece of an encrypted age artifact. The
// caller signs the complete encoded frame as the exact HTTP request body.
type TransferChunkFrame struct {
	TransferID  string
	Index       uint32
	Offset      uint64
	TotalBytes  uint64
	TotalSHA256 string
	ChunkSHA256 string
	Data        []byte
}

func EncodeTransferChunk(frame TransferChunkFrame) ([]byte, error) {
	if err := validateTransferChunk(frame); err != nil {
		return nil, err
	}
	transferID, _ := hex.DecodeString(frame.TransferID)
	totalDigest, _ := hex.DecodeString(frame.TotalSHA256)
	chunkDigest, _ := hex.DecodeString(frame.ChunkSHA256)
	encoded := make([]byte, transferChunkHeaderBytes+len(frame.Data))
	binary.BigEndian.PutUint32(encoded[0:4], TransferChunkProtocol)
	copy(encoded[4:20], transferID)
	binary.BigEndian.PutUint32(encoded[20:24], frame.Index)
	binary.BigEndian.PutUint64(encoded[24:32], frame.Offset)
	binary.BigEndian.PutUint64(encoded[32:40], frame.TotalBytes)
	copy(encoded[40:72], totalDigest)
	binary.BigEndian.PutUint32(encoded[72:76], uint32(len(frame.Data)))
	copy(encoded[76:108], chunkDigest)
	copy(encoded[transferChunkDataOffset:], frame.Data)
	return encoded, nil
}

func DecodeTransferChunk(encoded []byte, expectedTransferID string, expectedTotalBytes uint64, expectedTotalSHA256 string, maxTotalBytes int64) (TransferChunkFrame, error) {
	if len(encoded) < transferChunkDataOffset || uint64(len(encoded)-transferChunkDataOffset) > TransferChunkSize ||
		maxTotalBytes <= 0 || maxTotalBytes > MaxEncryptedTransferBytes || !manifestIDPattern.MatchString(expectedTransferID) ||
		expectedTotalBytes == 0 || expectedTotalBytes > uint64(maxTotalBytes) || expectedTotalBytes > uint64(MaxEncryptedTransferBytes) ||
		!digestHexPattern.MatchString(expectedTotalSHA256) {
		return TransferChunkFrame{}, ErrInvalidTransferChunk
	}
	if binary.BigEndian.Uint32(encoded[0:4]) != TransferChunkProtocol {
		return TransferChunkFrame{}, ErrInvalidTransferChunk
	}
	transferID := hex.EncodeToString(encoded[4:20])
	index := binary.BigEndian.Uint32(encoded[20:24])
	offset := binary.BigEndian.Uint64(encoded[24:32])
	totalBytes := binary.BigEndian.Uint64(encoded[32:40])
	totalDigest := hex.EncodeToString(encoded[40:72])
	dataBytes := binary.BigEndian.Uint32(encoded[72:76])
	chunkDigest := hex.EncodeToString(encoded[76:108])
	if transferID != expectedTransferID || totalBytes != expectedTotalBytes || totalDigest != expectedTotalSHA256 ||
		dataBytes > uint32(TransferChunkSize) || uint64(len(encoded)-transferChunkDataOffset) != uint64(dataBytes) {
		return TransferChunkFrame{}, ErrInvalidTransferChunk
	}
	frame := TransferChunkFrame{
		TransferID: transferID, Index: index, Offset: offset, TotalBytes: totalBytes,
		TotalSHA256: totalDigest, ChunkSHA256: chunkDigest,
		Data: append([]byte(nil), encoded[transferChunkDataOffset:]...),
	}
	if totalBytes > uint64(maxTotalBytes) || validateTransferChunk(frame) != nil {
		return TransferChunkFrame{}, ErrInvalidTransferChunk
	}
	return frame, nil
}

func ValidateCompletedTransfer(totalBytes uint64, expectedSHA256 string, actualSHA256 string, receivedBytes uint64) error {
	if totalBytes == 0 || totalBytes > uint64(MaxEncryptedTransferBytes) || receivedBytes != totalBytes ||
		!digestHexPattern.MatchString(expectedSHA256) || !digestHexPattern.MatchString(actualSHA256) ||
		subtle.ConstantTimeCompare([]byte(expectedSHA256), []byte(actualSHA256)) != 1 {
		return ErrInvalidTransferChunk
	}
	return nil
}

// HashEncryptedTransfer streams an encrypted artifact to its whole-file
// digest used by the transfer journal. maxBytes cannot exceed the protocol
// hard cap; staging capacity must be checked independently before this read.
func HashEncryptedTransfer(src io.Reader, maxBytes int64) (uint64, string, error) {
	if src == nil || maxBytes <= 0 || maxBytes > MaxEncryptedTransferBytes {
		return 0, "", ErrInvalidTransferChunk
	}
	hasher := sha256.New()
	count, err := io.Copy(hasher, io.LimitReader(src, maxBytes+1))
	if err != nil {
		return 0, "", err
	}
	if count == 0 {
		return 0, "", ErrInvalidTransferChunk
	}
	if count > maxBytes {
		return 0, "", ErrTransferTooLarge
	}
	return uint64(count), hex.EncodeToString(hasher.Sum(nil)), nil
}

// MaxEncryptedArchiveSize returns a conservative age v1 ciphertext size for
// one X25519 recipient. Age v1 uses 64 KiB plaintext chunks with 16-byte
// authentication tags; the fixed 64 KiB header allowance exceeds the bounded
// single-recipient X25519 header by a wide margin.
func MaxEncryptedArchiveSize(plainBytes uint64) (uint64, error) {
	if plainBytes == 0 || plainBytes > uint64(MaxTransferArchiveBytes) {
		return 0, ErrInvalidTransferChunk
	}
	chunkCount := (plainBytes + AgeStreamChunkBytes - 1) / AgeStreamChunkBytes
	return plainBytes + chunkCount*AgeStreamTagBytes + MaxAgeHeaderBytes, nil
}

func validateTransferChunk(frame TransferChunkFrame) error {
	if !manifestIDPattern.MatchString(frame.TransferID) || frame.TotalBytes == 0 || frame.TotalBytes > uint64(MaxEncryptedTransferBytes) ||
		!digestHexPattern.MatchString(frame.TotalSHA256) || !digestHexPattern.MatchString(frame.ChunkSHA256) || len(frame.Data) == 0 || uint64(len(frame.Data)) > TransferChunkSize {
		return ErrInvalidTransferChunk
	}
	chunkCount := (frame.TotalBytes + TransferChunkSize - 1) / TransferChunkSize
	if uint64(frame.Index) >= chunkCount || frame.Offset != uint64(frame.Index)*TransferChunkSize {
		return ErrInvalidTransferChunk
	}
	remaining := frame.TotalBytes - frame.Offset
	expectedLength := TransferChunkSize
	if remaining < expectedLength {
		expectedLength = remaining
	}
	if uint64(len(frame.Data)) != expectedLength {
		return ErrInvalidTransferChunk
	}
	digest := sha256.Sum256(frame.Data)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(digest[:])), []byte(frame.ChunkSHA256)) != 1 {
		return ErrInvalidTransferChunk
	}
	return nil
}

func transferDigest(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

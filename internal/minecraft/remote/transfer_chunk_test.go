package remote

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestTransferChunkRoundTripAndBoundaryLengths(t *testing.T) {
	transferID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	data := bytes.Repeat([]byte("m"), int(2*TransferChunkSize+3))
	totalDigest := transferDigest(data)
	for index := uint32(0); index < 3; index++ {
		offset := uint64(index) * TransferChunkSize
		end := offset + TransferChunkSize
		if end > uint64(len(data)) {
			end = uint64(len(data))
		}
		chunk := append([]byte(nil), data[offset:end]...)
		frame := TransferChunkFrame{
			TransferID: transferID, Index: index, Offset: offset, TotalBytes: uint64(len(data)),
			TotalSHA256: totalDigest, ChunkSHA256: transferDigest(chunk), Data: chunk,
		}
		encoded, err := EncodeTransferChunk(frame)
		if err != nil {
			t.Fatalf("chunk %d encode failed: %v", index, err)
		}
		decoded, err := DecodeTransferChunk(encoded, transferID, uint64(len(data)), totalDigest, MaxEncryptedTransferBytes)
		if err != nil {
			t.Fatalf("chunk %d decode failed: %v", index, err)
		}
		if decoded.Index != frame.Index || decoded.Offset != frame.Offset || decoded.TotalBytes != frame.TotalBytes ||
			decoded.TotalSHA256 != frame.TotalSHA256 || decoded.ChunkSHA256 != frame.ChunkSHA256 || !bytes.Equal(decoded.Data, frame.Data) {
			t.Fatalf("chunk %d changed during round trip", index)
		}
	}
}

func TestTransferChunkRejectsCrossTransferTamperAndInvalidOffsets(t *testing.T) {
	transferID := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	data := []byte("chunk payload")
	frame := TransferChunkFrame{
		TransferID: transferID, Index: 0, Offset: 0, TotalBytes: uint64(len(data)),
		TotalSHA256: transferDigest(data), ChunkSHA256: transferDigest(data), Data: data,
	}
	encoded, err := EncodeTransferChunk(frame)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = DecodeTransferChunk(encoded, "cccccccccccccccccccccccccccccccc", uint64(len(data)), transferDigest(data), MaxEncryptedTransferBytes); !errors.Is(err, ErrInvalidTransferChunk) {
		t.Fatalf("cross-transfer chunk was accepted: %v", err)
	}
	if _, err = DecodeTransferChunk(append(append([]byte(nil), encoded...), 0), transferID, uint64(len(data)), transferDigest(data), MaxEncryptedTransferBytes); !errors.Is(err, ErrInvalidTransferChunk) {
		t.Fatalf("trailing bytes were accepted: %v", err)
	}
	tampered := append([]byte(nil), encoded...)
	tampered[len(tampered)-1] ^= 1
	if _, err = DecodeTransferChunk(tampered, transferID, uint64(len(data)), transferDigest(data), MaxEncryptedTransferBytes); !errors.Is(err, ErrInvalidTransferChunk) {
		t.Fatalf("chunk payload tampering was accepted: %v", err)
	}
	badOffset := frame
	badOffset.Offset = 1
	if _, err = EncodeTransferChunk(badOffset); !errors.Is(err, ErrInvalidTransferChunk) {
		t.Fatalf("misaligned chunk offset was accepted: %v", err)
	}
	shortFirst := frame
	shortFirst.Data = data[:len(data)-1]
	shortFirst.ChunkSHA256 = transferDigest(shortFirst.Data)
	if _, err = EncodeTransferChunk(shortFirst); !errors.Is(err, ErrInvalidTransferChunk) {
		t.Fatalf("short non-final chunk was accepted: %v", err)
	}
	if _, err = DecodeTransferChunk(encoded, transferID, uint64(len(data)), transferDigest(data), int64(len(data)-1)); !errors.Is(err, ErrInvalidTransferChunk) {
		t.Fatalf("chunk exceeded the job's declared total cap: %v", err)
	}
}

func TestTransferChunksMustMatchActiveJournalMetadata(t *testing.T) {
	transferID := "dddddddddddddddddddddddddddddddd"
	data := []byte("encrypted payload")
	expectedDigest := transferDigest(data)
	frame := TransferChunkFrame{
		TransferID: transferID, Index: 0, Offset: 0, TotalBytes: uint64(len(data)),
		TotalSHA256: expectedDigest, ChunkSHA256: transferDigest(data), Data: data,
	}
	encoded, err := EncodeTransferChunk(frame)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = DecodeTransferChunk(encoded, transferID, uint64(len(data)), expectedDigest, MaxEncryptedTransferBytes); err != nil {
		t.Fatalf("journal-matching chunk was rejected: %v", err)
	}
	changedDigest := frame
	changedDigest.TotalSHA256 = strings.Repeat("0", 64)
	changedBytes, err := EncodeTransferChunk(changedDigest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = DecodeTransferChunk(changedBytes, transferID, uint64(len(data)), expectedDigest, MaxEncryptedTransferBytes); !errors.Is(err, ErrInvalidTransferChunk) {
		t.Fatalf("chunk changed the active transfer digest: %v", err)
	}
	changedTotal := frame
	changedTotal.TotalBytes++
	changedTotal.Data = append(append([]byte(nil), data...), 'x')
	changedTotal.ChunkSHA256 = transferDigest(changedTotal.Data)
	changedTotal.TotalSHA256 = transferDigest(changedTotal.Data)
	changedBytes, err = EncodeTransferChunk(changedTotal)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = DecodeTransferChunk(changedBytes, transferID, uint64(len(data)), expectedDigest, MaxEncryptedTransferBytes); !errors.Is(err, ErrInvalidTransferChunk) {
		t.Fatalf("chunk changed the active transfer size: %v", err)
	}
}

func TestDecodeTransferChunkRejectsOversizedDataBeforeCopy(t *testing.T) {
	transferID := "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	data := make([]byte, TransferChunkSize+1)
	frame := TransferChunkFrame{
		TransferID: transferID, Index: 0, Offset: 0, TotalBytes: uint64(len(data)),
		TotalSHA256: transferDigest(data), ChunkSHA256: transferDigest(data), Data: data,
	}
	encoded := make([]byte, transferChunkDataOffset+len(data))
	binary.BigEndian.PutUint32(encoded[:4], TransferChunkProtocol)
	idBytes, _ := hex.DecodeString(transferID)
	copy(encoded[4:20], idBytes)
	binary.BigEndian.PutUint64(encoded[32:40], frame.TotalBytes)
	totalDigest, _ := hex.DecodeString(frame.TotalSHA256)
	copy(encoded[40:72], totalDigest)
	binary.BigEndian.PutUint32(encoded[72:76], uint32(len(data)))
	chunkDigest, _ := hex.DecodeString(frame.ChunkSHA256)
	copy(encoded[76:108], chunkDigest)
	copy(encoded[transferChunkDataOffset:], data)
	if _, err := DecodeTransferChunk(encoded, transferID, uint64(len(data)), frame.TotalSHA256, MaxEncryptedTransferBytes); !errors.Is(err, ErrInvalidTransferChunk) {
		t.Fatalf("oversized chunk body was accepted: %v", err)
	}
}

func TestTransferDigestCompletionAndSizeCaps(t *testing.T) {
	data := []byte("encrypted archive bytes")
	size, digest, err := HashEncryptedTransfer(bytes.NewReader(data), MaxEncryptedTransferBytes)
	if err != nil || size != uint64(len(data)) || digest != transferDigest(data) {
		t.Fatalf("encrypted transfer facts = %d %s %v", size, digest, err)
	}
	if err = ValidateCompletedTransfer(size, digest, digest, size); err != nil {
		t.Fatalf("valid completed transfer rejected: %v", err)
	}
	if err = ValidateCompletedTransfer(size, digest, strings.Repeat("0", 64), size); !errors.Is(err, ErrInvalidTransferChunk) {
		t.Fatalf("wrong whole-transfer digest accepted: %v", err)
	}
	if err = ValidateCompletedTransfer(size, digest, digest, size-1); !errors.Is(err, ErrInvalidTransferChunk) {
		t.Fatalf("incomplete transfer accepted: %v", err)
	}
	if _, _, err = HashEncryptedTransfer(strings.NewReader("12345"), 4); !errors.Is(err, ErrTransferTooLarge) {
		t.Fatalf("encrypted transfer over cap accepted: %v", err)
	}
	if _, _, err = HashEncryptedTransfer(strings.NewReader("data"), MaxEncryptedTransferBytes+1); !errors.Is(err, ErrInvalidTransferChunk) {
		t.Fatalf("caller-provided hard-cap override accepted: %v", err)
	}
}

func TestMaximumEncryptedArchiveCapIncludesAgeChunkAndHeaderOverhead(t *testing.T) {
	maximum, err := MaxEncryptedArchiveSize(uint64(MaxTransferArchiveBytes))
	if err != nil {
		t.Fatal(err)
	}
	if maximum != uint64(MaxEncryptedTransferBytes) {
		t.Fatalf("maximum ciphertext bound=%d, protocol cap=%d", maximum, MaxEncryptedTransferBytes)
	}
	if _, err = MaxEncryptedArchiveSize(uint64(MaxTransferArchiveBytes) + 1); !errors.Is(err, ErrInvalidTransferChunk) {
		t.Fatalf("plaintext above hard cap was accepted: %v", err)
	}
}

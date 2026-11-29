// Package wyoming implements the bounded HomeOS client for local Wyoming ASR.
package wyoming

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	SampleRate       = 16000
	SampleWidth      = 2
	Channels         = 1
	MaxAudioBytes    = SampleRate * SampleWidth * 20
	MaxTranscriptLen = 4096
	maxHeaderBytes   = 64 << 10
	maxChunkBytes    = 16 << 10
)

type Transcriber interface {
	Transcribe(context.Context, []byte) (string, error)
}

type Client struct {
	address string
	timeout time.Duration
}

func NewClient(address string) (*Client, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port == "" {
		return nil, errors.New("Wyoming address must be a loopback IP and explicit port")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, errors.New("Wyoming address must use a literal loopback IP")
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return nil, errors.New("Wyoming address port is invalid")
	}
	return &Client{address: net.JoinHostPort(host, port), timeout: 35 * time.Second}, nil
}

func (c *Client) Transcribe(ctx context.Context, pcm []byte) (string, error) {
	if c == nil || c.address == "" || len(pcm) == 0 || len(pcm) > MaxAudioBytes || len(pcm)%SampleWidth != 0 {
		return "", errors.New("audio must be non-empty 16 kHz mono signed 16-bit PCM no longer than 20 seconds")
	}
	if ctx == nil {
		return "", errors.New("context is required")
	}
	callCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(callCtx, "tcp", c.address)
	if err != nil {
		return "", errors.New("local speech service is unavailable")
	}
	defer conn.Close()
	stopCancellation := context.AfterFunc(callCtx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stopCancellation()
	if deadline, ok := callCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	reader := bufio.NewReaderSize(conn, maxHeaderBytes)
	if err := writeEvent(conn, "describe", nil, nil); err != nil {
		return "", errors.New("local speech service request failed")
	}
	response, err := readEvent(reader)
	if err != nil || response.Type != "info" {
		return "", errors.New("local speech service returned an invalid description")
	}
	if err := writeEvent(conn, "transcribe", map[string]any{}, nil); err != nil {
		return "", errors.New("local speech service request failed")
	}
	if err := writeEvent(conn, "audio-start", map[string]any{"rate": SampleRate, "width": SampleWidth, "channels": Channels}, nil); err != nil {
		return "", errors.New("local speech service request failed")
	}
	for offset := 0; offset < len(pcm); {
		end := min(offset+maxChunkBytes, len(pcm))
		if err := writeEvent(conn, "audio-chunk", map[string]any{"rate": SampleRate, "width": SampleWidth, "channels": Channels}, pcm[offset:end]); err != nil {
			return "", errors.New("local speech service request failed")
		}
		offset = end
	}
	if err := writeEvent(conn, "audio-stop", nil, nil); err != nil {
		return "", errors.New("local speech service request failed")
	}
	response, err = readEvent(reader)
	if err != nil || response.Type != "transcript" || len(response.Payload) != 0 {
		return "", errors.New("local speech service did not return a transcript")
	}
	return parseTranscript(response.Data)
}

func parseTranscript(raw json.RawMessage) (string, error) {
	var data struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(raw, &data); err != nil || !utf8.ValidString(data.Text) || len(data.Text) > MaxTranscriptLen || strings.TrimSpace(data.Text) == "" {
		return "", errors.New("local speech service returned an invalid transcript")
	}
	for _, r := range data.Text {
		if r < 0x20 && r != '\n' && r != '\t' || r == 0x7f {
			return "", errors.New("local speech service returned an invalid transcript")
		}
	}
	return strings.TrimSpace(data.Text), nil
}

type event struct {
	Type    string
	Data    json.RawMessage
	Payload []byte
}

func writeEvent(w io.Writer, eventType string, data any, payload []byte) error {
	if eventType == "" || len(payload) > maxChunkBytes {
		return errors.New("invalid Wyoming event")
	}
	header := map[string]any{"type": eventType}
	if data != nil {
		header["data"] = data
	}
	if len(payload) != 0 {
		header["payload_length"] = len(payload)
	}
	encoded, err := json.Marshal(header)
	if err != nil || len(encoded) > maxHeaderBytes {
		return errors.New("invalid Wyoming event")
	}
	encoded = append(encoded, '\n')
	if err := writeAll(w, encoded); err != nil {
		return err
	}
	if len(payload) != 0 {
		err = writeAll(w, payload)
	}
	return err
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) != 0 {
		written, err := w.Write(data)
		if err != nil {
			return err
		}
		if written <= 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}

func readEvent(reader *bufio.Reader) (event, error) {
	line, err := reader.ReadSlice('\n')
	if err != nil || len(line) > maxHeaderBytes {
		return event{}, errors.New("invalid Wyoming frame header")
	}
	var header struct {
		Type          string          `json:"type"`
		Data          json.RawMessage `json:"data"`
		PayloadLength int             `json:"payload_length"`
	}
	if err := json.Unmarshal(line, &header); err != nil || header.Type == "" || header.PayloadLength < 0 || header.PayloadLength > maxHeaderBytes {
		return event{}, errors.New("invalid Wyoming frame header")
	}
	if len(header.Data) == 0 {
		header.Data = json.RawMessage(`{}`)
	}
	payload := make([]byte, header.PayloadLength)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return event{}, fmt.Errorf("read Wyoming frame payload: %w", err)
	}
	return event{Type: header.Type, Data: header.Data, Payload: payload}, nil
}

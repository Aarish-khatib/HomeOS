package wyoming

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestNewClientRequiresLiteralLoopback(t *testing.T) {
	for _, address := range []string{"localhost:10300", "192.0.2.1:10300", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:65536"} {
		if _, err := NewClient(address); err == nil {
			t.Errorf("NewClient(%q) succeeded", address)
		}
	}
	for _, address := range []string{"127.0.0.1:10300", "[::1]:10300"} {
		if _, err := NewClient(address); err != nil {
			t.Errorf("NewClient(%q): %v", address, err)
		}
	}
}

func TestTranscribeUsesBoundedWyomingPcmExchange(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	pcm := make([]byte, 40_002)
	for i := range pcm {
		pcm[i] = byte(i)
	}
	serverErr := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		request, readErr := readEvent(reader)
		if readErr != nil || request.Type != "describe" {
			serverErr <- errUnexpectedEvent(request.Type, readErr)
			return
		}
		if _, writeErr := conn.Write([]byte(`{"type":"info","data":{"asr":[]}}` + "\n")); writeErr != nil {
			serverErr <- writeErr
			return
		}
		request, readErr = readEvent(reader)
		if readErr != nil || request.Type != "transcribe" {
			serverErr <- errUnexpectedEvent(request.Type, readErr)
			return
		}
		request, readErr = readEvent(reader)
		if readErr != nil || request.Type != "audio-start" || !strings.Contains(string(request.Data), `"rate":16000`) {
			serverErr <- errUnexpectedEvent(request.Type, readErr)
			return
		}
		var received []byte
		for {
			request, readErr = readEvent(reader)
			if readErr != nil {
				serverErr <- readErr
				return
			}
			if request.Type == "audio-stop" {
				break
			}
			if request.Type != "audio-chunk" || len(request.Payload) == 0 || len(request.Payload) > maxChunkBytes {
				serverErr <- errUnexpectedEvent(request.Type, nil)
				return
			}
			received = append(received, request.Payload...)
		}
		if string(received) != string(pcm) {
			serverErr <- errUnexpectedEvent("PCM mismatch", nil)
			return
		}
		if _, writeErr := conn.Write([]byte(`{"type":"transcript","data":{"text":"Turn on the desk light"}}` + "\n")); writeErr != nil {
			serverErr <- writeErr
			return
		}
		serverErr <- nil
	}()
	client, err := NewClient(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	transcript, err := client.Transcribe(context.Background(), pcm)
	if err != nil || transcript != "Turn on the desk light" {
		t.Fatalf("Transcribe() = %q, %v", transcript, err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestTranscribeRejectsInvalidAudioAndTranscript(t *testing.T) {
	client, err := NewClient("127.0.0.1:10300")
	if err != nil {
		t.Fatal(err)
	}
	for _, pcm := range [][]byte{nil, {0x01}, make([]byte, MaxAudioBytes+2)} {
		if _, err := client.Transcribe(context.Background(), pcm); err == nil {
			t.Errorf("Transcribe accepted %d bytes", len(pcm))
		}
	}
	for _, body := range []string{
		`{"text":""}`,
		`{"text":"bad\u0001text"}`,
		`{"text":"` + strings.Repeat("x", MaxTranscriptLen+1) + `"}`,
	} {
		if _, err := parseTranscript(json.RawMessage(body)); err == nil {
			t.Fatalf("bad test frame: %v", err)
		}
	}
	if got, err := parseTranscript(json.RawMessage(`{"text":"  clear words  "}`)); err != nil || got != "clear words" {
		t.Fatalf("parseTranscript = %q, %v", got, err)
	}
}

func TestTranscribeStopsWaitingWhenRequestContextIsCancelled(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		if _, err := readEvent(reader); err != nil {
			serverErr <- err
			return
		}
		if _, err := io.WriteString(conn, `{"type":"info"}`+"\n"); err != nil {
			serverErr <- err
			return
		}
		for index := 0; index < 4; index++ {
			if _, err := readEvent(reader); err != nil {
				serverErr <- err
				return
			}
		}
		serverErr <- nil
	}()
	client, err := NewClient(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := client.Transcribe(ctx, []byte{0, 0})
		done <- err
	}()
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Transcribe succeeded without a transcript")
		}
	case <-time.After(time.Second):
		t.Fatal("Transcribe did not stop after request cancellation")
	}
}

func errUnexpectedEvent(got string, err error) error {
	if err != nil {
		return err
	}
	return &unexpectedEventError{got: got}
}

type unexpectedEventError struct{ got string }

func (e *unexpectedEventError) Error() string { return "unexpected Wyoming event: " + e.got }

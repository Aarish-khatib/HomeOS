package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"homeos/internal/auth"
	"homeos/internal/config"
)

func main() {
	output := flag.String("output", config.DefaultSessionKey, "absolute path for the HomeOS session signing key")
	flag.Parse()
	if flag.NArg() != 0 {
		fatal("unexpected positional arguments")
	}
	if os.Geteuid() != 0 {
		fatal("run this command as root so the signing key remains root-owned")
	}
	if !filepath.IsAbs(*output) || filepath.Clean(*output) != *output {
		fatal("output path must be absolute and normalized")
	}
	homeosGroup, err := user.LookupGroup("homeos")
	if err != nil {
		fatal("look up homeos service group: %v", err)
	}
	groupID, err := strconv.Atoi(homeosGroup.Gid)
	if err != nil || groupID < 1 {
		fatal("homeos service group has an invalid numeric ID")
	}
	parentPath := filepath.Dir(*output)
	parent, err := os.Lstat(parentPath)
	if err != nil {
		fatal("inspect session-key directory: %v", err)
	}
	parentStat, ok := parent.Sys().(*syscall.Stat_t)
	if !ok || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 || parentStat.Uid != 0 ||
		parentStat.Gid != uint32(groupID) || parent.Mode().Perm()&0o027 != 0 || parent.Mode().Perm()&0o050 != 0o050 {
		fatal("session-key directory must be root-owned, group homeos, mode 0750 or stricter with service traversal")
	}
	key, err := auth.NewSessionSigningKey()
	if err != nil {
		fatal("generate session signing key: %v", err)
	}
	file, err := os.OpenFile(*output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fatal("create session signing key: %v", err)
	}
	writeErr := writeAll(file, key)
	chownErr := file.Chown(0, groupID)
	chmodErr := file.Chmod(0o640)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, chownErr, chmodErr, syncErr, closeErr); err != nil {
		_ = os.Remove(*output)
		fatal("write session signing key: %v", err)
	}
	directory, err := os.Open(parentPath)
	if err != nil {
		_ = os.Remove(*output)
		fatal("open session key directory: %v", err)
	}
	if err := directory.Sync(); err != nil {
		directory.Close()
		_ = os.Remove(*output)
		fatal("sync session key directory: %v", err)
	}
	if err := directory.Close(); err != nil {
		_ = os.Remove(*output)
		fatal("close session key directory: %v", err)
	}
	fmt.Printf("Created root-owned 32-byte session signing key at %s\n", *output)
}

func writeAll(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		written, err := writer.Write(data)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}

func fatal(format string, values ...any) {
	fmt.Fprintf(os.Stderr, "homeos-session-keygen: "+format+"\n", values...)
	os.Exit(1)
}

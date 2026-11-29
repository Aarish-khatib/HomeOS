//go:build linux

package compose

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func (Runner) HostResources(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	load, err := readLoadAverage()
	if err != nil {
		return nil, err
	}
	total, available, err := readMemory()
	if err != nil {
		return nil, err
	}
	var filesystem unix.Statfs_t
	if err := unix.Statfs("/", &filesystem); err != nil {
		return nil, fmt.Errorf("read root filesystem capacity: %w", err)
	}
	if filesystem.Files > 0 && filesystem.Ffree > filesystem.Files {
		return nil, errors.New("root filesystem inode availability is outside supported bounds")
	}
	blockSize := uint64(filesystem.Bsize)
	if blockSize == 0 || filesystem.Blocks > math.MaxUint64/blockSize || filesystem.Bavail > math.MaxUint64/blockSize {
		return nil, errors.New("root filesystem capacity is outside supported bounds")
	}
	result := HostResources{
		ObservedAt: time.Now().UTC(), LoadAverage1: load[0], LoadAverage5: load[1], LoadAverage15: load[2],
		MemoryTotal: total, MemoryFree: available,
		RootTotal: filesystem.Blocks * blockSize, RootFree: filesystem.Bavail * blockSize,
		RootInodesTotal: filesystem.Files, RootInodesAvailable: filesystem.Ffree,
	}
	return json.Marshal(result)
}

func readLoadAverage() ([3]float64, error) {
	var result [3]float64
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return result, fmt.Errorf("read Linux load average: %w", err)
	}
	if len(data) > 4096 {
		return result, errors.New("Linux load average is too large")
	}
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return result, errors.New("Linux load average is invalid")
	}
	for i := range result {
		value, parseErr := strconv.ParseFloat(fields[i], 64)
		if parseErr != nil || !validLoadAverage(value) {
			return [3]float64{}, errors.New("Linux load average is invalid")
		}
		result[i] = value
	}
	return result, nil
}

func readMemory() (uint64, uint64, error) {
	file, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0, fmt.Errorf("read Linux memory information: %w", err)
	}
	defer file.Close()
	values := make(map[string]uint64, 2)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		if len(scanner.Text()) > 4096 {
			return 0, 0, errors.New("Linux memory information line is too large")
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) != 3 || (fields[0] != "MemTotal:" && fields[0] != "MemAvailable:") {
			continue
		}
		kib, parseErr := strconv.ParseUint(fields[1], 10, 64)
		if parseErr != nil || fields[2] != "kB" || kib > math.MaxUint64/1024 {
			return 0, 0, errors.New("Linux memory information is invalid")
		}
		values[strings.TrimSuffix(fields[0], ":")] = kib * 1024
	}
	if err := scanner.Err(); err != nil {
		return 0, 0, fmt.Errorf("read Linux memory information: %w", err)
	}
	if values["MemTotal"] == 0 || values["MemAvailable"] > values["MemTotal"] {
		return 0, 0, errors.New("Linux memory information is incomplete")
	}
	return values["MemTotal"], values["MemAvailable"], nil
}

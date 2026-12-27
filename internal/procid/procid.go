// Package procid identifies a process by PID and start time, so a reused PID
// is not mistaken for the original process.
package procid

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Proc identifies one process on this boot.
type Proc struct {
	PID   int
	Start uint64
}

// Self returns the identity of the current process.
func Self() (Proc, error) { return lookup(os.Getpid()) }

// Alive reports whether p is still running.
func (p Proc) Alive() bool {
	cur, err := lookup(p.PID)
	return err == nil && cur.Start == p.Start
}

func lookup(pid int) (Proc, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return Proc{}, err
	}
	// The command name may contain spaces and parentheses; fields resume after
	// the last ")". State is field 3 and the start time is field 22.
	i := strings.LastIndexByte(string(data), ')')
	fields := strings.Fields(string(data[i+1:]))
	if i < 0 || len(fields) < 20 {
		return Proc{}, errors.New("unexpected /proc stat format")
	}
	if fields[0] == "Z" || fields[0] == "X" {
		return Proc{}, errors.New("process has exited")
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	return Proc{PID: pid, Start: start}, err
}

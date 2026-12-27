package procid

import (
	"os/exec"
	"testing"
)

func TestAlive(t *testing.T) {
	self, err := Self()
	if err != nil {
		t.Fatal(err)
	}
	if !self.Alive() {
		t.Fatal("own process reported dead")
	}
	if (Proc{PID: self.PID, Start: self.Start + 1}).Alive() {
		t.Fatal("a reused PID was accepted")
	}
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	child, err := lookup(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if child.Alive() {
		t.Fatal("dead child reported alive")
	}
}

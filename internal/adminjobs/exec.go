package adminjobs

import (
	"os/exec"
	"syscall"
)

// Spec fully describes a child process. Nothing in it is taken from a request
// except the validated flag tokens inside Args.
type Spec struct {
	Path string
	Args []string
	Env  []string
	Dir  string
}

// Process is a started child. Signal delivers sig to the child's whole process
// group; Wait blocks until exit and returns the exit code, or -1 when the
// child was killed by a signal.
type Process interface {
	Signal(sig syscall.Signal) error
	Wait() int
}

// Starter launches a Spec. The default implementation spawns a real process;
// tests substitute a fake so no job is ever executed.
type Starter func(Spec) (Process, error)

type execProcess struct{ cmd *exec.Cmd }

// startExec starts spec with stdin/stdout/stderr bound to /dev/null (output is
// never captured) in its own process group so cancellation reaches
// grandchildren such as a zgrab2 subprocess.
func startExec(spec Spec) (Process, error) {
	cmd := exec.Command(spec.Path, spec.Args...)
	cmd.Env = spec.Env
	cmd.Dir = spec.Dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &execProcess{cmd: cmd}, nil
}

func (p *execProcess) Signal(sig syscall.Signal) error {
	return syscall.Kill(-p.cmd.Process.Pid, sig)
}

func (p *execProcess) Wait() int {
	_ = p.cmd.Wait()
	if p.cmd.ProcessState == nil {
		return -1
	}
	return p.cmd.ProcessState.ExitCode()
}

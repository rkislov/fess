package gateway

import "syscall"

func init() {
	loadUsage = func() benchUsage {
		var u syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
			return benchUsage{}
		}
		return benchUsage{(u.Utime.Nano() + u.Stime.Nano()) / 1000, int64(u.Maxrss)}
	}
}

//go:build darwin

package writer

import (
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

func verifyPeerUID(conn net.Conn) error {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("expected UnixConn, got %T", conn)
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return fmt.Errorf("syscall conn: %w", err)
	}
	var (
		cred    *unix.Xucred
		sockErr error
	)
	if err := raw.Control(func(fd uintptr) {
		cred, sockErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return fmt.Errorf("control fd: %w", err)
	}
	if sockErr != nil {
		return fmt.Errorf("LOCAL_PEERCRED: %w", sockErr)
	}
	wantUID := uint32(os.Getuid())
	if cred.Uid != wantUID {
		return fmt.Errorf("peer UID %d does not match current UID %d", cred.Uid, wantUID)
	}
	return nil
}

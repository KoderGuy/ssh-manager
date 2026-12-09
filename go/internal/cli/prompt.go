package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// isTerminal reports whether r is an *os.File attached to a TTY.
func isTerminal(r io.Reader) (*os.File, bool) {
	f, ok := r.(*os.File)
	if !ok {
		return nil, false
	}
	_, err := getTermios(int(f.Fd()))
	return f, err == nil
}

// readPasswordHidden reads a password from r with terminal echo disabled when r is a TTY.
func readPasswordHidden(r io.Reader, w io.Writer, prompt string) (string, error) {
	f, isTTY := isTerminal(r)
	if !isTTY {
		return "", errors.New("stdin is not a terminal; pass --password or set SSH_MANAGER_KEYCHAIN_PASSWORD")
	}

	fmt.Fprint(w, prompt)
	fd := int(f.Fd())
	oldState, err := getTermios(fd)
	if err != nil {
		return "", err
	}
	noEcho := *oldState
	noEcho.Lflag &^= unix.ECHO
	noEcho.Lflag |= unix.ICANON | unix.ISIG
	if err := setTermios(fd, &noEcho); err != nil {
		return "", err
	}
	defer func() {
		_ = setTermios(fd, oldState)
		fmt.Fprintln(w)
	}()

	line, err := bufio.NewReader(f).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// promptNewKeychainPassword prompts interactively twice (create + confirm) with echo disabled.
func (a *App) promptNewKeychainPassword(keychainPath string) (string, error) {
	p1, err := readPasswordHidden(a.Stdin, a.Stderr, fmt.Sprintf("Create password for dedicated keychain (%s): ", keychainPath))
	if err != nil {
		return "", err
	}
	if p1 == "" {
		return "", errors.New("keychain password cannot be empty")
	}
	p2, err := readPasswordHidden(a.Stdin, a.Stderr, "Confirm password: ")
	if err != nil {
		return "", err
	}
	if p1 != p2 {
		return "", errors.New("passwords did not match")
	}
	return p1, nil
}

// promptUnlockKeychainPassword prompts interactively once with echo disabled.
func (a *App) promptUnlockKeychainPassword(keychainPath string) (string, error) {
	return readPasswordHidden(a.Stdin, a.Stderr, fmt.Sprintf("Unlock dedicated keychain (%s) — password: ", keychainPath))
}

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"unsafe"
)

func readModulePassphrase() ([]byte, error) {
	terminal, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("no controlling terminal; supply --passphrase-file")
	}
	defer terminal.Close()
	attr := func(request uintptr, settings *syscall.Termios) error {
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, terminal.Fd(), request, uintptr(unsafe.Pointer(settings)))
		if errno != 0 {
			return errno
		}
		return nil
	}
	var previous syscall.Termios
	if err := attr(syscall.TCGETS, &previous); err != nil {
		return nil, err
	}
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTSTP)
	defer signal.Stop(interrupts)
	hidden := previous
	hidden.Lflag &^= syscall.ECHO
	if err := attr(syscall.TCSETS, &hidden); err != nil {
		return nil, err
	}
	defer func() {
		_ = attr(syscall.TCSETS, &previous)
		fmt.Fprintln(terminal)
	}()
	if _, err := fmt.Fprint(terminal, "Signing key passphrase: "); err != nil {
		return nil, err
	}
	type result struct {
		line []byte
		err  error
	}
	read := make(chan result)
	done := make(chan struct{})
	defer close(done)
	go func() {
		reader := bufio.NewReaderSize(terminal, maxModulePassphrase)
		line, err := reader.ReadSlice('\n')
		if errors.Is(err, io.EOF) && len(line) != 0 {
			err = nil
		}
		select {
		case read <- result{line, err}:
		case <-done:
			clear(line)
		}
	}()
	select {
	case typed := <-read:
		if typed.err != nil {
			clear(typed.line)
			return nil, typed.err
		}
		return typed.line, nil
	case <-interrupts:
		return nil, errors.New("passphrase input interrupted")
	}
}

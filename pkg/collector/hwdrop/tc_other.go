//go:build !linux

package hwdrop

import "errors"

var errLinux = errors.New("dropping in the network card needs Linux")

func OpenTC(string) (Card, error) { return nil, errLinux }

func RemoveStale(string) (int, error) { return 0, nil }

func RemoveQdisc(string) error { return nil }

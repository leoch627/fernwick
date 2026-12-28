package core

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// The subscription request carries a random identifier of this installation, so the panel
// can count installations. It says nothing about the computer, its user or the account,
// and it is not the telemetry's install identifier, which travels with the account email.
// Only V2BoardAdapter.FetchNodes sends it; it must never reach events, reports or exports.
const subscriptionDeviceHeader = "x-hwid"

var deviceIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// DeviceID reads the identifier from its file, creating it on first use.
type DeviceID struct {
	mu    sync.Mutex
	path  string
	value string
}

func NewDeviceID(path string) *DeviceID { return &DeviceID{path: path} }

// Value is empty when the identifier cannot be stored: one that changed with every start
// would count one installation many times.
func (d *DeviceID) Value() string {
	if d == nil {
		return ""
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.value == "" {
		d.value = loadDeviceID(d.path)
	}
	return d.value
}

// readDeviceID returns an empty value for a damaged file, and an error for one it cannot read.
func readDeviceID(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 128))
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(raw))
	if !deviceIDPattern.MatchString(value) {
		return "", nil
	}
	return value, nil
}

func loadDeviceID(path string) string {
	value, err := readDeviceID(path)
	if value != "" || err != nil && !errors.Is(err, os.ErrNotExist) {
		return value
	}
	if err == nil && !discardDamagedDeviceID(path) {
		return ""
	}
	if createDeviceID(path) != nil {
		return ""
	}
	// Whoever created the file first decides the value.
	value, _ = readDeviceID(path)
	return value
}

// createDeviceID links a complete file into place. Unlike a rename, a link never replaces
// the file of another process, and nobody can read a half-written one.
func createDeviceID(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.WriteString(newUUID() + "\n")
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Link(file.Name(), path); errors.Is(err, os.ErrExist) {
		return nil
	}
	return err
}

// discardDamagedDeviceID moves the damaged file aside before removing it. Another process
// may have replaced it since it was read; that one is put back.
func discardDamagedDeviceID(path string) bool {
	aside := path + "." + newUUID() + ".tmp"
	if err := os.Rename(path, aside); err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	defer os.Remove(aside)
	if value, _ := readDeviceID(aside); value != "" {
		_ = os.Link(aside, path)
	}
	return true
}

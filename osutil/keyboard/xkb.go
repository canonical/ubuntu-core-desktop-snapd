// -*- Mode: Go; indent-tabs-mode: t -*-

/*
 * Copyright (C) 2026 Canonical Ltd
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 */

package keyboard

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode"

	"github.com/godbus/dbus/v5"

	"github.com/snapcore/snapd/dbusutil"
	"github.com/snapcore/snapd/dirs"
	"github.com/snapcore/snapd/logger"
	"github.com/snapcore/snapd/osutil/inotify"
)

type XKBConfig struct {
	Model    string
	Layouts  []string
	Variants []string
	Options  []string
}

// checkXKBFieldChars rejects characters that cannot be represented in
// the kernel command line encoding or that xkbcommon does not accept in
// a layout or variant name. A malformed value would make xkbcommon fail
// to compile the keymap, which leaves Plymouth without input devices and
// makes the FDE unlock prompt unusable.
func checkXKBFieldChars(field, value, extraForbidden string) error {
	if strings.ContainsAny(value, "|\"") {
		return fmt.Errorf(`%s cannot contain '|' or '"': found %q`, field, value)
	}
	if strings.IndexFunc(value, unicode.IsSpace) >= 0 {
		return fmt.Errorf("%s cannot contain whitespace: found %q", field, value)
	}
	if strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return fmt.Errorf("%s cannot contain control characters: found %q", field, value)
	}
	if strings.ContainsAny(value, extraForbidden) {
		for _, r := range value {
			if strings.ContainsRune(extraForbidden, r) {
				return fmt.Errorf("%s cannot contain '%c': found %q", field, r, value)
			}
		}
	}
	return nil
}

// splitXKBList splits a comma-separated localed value and trims spaces
// around each entry. Empty entries are dropped when dropEmpty is set.
func splitXKBList(value string, dropEmpty bool) []string {
	if value == "" {
		return nil
	}
	entries := strings.Split(value, ",")
	result := make([]string, 0, len(entries))
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if dropEmpty && entry == "" {
			continue
		}
		result = append(result, entry)
	}
	return result
}

// splitXKBLayoutsAndVariants splits the localed layout and variant lists,
// trims spaces around entries, and drops empty layout entries together
// with their positional variant entries. A trailing comma in XKBLAYOUT
// must not create an empty group, but the variant list is positional, so
// the matching variant entry has to be dropped too.
//
// If the raw variant list does not have the same number of entries as the
// raw layout list, the trimmed lists are returned without dropping empty
// layout entries, so that Validate reports the mismatch.
func splitXKBLayoutsAndVariants(layoutValue, variantValue string) (layouts, variants []string) {
	if layoutValue == "" {
		return nil, nil
	}
	rawLayouts := strings.Split(layoutValue, ",")
	var rawVariants []string
	if variantValue != "" {
		rawVariants = strings.Split(variantValue, ",")
	}
	if rawVariants != nil && len(rawVariants) != len(rawLayouts) {
		for _, layout := range rawLayouts {
			layouts = append(layouts, strings.TrimSpace(layout))
		}
		for _, variant := range rawVariants {
			variants = append(variants, strings.TrimSpace(variant))
		}
		return layouts, variants
	}
	for i, layout := range rawLayouts {
		layout = strings.TrimSpace(layout)
		if layout == "" {
			continue
		}
		layouts = append(layouts, layout)
		if rawVariants != nil {
			variants = append(variants, strings.TrimSpace(rawVariants[i]))
		}
	}
	return layouts, variants
}

// Validates that this is a valid XKB config that can be parsed
// by Plymouth.
func (c *XKBConfig) Validate() error {
	if strings.Contains(c.Model, ",") {
		return fmt.Errorf("model cannot contain ',': found %q", c.Model)
	}
	if err := checkXKBFieldChars("model", c.Model, ""); err != nil {
		return err
	}
	if len(c.Variants) != 0 && len(c.Variants) != len(c.Layouts) {
		return fmt.Errorf("layouts and variants do not have the same length")
	}
	for _, layout := range c.Layouts {
		if layout == "" {
			return fmt.Errorf("layout cannot be empty")
		}
		if strings.Contains(layout, ",") {
			return fmt.Errorf("layout cannot contain ',': found %q", layout)
		}
		if err := checkXKBFieldChars("layout", layout, "+"); err != nil {
			return err
		}
	}
	for _, variant := range c.Variants {
		if strings.Contains(variant, ",") {
			return fmt.Errorf("variant cannot contain ',': found %q", variant)
		}
		if err := checkXKBFieldChars("variant", variant, "+"); err != nil {
			return err
		}
	}
	for _, option := range c.Options {
		if err := checkXKBFieldChars("option", option, ""); err != nil {
			return err
		}
	}
	// XXX: Should we check that the model and layouts are always set?
	return nil
}

// KernelCommandLineFragment returns the XKB configuration kernel cmdline
// fragment that is parsed by plymouth-set-keymap.service.
//
// Two arguments are emitted. The legacy snapd.xkb argument is kept
// byte-for-byte compatible with older initrds and can only carry a single
// layout and variant:
//
//	snapd.xkb="us,pc105,,grp:alt_shift_toggle,terminate:ctrl_alt_bksp"
//
// The snapd.xkb.full argument carries the complete XKB configuration. Its
// fields are separated by '|' so that the commas inside XKBLAYOUT and
// XKBVARIANT are not ambiguous:
//
//	snapd.xkb.full="us,cz,de|pc105|,bksl,|grp:alt_shift_toggle,terminate:ctrl_alt_bksp"
//
// A typical XKB configuration looks something like this:
//
//	-------------------------
//	XKBMODEL="pc105"
//	XKBLAYOUT="us,cz,de"
//	XKBVARIANT=",bksl,"
//	XKBOPTIONS="grp:alt_shift_toggle,terminate:ctrl_alt_bksp"
//	-------------------------
//
// snapd.xkb.full is omitted when no layout is configured, in which case
// only the legacy argument is emitted.
func (c *XKBConfig) KernelCommandLineFragment() string {
	var layout, variant string
	if len(c.Layouts) > 0 {
		layout = c.Layouts[0]
	}
	if len(c.Variants) > 0 {
		variant = c.Variants[0]
	}
	opts := strings.Join(c.Options, ",")

	simplified := fmt.Sprintf(`"%s,%s,%s,%s"`, layout, c.Model, variant, opts)
	fragment := fmt.Sprintf("snapd.xkb=%s", simplified)
	if len(c.Layouts) > 0 {
		full := fmt.Sprintf(`"%s|%s|%s|%s"`,
			strings.Join(c.Layouts, ","), c.Model,
			strings.Join(c.Variants, ","), opts)
		fragment += fmt.Sprintf(" snapd.xkb.full=%s", full)
	}
	return fragment
}

func CurrentXKBConfig() (*XKBConfig, error) {
	conn, err := dbusutil.SystemBus()
	if err != nil {
		return nil, err
	}

	obj := conn.Object("org.freedesktop.locale1", "/org/freedesktop/locale1")

	dbusVals := make(map[string]dbus.Variant)
	err = obj.Call("org.freedesktop.DBus.Properties.GetAll", 0, "org.freedesktop.locale1").Store(&dbusVals)
	if err != nil {
		return nil, err
	}

	properties := []string{"X11Layout", "X11Model", "X11Variant", "X11Options"}
	vals := make(map[string]string, len(properties))
	for _, property := range properties {
		val, ok := dbusVals[property].Value().(string)
		if !ok {
			return nil, fmt.Errorf("internal error: expected type string for %q, found %T", property, dbusVals[property].Value())
		}
		vals[property] = val
	}

	// XXX: Fallback to parsing /etc/default/keyboard and /etc/vconsole.conf
	// if we fail to obtain values over dbus?

	config := &XKBConfig{
		// Only one model can be specified. localed may still surround
		// it with whitespace.
		Model: strings.TrimSpace(vals["X11Model"]),
	}
	if vals["X11Layout"] != "" {
		config.Layouts, config.Variants = splitXKBLayoutsAndVariants(vals["X11Layout"], vals["X11Variant"])
	} else if vals["X11Variant"] != "" {
		// Keep the mismatch so that Validate reports it.
		config.Variants = splitXKBList(vals["X11Variant"], false)
	}
	if vals["X11Options"] != "" {
		// localed accepts whitespace around comma-separated options.
		config.Options = splitXKBList(vals["X11Options"], true)
	}
	if err := config.Validate(); err != nil {
		return nil, fmt.Errorf("cannot parse XKB configuration: %v", err)
	}

	return config, nil
}

// xkbConfigFiles lists the configuration files that are updated when the
// system keyboard configuration changes. On Ubuntu Core Desktop these are
// symlinks to a file on the encrypted ubuntu-data partition, so their
// resolved targets are watched as well.
var xkbConfigFiles = []string{"/etc/default/keyboard", "/etc/vconsole.conf"}

type XKBConfigListener struct {
	iw *inotify.Watcher

	ctx  context.Context
	done context.CancelFunc

	cb func(config *XKBConfig)

	// closeOnce makes Close idempotent, it can be called both when the
	// context is cancelled and explicitly by the owner of the listener.
	closeOnce sync.Once

	// watchedDirs is the set of directories currently watched by the
	// inotify watcher.
	watchedDirs map[string]bool
	// configPaths is the set of paths that trigger a callback, it holds
	// the configuration files as well as their resolved symlink targets.
	configPaths map[string]bool
}

func (w *XKBConfigListener) Close() {
	w.closeOnce.Do(func() {
		w.done()
		if err := w.iw.Close(); err != nil {
			logger.Noticef("cannot close inotify watcher: %v", err)
		}
	})
}

// NewXKBConfigListener returns a XKBConfigListener that listens
// for XKB configuration changes and calls cb(XKBConfig) if a
// potential configuration change is detected.
func NewXKBConfigListener(ctx context.Context, cb func(config *XKBConfig)) (*XKBConfigListener, error) {
	iw, err := inotify.NewWatcher()
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(ctx)
	watcher := &XKBConfigListener{
		iw:          iw,
		ctx:         ctx,
		done:        cancel,
		cb:          cb,
		watchedDirs: make(map[string]bool),
		configPaths: make(map[string]bool),
	}
	if err := watcher.refresh(); err != nil {
		iw.Close()
		cancel()
		return nil, err
	}
	go watcher.loop()
	return watcher, nil
}

// resolveSymlinkTarget returns the path that path ultimately points to,
// following symbolic links. Unlike filepath.EvalSymlinks it does not
// require the final target to exist, so that the directory a missing
// target would be created in can still be watched.
func resolveSymlinkTarget(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err == nil {
		return resolved, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}

	// The file or its final target does not exist, resolve the parent
	// directory and follow the last symlink manually.
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			// Nothing to resolve, the directory itself is missing.
			return path, nil
		}
		return "", err
	}
	link := filepath.Join(dir, filepath.Base(path))
	target, err := os.Readlink(link)
	if err != nil {
		// Not a symlink, or it disappeared in the meantime.
		return link, nil
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(dir, target)
	}
	// The target might itself be a symlink to a missing file, so only
	// resolve its directory.
	targetDir, err := filepath.EvalSymlinks(filepath.Dir(target))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return target, nil
		}
		return "", err
	}
	return filepath.Join(targetDir, filepath.Base(target)), nil
}

// refresh resolves the XKB configuration files and makes sure that the
// directories holding them and their symlink targets are watched.
//
// The directories are resolved again on every call because a symlink
// might be retargeted or a missing target might be (re)created later,
// e.g. when systemd-localed is restarted.
func (w *XKBConfigListener) refresh() error {
	configPaths := make(map[string]bool, 2*len(xkbConfigFiles))
	var firstErr error
	for _, path := range xkbConfigFiles {
		path = filepath.Join(dirs.GlobalRootDir, path)
		configPaths[path] = true

		resolved, err := resolveSymlinkTarget(path)
		if err != nil {
			// Do not fail because of a path that cannot be resolved,
			// e.g. a symlink loop, the symlink itself is still watched
			// and resolution is retried on the next event.
			logger.Noticef("cannot resolve XKB configuration file %q: %v", path, err)
			resolved = path
		}
		configPaths[resolved] = true

		for _, dir := range []string{filepath.Dir(path), filepath.Dir(resolved)} {
			if err := w.addWatch(dir); err != nil {
				if firstErr == nil {
					firstErr = err
				}
			}
		}
	}
	w.configPaths = configPaths
	return firstErr
}

func (w *XKBConfigListener) addWatch(dir string) error {
	if w.watchedDirs[dir] {
		return nil
	}
	// We care about IN_MOVED_TO as well to detect configuration updates that
	// happen atomically through replacement i.e. rename, renameat, renameat2.
	// IN_CREATE is needed for symbolic links, which cannot be written to and
	// thus never generate IN_CLOSE_WRITE.
	err := w.iw.AddWatch(dir, inotify.InCreate|inotify.InCloseWrite|inotify.InMovedTo)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			// The directory does not exist, e.g. the target directory
			// of a symlink or /etc/default on minimal systems. Try
			// again on the next event.
			return nil
		}
		return err
	}
	w.watchedDirs[dir] = true
	return nil
}

func (w *XKBConfigListener) loop() {
	for {
		select {
		case e := <-w.iw.Event:
			if e == nil {
				// The inotify watcher was closed.
				return
			}
			// Resolve the configuration files again, a symlink might
			// have been retargeted or a missing symlink target might
			// have been (re)created, in which case the set of watched
			// directories changes.
			if err := w.refresh(); err != nil {
				logger.Noticef("cannot watch XKB configuration files: %v", err)
			}
			if !w.configPaths[e.Name] {
				continue
			}
			// Note: Reading the XKB configuration straight after
			// the inotify event is fine because up until systemd
			// v259 it always reads the properties from the relevant
			// files. Since inotify is setup to listen for
			// IN_CLOSE_WRITE and IN_MOVED_TO events, the content
			// should have been already written and the files closed.
			// IN_CREATE events are only generated when a symbolic
			// link is (re)created, in which case the content is
			// handled on a best-effort basis.
			//
			// Keeping this in mind, There are no guarantees that
			// systemd's behavior stays the same, so the listener
			// callback notifications should always be considered
			// as best-effort only with no guarantees of always up
			// to date XKB configuration values.
			config, err := CurrentXKBConfig()
			if err != nil {
				logger.Noticef("cannot obtain current XKB configuration: %v", err)
				continue
			}
			w.cb(config)
		case <-w.ctx.Done():
			w.Close()
			return
		}
	}
}

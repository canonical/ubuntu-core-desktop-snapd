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

package keyboard_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	. "gopkg.in/check.v1"

	"github.com/snapcore/snapd/dbusutil"
	"github.com/snapcore/snapd/dbusutil/dbustest"
	"github.com/snapcore/snapd/dirs"
	"github.com/snapcore/snapd/osutil"
	"github.com/snapcore/snapd/osutil/keyboard"
	"github.com/snapcore/snapd/testutil"
)

func Test(t *testing.T) { TestingT(t) }

type xkbTestSuite struct {
	testutil.BaseTest

	rootDir string

	mockDBusProperties map[string]any

	cancel context.CancelFunc
}

var _ = Suite(&xkbTestSuite{})

func (s *xkbTestSuite) SetUpTest(c *C) {
	s.BaseTest.SetUpTest(c)

	s.rootDir = c.MkDir()
	dirs.SetRootDir(s.rootDir)
	s.AddCleanup(func() { dirs.SetRootDir("") })

	s.mockDBusProperties = nil
	s.cancel = nil

	systemBus, err := dbustest.Connection(func(msg *dbus.Message, n int) ([]*dbus.Message, error) {
		c.Assert(msg.Type, Equals, dbus.TypeMethodCall)
		c.Assert(msg.Flags, Equals, dbus.Flags(0))
		c.Assert(msg.Headers, DeepEquals, map[dbus.HeaderField]dbus.Variant{
			dbus.FieldPath:        dbus.MakeVariant(dbus.ObjectPath("/org/freedesktop/locale1")),
			dbus.FieldInterface:   dbus.MakeVariant("org.freedesktop.DBus.Properties"),
			dbus.FieldMember:      dbus.MakeVariant("GetAll"),
			dbus.FieldDestination: dbus.MakeVariant("org.freedesktop.locale1"),
			dbus.FieldSignature:   dbus.MakeVariant(dbus.SignatureOf("")),
		})
		c.Assert(msg.Body, DeepEquals, []any{"org.freedesktop.locale1"})

		properties := make(map[string]dbus.Variant, len(s.mockDBusProperties))
		for property, val := range s.mockDBusProperties {
			properties[property] = dbus.MakeVariant(val)
		}
		resp := &dbus.Message{
			Type: dbus.TypeMethodReply,
			Headers: map[dbus.HeaderField]dbus.Variant{
				dbus.FieldReplySerial: dbus.MakeVariant(msg.Serial()),
				dbus.FieldPath:        dbus.MakeVariant(dbus.ObjectPath("/org/freedesktop/locale1")),
				dbus.FieldSignature:   dbus.MakeVariant(dbus.SignatureOf(map[string]dbus.Variant{})),
			},
			Body: []any{properties},
		}
		return []*dbus.Message{resp}, nil
	})
	c.Assert(err, IsNil)

	s.AddCleanup(dbusutil.MockOnlySystemBusAvailable(systemBus))
}

func (s *xkbTestSuite) TestXKBConfigKernelCommandLineFragment(c *C) {
	tcs := []struct {
		config   keyboard.XKBConfig
		expected string
	}{
		{
			config: keyboard.XKBConfig{
				Model:    "pc105",
				Variants: []string{"", "bksl", ""},
				Layouts:  []string{"us", "cz", "de"},
				Options:  []string{"grp:alt_shift_toggle", "terminate:ctrl_alt_bksp"},
			},
			expected: `snapd.xkb="us,pc105,,grp:alt_shift_toggle,terminate:ctrl_alt_bksp" snapd.xkb.full="us,cz,de|pc105|,bksl,|grp:alt_shift_toggle,terminate:ctrl_alt_bksp"`,
		},
		{
			config: keyboard.XKBConfig{
				Model:   "pc105",
				Layouts: []string{"fr"},
			},
			expected: `snapd.xkb="fr,pc105,," snapd.xkb.full="fr|pc105||"`,
		},
		{
			config: keyboard.XKBConfig{
				Model:    "pc105",
				Layouts:  []string{"fr", "us"},
				Variants: []string{"", "dvorak"},
				Options:  []string{"grp:alt_shift_toggle"},
			},
			expected: `snapd.xkb="fr,pc105,,grp:alt_shift_toggle" snapd.xkb.full="fr,us|pc105|,dvorak|grp:alt_shift_toggle"`,
		},
		{
			config:   keyboard.XKBConfig{},
			expected: `snapd.xkb=",,,"`,
		},
	}

	for i, tc := range tcs {
		c.Check(tc.config.KernelCommandLineFragment(), Equals, tc.expected, Commentf("tc[%d] failed", i))
	}
}

func (s *xkbTestSuite) TestCurrentXKBConfig(c *C) {
	s.mockDBusProperties = map[string]any{
		"X11Model":   "pc105",
		"X11Layout":  "us,cz,de",
		"X11Variant": ",bksl,",
		"X11Options": "grp:alt_shift_toggle,terminate:ctrl_alt_bksp",
	}

	config, err := keyboard.CurrentXKBConfig()
	c.Assert(err, IsNil)
	c.Assert(config, DeepEquals, &keyboard.XKBConfig{
		Model:    "pc105",
		Variants: []string{"", "bksl", ""},
		Layouts:  []string{"us", "cz", "de"},
		Options:  []string{"grp:alt_shift_toggle", "terminate:ctrl_alt_bksp"},
	})
	c.Assert(config.KernelCommandLineFragment(), Equals, `snapd.xkb="us,pc105,,grp:alt_shift_toggle,terminate:ctrl_alt_bksp" snapd.xkb.full="us,cz,de|pc105|,bksl,|grp:alt_shift_toggle,terminate:ctrl_alt_bksp"`)

	// defaults
	s.mockDBusProperties = map[string]any{
		"X11Model":   "",
		"X11Layout":  "",
		"X11Variant": "",
		"X11Options": "",
	}

	config, err = keyboard.CurrentXKBConfig()
	c.Assert(err, IsNil)
	c.Assert(config, DeepEquals, &keyboard.XKBConfig{
		Model:    "",
		Variants: nil,
		Layouts:  nil,
		Options:  nil,
	})
	c.Assert(config.KernelCommandLineFragment(), Equals, `snapd.xkb=",,,"`)
}

func (s *xkbTestSuite) TestCurrentXKBConfigNormalization(c *C) {
	tcs := []struct {
		properties map[string]any
		expected   *keyboard.XKBConfig
	}{
		{
			// Whitespace around list entries and options is trimmed.
			properties: map[string]any{
				"X11Model":   " pc105 ",
				"X11Layout":  " fr , us ",
				"X11Variant": " , bksl ",
				"X11Options": " grp:alt_shift_toggle ,  terminate:ctrl_alt_bksp ",
			},
			expected: &keyboard.XKBConfig{
				Model:    "pc105",
				Layouts:  []string{"fr", "us"},
				Variants: []string{"", "bksl"},
				Options:  []string{"grp:alt_shift_toggle", "terminate:ctrl_alt_bksp"},
			},
		},
		{
			// A trailing comma in XKBLAYOUT is dropped together with its
			// positional variant.
			properties: map[string]any{
				"X11Model":   "pc105",
				"X11Layout":  "fr,",
				"X11Variant": ",",
				"X11Options": "",
			},
			expected: &keyboard.XKBConfig{
				Model:    "pc105",
				Layouts:  []string{"fr"},
				Variants: []string{""},
			},
		},
		{
			// An empty layout in the middle is dropped with its variant.
			properties: map[string]any{
				"X11Model":   "pc105",
				"X11Layout":  "fr,,us",
				"X11Variant": ",bksl,",
				"X11Options": "",
			},
			expected: &keyboard.XKBConfig{
				Model:    "pc105",
				Layouts:  []string{"fr", "us"},
				Variants: []string{"", ""},
			},
		},
		{
			// A trailing comma without variants still drops the empty
			// layout entry.
			properties: map[string]any{
				"X11Model":   "pc105",
				"X11Layout":  "fr,",
				"X11Variant": "",
				"X11Options": "",
			},
			expected: &keyboard.XKBConfig{
				Model:   "pc105",
				Layouts: []string{"fr"},
			},
		},
		{
			// A list made only of separators has no layouts.
			properties: map[string]any{
				"X11Model":   "pc105",
				"X11Layout":  ",",
				"X11Variant": "",
				"X11Options": "",
			},
			expected: &keyboard.XKBConfig{
				Model: "pc105",
			},
		},
		{
			// Empty option entries are dropped.
			properties: map[string]any{
				"X11Model":   "pc105",
				"X11Layout":  "fr",
				"X11Variant": "",
				"X11Options": "grp:alt_shift_toggle,,",
			},
			expected: &keyboard.XKBConfig{
				Model:   "pc105",
				Layouts: []string{"fr"},
				Options: []string{"grp:alt_shift_toggle"},
			},
		},
	}

	for i, tc := range tcs {
		cmt := Commentf("tc[%d] failed", i)
		s.mockDBusProperties = tc.properties
		config, err := keyboard.CurrentXKBConfig()
		c.Assert(err, IsNil, cmt)
		c.Check(config, DeepEquals, tc.expected, cmt)
	}
}

func (s *xkbTestSuite) TestCurrentXKBConfigErrors(c *C) {
	type testcase struct {
		properties  map[string]any
		expectedErr string
	}

	tcs := []testcase{
		{
			properties: map[string]any{
				"X11Model":   "pc105,pc104",
				"X11Layout":  "",
				"X11Variant": "",
				"X11Options": "",
			},
			expectedErr: `cannot parse XKB configuration: model cannot contain ',': found "pc105,pc104"`,
		},
		{
			properties: map[string]any{
				"X11Model":   "pc105",
				"X11Layout":  "cz,us",
				"X11Variant": "bksl",
				"X11Options": "",
			},
			expectedErr: `cannot parse XKB configuration: layouts and variants do not have the same length`,
		},
		{
			properties: map[string]any{
				"X11Model":  "pc105",
				"X11Layout": "us",
				// If X11Variant is set, The length check should fail.
				"X11Variant": ",bksl",
				"X11Options": "",
			},
			expectedErr: `cannot parse XKB configuration: layouts and variants do not have the same length`,
		},
		{
			properties: map[string]any{
				"X11Model":  "pc105",
				"X11Layout": "us,cz,de",
				// If X11Variant is unset, the length check is ignored and
				// the variant defaults to "basic".
				"X11Variant": "",
				"X11Options": "",
			},
		},
		{
			properties: map[string]any{
				"X11Model":   "pc105|pc104",
				"X11Layout":  "us",
				"X11Variant": "",
				"X11Options": "",
			},
			expectedErr: `cannot parse XKB configuration: model cannot contain '\|' or '"': found "pc105\|pc104"`,
		},
		{
			properties: map[string]any{
				"X11Model":   "pc105",
				"X11Layout":  "us|cz",
				"X11Variant": "",
				"X11Options": "",
			},
			expectedErr: `cannot parse XKB configuration: layout cannot contain '\|' or '"': found "us\|cz"`,
		},
		{
			properties: map[string]any{
				"X11Model":   "pc105",
				"X11Layout":  "us cz",
				"X11Variant": "",
				"X11Options": "",
			},
			expectedErr: `cannot parse XKB configuration: layout cannot contain whitespace: found "us cz"`,
		},
		{
			properties: map[string]any{
				"X11Model":   "pc105",
				"X11Layout":  "us+dvorak",
				"X11Variant": "",
				"X11Options": "",
			},
			expectedErr: `cannot parse XKB configuration: layout cannot contain '\+': found "us\+dvorak"`,
		},
		{
			properties: map[string]any{
				"X11Model":   "pc105",
				"X11Layout":  "us",
				"X11Variant": "dvorak+intl",
				"X11Options": "",
			},
			expectedErr: `cannot parse XKB configuration: variant cannot contain '\+': found "dvorak\+intl"`,
		},
		{
			properties: map[string]any{
				"X11Model":   "pc105",
				"X11Layout":  "us",
				"X11Variant": "",
				"X11Options": "grp:alt_shift_toggle|bad",
			},
			expectedErr: `cannot parse XKB configuration: option cannot contain '\|' or '"': found "grp:alt_shift_toggle\|bad"`,
		},
		{
			properties: map[string]any{
				"X11Model":   "pc105",
				"X11Layout":  "us",
				"X11Variant": "",
				"X11Options": "grp:alt shift",
			},
			expectedErr: `cannot parse XKB configuration: option cannot contain whitespace: found "grp:alt shift"`,
		},
		{
			properties: map[string]any{
				"X11Model":   "pc105\x1b",
				"X11Layout":  "us",
				"X11Variant": "",
				"X11Options": "",
			},
			expectedErr: `cannot parse XKB configuration: model cannot contain control characters: found "pc105\\x1b"`,
		},
		{
			properties: map[string]any{
				"X11Model":   "pc105",
				"X11Layout":  "us\x1b",
				"X11Variant": "",
				"X11Options": "",
			},
			expectedErr: `cannot parse XKB configuration: layout cannot contain control characters: found "us\\x1b"`,
		},
		{
			properties: map[string]any{
				"X11Model":   "pc105",
				"X11Layout":  "us",
				"X11Variant": "\x7f",
				"X11Options": "",
			},
			expectedErr: `cannot parse XKB configuration: variant cannot contain control characters: found "\\x7f"`,
		},
		{
			properties: map[string]any{
				"X11Model":   "pc105",
				"X11Layout":  "us",
				"X11Variant": "",
				"X11Options": "grp:alt_shift_toggle\x1b",
			},
			expectedErr: `cannot parse XKB configuration: option cannot contain control characters: found "grp:alt_shift_toggle\\x1b"`,
		},
		{
			// Characters that are valid in XKB names and options must
			// keep working.
			properties: map[string]any{
				"X11Model":   "pc105",
				"X11Layout":  "fr,us",
				"X11Variant": ",dvorak-intl",
				"X11Options": "grp:alt_shift_toggle,compose:ralt,caps:escape",
			},
		},
		{
			properties: map[string]any{
				"X11Model":   1,
				"X11Layout":  "",
				"X11Variant": "",
				"X11Options": "",
			},
			expectedErr: `internal error: expected type string for "X11Model", found int32`,
		},
	}

	for i, tc := range tcs {
		cmt := Commentf("tc[%d] failed", i)
		s.mockDBusProperties = tc.properties
		config, err := keyboard.CurrentXKBConfig()
		if tc.expectedErr != "" {
			c.Check(err, ErrorMatches, tc.expectedErr, cmt)
			c.Check(config, IsNil, cmt)
		} else {
			c.Check(err, IsNil, cmt)
		}
	}
}

func (s *xkbTestSuite) TestXKBConfigValidate(c *C) {
	type testcase struct {
		config      keyboard.XKBConfig
		expectedErr string
	}

	tcs := []testcase{
		{
			config: keyboard.XKBConfig{
				Model:    "pc105",
				Variants: []string{"", "bksl", ""},
				Layouts:  []string{"us", "cz", "de"},
				Options:  []string{"grp:alt_shift_toggle", "terminate:ctrl_alt_bksp"},
			},
		},
		{
			config: keyboard.XKBConfig{
				Model:    "pc105,pc104",
				Variants: []string{"", "bksl", ""},
				Layouts:  []string{"us", "cz", "de"},
				Options:  []string{"grp:alt_shift_toggle", "terminate:ctrl_alt_bksp"},
			},
			expectedErr: `model cannot contain ',': found "pc105,pc104"`,
		},
		{
			config: keyboard.XKBConfig{
				Model:    "pc105",
				Variants: []string{},
				Layouts:  []string{"us,cz,de"},
				Options:  []string{"grp:alt_shift_toggle", "terminate:ctrl_alt_bksp"},
			},
			expectedErr: `layout cannot contain ',': found "us,cz,de"`,
		},
		{
			config: keyboard.XKBConfig{
				Model:    "pc105",
				Variants: []string{",bksl"},
				Layouts:  []string{"us"},
				Options:  []string{"terminate:ctrl_alt_bksp"},
			},
			expectedErr: `variant cannot contain ',': found ",bksl"`,
		},
		{
			config: keyboard.XKBConfig{
				Model:   "pc105|pc104",
				Layouts: []string{"us"},
			},
			expectedErr: `model cannot contain '\|' or '"': found "pc105\|pc104"`,
		},
		{
			config: keyboard.XKBConfig{
				Model:   `pc105"`,
				Layouts: []string{"us"},
			},
			expectedErr: `model cannot contain '\|' or '"': found "pc105\\""`,
		},
		{
			config: keyboard.XKBConfig{
				Model:   "pc 105",
				Layouts: []string{"us"},
			},
			expectedErr: `model cannot contain whitespace: found "pc 105"`,
		},
		{
			config: keyboard.XKBConfig{
				Model:   "pc105",
				Layouts: []string{"us|cz"},
			},
			expectedErr: `layout cannot contain '\|' or '"': found "us\|cz"`,
		},
		{
			config: keyboard.XKBConfig{
				Model:   "pc105",
				Layouts: []string{`us"`},
			},
			expectedErr: `layout cannot contain '\|' or '"': found "us\\""`,
		},
		{
			config: keyboard.XKBConfig{
				Model:   "pc105",
				Layouts: []string{"us cz"},
			},
			expectedErr: `layout cannot contain whitespace: found "us cz"`,
		},
		{
			config: keyboard.XKBConfig{
				Model:   "pc105",
				Layouts: []string{"us+dvorak"},
			},
			expectedErr: `layout cannot contain '\+': found "us\+dvorak"`,
		},
		{
			config: keyboard.XKBConfig{
				Model:    "pc105",
				Layouts:  []string{"us"},
				Variants: []string{"dvorak+intl"},
			},
			expectedErr: `variant cannot contain '\+': found "dvorak\+intl"`,
		},
		{
			config: keyboard.XKBConfig{
				Model:   "pc105",
				Layouts: []string{"us"},
				Options: []string{"grp:alt_shift_toggle|bad"},
			},
			expectedErr: `option cannot contain '\|' or '"': found "grp:alt_shift_toggle\|bad"`,
		},
		{
			config: keyboard.XKBConfig{
				Model:   "pc105",
				Layouts: []string{"us"},
				Options: []string{`grp:alt_shift"toggle`},
			},
			expectedErr: `option cannot contain '\|' or '"': found "grp:alt_shift\\"toggle"`,
		},
		{
			config: keyboard.XKBConfig{
				Model:   "pc105",
				Layouts: []string{"us"},
				Options: []string{"grp:alt shift"},
			},
			expectedErr: `option cannot contain whitespace: found "grp:alt shift"`,
		},
		{
			config: keyboard.XKBConfig{
				Model:   "pc105",
				Layouts: []string{""},
			},
			expectedErr: `layout cannot be empty`,
		},
		{
			config: keyboard.XKBConfig{
				Model:   "pc105",
				Layouts: []string{"fr", ""},
			},
			expectedErr: `layout cannot be empty`,
		},
		{
			config: keyboard.XKBConfig{
				Model:   "pc105\x00",
				Layouts: []string{"us"},
			},
			expectedErr: `model cannot contain control characters: found "pc105\\x00"`,
		},
		{
			config: keyboard.XKBConfig{
				Model:   "pc105",
				Layouts: []string{"us\x1b"},
			},
			expectedErr: `layout cannot contain control characters: found "us\\x1b"`,
		},
		{
			config: keyboard.XKBConfig{
				Model:    "pc105",
				Layouts:  []string{"us"},
				Variants: []string{"\x7f"},
			},
			expectedErr: `variant cannot contain control characters: found "\\x7f"`,
		},
		{
			config: keyboard.XKBConfig{
				Model:   "pc105",
				Layouts: []string{"us"},
				Options: []string{"grp:alt_shift_toggle\x00"},
			},
			expectedErr: `option cannot contain control characters: found "grp:alt_shift_toggle\\x00"`,
		},
		{
			// Valid XKB name and option characters must be accepted.
			config: keyboard.XKBConfig{
				Model:    "pc105",
				Layouts:  []string{"fr", "us"},
				Variants: []string{"", "dvorak-intl"},
				Options:  []string{"grp:alt_shift_toggle", "compose:ralt", "caps:escape", "foo+bar", "baz-qux_1"},
			},
		},
	}

	for i, tc := range tcs {
		cmt := Commentf("tc[%d] failed", i)
		err := tc.config.Validate()
		if tc.expectedErr != "" {
			c.Check(err, ErrorMatches, tc.expectedErr, cmt)
		} else {
			c.Check(err, IsNil, cmt)
		}
	}
}

func (s *xkbTestSuite) TestXKBConfigListener(c *C) {
	vconsoleConfPath := filepath.Join(s.rootDir, "/etc/vconsole.conf")
	kbConfPath := filepath.Join(s.rootDir, "/etc/default/keyboard")
	c.Assert(os.MkdirAll(filepath.Dir(kbConfPath), 0755), IsNil)
	// mock /etc/default/keyboard as a symlink to /etc/vconsole.conf
	c.Assert(os.WriteFile(vconsoleConfPath, nil, 0644), IsNil)
	c.Assert(os.Symlink(vconsoleConfPath, kbConfPath), IsNil)

	expectedConfig := &keyboard.XKBConfig{
		Model:    "pc105",
		Variants: []string{"", "bksl", ""},
		Layouts:  []string{"us", "cz", "de"},
		Options:  []string{"grp:alt_shift_toggle", "terminate:ctrl_alt_bksp"},
	}
	cbChan := s.newXKBConfigListener(c)

	c.Assert(os.WriteFile(kbConfPath, []byte("1"), 0644), IsNil)
	c.Assert(waitXKBConfig(c, cbChan), DeepEquals, expectedConfig)
	c.Assert(os.WriteFile(kbConfPath, []byte("2"), 0644), IsNil)
	c.Assert(waitXKBConfig(c, cbChan), DeepEquals, expectedConfig)
	c.Assert(os.WriteFile(vconsoleConfPath, []byte("3"), 0644), IsNil)
	c.Assert(waitXKBConfig(c, cbChan), DeepEquals, expectedConfig)
	// Simulate replacement i.e. rename
	c.Assert(osutil.AtomicWriteFile(vconsoleConfPath, []byte("4"), 0644, 0), IsNil)
	c.Assert(waitXKBConfig(c, cbChan), DeepEquals, expectedConfig)
	c.Assert(os.WriteFile(vconsoleConfPath, []byte("5"), 0644), IsNil)
	c.Assert(waitXKBConfig(c, cbChan), DeepEquals, expectedConfig)
	c.Assert(os.WriteFile(vconsoleConfPath, []byte("6"), 0644), IsNil)
	c.Assert(waitXKBConfig(c, cbChan), DeepEquals, expectedConfig)

	// Unrelated files in the watched directories do not trigger
	// notifications.
	c.Assert(os.WriteFile(filepath.Join(s.rootDir, "/etc/unrelated"), []byte("7"), 0644), IsNil)
	checkNoXKBConfig(c, cbChan)

	c.Assert(os.WriteFile(vconsoleConfPath, []byte("8"), 0644), IsNil)
	c.Assert(waitXKBConfig(c, cbChan), DeepEquals, expectedConfig)

	// Cancelling the context closes the inotify watcher, no further
	// notifications are reported.
	s.cancel()
	// Wait to make sure we don't accidentally check number of calls
	// before inotify gets a chance to detect the event.
	time.Sleep(20 * time.Millisecond)
	c.Assert(os.WriteFile(vconsoleConfPath, []byte("9"), 0644), IsNil)
	checkNoXKBConfig(c, cbChan)
}

// TestXKBConfigListenerSymlinkToOtherDirectory checks that updates are
// detected when the configuration files are symlinks to a file in another
// directory, as is the case on Ubuntu Core Desktop where /etc/vconsole.conf
// and /etc/default/keyboard are symlinks to /etc/writable/vconsole.conf.
func (s *xkbTestSuite) TestXKBConfigListenerSymlinkToOtherDirectory(c *C) {
	writableDir := filepath.Join(s.rootDir, "/etc/writable")
	c.Assert(os.MkdirAll(writableDir, 0755), IsNil)
	c.Assert(os.MkdirAll(filepath.Join(s.rootDir, "/etc/default"), 0755), IsNil)

	targetPath := filepath.Join(writableDir, "vconsole.conf")
	c.Assert(os.WriteFile(targetPath, []byte("KEYMAP=us\n"), 0644), IsNil)
	vconsoleConfPath := filepath.Join(s.rootDir, "/etc/vconsole.conf")
	kbConfPath := filepath.Join(s.rootDir, "/etc/default/keyboard")
	c.Assert(os.Symlink(targetPath, vconsoleConfPath), IsNil)
	c.Assert(os.Symlink(targetPath, kbConfPath), IsNil)

	cbChan := s.newXKBConfigListener(c)

	// A write through the symlink is reported.
	c.Assert(os.WriteFile(vconsoleConfPath, []byte("1"), 0644), IsNil)
	c.Assert(waitXKBConfig(c, cbChan), NotNil)

	// An atomic replacement in the target directory, as done by
	// systemd-localed, is reported.
	c.Assert(osutil.AtomicWriteFile(targetPath, []byte("2"), 0644, 0), IsNil)
	c.Assert(waitXKBConfig(c, cbChan), NotNil)

	// So is a write through the other symlink pointing to the same
	// target.
	c.Assert(os.WriteFile(kbConfPath, []byte("3"), 0644), IsNil)
	c.Assert(waitXKBConfig(c, cbChan), NotNil)
}

// TestXKBConfigListenerMissingFiles checks that a listener can be created
// when the configuration files or their symlink targets do not exist yet,
// and that later updates are still detected.
func (s *xkbTestSuite) TestXKBConfigListenerMissingFiles(c *C) {
	writableDir := filepath.Join(s.rootDir, "/etc/writable")
	c.Assert(os.MkdirAll(writableDir, 0755), IsNil)
	c.Assert(os.MkdirAll(filepath.Join(s.rootDir, "/etc/default"), 0755), IsNil)

	// Both configuration files are symlinks to a file that does not
	// exist yet.
	targetPath := filepath.Join(writableDir, "vconsole.conf")
	c.Assert(os.Symlink(targetPath, filepath.Join(s.rootDir, "/etc/vconsole.conf")), IsNil)
	c.Assert(os.Symlink(targetPath, filepath.Join(s.rootDir, "/etc/default/keyboard")), IsNil)

	cbChan := s.newXKBConfigListener(c)

	// The target is created for the first time, e.g. by systemd-localed
	// after a restart.
	c.Assert(osutil.AtomicWriteFile(targetPath, []byte("1"), 0644, 0), IsNil)
	c.Assert(waitXKBConfig(c, cbChan), NotNil)

	// The target is removed and recreated.
	c.Assert(os.Remove(targetPath), IsNil)
	c.Assert(osutil.AtomicWriteFile(targetPath, []byte("2"), 0644, 0), IsNil)
	c.Assert(waitXKBConfig(c, cbChan), NotNil)
}

// TestXKBConfigListenerSymlinkRecreated checks that configuration files
// that do not exist when the listener is created, or that are retargeted
// later, are still detected.
func (s *xkbTestSuite) TestXKBConfigListenerSymlinkRecreated(c *C) {
	writableDir := filepath.Join(s.rootDir, "/etc/writable")
	otherDir := filepath.Join(s.rootDir, "/etc/other")
	c.Assert(os.MkdirAll(writableDir, 0755), IsNil)
	c.Assert(os.MkdirAll(otherDir, 0755), IsNil)
	c.Assert(os.MkdirAll(filepath.Join(s.rootDir, "/etc/default"), 0755), IsNil)

	cbChan := s.newXKBConfigListener(c)

	targetPath := filepath.Join(writableDir, "vconsole.conf")
	c.Assert(os.WriteFile(targetPath, []byte("1"), 0644), IsNil)
	vconsoleConfPath := filepath.Join(s.rootDir, "/etc/vconsole.conf")
	c.Assert(os.Symlink(targetPath, vconsoleConfPath), IsNil)
	c.Assert(waitXKBConfig(c, cbChan), NotNil)

	// The symlink is retargeted to a file in another directory.
	otherTargetPath := filepath.Join(otherDir, "vconsole.conf")
	c.Assert(os.WriteFile(otherTargetPath, []byte("2"), 0644), IsNil)
	c.Assert(os.Remove(vconsoleConfPath), IsNil)
	c.Assert(os.Symlink(otherTargetPath, vconsoleConfPath), IsNil)
	c.Assert(waitXKBConfig(c, cbChan), NotNil)

	// Updates to the new target are reported, which means that its
	// directory is watched.
	c.Assert(osutil.AtomicWriteFile(otherTargetPath, []byte("3"), 0644, 0), IsNil)
	c.Assert(waitXKBConfig(c, cbChan), NotNil)
}

// TestXKBConfigListenerUnresolvableSymlink checks that the listener can
// still be created when a configuration file points to a path that cannot
// be resolved, e.g. through a symlink loop, and that it recovers once the
// file is replaced.
func (s *xkbTestSuite) TestXKBConfigListenerUnresolvableSymlink(c *C) {
	c.Assert(os.MkdirAll(filepath.Join(s.rootDir, "/etc/default"), 0755), IsNil)
	writableDir := filepath.Join(s.rootDir, "/etc/writable")
	c.Assert(os.MkdirAll(writableDir, 0755), IsNil)

	// /etc/loop is a symlink to itself.
	c.Assert(os.Symlink("loop", filepath.Join(s.rootDir, "/etc/loop")), IsNil)
	vconsoleConfPath := filepath.Join(s.rootDir, "/etc/vconsole.conf")
	c.Assert(os.Symlink(filepath.Join(s.rootDir, "/etc/loop/vconsole.conf"), vconsoleConfPath), IsNil)

	// Creating the listener does not fail.
	cbChan := s.newXKBConfigListener(c)

	// Replacing the symlink with one that can be resolved is reported.
	targetPath := filepath.Join(writableDir, "vconsole.conf")
	c.Assert(os.WriteFile(targetPath, []byte("1"), 0644), IsNil)
	c.Assert(os.Remove(vconsoleConfPath), IsNil)
	c.Assert(os.Symlink(targetPath, vconsoleConfPath), IsNil)
	c.Assert(waitXKBConfig(c, cbChan), NotNil)
}

// newXKBConfigListener creates a listener with a mocked XKB configuration
// and returns a channel receiving the reported configurations.
func (s *xkbTestSuite) newXKBConfigListener(c *C) chan *keyboard.XKBConfig {
	s.mockDBusProperties = map[string]any{
		"X11Model":   "pc105",
		"X11Layout":  "us,cz,de",
		"X11Variant": ",bksl,",
		"X11Options": "grp:alt_shift_toggle,terminate:ctrl_alt_bksp",
	}

	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.AddCleanup(cancel)

	cbChan := make(chan *keyboard.XKBConfig, 10)
	listener, err := keyboard.NewXKBConfigListener(ctx, func(config *keyboard.XKBConfig) {
		cbChan <- config
	})
	c.Assert(err, IsNil)
	c.Check(listener, NotNil)
	s.AddCleanup(listener.Close)

	return cbChan
}

// waitXKBConfig waits for a configuration change notification and returns
// the reported configuration.
func waitXKBConfig(c *C, cbChan <-chan *keyboard.XKBConfig) *keyboard.XKBConfig {
	select {
	case config := <-cbChan:
		return config
	case <-time.After(10 * time.Second):
		c.Fatal("timed out waiting for XKB configuration change notification")
		return nil
	}
}

// checkNoXKBConfig checks that no configuration change notification is
// reported.
func checkNoXKBConfig(c *C, cbChan <-chan *keyboard.XKBConfig) {
	select {
	case config := <-cbChan:
		c.Fatalf("unexpected XKB configuration change notification: %#v", config)
	case <-time.After(50 * time.Millisecond):
	}
}

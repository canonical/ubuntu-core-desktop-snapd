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

package daemon

import (
	"github.com/snapcore/snapd/osutil/keyboard"
	"github.com/snapcore/snapd/overlord/devicestate"
	"github.com/snapcore/snapd/testutil"
)

func MockEarlyBootXKBKeyboardCurrentXKBConfig(f func() (*keyboard.XKBConfig, error)) (restore func()) {
	return testutil.Mock(&keyboardCurrentXKBConfig, f)
}

func MockEarlyBootXKBBootCommandLineHasFragment(f func(string) (bool, error)) (restore func()) {
	return testutil.Mock(&bootCommandLineHasFragment, f)
}

func MockEarlyBootXKBState(f func(*devicestate.DeviceManager) (devicestate.EarlyBootXKBState, error)) (restore func()) {
	return testutil.Mock(&devicestateEarlyBootXKBState, f)
}

func MockEarlyBootXKBSync(f func(*devicestate.DeviceManager, string, bool) (devicestate.EarlyBootXKBState, error)) (restore func()) {
	return testutil.Mock(&devicestateSyncEarlyBootXKBFragment, f)
}

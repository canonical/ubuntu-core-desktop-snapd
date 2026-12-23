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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/snapcore/snapd/boot"
	"github.com/snapcore/snapd/osutil/keyboard"
	"github.com/snapcore/snapd/overlord/auth"
	"github.com/snapcore/snapd/overlord/devicestate"
	"github.com/snapcore/snapd/overlord/state"
)

var systemEarlyBootXKBCmd = &Command{
	Path:        "/v2/system-early-boot-xkb",
	GET:         getEarlyBootXKB,
	POST:        postEarlyBootXKBAction,
	Actions:     []string{"sync"},
	ReadAccess:  interfaceSnapAccess{Interfaces: []string{"snap-early-boot-xkb-control"}},
	WriteAccess: interfaceSnapAccess{Interfaces: []string{"snap-early-boot-xkb-control"}},
}

// The following variables are mocked in tests.
var (
	keyboardCurrentXKBConfig = keyboard.CurrentXKBConfig

	bootCommandLineHasFragment = boot.BootCommandLineHasFragment

	devicestateEarlyBootXKBState = func(m *devicestate.DeviceManager) (devicestate.EarlyBootXKBState, error) {
		return m.GetEarlyBootXKBState()
	}

	devicestateSyncEarlyBootXKBFragment = func(m *devicestate.DeviceManager, fragment string, force bool) (devicestate.EarlyBootXKBState, error) {
		return m.SyncEarlyBootXKBFragment(fragment, force)
	}
)

// Possible values of the state field of an early boot XKB result.
const (
	earlyBootXKBStateUnsupported = "unsupported"
	earlyBootXKBStateNotSeeded   = "not-seeded"
	earlyBootXKBStateBusy        = "busy"
	earlyBootXKBStatePending     = "pending"
	earlyBootXKBStateError       = "error"
	earlyBootXKBStateReady       = "ready"
)

// earlyBootXKBResult is the result of the /v2/system-early-boot-xkb
// endpoint.
type earlyBootXKBResult struct {
	// Supported is false when this system does not support the early
	// boot XKB kernel command line fragment.
	Supported bool `json:"supported"`
	// State is a machine readable summary: one of unsupported,
	// not-seeded, busy, pending, error or ready.
	State string `json:"state"`
	// Reason is a human readable explanation of State, empty when ready.
	Reason string `json:"reason,omitempty"`
	// Fragment is the exact kernel command line fragment that the
	// current system XKB configuration is expected to produce, including
	// the legacy snapd.xkb argument and the snapd.xkb.full companion. It
	// is empty when the system is unsupported or not seeded yet, because
	// localed is not consulted in those states.
	Fragment string `json:"fragment"`
	// Applied is true when snapd state holds exactly Fragment.
	Applied bool `json:"applied"`
	// Pending is true when the fragment has not been applied to the
	// boot configuration yet.
	Pending bool `json:"pending"`
	// ChangeID and ChangeStatus describe the latest change that applies
	// the fragment, when one exists.
	ChangeID     string `json:"change-id,omitempty"`
	ChangeStatus string `json:"change-status,omitempty"`
	ChangeError  string `json:"change-error,omitempty"`
	// Ready is true when the boot configuration carries Fragment and
	// nothing is pending or failed.
	Ready bool `json:"ready"`
}

// earlyBootXKBChangeFailed reports whether the latest change that applies the
// early boot XKB fragment ended in a failed state and will not make progress
// on its own. Such a change must not be reported as pending forever.
func earlyBootXKBChangeFailed(status string) bool {
	switch status {
	case state.ErrorStatus.String(), state.UndoneStatus.String():
		return true
	}
	return false
}

func earlyBootXKBResultFromState(xkbState devicestate.EarlyBootXKBState, fragment string, committed bool, bootErr error) earlyBootXKBResult {
	applied := fragment != "" && xkbState.Fragment == fragment
	result := earlyBootXKBResult{
		Supported:    xkbState.Supported,
		Fragment:     fragment,
		Applied:      applied,
		Pending:      xkbState.Pending,
		ChangeID:     xkbState.ChangeID,
		ChangeStatus: xkbState.ChangeStatus,
		ChangeError:  xkbState.ChangeError,
	}
	result.Ready = xkbState.Supported && xkbState.Seeded && !xkbState.Pending && applied && committed &&
		(xkbState.ChangeStatus == "" || xkbState.ChangeStatus == state.DoneStatus.String())

	switch {
	case !xkbState.Supported:
		result.State = earlyBootXKBStateUnsupported
		result.Reason = xkbState.UnsupportedReason
	case !xkbState.Seeded:
		result.State = earlyBootXKBStateNotSeeded
		result.Reason = "the system is not fully seeded yet"
	case earlyBootXKBChangeFailed(xkbState.ChangeStatus):
		// Surface the failure instead of masking it as busy or pending, so
		// the caller can fail fast rather than wait for a timeout.
		result.State = earlyBootXKBStateError
		result.Reason = xkbState.ChangeError
		if result.Reason == "" {
			result.Reason = "applying the early boot XKB fragment failed"
		}
	case xkbState.Busy:
		result.State = earlyBootXKBStateBusy
		result.Reason = xkbState.BusyReason
	case result.Ready:
		result.State = earlyBootXKBStateReady
	default:
		result.State = earlyBootXKBStatePending
		switch {
		case bootErr != nil:
			result.Reason = fmt.Sprintf("cannot read the run-mode boot command line: %v", bootErr)
		case !applied:
			result.Reason = "snapd has not stored the expected early boot XKB fragment yet"
		case !committed:
			result.Reason = "the run-mode boot command line does not contain the expected early boot XKB fragment yet"
		case xkbState.Pending:
			result.Reason = "the early boot XKB fragment has not been applied to the boot configuration yet"
		default:
			result.Reason = "the early boot XKB fragment is not ready yet"
		}
	}
	return result
}

// checkEarlyBootXKBBootCommandLine returns whether the run-mode boot
// configuration carries fragment. A boot configuration that is not managed
// by snapd is reported as an error, while a missing or unreadable boot
// configuration is reported as not committed so that the caller can ask for
// a rewrite.
func checkEarlyBootXKBBootCommandLine(fragment string) (committed bool, bootErr error, apiErr *apiError) {
	committed, err := bootCommandLineHasFragment(fragment)
	if err != nil && errors.Is(err, boot.ErrBootConfigNotManaged) {
		return false, err, InternalError("cannot check the run-mode boot command line: %v", err)
	}
	return committed, err, nil
}

func getEarlyBootXKB(c *Command, r *http.Request, user *auth.UserState) Response {
	// Check the support and seeding gate before talking to localed, so that
	// an unsupported or not yet seeded system does not depend on localed
	// being reachable.
	xkbState, err := devicestateEarlyBootXKBState(c.d.overlord.DeviceManager())
	if err != nil {
		return InternalError("cannot get the early boot XKB state: %v", err)
	}
	if !xkbState.Supported || !xkbState.Seeded {
		// Neither an unsupported nor a not yet seeded system can store the
		// fragment, and localed is not needed to report either state.
		return SyncResponse(earlyBootXKBResultFromState(xkbState, "", false, nil))
	}

	cfg, err := keyboardCurrentXKBConfig()
	if err != nil {
		return InternalError("cannot read the current XKB configuration: %v", err)
	}
	fragment := cfg.KernelCommandLineFragment()

	committed, bootErr, apiErr := checkEarlyBootXKBBootCommandLine(fragment)
	if apiErr != nil {
		return apiErr
	}

	return SyncResponse(earlyBootXKBResultFromState(xkbState, fragment, committed, bootErr))
}

func postEarlyBootXKBAction(c *Command, r *http.Request, user *auth.UserState) Response {
	if contentType := r.Header.Get("Content-Type"); contentType != "application/json" {
		return BadRequest("unexpected content type: %q", contentType)
	}

	var req struct {
		Action string `json:"action"`
	}
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&req); err != nil {
		return BadRequest("cannot decode request body: %v", err)
	}
	if decoder.More() {
		return BadRequest("extra content found in request body")
	}

	switch req.Action {
	case "sync":
		return postEarlyBootXKBSync(c)
	default:
		return BadRequest("unsupported early boot XKB action %q", req.Action)
	}
}

func postEarlyBootXKBSync(c *Command) Response {
	mgr := c.d.overlord.DeviceManager()

	// Check the support and seeding gate before talking to localed, so that
	// an unsupported or not yet seeded system does not depend on localed
	// being reachable.
	xkbState, err := devicestateEarlyBootXKBState(mgr)
	if err != nil {
		return InternalError("cannot get the early boot XKB state: %v", err)
	}
	if !xkbState.Supported || !xkbState.Seeded {
		return SyncResponse(earlyBootXKBResultFromState(xkbState, "", false, nil))
	}

	cfg, err := keyboardCurrentXKBConfig()
	if err != nil {
		return InternalError("cannot read the current XKB configuration: %v", err)
	}
	fragment := cfg.KernelCommandLineFragment()

	// Read the boot configuration before taking the state lock: the
	// bootloader check is file I/O and the state lock must not be held
	// across it.
	committed, bootErr, apiErr := checkEarlyBootXKBBootCommandLine(fragment)
	if apiErr != nil {
		return apiErr
	}

	// Force a rewrite when the boot configuration does not carry the
	// fragment yet, even if the fragment itself did not change (for
	// example after a missing or stale grubenv).
	xkbState, err = devicestateSyncEarlyBootXKBFragment(mgr, fragment, !committed)
	if err != nil {
		return InternalError("cannot sync the early boot XKB configuration: %v", err)
	}

	return SyncResponse(earlyBootXKBResultFromState(xkbState, fragment, committed, bootErr))
}

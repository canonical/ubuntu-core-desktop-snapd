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

package daemon_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	. "gopkg.in/check.v1"

	"github.com/snapcore/snapd/boot"
	"github.com/snapcore/snapd/daemon"
	"github.com/snapcore/snapd/osutil/keyboard"
	"github.com/snapcore/snapd/overlord/devicestate"
)

type systemEarlyBootXKBSuite struct {
	apiBaseSuite

	cfg      *keyboard.XKBConfig
	fragment string
}

var _ = Suite(&systemEarlyBootXKBSuite{})

func (s *systemEarlyBootXKBSuite) SetUpTest(c *C) {
	s.apiBaseSuite.SetUpTest(c)

	s.cfg = &keyboard.XKBConfig{Model: "pc105", Layouts: []string{"fr"}}
	s.fragment = s.cfg.KernelCommandLineFragment()

	s.expectReadAccess(daemon.InterfaceSnapAccess{Interfaces: []string{"snap-early-boot-xkb-control"}})
	s.expectWriteAccess(daemon.InterfaceSnapAccess{Interfaces: []string{"snap-early-boot-xkb-control"}})

	s.AddCleanup(daemon.MockEarlyBootXKBKeyboardCurrentXKBConfig(func() (*keyboard.XKBConfig, error) {
		return s.cfg, nil
	}))
	s.AddCleanup(daemon.MockEarlyBootXKBBootCommandLineHasFragment(func(fragment string) (bool, error) {
		return true, nil
	}))
	s.AddCleanup(daemon.MockEarlyBootXKBState(func(m *devicestate.DeviceManager) (devicestate.EarlyBootXKBState, error) {
		return devicestate.EarlyBootXKBState{
			Supported: true,
			Seeded:    true,
			Fragment:  s.fragment,
		}, nil
	}))
	s.AddCleanup(daemon.MockEarlyBootXKBSync(func(m *devicestate.DeviceManager, fragment string, force bool) (devicestate.EarlyBootXKBState, error) {
		return devicestate.EarlyBootXKBState{
			Supported: true,
			Seeded:    true,
			Fragment:  fragment,
			Pending:   true,
		}, nil
	}))
}

func (s *systemEarlyBootXKBSuite) result(c *C, rsp *daemon.RespJSON) map[string]any {
	data, err := json.Marshal(rsp.Result)
	c.Assert(err, IsNil)
	var result map[string]any
	c.Assert(json.Unmarshal(data, &result), IsNil)
	return result
}

func (s *systemEarlyBootXKBSuite) get(c *C) *daemon.RespJSON {
	req, err := http.NewRequest("GET", "/v2/system-early-boot-xkb", nil)
	c.Assert(err, IsNil)
	return s.syncReq(c, req, nil, actionIsUnexpected)
}

func (s *systemEarlyBootXKBSuite) post(c *C, body, contentType string, actionExpected actionExpectedBool) *daemon.RespJSON {
	req, err := http.NewRequest("POST", "/v2/system-early-boot-xkb", strings.NewReader(body))
	c.Assert(err, IsNil)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return s.syncReq(c, req, nil, actionExpected)
}

func (s *systemEarlyBootXKBSuite) TestGetReady(c *C) {
	s.daemon(c)

	rsp := s.get(c)
	c.Assert(rsp.Status, Equals, 200)
	result := s.result(c, rsp)
	c.Check(result["supported"], Equals, true)
	c.Check(result["state"], Equals, "ready")
	c.Check(result["ready"], Equals, true)
	c.Check(result["fragment"], Equals, s.fragment)
	c.Check(result["applied"], Equals, true)
	c.Check(result["pending"], Equals, false)
	c.Check(result["reason"], Equals, nil)
}

func (s *systemEarlyBootXKBSuite) TestGetUnsupported(c *C) {
	s.daemon(c)

	bootCalls := 0
	s.AddCleanup(daemon.MockEarlyBootXKBBootCommandLineHasFragment(func(fragment string) (bool, error) {
		bootCalls++
		return false, nil
	}))
	// localed must not be needed to report an unsupported system.
	localedCalls := 0
	s.AddCleanup(daemon.MockEarlyBootXKBKeyboardCurrentXKBConfig(func() (*keyboard.XKBConfig, error) {
		localedCalls++
		return nil, errors.New("localed is not available")
	}))
	s.AddCleanup(daemon.MockEarlyBootXKBState(func(m *devicestate.DeviceManager) (devicestate.EarlyBootXKBState, error) {
		return devicestate.EarlyBootXKBState{
			Supported:         false,
			UnsupportedReason: "early boot XKB configuration is not supported on this release",
		}, nil
	}))

	rsp := s.get(c)
	result := s.result(c, rsp)
	c.Check(result["supported"], Equals, false)
	c.Check(result["state"], Equals, "unsupported")
	c.Check(result["reason"], Equals, "early boot XKB configuration is not supported on this release")
	c.Check(result["ready"], Equals, false)
	// The boot configuration and localed are not inspected on unsupported
	// systems.
	c.Check(bootCalls, Equals, 0)
	c.Check(localedCalls, Equals, 0)
}

func (s *systemEarlyBootXKBSuite) TestGetNotSeeded(c *C) {
	s.daemon(c)

	bootCalls := 0
	s.AddCleanup(daemon.MockEarlyBootXKBBootCommandLineHasFragment(func(fragment string) (bool, error) {
		bootCalls++
		return false, nil
	}))
	localedCalls := 0
	s.AddCleanup(daemon.MockEarlyBootXKBKeyboardCurrentXKBConfig(func() (*keyboard.XKBConfig, error) {
		localedCalls++
		return nil, errors.New("localed is not available")
	}))
	s.AddCleanup(daemon.MockEarlyBootXKBState(func(m *devicestate.DeviceManager) (devicestate.EarlyBootXKBState, error) {
		return devicestate.EarlyBootXKBState{Supported: true, Seeded: false}, nil
	}))

	rsp := s.get(c)
	result := s.result(c, rsp)
	c.Check(result["supported"], Equals, true)
	c.Check(result["state"], Equals, "not-seeded")
	c.Check(result["ready"], Equals, false)
	c.Check(bootCalls, Equals, 0)
	c.Check(localedCalls, Equals, 0)
}

func (s *systemEarlyBootXKBSuite) TestGetPending(c *C) {
	s.daemon(c)

	s.AddCleanup(daemon.MockEarlyBootXKBBootCommandLineHasFragment(func(fragment string) (bool, error) {
		return false, nil
	}))
	s.AddCleanup(daemon.MockEarlyBootXKBState(func(m *devicestate.DeviceManager) (devicestate.EarlyBootXKBState, error) {
		return devicestate.EarlyBootXKBState{
			Supported:    true,
			Seeded:       true,
			Fragment:     s.fragment,
			Pending:      true,
			ChangeID:     "42",
			ChangeStatus: "Doing",
		}, nil
	}))

	rsp := s.get(c)
	result := s.result(c, rsp)
	c.Check(result["state"], Equals, "pending")
	c.Check(result["ready"], Equals, false)
	c.Check(result["applied"], Equals, true)
	c.Check(result["pending"], Equals, true)
	c.Check(result["change-id"], Equals, "42")
	c.Check(result["change-status"], Equals, "Doing")
}

func (s *systemEarlyBootXKBSuite) TestGetFragmentNotStored(c *C) {
	s.daemon(c)

	s.AddCleanup(daemon.MockEarlyBootXKBBootCommandLineHasFragment(func(fragment string) (bool, error) {
		return false, nil
	}))
	s.AddCleanup(daemon.MockEarlyBootXKBState(func(m *devicestate.DeviceManager) (devicestate.EarlyBootXKBState, error) {
		return devicestate.EarlyBootXKBState{
			Supported: true,
			Seeded:    true,
			Fragment:  `snapd.xkb="de,pc105,,"`,
		}, nil
	}))

	rsp := s.get(c)
	result := s.result(c, rsp)
	c.Check(result["state"], Equals, "pending")
	c.Check(result["applied"], Equals, false)
	c.Check(result["reason"], Matches, ".*has not stored the expected early boot XKB fragment.*")
}

func (s *systemEarlyBootXKBSuite) TestGetBootCommandLineMissingFragment(c *C) {
	s.daemon(c)

	s.AddCleanup(daemon.MockEarlyBootXKBBootCommandLineHasFragment(func(fragment string) (bool, error) {
		return false, nil
	}))

	rsp := s.get(c)
	result := s.result(c, rsp)
	c.Check(result["state"], Equals, "pending")
	c.Check(result["applied"], Equals, true)
	c.Check(result["ready"], Equals, false)
	c.Check(result["reason"], Matches, ".*boot command line does not contain the expected early boot XKB fragment.*")
}

func (s *systemEarlyBootXKBSuite) TestGetBusy(c *C) {
	s.daemon(c)

	s.AddCleanup(daemon.MockEarlyBootXKBBootCommandLineHasFragment(func(fragment string) (bool, error) {
		return false, nil
	}))
	s.AddCleanup(daemon.MockEarlyBootXKBState(func(m *devicestate.DeviceManager) (devicestate.EarlyBootXKBState, error) {
		return devicestate.EarlyBootXKBState{
			Supported:  true,
			Seeded:     true,
			Fragment:   s.fragment,
			Pending:    true,
			Busy:       true,
			BusyReason: "remodeling in progress, no other changes allowed until this is done",
		}, nil
	}))

	rsp := s.get(c)
	result := s.result(c, rsp)
	c.Check(result["state"], Equals, "busy")
	c.Check(result["ready"], Equals, false)
	c.Check(result["reason"], Matches, ".*remodeling in progress.*")
}

func (s *systemEarlyBootXKBSuite) TestGetChangeError(c *C) {
	s.daemon(c)

	s.AddCleanup(daemon.MockEarlyBootXKBBootCommandLineHasFragment(func(fragment string) (bool, error) {
		return false, nil
	}))
	s.AddCleanup(daemon.MockEarlyBootXKBState(func(m *devicestate.DeviceManager) (devicestate.EarlyBootXKBState, error) {
		return devicestate.EarlyBootXKBState{
			Supported:    true,
			Seeded:       true,
			Fragment:     s.fragment,
			Pending:      true,
			ChangeID:     "42",
			ChangeStatus: "Error",
			ChangeError:  "cannot reseal the TPM policy",
		}, nil
	}))

	rsp := s.get(c)
	result := s.result(c, rsp)
	c.Check(result["state"], Equals, "error")
	c.Check(result["ready"], Equals, false)
	c.Check(result["change-status"], Equals, "Error")
	c.Check(result["change-error"], Equals, "cannot reseal the TPM policy")
	c.Check(result["reason"], Equals, "cannot reseal the TPM policy")
}

func (s *systemEarlyBootXKBSuite) TestGetChangeUndone(c *C) {
	s.daemon(c)

	s.AddCleanup(daemon.MockEarlyBootXKBState(func(m *devicestate.DeviceManager) (devicestate.EarlyBootXKBState, error) {
		return devicestate.EarlyBootXKBState{
			Supported:    true,
			Seeded:       true,
			Fragment:     s.fragment,
			ChangeID:     "42",
			ChangeStatus: "Undone",
		}, nil
	}))

	rsp := s.get(c)
	result := s.result(c, rsp)
	// A terminal undone change must not be reported as pending forever.
	c.Check(result["state"], Equals, "error")
	c.Check(result["ready"], Equals, false)
	c.Check(result["change-status"], Equals, "Undone")
}

func (s *systemEarlyBootXKBSuite) TestGetChangeInProgress(c *C) {
	s.daemon(c)

	s.AddCleanup(daemon.MockEarlyBootXKBState(func(m *devicestate.DeviceManager) (devicestate.EarlyBootXKBState, error) {
		return devicestate.EarlyBootXKBState{
			Supported:    true,
			Seeded:       true,
			Fragment:     s.fragment,
			Pending:      true,
			ChangeID:     "42",
			ChangeStatus: "Doing",
		}, nil
	}))

	rsp := s.get(c)
	result := s.result(c, rsp)
	c.Check(result["state"], Equals, "pending")
	c.Check(result["ready"], Equals, false)
	c.Check(result["change-status"], Equals, "Doing")
}

func (s *systemEarlyBootXKBSuite) TestGetChangeErrorTakesPrecedenceOverBusy(c *C) {
	s.daemon(c)

	s.AddCleanup(daemon.MockEarlyBootXKBState(func(m *devicestate.DeviceManager) (devicestate.EarlyBootXKBState, error) {
		return devicestate.EarlyBootXKBState{
			Supported:    true,
			Seeded:       true,
			Fragment:     s.fragment,
			Pending:      true,
			Busy:         true,
			BusyReason:   "remodeling in progress, no other changes allowed until this is done",
			ChangeID:     "42",
			ChangeStatus: "Error",
			ChangeError:  "cannot reseal the TPM policy",
		}, nil
	}))

	rsp := s.get(c)
	result := s.result(c, rsp)
	// A failed change is surfaced instead of being masked as busy.
	c.Check(result["state"], Equals, "error")
	c.Check(result["reason"], Equals, "cannot reseal the TPM policy")
	c.Check(result["ready"], Equals, false)
}

func (s *systemEarlyBootXKBSuite) TestGetBootErrorTolerated(c *C) {
	s.daemon(c)

	s.AddCleanup(daemon.MockEarlyBootXKBBootCommandLineHasFragment(func(fragment string) (bool, error) {
		return false, errors.New("torn grubenv")
	}))

	rsp := s.get(c)
	c.Assert(rsp.Status, Equals, 200)
	result := s.result(c, rsp)
	c.Check(result["state"], Equals, "pending")
	c.Check(result["ready"], Equals, false)
	c.Check(result["reason"], Matches, ".*torn grubenv.*")
}

func (s *systemEarlyBootXKBSuite) TestGetBootConfigNotManaged(c *C) {
	s.daemon(c)

	s.AddCleanup(daemon.MockEarlyBootXKBBootCommandLineHasFragment(func(fragment string) (bool, error) {
		return false, boot.ErrBootConfigNotManaged
	}))

	rsp := s.errorReq(c, mustGetRequest(c, "/v2/system-early-boot-xkb"), nil, actionIsUnexpected)
	c.Check(rsp.Status, Equals, 500)
	c.Check(rsp.Message, Matches, ".*boot config is not managed.*")
}

func (s *systemEarlyBootXKBSuite) TestGetKeyboardError(c *C) {
	s.daemon(c)

	s.AddCleanup(daemon.MockEarlyBootXKBKeyboardCurrentXKBConfig(func() (*keyboard.XKBConfig, error) {
		return nil, errors.New("cannot connect to localed")
	}))

	rsp := s.errorReq(c, mustGetRequest(c, "/v2/system-early-boot-xkb"), nil, actionIsUnexpected)
	c.Check(rsp.Status, Equals, 500)
	c.Check(rsp.Message, Matches, ".*cannot connect to localed.*")
}

func (s *systemEarlyBootXKBSuite) TestGetStateError(c *C) {
	s.daemon(c)

	s.AddCleanup(daemon.MockEarlyBootXKBState(func(m *devicestate.DeviceManager) (devicestate.EarlyBootXKBState, error) {
		return devicestate.EarlyBootXKBState{}, errors.New("state exploded")
	}))

	rsp := s.errorReq(c, mustGetRequest(c, "/v2/system-early-boot-xkb"), nil, actionIsUnexpected)
	c.Check(rsp.Status, Equals, 500)
	c.Check(rsp.Message, Matches, ".*state exploded.*")
}

func (s *systemEarlyBootXKBSuite) TestPostSync(c *C) {
	s.daemon(c)

	var gotFragment string
	var gotForce bool
	s.AddCleanup(daemon.MockEarlyBootXKBBootCommandLineHasFragment(func(fragment string) (bool, error) {
		return false, nil
	}))
	s.AddCleanup(daemon.MockEarlyBootXKBSync(func(m *devicestate.DeviceManager, fragment string, force bool) (devicestate.EarlyBootXKBState, error) {
		gotFragment = fragment
		gotForce = force
		return devicestate.EarlyBootXKBState{
			Supported:    true,
			Seeded:       true,
			Fragment:     fragment,
			Pending:      true,
			ChangeID:     "42",
			ChangeStatus: "Doing",
		}, nil
	}))

	rsp := s.post(c, `{"action": "sync"}`, "application/json", actionIsExpected)
	c.Assert(rsp.Status, Equals, 200)
	result := s.result(c, rsp)
	c.Check(gotFragment, Equals, s.fragment)
	c.Check(gotForce, Equals, true)
	c.Check(result["state"], Equals, "pending")
	c.Check(result["ready"], Equals, false)
	c.Check(result["change-id"], Equals, "42")
}

func (s *systemEarlyBootXKBSuite) TestPostSyncAlreadyCommitted(c *C) {
	s.daemon(c)

	var gotForce bool
	s.AddCleanup(daemon.MockEarlyBootXKBBootCommandLineHasFragment(func(fragment string) (bool, error) {
		return true, nil
	}))
	s.AddCleanup(daemon.MockEarlyBootXKBSync(func(m *devicestate.DeviceManager, fragment string, force bool) (devicestate.EarlyBootXKBState, error) {
		gotForce = force
		return devicestate.EarlyBootXKBState{
			Supported: true,
			Seeded:    true,
			Fragment:  fragment,
		}, nil
	}))

	rsp := s.post(c, `{"action": "sync"}`, "application/json", actionIsExpected)
	c.Assert(rsp.Status, Equals, 200)
	result := s.result(c, rsp)
	c.Check(gotForce, Equals, false)
	c.Check(result["state"], Equals, "ready")
	c.Check(result["ready"], Equals, true)
}

func (s *systemEarlyBootXKBSuite) TestPostSyncUnsupported(c *C) {
	s.daemon(c)

	syncCalls := 0
	bootCalls := 0
	localedCalls := 0
	s.AddCleanup(daemon.MockEarlyBootXKBBootCommandLineHasFragment(func(fragment string) (bool, error) {
		bootCalls++
		return false, nil
	}))
	s.AddCleanup(daemon.MockEarlyBootXKBKeyboardCurrentXKBConfig(func() (*keyboard.XKBConfig, error) {
		localedCalls++
		return nil, errors.New("localed is not available")
	}))
	s.AddCleanup(daemon.MockEarlyBootXKBState(func(m *devicestate.DeviceManager) (devicestate.EarlyBootXKBState, error) {
		return devicestate.EarlyBootXKBState{
			Supported:         false,
			UnsupportedReason: "the system is not running in run mode",
		}, nil
	}))
	s.AddCleanup(daemon.MockEarlyBootXKBSync(func(m *devicestate.DeviceManager, fragment string, force bool) (devicestate.EarlyBootXKBState, error) {
		syncCalls++
		return devicestate.EarlyBootXKBState{}, nil
	}))

	rsp := s.post(c, `{"action": "sync"}`, "application/json", actionIsExpected)
	c.Assert(rsp.Status, Equals, 200)
	result := s.result(c, rsp)
	c.Check(result["state"], Equals, "unsupported")
	c.Check(result["ready"], Equals, false)
	c.Check(bootCalls, Equals, 0)
	c.Check(localedCalls, Equals, 0)
	c.Check(syncCalls, Equals, 0)
}

func (s *systemEarlyBootXKBSuite) TestPostSyncNotSeeded(c *C) {
	s.daemon(c)

	syncCalls := 0
	bootCalls := 0
	localedCalls := 0
	s.AddCleanup(daemon.MockEarlyBootXKBBootCommandLineHasFragment(func(fragment string) (bool, error) {
		bootCalls++
		return false, nil
	}))
	s.AddCleanup(daemon.MockEarlyBootXKBKeyboardCurrentXKBConfig(func() (*keyboard.XKBConfig, error) {
		localedCalls++
		return nil, errors.New("localed is not available")
	}))
	s.AddCleanup(daemon.MockEarlyBootXKBState(func(m *devicestate.DeviceManager) (devicestate.EarlyBootXKBState, error) {
		return devicestate.EarlyBootXKBState{Supported: true, Seeded: false}, nil
	}))
	s.AddCleanup(daemon.MockEarlyBootXKBSync(func(m *devicestate.DeviceManager, fragment string, force bool) (devicestate.EarlyBootXKBState, error) {
		syncCalls++
		return devicestate.EarlyBootXKBState{}, nil
	}))

	rsp := s.post(c, `{"action": "sync"}`, "application/json", actionIsExpected)
	c.Assert(rsp.Status, Equals, 200)
	result := s.result(c, rsp)
	c.Check(result["state"], Equals, "not-seeded")
	c.Check(result["ready"], Equals, false)
	c.Check(bootCalls, Equals, 0)
	c.Check(localedCalls, Equals, 0)
	c.Check(syncCalls, Equals, 0)
}

func (s *systemEarlyBootXKBSuite) TestPostSyncBusy(c *C) {
	s.daemon(c)

	s.AddCleanup(daemon.MockEarlyBootXKBBootCommandLineHasFragment(func(fragment string) (bool, error) {
		return false, nil
	}))
	s.AddCleanup(daemon.MockEarlyBootXKBSync(func(m *devicestate.DeviceManager, fragment string, force bool) (devicestate.EarlyBootXKBState, error) {
		return devicestate.EarlyBootXKBState{
			Supported:  true,
			Seeded:     true,
			Fragment:   fragment,
			Pending:    true,
			Busy:       true,
			BusyReason: "remodeling in progress, no other changes allowed until this is done",
		}, nil
	}))

	rsp := s.post(c, `{"action": "sync"}`, "application/json", actionIsExpected)
	c.Assert(rsp.Status, Equals, 200)
	result := s.result(c, rsp)
	c.Check(result["state"], Equals, "busy")
	c.Check(result["ready"], Equals, false)
}

func (s *systemEarlyBootXKBSuite) TestPostSyncBootErrorForcesRewrite(c *C) {
	s.daemon(c)

	var gotForce bool
	s.AddCleanup(daemon.MockEarlyBootXKBBootCommandLineHasFragment(func(fragment string) (bool, error) {
		return false, errors.New("torn grubenv")
	}))
	s.AddCleanup(daemon.MockEarlyBootXKBSync(func(m *devicestate.DeviceManager, fragment string, force bool) (devicestate.EarlyBootXKBState, error) {
		gotForce = force
		return devicestate.EarlyBootXKBState{
			Supported: true,
			Seeded:    true,
			Fragment:  fragment,
			Pending:   true,
		}, nil
	}))

	rsp := s.post(c, `{"action": "sync"}`, "application/json", actionIsExpected)
	c.Assert(rsp.Status, Equals, 200)
	c.Check(gotForce, Equals, true)
}

func (s *systemEarlyBootXKBSuite) TestPostSyncBootConfigNotManaged(c *C) {
	s.daemon(c)

	syncCalls := 0
	s.AddCleanup(daemon.MockEarlyBootXKBBootCommandLineHasFragment(func(fragment string) (bool, error) {
		return false, boot.ErrBootConfigNotManaged
	}))
	s.AddCleanup(daemon.MockEarlyBootXKBSync(func(m *devicestate.DeviceManager, fragment string, force bool) (devicestate.EarlyBootXKBState, error) {
		syncCalls++
		return devicestate.EarlyBootXKBState{}, nil
	}))

	req, err := http.NewRequest("POST", "/v2/system-early-boot-xkb", strings.NewReader(`{"action": "sync"}`))
	c.Assert(err, IsNil)
	req.Header.Set("Content-Type", "application/json")
	rsp := s.errorReq(c, req, nil, actionIsExpected)
	c.Check(rsp.Status, Equals, 500)
	c.Check(rsp.Message, Matches, ".*boot config is not managed.*")
	c.Check(syncCalls, Equals, 0)
}

func (s *systemEarlyBootXKBSuite) TestPostSyncError(c *C) {
	s.daemon(c)

	s.AddCleanup(daemon.MockEarlyBootXKBSync(func(m *devicestate.DeviceManager, fragment string, force bool) (devicestate.EarlyBootXKBState, error) {
		return devicestate.EarlyBootXKBState{}, errors.New("cannot store the fragment")
	}))

	req, err := http.NewRequest("POST", "/v2/system-early-boot-xkb", strings.NewReader(`{"action": "sync"}`))
	c.Assert(err, IsNil)
	req.Header.Set("Content-Type", "application/json")
	rsp := s.errorReq(c, req, nil, actionIsExpected)
	c.Check(rsp.Status, Equals, 500)
	c.Check(rsp.Message, Matches, ".*cannot store the fragment.*")
}

func (s *systemEarlyBootXKBSuite) TestPostSyncKeyboardError(c *C) {
	s.daemon(c)

	s.AddCleanup(daemon.MockEarlyBootXKBKeyboardCurrentXKBConfig(func() (*keyboard.XKBConfig, error) {
		return nil, errors.New("cannot connect to localed")
	}))

	req, err := http.NewRequest("POST", "/v2/system-early-boot-xkb", strings.NewReader(`{"action": "sync"}`))
	c.Assert(err, IsNil)
	req.Header.Set("Content-Type", "application/json")
	rsp := s.errorReq(c, req, nil, actionIsExpected)
	c.Check(rsp.Status, Equals, 500)
	c.Check(rsp.Message, Matches, ".*cannot connect to localed.*")
}

func (s *systemEarlyBootXKBSuite) TestPostUnsupportedAction(c *C) {
	s.daemon(c)

	rsp := s.errorReq(c, mustPostRequest(c, `{"action": "reset"}`, "application/json"), nil, actionIsUnexpected)
	c.Check(rsp.Status, Equals, 400)
	c.Check(rsp.Message, Matches, `.*unsupported early boot XKB action "reset".*`)
}

func (s *systemEarlyBootXKBSuite) TestPostBadContentType(c *C) {
	s.daemon(c)

	rsp := s.errorReq(c, mustPostRequest(c, `{"action": "sync"}`, "text/plain"), nil, actionIsUnexpected)
	c.Check(rsp.Status, Equals, 400)
	c.Check(rsp.Message, Matches, ".*unexpected content type.*")
}

func (s *systemEarlyBootXKBSuite) TestPostBadBody(c *C) {
	s.daemon(c)

	rsp := s.errorReq(c, mustPostRequest(c, `not json`, "application/json"), nil, actionIsUnexpected)
	c.Check(rsp.Status, Equals, 400)
	c.Check(rsp.Message, Matches, ".*cannot decode request body.*")
}

func mustGetRequest(c *C, path string) *http.Request {
	req, err := http.NewRequest("GET", path, nil)
	c.Assert(err, IsNil)
	return req
}

func mustPostRequest(c *C, body, contentType string) *http.Request {
	req, err := http.NewRequest("POST", "/v2/system-early-boot-xkb", strings.NewReader(body))
	c.Assert(err, IsNil)
	req.Header.Set("Content-Type", contentType)
	return req
}

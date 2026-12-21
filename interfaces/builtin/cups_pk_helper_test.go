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

package builtin_test

import (
	"fmt"
	"os/exec"
	"strings"

	. "gopkg.in/check.v1"

	"github.com/snapcore/snapd/interfaces"
	"github.com/snapcore/snapd/interfaces/apparmor"
	"github.com/snapcore/snapd/interfaces/builtin"
	"github.com/snapcore/snapd/interfaces/dbus"
	"github.com/snapcore/snapd/snap"
	"github.com/snapcore/snapd/testutil"
)

type CupsPkHelperInterfaceSuite struct {
	testutil.BaseTest

	iface        interfaces.Interface
	slotInfo     *snap.SlotInfo
	slot         *interfaces.ConnectedSlot
	coreSlotInfo *snap.SlotInfo
	coreSlot     *interfaces.ConnectedSlot
}

var _ = Suite(&CupsPkHelperInterfaceSuite{
	iface: builtin.MustInterface("cups-pk-helper"),
})

const cupsPkHelperProducerYaml = `name: provider
version: 0
apps:
 app:
  slots: [cups-pk-helper]
`

const cupsPkHelperCoreYaml = `name: core
version: 0
type: os
slots:
  cups-pk-helper:
`

func (s *CupsPkHelperInterfaceSuite) SetUpTest(c *C) {
	s.slot, s.slotInfo = MockConnectedSlot(c, cupsPkHelperProducerYaml, nil, "cups-pk-helper")
	s.coreSlot, s.coreSlotInfo = MockConnectedSlot(c, cupsPkHelperCoreYaml, nil, "cups-pk-helper")
}

func (s *CupsPkHelperInterfaceSuite) TestName(c *C) {
	c.Assert(s.iface.Name(), Equals, "cups-pk-helper")
}

func (s *CupsPkHelperInterfaceSuite) TestSanitizeSlot(c *C) {
	c.Assert(interfaces.BeforePrepareSlot(s.iface, s.slotInfo), IsNil)
	c.Assert(interfaces.BeforePrepareSlot(s.iface, s.coreSlotInfo), IsNil)
}

func (s *CupsPkHelperInterfaceSuite) TestAppArmorSpec(c *C) {
	// permanent slot snippet carries the daemon recipe
	spec := apparmor.NewSpecification(s.slot.AppSet())
	c.Assert(spec.AddPermanentSlot(s.iface, s.slotInfo), IsNil)
	c.Assert(spec.SecurityTags(), DeepEquals, []string{"snap.provider.app"})
	snippet := spec.SnippetForTag("snap.provider.app")
	c.Assert(snippet, testutil.Contains, "#include <abstractions/dbus-strict>")
	c.Assert(snippet, testutil.Contains, `name="org.opensuse.CupsPkHelper.Mechanism",`)
	c.Assert(snippet, testutil.Contains, `member="{Request,Release}Name"`)
	c.Assert(snippet, testutil.Contains, `member="GetConnectionUnix{ProcessID,User}"`)
	c.Assert(snippet, testutil.Contains, "path=/org/freedesktop/DBus\n    interface=org.freedesktop.DBus.Properties\n    member=GetAll\n    peer=(name=org.freedesktop.DBus, label=unconfined),")
	c.Assert(snippet, testutil.Contains, "dbus (receive)\n    bus=system\n    path=/org/freedesktop/PolicyKit1/Authority\n    interface=org.freedesktop.PolicyKit1.Authority\n    member=Changed\n    peer=(label=unconfined),")
	// API calls are received from any peer (no peer label constraint)
	c.Assert(snippet, testutil.Contains, "dbus (receive)\n    bus=system\n    path=/\n    interface=org.opensuse.CupsPkHelper.Mechanism,")
	c.Assert(snippet, testutil.Contains, "dbus (receive)\n    bus=system\n    path=/\n    interface=org.freedesktop.DBus.Introspectable\n    member=Introspect,")
	c.Assert(snippet, testutil.Contains, "dbus (receive)\n    bus=system\n    path=/\n    interface=org.freedesktop.DBus.Peer\n    member=Ping,")
	c.Assert(snippet, testutil.Contains, "dbus (send)\n    bus=system\n    path=/,")
	c.Assert(snippet, testutil.Contains, "dbus (send)\n    bus=system\n    path=/\n    interface=org.freedesktop.DBus*,")

	// implicit system slots do not get the snippet
	spec = apparmor.NewSpecification(s.coreSlot.AppSet())
	c.Assert(spec.AddPermanentSlot(s.iface, s.coreSlotInfo), IsNil)
	c.Assert(spec.SecurityTags(), HasLen, 0)
}

func (s *CupsPkHelperInterfaceSuite) TestAppArmorParseSnippets(c *C) {
	parser, err := exec.LookPath("apparmor_parser")
	if err != nil {
		c.Skip("apparmor_parser not available")
	}

	parse := func(snippet string) error {
		profile := `#include <tunables/global>
@{SNAP_NAME}="provider"
@{SNAP_INSTANCE_NAME}="provider"
@{SNAP_INSTANCE_DESKTOP}="provider"
@{SNAP_COMMAND_NAME}="app"
@{SNAP_REVISION}="1"
@{PROFILE_DBUS}="snap_2eprovider_2eapp"
@{INSTALL_DIR}="/{,var/lib/snapd/}snap"
profile "snap.provider.app" flags=(attach_disconnected,mediate_deleted) {
` + snippet + `
}
`
		cmd := exec.Command(parser, "-QKS")
		cmd.Stdin = strings.NewReader(profile)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("apparmor_parser failed: %s", out)
		}
		return nil
	}

	spec := apparmor.NewSpecification(s.slot.AppSet())
	c.Assert(spec.AddPermanentSlot(s.iface, s.slotInfo), IsNil)
	c.Assert(parse(spec.SnippetForTag("snap.provider.app")), IsNil)
}

func (s *CupsPkHelperInterfaceSuite) TestDBusSpec(c *C) {
	// no dbus permanent-slot snippet comes from this interface (name
	// ownership and system bus policy are provided by the plain dbus
	// interface slot the provider snap declares alongside it)
	spec := dbus.NewSpecification(s.slot.AppSet())
	c.Assert(spec.AddPermanentSlot(s.iface, s.slotInfo), IsNil)
	c.Assert(spec.SecurityTags(), HasLen, 0)
}

func (s *CupsPkHelperInterfaceSuite) TestStaticInfo(c *C) {
	si := interfaces.StaticInfoOf(s.iface)
	c.Assert(si.ImplicitOnCore, Equals, false)
	c.Assert(si.ImplicitOnClassic, Equals, false)
	c.Assert(si.Summary, Equals, `allows operating as the cups-pk-helper printing administration service`)
	c.Assert(si.BaseDeclarationSlots, testutil.Contains, "cups-pk-helper")
	c.Assert(si.BaseDeclarationSlots, testutil.Contains, "deny-auto-connection: true")
}

func (s *CupsPkHelperInterfaceSuite) TestAutoConnect(c *C) {
	c.Assert(s.iface.AutoConnect(nil, nil), Equals, true)
}

func (s *CupsPkHelperInterfaceSuite) TestInterfaces(c *C) {
	c.Check(builtin.Interfaces(), testutil.DeepContains, s.iface)
}

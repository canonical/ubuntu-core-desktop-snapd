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
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	. "gopkg.in/check.v1"

	"github.com/snapcore/snapd/dirs"
	"github.com/snapcore/snapd/interfaces"
	"github.com/snapcore/snapd/interfaces/apparmor"
	"github.com/snapcore/snapd/interfaces/builtin"
	"github.com/snapcore/snapd/interfaces/dbus"
	"github.com/snapcore/snapd/interfaces/udev"
	"github.com/snapcore/snapd/snap"
	"github.com/snapcore/snapd/testutil"
)

type ColordInterfaceSuite struct {
	testutil.BaseTest

	iface                interfaces.Interface
	slotInfo             *snap.SlotInfo
	slot                 *interfaces.ConnectedSlot
	slotInfoWithUdevFile *snap.SlotInfo
	slotWithUdevFile     *interfaces.ConnectedSlot
	classicSlotInfo      *snap.SlotInfo
	classicSlot          *interfaces.ConnectedSlot
	plugInfo             *snap.PlugInfo
	plug                 *interfaces.ConnectedPlug
}

var _ = Suite(&ColordInterfaceSuite{
	iface: builtin.MustInterface("colord"),
})

const colordConsumerYaml = `name: consumer
version: 0
apps:
 app:
  plugs: [colord]
`

const colordConsumerTwoAppsYaml = `name: consumer
version: 0
apps:
 app1:
  plugs: [colord]
 app2:
  plugs: [colord]
 app3:
`

const colordProducerYaml = `name: producer
version: 0
apps:
 app:
  slots: [colord]
`

const colordProducerTwoAppsYaml = `name: producer
version: 0
apps:
 app1:
  slots: [colord]
 app2:
  slots: [colord]
`

const colordWithUdevFileProducerYaml = `name: producer
version: 0
slots:
  colord:
    interface: colord
    udev-file: usr/lib/udev/rules.d/69-colord.rules
apps:
 app:
  slots: [colord]
`

const colordWithUdevFileProducerYamlTemplate = `name: producer
version: 0
slots:
  colord:
    interface: colord
    udev-file: %s
apps:
 app:
  slots: [colord]
`

const colordCoreYaml = `name: core
version: 0
type: os
slots:
  colord:
`

func (s *ColordInterfaceSuite) SetUpTest(c *C) {
	dirs.SetRootDir(c.MkDir())
	s.AddCleanup(func() {
		dirs.SetRootDir("/")
	})

	s.plug, s.plugInfo = MockConnectedPlug(c, colordConsumerYaml, nil, "colord")
	s.slot, s.slotInfo = MockConnectedSlot(c, colordProducerYaml, nil, "colord")
	s.slotWithUdevFile, s.slotInfoWithUdevFile = MockConnectedSlot(c, colordWithUdevFileProducerYaml, nil, "colord")
	s.classicSlot, s.classicSlotInfo = MockConnectedSlot(c, colordCoreYaml, nil, "colord")

	producerDir := s.slotInfoWithUdevFile.Snap.MountDir()
	ruleFile := filepath.Join(producerDir, "usr/lib/udev/rules.d/69-colord.rules")
	c.Assert(os.MkdirAll(filepath.Dir(ruleFile), 0777), IsNil)
	err := os.WriteFile(ruleFile, []byte("# Test colord udev rules\nENV{COLORD_SENSOR_KIND}==\"*?\", ENV{COLOR_MEASUREMENT_DEVICE}=\"1\"\n"), 0777)
	c.Assert(err, IsNil)
}

func (s *ColordInterfaceSuite) TestName(c *C) {
	c.Assert(s.iface.Name(), Equals, "colord")
}

func (s *ColordInterfaceSuite) TestSanitizeSlot(c *C) {
	c.Assert(interfaces.BeforePrepareSlot(s.iface, s.slotInfo), IsNil)
	c.Assert(interfaces.BeforePrepareSlot(s.iface, s.slotInfoWithUdevFile), IsNil)
	c.Assert(interfaces.BeforePrepareSlot(s.iface, s.classicSlotInfo), IsNil)
}

func (s *ColordInterfaceSuite) TestSanitizePlug(c *C) {
	c.Assert(interfaces.BeforePreparePlug(s.iface, s.plugInfo), IsNil)
}

func (s *ColordInterfaceSuite) TestDBusSpec(c *C) {
	// no dbus permanent-slot snippet comes from this interface (name
	// ownership and system bus policy are provided by the plain dbus
	// interface slot the provider snap declares alongside it)
	spec := dbus.NewSpecification(s.slot.AppSet())
	c.Assert(spec.AddPermanentSlot(s.iface, s.slotInfo), IsNil)
	c.Assert(spec.SecurityTags(), HasLen, 0)
}

func (s *ColordInterfaceSuite) TestAppArmorSpec(c *C) {
	// The label uses short form when exactly one app is bound to the slot
	spec := apparmor.NewSpecification(s.plug.AppSet())
	c.Assert(spec.AddConnectedPlug(s.iface, s.plug, s.slot), IsNil)
	c.Assert(spec.SecurityTags(), DeepEquals, []string{"snap.consumer.app"})
	snippet := spec.SnippetForTag("snap.consumer.app")
	c.Assert(snippet, testutil.Contains, `peer=(label="snap.producer.app"),`)
	c.Assert(snippet, testutil.Contains, "member=\"Get{,All}\",")
	c.Assert(snippet, testutil.Contains, "interface=org.freedesktop.ColorManager*")
	c.Assert(snippet, testutil.Contains, "member=PropertiesChanged")
	c.Assert(snippet, testutil.Contains, "/usr/share/color/icc/** r,")
	c.Assert(snippet, testutil.Contains, "/var/lib/colord/icc/** r,")

	// The label glob when all apps are bound to the slot
	slot, _ := MockConnectedSlot(c, colordProducerTwoAppsYaml, nil, "colord")
	spec = apparmor.NewSpecification(s.plug.AppSet())
	c.Assert(spec.AddConnectedPlug(s.iface, s.plug, slot), IsNil)
	c.Assert(spec.SnippetForTag("snap.consumer.app"), testutil.Contains, `peer=(label="snap.producer.*"),`)

	// The label uses alternation when some, but not all, apps are bound
	// to the plug (app3 declares no plugs)
	plug, _ := MockConnectedPlug(c, colordConsumerTwoAppsYaml, nil, "colord")
	spec = apparmor.NewSpecification(s.slot.AppSet())
	c.Assert(spec.AddConnectedSlot(s.iface, plug, s.slot), IsNil)
	c.Assert(spec.SnippetForTag("snap.producer.app"), testutil.Contains, `peer=(label="snap.consumer{.app1,.app2}"),`)

	// permanent slot snippet carries the daemon recipe
	spec = apparmor.NewSpecification(s.slot.AppSet())
	c.Assert(spec.AddPermanentSlot(s.iface, s.slotInfo), IsNil)
	permanent := spec.SnippetForTag("snap.producer.app")
	c.Assert(permanent, testutil.Contains, `name="org.freedesktop.ColorManager",`)
	c.Assert(permanent, testutil.Contains, `member="GetConnectionUnix{ProcessID,User}"`)
	c.Assert(permanent, testutil.Contains, "path=/org/freedesktop/PolicyKit1/Authority")
	c.Assert(permanent, testutil.Contains, "dbus (receive)\n    bus=system\n    path=/org/freedesktop/ColorManager{,/**}\n    interface=org.freedesktop.ColorManager*,")
	c.Assert(permanent, testutil.Contains, "@{PROC}/[0-9]*/cgroup r,")
	c.Assert(permanent, testutil.Contains, "@{PROC}/[0-9]*/cmdline r,")
	c.Assert(permanent, testutil.Contains, "/run/systemd/sessions/ r,")
	c.Assert(permanent, testutil.Contains, "/run/systemd/sessions/*[0-9] rk,")
	c.Assert(permanent, testutil.Contains, "/run/systemd/seats/ r,")
	c.Assert(permanent, testutil.Contains, "/run/systemd/seats/* r,")
	c.Assert(permanent, testutil.Contains, "/var/lib/colord/** rwkl,")
	c.Assert(permanent, testutil.Contains, "/usr/share/color/icc/** r,")
	c.Assert(permanent, testutil.Contains, "/usr/share/colord/** r,")
	c.Assert(permanent, testutil.Contains, "/home/*/snap/*/common/.local/share/icc/** r,")
	c.Assert(permanent, testutil.Contains, "/home/*/.local/share/icc/** r,")
	c.Assert(permanent, testutil.Contains, "/usr/lib/**/colord-plugins/*.so mr,")
	c.Assert(permanent, testutil.Contains, "/usr/lib/**/colord-sensors/*.so mr,")

	// classic: the implicit system slot runs unconfined and contributes
	// no permanent slot snippet
	spec = apparmor.NewSpecification(s.plug.AppSet())
	c.Assert(spec.AddConnectedPlug(s.iface, s.plug, s.classicSlot), IsNil)
	classicPlug := spec.SnippetForTag("snap.consumer.app")
	c.Assert(classicPlug, testutil.Contains, `peer=(label=unconfined),`)

	spec = apparmor.NewSpecification(s.classicSlot.AppSet())
	c.Assert(spec.AddPermanentSlot(s.iface, s.classicSlotInfo), IsNil)
	c.Assert(spec.SecurityTags(), HasLen, 0)
	c.Assert(spec.AddConnectedSlot(s.iface, s.plug, s.classicSlot), IsNil)
	c.Assert(spec.SecurityTags(), HasLen, 0)
}

func (s *ColordInterfaceSuite) TestAppArmorParseSnippets(c *C) {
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

	// permanent slot snippet
	spec := apparmor.NewSpecification(s.slot.AppSet())
	c.Assert(spec.AddPermanentSlot(s.iface, s.slotInfo), IsNil)
	c.Assert(parse(spec.SnippetForTag("snap.producer.app")), IsNil)

	// connected plug snippet (producer label substituted)
	spec = apparmor.NewSpecification(s.plug.AppSet())
	c.Assert(spec.AddConnectedPlug(s.iface, s.plug, s.slot), IsNil)
	c.Assert(parse(spec.SnippetForTag("snap.consumer.app")), IsNil)

	// connected slot snippet
	spec = apparmor.NewSpecification(s.slot.AppSet())
	c.Assert(spec.AddConnectedSlot(s.iface, s.plug, s.slot), IsNil)
	c.Assert(parse(spec.SnippetForTag("snap.producer.app")), IsNil)
}

func (s *ColordInterfaceSuite) TestUDevSpecFile(c *C) {
	spec := udev.NewSpecification(s.slotWithUdevFile.AppSet())
	c.Assert(spec.AddPermanentSlot(s.iface, s.slotInfoWithUdevFile), IsNil)
	c.Assert(spec.Snippets(), HasLen, 1)
	c.Assert(spec.Snippets()[0], testutil.Contains, "# Test colord udev rules")
	c.Assert(spec.Snippets()[0], testutil.Contains, `ENV{COLORD_SENSOR_KIND}=="*?"`)
}

func (s *ColordInterfaceSuite) TestUDevSpecNoFile(c *C) {
	spec := udev.NewSpecification(s.slot.AppSet())
	c.Assert(spec.AddPermanentSlot(s.iface, s.slotInfo), IsNil)
	c.Assert(spec.Snippets(), HasLen, 0)
}

func (s *ColordInterfaceSuite) TestUDevSpecOnClassic(c *C) {
	spec := udev.NewSpecification(s.classicSlot.AppSet())
	c.Assert(spec.AddPermanentSlot(s.iface, s.classicSlotInfo), IsNil)
	c.Assert(spec.Snippets(), HasLen, 0)
}

func (s *ColordInterfaceSuite) TestUDevSpecFileEvilPathRel(c *C) {
	outsideFile := filepath.Join(dirs.GlobalRootDir, "outside")
	c.Assert(os.WriteFile(outsideFile, []byte(""), 0777), IsNil)
	producerDir := s.slotInfoWithUdevFile.Snap.MountDir()
	outsideFileRel, err := filepath.Rel(producerDir, outsideFile)
	c.Assert(err, IsNil)

	yaml := fmt.Sprintf(colordWithUdevFileProducerYamlTemplate, outsideFileRel)
	slot, slotInfo := MockConnectedSlot(c, yaml, nil, "colord")

	spec := udev.NewSpecification(slot.AppSet())
	c.Assert(spec.AddPermanentSlot(s.iface, slotInfo), ErrorMatches, "cannot resolve udev-file: invalid escaping path")
}

func (s *ColordInterfaceSuite) TestUDevSpecFileEvilAbsSymlink(c *C) {
	outsideFile := filepath.Join(dirs.GlobalRootDir, "outside")
	c.Assert(os.WriteFile(outsideFile, []byte(""), 0777), IsNil)
	producerDir := s.slotInfoWithUdevFile.Snap.MountDir()
	c.Assert(os.Symlink(outsideFile, filepath.Join(producerDir, "link")), IsNil)

	yaml := fmt.Sprintf(colordWithUdevFileProducerYamlTemplate, "link")
	slot, slotInfo := MockConnectedSlot(c, yaml, nil, "colord")

	spec := udev.NewSpecification(slot.AppSet())
	c.Assert(spec.AddPermanentSlot(s.iface, slotInfo), ErrorMatches, "cannot resolve udev-file: invalid absolute symlink")
}

func (s *ColordInterfaceSuite) TestUDevSpecFileDoesNotExist(c *C) {
	yaml := fmt.Sprintf(colordWithUdevFileProducerYamlTemplate, "non-existent")
	slot, slotInfo := MockConnectedSlot(c, yaml, nil, "colord")

	spec := udev.NewSpecification(slot.AppSet())
	c.Assert(spec.AddPermanentSlot(s.iface, slotInfo), ErrorMatches, "cannot resolve udev-file: .*")
}

func (s *ColordInterfaceSuite) TestUDevSpecFileCannotOpen(c *C) {
	producerDir := s.slotInfoWithUdevFile.Snap.MountDir()
	c.Assert(os.WriteFile(filepath.Join(producerDir, "non-readable"), []byte(""), 0222), IsNil)
	yaml := fmt.Sprintf(colordWithUdevFileProducerYamlTemplate, "non-readable")
	slot, slotInfo := MockConnectedSlot(c, yaml, nil, "colord")

	spec := udev.NewSpecification(slot.AppSet())
	c.Assert(spec.AddPermanentSlot(s.iface, slotInfo), ErrorMatches, "cannot open udev-file: .*")
}

func (s *ColordInterfaceSuite) TestStaticInfo(c *C) {
	si := interfaces.StaticInfoOf(s.iface)
	c.Assert(si.ImplicitOnCore, Equals, false)
	c.Assert(si.ImplicitOnClassic, Equals, true)
	c.Assert(si.Summary, Equals, `allows operating as or interacting with the colord color management service`)
	c.Assert(si.BaseDeclarationSlots, testutil.Contains, "colord")
	c.Assert(si.BaseDeclarationSlots, testutil.Contains, "deny-auto-connection")
}

func (s *ColordInterfaceSuite) TestAutoConnect(c *C) {
	c.Assert(s.iface.AutoConnect(s.plugInfo, s.slotInfo), Equals, true)
}

func (s *ColordInterfaceSuite) TestInterfaces(c *C) {
	c.Check(builtin.Interfaces(), testutil.DeepContains, s.iface)
}

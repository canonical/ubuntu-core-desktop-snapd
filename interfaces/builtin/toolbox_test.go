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
	"os/exec"
	"strings"

	. "gopkg.in/check.v1"

	"github.com/snapcore/snapd/interfaces"
	"github.com/snapcore/snapd/interfaces/apparmor"
	"github.com/snapcore/snapd/interfaces/builtin"
	"github.com/snapcore/snapd/interfaces/seccomp"
	"github.com/snapcore/snapd/snap"
	"github.com/snapcore/snapd/testutil"
)

type ToolboxInterfaceSuite struct {
	testutil.BaseTest

	iface    interfaces.Interface
	slotInfo *snap.SlotInfo
	slot     *interfaces.ConnectedSlot
	plugInfo *snap.PlugInfo
	plug     *interfaces.ConnectedPlug
}

var _ = Suite(&ToolboxInterfaceSuite{
	iface: builtin.MustInterface("toolbox"),
})

const toolboxConsumerYaml = `name: terminal
version: 0
apps:
 app:
  plugs: [toolbox]
`

const toolboxConsumerTwoAppsYaml = `name: terminal
version: 0
apps:
 app1:
  plugs: [toolbox]
 app2:
  plugs: [toolbox]
 app3:
`

const toolboxProducerYaml = `name: distrobox
version: 0
apps:
 toolboxd:
  slots: [toolbox]
`

const toolboxProducerTwoAppsYaml = `name: distrobox
version: 0
apps:
 app1:
  slots: [toolbox]
 app2:
  slots: [toolbox]
`

const toolboxProducerScopedYaml = `name: distrobox
version: 0
apps:
 toolboxd:
  slots: [toolbox]
 distrobox:
 seed-import:
`

func (s *ToolboxInterfaceSuite) SetUpTest(c *C) {
	s.plug, s.plugInfo = MockConnectedPlug(c, toolboxConsumerYaml, nil, "toolbox")
	s.slot, s.slotInfo = MockConnectedSlot(c, toolboxProducerYaml, nil, "toolbox")
}

func (s *ToolboxInterfaceSuite) TestName(c *C) {
	c.Assert(s.iface.Name(), Equals, "toolbox")
}

func (s *ToolboxInterfaceSuite) TestSanitizeSlot(c *C) {
	c.Assert(interfaces.BeforePrepareSlot(s.iface, s.slotInfo), IsNil)
}

func (s *ToolboxInterfaceSuite) TestSanitizePlug(c *C) {
	c.Assert(interfaces.BeforePreparePlug(s.iface, s.plugInfo), IsNil)
}

func (s *ToolboxInterfaceSuite) TestUsedSecuritySystems(c *C) {
	// connected plugs get AppArmor access to the slot socket and client
	apparmorSpec := apparmor.NewSpecification(s.plug.AppSet())
	err := apparmorSpec.AddConnectedPlug(s.iface, s.plug, s.slot)
	c.Assert(err, IsNil)
	c.Assert(apparmorSpec.SecurityTags(), DeepEquals, []string{"snap.terminal.app"})
	c.Assert(apparmorSpec.SnippetForTag("snap.terminal.app"), testutil.Contains, "owner /run/user/[0-9]*/snap.distrobox/toolbox.sock rw,")
	c.Assert(apparmorSpec.SnippetForTag("snap.terminal.app"), testutil.Contains, "/snap/distrobox/*/bin/toolbox-shell rix,")

	// connected slots get a peer-scoped AppArmor rule
	apparmorSpec = apparmor.NewSpecification(s.slot.AppSet())
	err = apparmorSpec.AddConnectedSlot(s.iface, s.plug, s.slot)
	c.Assert(err, IsNil)
	c.Assert(apparmorSpec.SecurityTags(), DeepEquals, []string{"snap.distrobox.toolboxd"})
	c.Assert(apparmorSpec.SnippetForTag("snap.distrobox.toolboxd"), testutil.Contains, `unix (accept, send, receive) type=stream peer=(label="snap.terminal.app"),`)

	// permanent slot AppArmor policy is scoped to the app bound to the
	// toolbox slot (toolboxd), which runs the filtered D-Bus proxy
	apparmorSpec = apparmor.NewSpecification(s.slot.AppSet())
	err = apparmorSpec.AddPermanentSlot(s.iface, s.slotInfo)
	c.Assert(err, IsNil)
	c.Assert(apparmorSpec.SecurityTags(), DeepEquals, []string{"snap.distrobox.toolboxd"})
	proxySnippet := apparmorSpec.SnippetForTag("snap.distrobox.toolboxd")
	for _, line := range []string{
		"owner /run/user/[0-9]*/bus rw,\n",
		"member={Hello,AddMatch,RemoveMatch,GetNameOwner,NameHasOwner,ListNames,ListActivatableNames,StartServiceByName,GetConnectionUnixProcessID,GetConnectionUnixUser,GetConnectionCredentials,GetId,RequestName,ReleaseName,ListQueuedOwners}\n",
		"member={NameOwnerChanged,NameAcquired,NameLost}\n",
		"peer=(name=org.freedesktop.DBus, label=unconfined),\n",
		"path=/org/freedesktop/Notifications\n    interface=org.freedesktop.Notifications\n    peer=(label=\"{snap.ubuntu-desktop-session.gnome-shell-notifications,snap.ubuntu-desktop-session.gnome-shell}\"),\n",
		"path=/org/freedesktop/Notifications\n    interface=org.freedesktop.DBus.Properties\n    peer=(label=\"{snap.ubuntu-desktop-session.gnome-shell-notifications,snap.ubuntu-desktop-session.gnome-shell}\"),\n",
		"path=/org/freedesktop/Notifications\n    interface=org.freedesktop.DBus.Introspectable\n    member=Introspect\n    peer=(label=\"{snap.ubuntu-desktop-session.gnome-shell-notifications,snap.ubuntu-desktop-session.gnome-shell}\"),\n",
		"path={/org/freedesktop/ScreenSaver,/ScreenSaver}\n    interface=org.freedesktop.ScreenSaver\n    peer=(label=snap.ubuntu-desktop-session.gsd-screensaver-proxy),\n",
		"path={/org/freedesktop/ScreenSaver,/ScreenSaver}\n    interface=org.freedesktop.DBus.Introspectable\n    member=Introspect\n    peer=(label=snap.ubuntu-desktop-session.gsd-screensaver-proxy),\n",
		"path={/org/gnome/ScreenSaver,/ScreenSaver}\n    interface=org.gnome.ScreenSaver\n    peer=(label=\"{snap.ubuntu-desktop-session.gnome-shell-screensaver,snap.ubuntu-desktop-session.gnome-shell}\"),\n",
		"path={/org/gnome/ScreenSaver,/ScreenSaver}\n    interface=org.freedesktop.DBus.Introspectable\n    member=Introspect\n    peer=(label=\"{snap.ubuntu-desktop-session.gnome-shell-screensaver,snap.ubuntu-desktop-session.gnome-shell}\"),\n",
		"path=/StatusNotifierWatcher\n    interface=org.kde.StatusNotifierWatcher\n    member=RegisterStatusNotifierItem\n    peer=(label=snap.ubuntu-desktop-session.gnome-shell),\n",
		"path=/StatusNotifierWatcher\n    interface=org.freedesktop.DBus.Introspectable\n    member=Introspect\n    peer=(label=snap.ubuntu-desktop-session.gnome-shell),\n",
		"path=/org/mpris/MediaPlayer2\n    interface=\"org.mpris.MediaPlayer2{,.*}\"\n    peer=(label=unconfined),\n",
		"path=/org/mpris/MediaPlayer2\n    interface=org.freedesktop.DBus.Introspectable\n    member=Introspect\n    peer=(label=unconfined),\n",
		"interface=org.gtk.Actions\n    member=DescribeAll\n    peer=(label=snap.ubuntu-desktop-session.gnome-shell),\n",
		"interface=org.freedesktop.DBus.Properties\n    member={Get,GetAll}\n    peer=(label=snap.ubuntu-desktop-session.gnome-shell),\n",
		"unix (accept, send, receive) type=stream peer=(label=snap.@SNAP_INSTANCE_NAME.*//container),\n",
	} {
		c.Assert(proxySnippet, testutil.Contains, line, Commentf("missing permanent slot rule: %q", line))
	}
	// Opt-in proxy --own bus name ownership is allowed only for the
	// toolbox slot app and still bound to the org.freedesktop.DBus peer.
	for _, ownership := range []string{"RequestName", "ReleaseName", "ListQueuedOwners"} {
		c.Assert(proxySnippet, testutil.Contains, ownership)
	}
	c.Assert(proxySnippet, testutil.Contains, "    peer=(name=org.freedesktop.DBus, label=unconfined),\n")
	// Session-bus bind permission is scoped to the toolbox slot app;
	// the system bus stays unbound.
	c.Assert(proxySnippet, testutil.Contains, "dbus (bind)\n    bus=session,\n")
	c.Assert(proxySnippet, Not(testutil.Contains), "bus=system")
	// No unconditional/broad session-bus dbus grant.
	for _, line := range strings.Split(proxySnippet, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "dbus," || trimmed == "dbus (send, receive)," || trimmed == "dbus (receive, send)," {
			c.Fatalf("unexpected broad dbus rule: %s", line)
		}
	}

	// Only the app bound to the slot gets the permanent policy, not the
	// other apps in the snap (distrobox, seed-import).
	scopedSlot, scopedSlotInfo := MockConnectedSlot(c, toolboxProducerScopedYaml, nil, "toolbox")
	c.Assert(scopedSlot, NotNil)
	apparmorSpec = apparmor.NewSpecification(scopedSlot.AppSet())
	err = apparmorSpec.AddPermanentSlot(s.iface, scopedSlotInfo)
	c.Assert(err, IsNil)
	c.Assert(apparmorSpec.SecurityTags(), DeepEquals, []string{"snap.distrobox.toolboxd"})
	c.Assert(apparmorSpec.SnippetForTag("snap.distrobox.distrobox"), Equals, "")
	c.Assert(apparmorSpec.SnippetForTag("snap.distrobox.seed-import"), Equals, "")

	// permanent slots get the socket syscalls in seccomp
	seccompSpec := seccomp.NewSpecification(s.slot.AppSet())
	err = seccompSpec.AddPermanentSlot(s.iface, s.slotInfo)
	c.Assert(err, IsNil)
	c.Assert(seccompSpec.SecurityTags(), DeepEquals, []string{"snap.distrobox.toolboxd"})
	snippet := seccompSpec.SnippetForTag("snap.distrobox.toolboxd")
	c.Assert(snippet, testutil.Contains, "\nbind\nlisten\naccept\naccept4\n")
}

func (s *ToolboxInterfaceSuite) TestAppArmorSpec(c *C) {
	// connected plug snippet has the concrete slot instance and app label
	spec := apparmor.NewSpecification(s.plug.AppSet())
	c.Assert(spec.AddConnectedPlug(s.iface, s.plug, s.slot), IsNil)
	c.Assert(spec.SecurityTags(), DeepEquals, []string{"snap.terminal.app"})
	snippet := spec.SnippetForTag("snap.terminal.app")
	c.Assert(snippet, testutil.Contains, "owner /run/user/[0-9]*/snap.distrobox/toolbox.sock rw,")
	c.Assert(snippet, testutil.Contains, "/snap/distrobox/*/bin/toolbox-shell rix,")
	c.Assert(snippet, testutil.Contains, `unix (connect, send, receive) type=stream peer=(label="snap.distrobox.toolboxd"),`)
	c.Assert(snippet, Not(testutil.Contains), "dbus (bind)")

	// parallel installations use the slot snap's instance name in both
	// the runtime socket path and the /snap mount path
	slot, _ := MockConnectedSlot(c, toolboxProducerYaml, nil, "toolbox")
	slot.AppSet().Info().InstanceKey = "work"
	spec = apparmor.NewSpecification(s.plug.AppSet())
	c.Assert(spec.AddConnectedPlug(s.iface, s.plug, slot), IsNil)
	snippet = spec.SnippetForTag("snap.terminal.app")
	c.Assert(snippet, testutil.Contains, "owner /run/user/[0-9]*/snap.distrobox_work/toolbox.sock rw,")
	c.Assert(snippet, testutil.Contains, "/snap/distrobox_work/*/bin/toolbox-shell rix,")
	c.Assert(snippet, testutil.Contains, `unix (connect, send, receive) type=stream peer=(label="snap.distrobox_work.toolboxd"),`)
	c.Assert(snippet, Not(testutil.Contains), "/snap/distrobox/*/bin/toolbox-shell")

	// the label glob when all apps are bound to the slot
	slot, _ = MockConnectedSlot(c, toolboxProducerTwoAppsYaml, nil, "toolbox")
	spec = apparmor.NewSpecification(s.plug.AppSet())
	c.Assert(spec.AddConnectedPlug(s.iface, s.plug, slot), IsNil)
	c.Assert(spec.SnippetForTag("snap.terminal.app"), testutil.Contains, `peer=(label="snap.distrobox.*"),`)

	// the label uses alternation when some, but not all, apps are bound
	// to the plug (app3 declares no plugs)
	plug, _ := MockConnectedPlug(c, toolboxConsumerTwoAppsYaml, nil, "toolbox")
	spec = apparmor.NewSpecification(s.slot.AppSet())
	c.Assert(spec.AddConnectedSlot(s.iface, plug, s.slot), IsNil)
	c.Assert(spec.SecurityTags(), DeepEquals, []string{"snap.distrobox.toolboxd"})
	c.Assert(spec.SnippetForTag("snap.distrobox.toolboxd"), testutil.Contains, `unix (accept, send, receive) type=stream peer=(label="snap.terminal{.app1,.app2}"),`)
}

func (s *ToolboxInterfaceSuite) TestAppArmorParsePermanentSlotProxyProfile(c *C) {
	parser, err := exec.LookPath("apparmor_parser")
	if err != nil {
		c.Skip("apparmor_parser not available")
	}

	apparmorSpec := apparmor.NewSpecification(s.slot.AppSet())
	c.Assert(apparmorSpec.AddPermanentSlot(s.iface, s.slotInfo), IsNil)
	snippet := apparmorSpec.SnippetForTag("snap.distrobox.toolboxd")

	profile := `#include <tunables/global>
@{SNAP_NAME}="distrobox"
@{SNAP_INSTANCE_NAME}="distrobox"
@{SNAP_INSTANCE_DESKTOP}="distrobox"
@{SNAP_COMMAND_NAME}="toolboxd"
@{SNAP_REVISION}="1"
@{PROFILE_DBUS}="snap_2edistrobox_2etoolboxd"
@{INSTALL_DIR}="/{,var/lib/snapd/}snap"
profile "snap.distrobox.toolboxd" flags=(attach_disconnected,mediate_deleted) {
` + snippet + `
}
`
	cmd := exec.Command(parser, "-QKS")
	cmd.Stdin = strings.NewReader(profile)
	out, err := cmd.CombinedOutput()
	c.Assert(err, IsNil, Commentf("apparmor_parser failed: %s", out))
}

func (s *ToolboxInterfaceSuite) TestStaticInfo(c *C) {
	si := interfaces.StaticInfoOf(s.iface)
	c.Assert(si.ImplicitOnCore, Equals, false)
	c.Assert(si.ImplicitOnClassic, Equals, false)
	c.Assert(si.Summary, Equals, `allows connecting to the toolbox daemon and running its shell client`)
	c.Assert(si.BaseDeclarationSlots, testutil.Contains, "toolbox")
	c.Assert(si.BaseDeclarationSlots, testutil.Contains, "slot-snap-type:")
	c.Assert(si.BaseDeclarationSlots, testutil.Contains, "- app")
	c.Assert(si.BaseDeclarationSlots, testutil.Contains, "deny-auto-connection: true")
	c.Assert(si.BaseDeclarationPlugs, Equals, "")
}

func (s *ToolboxInterfaceSuite) TestAutoConnect(c *C) {
	// the declarations decide; deny-auto-connection blocks this pair
	c.Assert(s.iface.AutoConnect(s.plugInfo, s.slotInfo), Equals, true)
}

func (s *ToolboxInterfaceSuite) TestInterfaces(c *C) {
	c.Check(builtin.Interfaces(), testutil.DeepContains, s.iface)
}

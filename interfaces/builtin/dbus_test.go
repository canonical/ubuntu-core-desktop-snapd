// -*- Mode: Go; indent-tabs-mode: t -*-

/*
 * Copyright (C) 2016 Canonical Ltd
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
	"github.com/snapcore/snapd/interfaces/dbus"
	"github.com/snapcore/snapd/interfaces/seccomp"
	"github.com/snapcore/snapd/release"
	"github.com/snapcore/snapd/snap"
	"github.com/snapcore/snapd/snap/snaptest"
	"github.com/snapcore/snapd/testutil"
)

type DbusInterfaceSuite struct {
	testutil.BaseTest
	iface interfaces.Interface

	snapInfo *snap.Info

	sessionPlugInfo          *snap.PlugInfo
	sessionPlug              *interfaces.ConnectedPlug
	systemPlugInfo           *snap.PlugInfo
	systemPlug               *interfaces.ConnectedPlug
	connectedSessionPlugInfo *snap.PlugInfo
	connectedSessionPlug     *interfaces.ConnectedPlug
	connectedSystemPlugInfo  *snap.PlugInfo
	connectedSystemPlug      *interfaces.ConnectedPlug

	sessionSlotInfo          *snap.SlotInfo
	sessionSlot              *interfaces.ConnectedSlot
	systemSlotInfo           *snap.SlotInfo
	systemSlot               *interfaces.ConnectedSlot
	connectedSessionSlotInfo *snap.SlotInfo
	connectedSessionSlot     *interfaces.ConnectedSlot
	connectedSystemSlotInfo  *snap.SlotInfo
	connectedSystemSlot      *interfaces.ConnectedSlot
}

var _ = Suite(&DbusInterfaceSuite{
	iface: builtin.MustInterface("dbus"),
})

func (s *DbusInterfaceSuite) SetUpSuite(c *C) {
	s.snapInfo = snaptest.MockInfo(c, `
name: test-dbus
version: 0
slots:
  test-session-slot:
    interface: dbus
    bus: session
    name: org.test-session-slot
  test-system-slot:
    interface: dbus
    bus: system
    name: org.test-system-slot
  test-system-connected-slot:
    interface: dbus
    bus: system
    name: org.test-system-connected
  test-session-connected-slot:
    interface: dbus
    bus: session
    name: org.test-session-connected

plugs:
  test-session-plug:
    interface: dbus
    bus: session
    name: org.test-session-plug
  test-system-plug:
    interface: dbus
    bus: system
    name: org.test-system-plug
  test-system-connected-plug:
    interface: dbus
    bus: system
    name: org.test-system-connected
  test-session-connected-plug:
    interface: dbus
    bus: session
    name: org.test-session-connected

apps:
  test-session-provider:
    slots:
    - test-session-slot
  test-system-provider:
    slots:
    - test-system-slot
  test-session-consumer:
    plugs:
    - test-session-plug
  test-system-consumer:
    plugs:
    - test-system-plug
`, nil)
}

func (s *DbusInterfaceSuite) SetUpTest(c *C) {
	appSet, err := interfaces.NewSnapAppSet(s.snapInfo, nil)
	c.Assert(err, IsNil)

	s.sessionSlotInfo = s.snapInfo.Slots["test-session-slot"]
	s.sessionSlot = interfaces.NewConnectedSlot(s.sessionSlotInfo, appSet, nil, nil)
	s.systemSlotInfo = s.snapInfo.Slots["test-system-slot"]
	s.systemSlot = interfaces.NewConnectedSlot(s.systemSlotInfo, appSet, nil, nil)
	s.connectedSessionSlotInfo = s.snapInfo.Slots["test-session-connected-slot"]
	s.connectedSessionSlot = interfaces.NewConnectedSlot(s.connectedSessionSlotInfo, appSet, nil, nil)
	s.connectedSystemSlotInfo = s.snapInfo.Slots["test-system-connected-slot"]
	s.connectedSystemSlot = interfaces.NewConnectedSlot(s.connectedSystemSlotInfo, appSet, nil, nil)

	s.sessionPlugInfo = s.snapInfo.Plugs["test-session-plug"]
	s.sessionPlug = interfaces.NewConnectedPlug(s.sessionPlugInfo, appSet, nil, nil)
	s.systemPlugInfo = s.snapInfo.Plugs["test-system-plug"]
	s.systemPlug = interfaces.NewConnectedPlug(s.systemPlugInfo, appSet, nil, nil)
	s.connectedSessionPlugInfo = s.snapInfo.Plugs["test-session-connected-plug"]
	s.connectedSessionPlug = interfaces.NewConnectedPlug(s.connectedSessionPlugInfo, appSet, nil, nil)
	s.connectedSystemPlugInfo = s.snapInfo.Plugs["test-system-connected-plug"]
	s.connectedSystemPlug = interfaces.NewConnectedPlug(s.connectedSystemPlugInfo, appSet, nil, nil)
}

func (s *DbusInterfaceSuite) TestName(c *C) {
	c.Assert(s.iface.Name(), Equals, "dbus")
}

func (s *DbusInterfaceSuite) TestValidSessionBusName(c *C) {
	var mockSnapYaml = `name: dbus-snap
version: 1.0
slots:
 dbus-slot:
  interface: dbus
  bus: session
  name: org.dbus-snap.session-a
`

	info := snaptest.MockInfo(c, mockSnapYaml, nil)

	slot := info.Slots["dbus-slot"]
	c.Assert(interfaces.BeforePrepareSlot(s.iface, slot), IsNil)
}

func (s *DbusInterfaceSuite) TestValidSystemBusName(c *C) {
	var mockSnapYaml = `name: dbus-snap
version: 1.0
slots:
 dbus-slot:
  interface: dbus
  bus: system
  name: org.dbus-snap.system-a
`

	info := snaptest.MockInfo(c, mockSnapYaml, nil)

	slot := info.Slots["dbus-slot"]
	c.Assert(interfaces.BeforePrepareSlot(s.iface, slot), IsNil)
}

func (s *DbusInterfaceSuite) TestValidFullBusName(c *C) {
	var mockSnapYaml = `name: dbus-snap
version: 1.0
slots:
 dbus-slot:
  interface: dbus
  bus: system
  name: org.dbus-snap.foo.bar.baz.n0rf_qux
`

	info := snaptest.MockInfo(c, mockSnapYaml, nil)

	slot := info.Slots["dbus-slot"]
	c.Assert(interfaces.BeforePrepareSlot(s.iface, slot), IsNil)
}

func (s *DbusInterfaceSuite) TestNonexistentBusName(c *C) {
	var mockSnapYaml = `name: dbus-snap
version: 1.0
slots:
 dbus-slot:
  interface: dbus
  bus: nonexistent
  name: org.dbus-snap
`

	info := snaptest.MockInfo(c, mockSnapYaml, nil)

	slot := info.Slots["dbus-slot"]
	c.Assert(interfaces.BeforePrepareSlot(s.iface, slot), ErrorMatches, "bus 'nonexistent' must be one of 'session' or 'system'")
}

// If this test is failing, be sure to verify the AppArmor rules for binding to
// a well-known name to avoid overlaps.
func (s *DbusInterfaceSuite) TestInvalidBusNameEndsWithDashInt(c *C) {
	var mockSnapYaml = `name: dbus-snap
version: 1.0
slots:
 dbus-slot:
  interface: dbus
  bus: session
  name: org.dbus-snap.session-12345
`

	info := snaptest.MockInfo(c, mockSnapYaml, nil)

	slot := info.Slots["dbus-slot"]
	c.Assert(interfaces.BeforePrepareSlot(s.iface, slot), ErrorMatches, "DBus bus name must not end with -NUMBER")
}

func (s *DbusInterfaceSuite) TestSanitizeSlotSystem(c *C) {
	var mockSnapYaml = `name: dbus-snap
version: 1.0
slots:
 dbus-slot:
  interface: dbus
  bus: system
  name: org.dbus-snap.system
`

	info := snaptest.MockInfo(c, mockSnapYaml, nil)

	slot := info.Slots["dbus-slot"]
	c.Assert(interfaces.BeforePrepareSlot(s.iface, slot), IsNil)
}

func (s *DbusInterfaceSuite) TestSanitizeSlotSession(c *C) {
	var mockSnapYaml = `name: dbus-snap
version: 1.0
slots:
 dbus-slot:
  interface: dbus
  bus: session
  name: org.dbus-snap.session
`

	info := snaptest.MockInfo(c, mockSnapYaml, nil)

	slot := info.Slots["dbus-slot"]
	c.Assert(interfaces.BeforePrepareSlot(s.iface, slot), IsNil)
}

func (s *DbusInterfaceSuite) TestSanitizePlugSystem(c *C) {
	var mockSnapYaml = `name: dbus-snap
version: 1.0
plugs:
 dbus-plug:
  interface: dbus
  bus: system
  name: org.dbus-snap.system
`

	info := snaptest.MockInfo(c, mockSnapYaml, nil)

	plug := info.Plugs["dbus-plug"]
	c.Assert(interfaces.BeforePreparePlug(s.iface, plug), IsNil)
}

func (s *DbusInterfaceSuite) TestSanitizePlugSession(c *C) {
	var mockSnapYaml = `name: dbus-snap
version: 1.0
plugs:
 dbus-plug:
  interface: dbus
  bus: session
  name: org.dbus-snap.session
`

	info := snaptest.MockInfo(c, mockSnapYaml, nil)

	plug := info.Plugs["dbus-plug"]
	c.Assert(interfaces.BeforePreparePlug(s.iface, plug), IsNil)
}

func (s *DbusInterfaceSuite) TestPermanentSlotAppArmorSession(c *C) {
	apparmorSpec := apparmor.NewSpecification(s.sessionSlot.AppSet())
	err := apparmorSpec.AddPermanentSlot(s.iface, s.sessionSlotInfo)
	c.Assert(err, IsNil)
	c.Assert(apparmorSpec.SecurityTags(), DeepEquals, []string{"snap.test-dbus.test-session-provider"})
	snippet := apparmorSpec.SnippetForTag("snap.test-dbus.test-session-provider")

	// verify abstraction rule
	c.Check(snippet, testutil.Contains, "#include <abstractions/dbus-session-strict>\n")

	// verify shared permanent slot policy
	c.Check(snippet, testutil.Contains, "dbus (send)\n    bus=session\n    path=/org/freedesktop/DBus\n    interface=org.freedesktop.DBus\n    member=\"{Request,Release}Name\"\n    peer=(name=org.freedesktop.DBus, label=unconfined),\n")
	c.Check(snippet, testutil.Contains, "dbus (send)\n    bus=session\n    path={/,/org/freedesktop/DBus}\n    interface=org.freedesktop.DBus\n    member=\"GetConnectionUnix{ProcessID,User}\"\n    peer=(name=org.freedesktop.DBus, label=unconfined),\n")
	c.Check(snippet, testutil.Contains, "dbus (send)\n    bus=session\n    path={/,/org/freedesktop/DBus}\n    interface=org.freedesktop.DBus\n    member={ListNames,ListActivatableNames}\n    peer=(name=org.freedesktop.DBus, label=unconfined),\n")

	// verify individual bind rules
	c.Check(snippet, testutil.Contains, "dbus (bind)\n    bus=session\n    name=org.test-session-slot,\n")
	c.Check(snippet, testutil.Contains, "dbus (bind)\n    bus=session\n    name=\"org.test-session-slot.*\",\n")

	// verify individual path in rules
	c.Check(snippet, testutil.Contains, "path=\"/org/test-session-slot{,/**}\"\n")

	// verify interface in rule
	c.Check(snippet, testutil.Contains, "interface=\"org.test-session-slot{,.*}\"\n")
}

func (s *DbusInterfaceSuite) TestPermanentSlotAppArmorSessionNative(c *C) {
	restore := release.MockOnClassic(false)
	defer restore()

	apparmorSpec := apparmor.NewSpecification(s.sessionSlot.AppSet())
	err := apparmorSpec.AddPermanentSlot(s.iface, s.sessionSlotInfo)
	c.Assert(err, IsNil)
	c.Assert(apparmorSpec.SecurityTags(), DeepEquals, []string{"snap.test-dbus.test-session-provider"})

	// verify classic rule not present
	c.Check(apparmorSpec.SnippetForTag("snap.test-dbus.test-session-provider"), Not(testutil.Contains), "# allow us to respond to unconfined clients via \"org.test-session-slot{,.*}\"\n")
}

func (s *DbusInterfaceSuite) TestPermanentSlotAppArmorSessionClassic(c *C) {
	restore := release.MockOnClassic(true)
	defer restore()

	apparmorSpec := apparmor.NewSpecification(s.sessionSlot.AppSet())
	err := apparmorSpec.AddPermanentSlot(s.iface, s.sessionSlotInfo)
	c.Assert(err, IsNil)
	c.Assert(apparmorSpec.SecurityTags(), DeepEquals, []string{"snap.test-dbus.test-session-provider"})

	// verify classic rule
	c.Check(apparmorSpec.SnippetForTag("snap.test-dbus.test-session-provider"), testutil.Contains, "# allow us to respond to unconfined clients via \"org.test-session-slot{,.*}\"\n")
}

func (s *DbusInterfaceSuite) TestPermanentSlotAppArmorSystem(c *C) {
	apparmorSpec := apparmor.NewSpecification(s.systemSlot.AppSet())
	err := apparmorSpec.AddPermanentSlot(s.iface, s.systemSlotInfo)
	c.Assert(err, IsNil)
	c.Assert(apparmorSpec.SecurityTags(), DeepEquals, []string{"snap.test-dbus.test-system-provider"})
	snippet := apparmorSpec.SnippetForTag("snap.test-dbus.test-system-provider")

	// verify abstraction rule
	c.Check(snippet, testutil.Contains, "#include <abstractions/dbus-strict>\n")

	// verify shared permanent slot policy
	c.Check(snippet, testutil.Contains, "dbus (send)\n    bus=system\n    path={/,/org/freedesktop/DBus}\n    interface=org.freedesktop.DBus\n    member=\"GetConnectionUnix{ProcessID,User}\"\n    peer=(name=org.freedesktop.DBus, label=unconfined),\n")

	// verify bind rule
	c.Check(snippet, testutil.Contains, "dbus (bind)\n    bus=system\n    name=org.test-system-slot,\n")
	c.Check(snippet, testutil.Contains, "dbus (bind)\n    bus=system\n    name=\"org.test-system-slot.*\",\n")

	// verify path in rule
	c.Check(snippet, testutil.Contains, "path=\"/org/test-system-slot{,/**}\"\n")

	// verify interface in rule
	c.Check(snippet, testutil.Contains, "interface=\"org.test-system-slot{,.*}\"\n")

	// verify dbus-daemon introspection rule
	c.Check(snippet, testutil.Contains, "dbus (send)\n    bus=system\n    interface=org.freedesktop.DBus.Introspectable\n    member=Introspect\n    peer=(name=org.freedesktop.DBus, label=unconfined),\n")
}

func (s *DbusInterfaceSuite) TestPermanentSlotAppArmorSessionProxyReceiver(c *C) {
	restore := release.MockOnClassic(false)
	defer restore()

	const proxyProviderYaml = `name: session
version: 0
apps:
  provider:
    slots: [notifications, gnome-screensaver, freedesktop-screensaver, status-notifier, system-notifications, other-session]
slots:
  notifications:
    interface: dbus
    bus: session
    name: org.freedesktop.Notifications
  gnome-screensaver:
    interface: dbus
    bus: session
    name: org.gnome.ScreenSaver
  freedesktop-screensaver:
    interface: dbus
    bus: session
    name: org.freedesktop.ScreenSaver
  status-notifier:
    interface: dbus
    bus: session
    name: org.kde.StatusNotifierWatcher
  system-notifications:
    interface: dbus
    bus: system
    name: org.freedesktop.Notifications
  other-session:
    interface: dbus
    bus: session
    name: org.example.Other
`
	info := snaptest.MockInfo(c, proxyProviderYaml, nil)
	appSet, err := interfaces.NewSnapAppSet(info, nil)
	c.Assert(err, IsNil)

	snippetFor := func(slotName string) string {
		spec := apparmor.NewSpecification(appSet)
		c.Assert(spec.AddPermanentSlot(s.iface, info.Slots[slotName]), IsNil)
		return spec.SnippetForTag("snap.session.provider")
	}

	notifications := snippetFor("notifications")
	c.Assert(notifications, testutil.Contains, "dbus (receive, send)\n    bus=session\n    path=\"/org/freedesktop/Notifications{,/**}\"\n    interface=\"org.freedesktop.Notifications{,.*}\"\n    peer=(label=snap.distrobox.toolboxd),\n")
	c.Assert(notifications, testutil.Contains, "dbus (receive, send)\n    bus=session\n    path=\"/org/freedesktop/Notifications{,/**}\"\n    interface=org.freedesktop.DBus.Properties\n    peer=(label=snap.distrobox.toolboxd),\n")
	c.Assert(notifications, testutil.Contains, "dbus (receive, send)\n    bus=session\n    path=\"/org/freedesktop/Notifications{,/**}\"\n    interface=org.freedesktop.DBus.Introspectable\n    member=Introspect\n    peer=(label=snap.distrobox.toolboxd),\n")

	gnomeScreenSaver := snippetFor("gnome-screensaver")
	c.Assert(gnomeScreenSaver, testutil.Contains, "path=\"/org/gnome/ScreenSaver{,/**}\"\n    interface=\"org.gnome.ScreenSaver{,.*}\"\n    peer=(label=snap.distrobox.toolboxd),\n")
	c.Assert(gnomeScreenSaver, testutil.Contains, "path=\"/org/gnome/ScreenSaver{,/**}\"\n    interface=org.freedesktop.DBus.Properties\n    peer=(label=snap.distrobox.toolboxd),\n")
	c.Assert(gnomeScreenSaver, testutil.Contains, "path=\"/org/gnome/ScreenSaver{,/**}\"\n    interface=org.freedesktop.DBus.Introspectable\n    member=Introspect\n    peer=(label=snap.distrobox.toolboxd),\n")

	freedesktopScreenSaver := snippetFor("freedesktop-screensaver")
	c.Assert(freedesktopScreenSaver, testutil.Contains, "path=\"/org/freedesktop/ScreenSaver{,/**}\"\n    interface=\"org.freedesktop.ScreenSaver{,.*}\"\n    peer=(label=snap.distrobox.toolboxd),\n")
	c.Assert(freedesktopScreenSaver, testutil.Contains, "dbus (receive, send)\n    bus=session\n    path=/ScreenSaver\n    interface=org.freedesktop.ScreenSaver\n    peer=(label=snap.distrobox.toolboxd),\n")
	c.Assert(freedesktopScreenSaver, testutil.Contains, "dbus (receive, send)\n    bus=session\n    path=/ScreenSaver\n    interface=org.freedesktop.DBus.Properties\n    peer=(label=snap.distrobox.toolboxd),\n")
	c.Assert(freedesktopScreenSaver, testutil.Contains, "dbus (receive, send)\n    bus=session\n    path=/ScreenSaver\n    interface=org.freedesktop.DBus.Introspectable\n    member=Introspect\n    peer=(label=snap.distrobox.toolboxd),\n")

	statusNotifier := snippetFor("status-notifier")
	c.Assert(statusNotifier, testutil.Contains, "dbus (receive, send)\n    bus=session\n    path=/StatusNotifierWatcher\n    interface=org.kde.StatusNotifierWatcher\n    peer=(label=snap.distrobox.toolboxd),\n")
	c.Assert(statusNotifier, testutil.Contains, "dbus (receive, send)\n    bus=session\n    path=/StatusNotifierWatcher\n    interface=org.freedesktop.DBus.Properties\n    peer=(label=snap.distrobox.toolboxd),\n")
	c.Assert(statusNotifier, testutil.Contains, "dbus (receive, send)\n    bus=session\n    path=/StatusNotifierWatcher\n    interface=org.freedesktop.DBus.Introspectable\n    member=Introspect\n    peer=(label=snap.distrobox.toolboxd),\n")

	// The receiver rule is session-bus only and limited to allowlisted
	// services.
	systemNotifications := snippetFor("system-notifications")
	c.Assert(systemNotifications, Not(testutil.Contains), "snap.distrobox.toolboxd")
	otherSession := snippetFor("other-session")
	c.Assert(otherSession, Not(testutil.Contains), "snap.distrobox.toolboxd")
}

func (s *DbusInterfaceSuite) TestPermanentSlotAppArmorSessionProxyReceiverParse(c *C) {
	parser, err := exec.LookPath("apparmor_parser")
	if err != nil {
		c.Skip("apparmor_parser not available")
	}
	restore := release.MockOnClassic(false)
	defer restore()

	const yaml = `name: session
version: 0
apps:
  provider:
    slots: [notifications, gnome-screensaver, freedesktop-screensaver, status-notifier]
slots:
  notifications:
    interface: dbus
    bus: session
    name: org.freedesktop.Notifications
  gnome-screensaver:
    interface: dbus
    bus: session
    name: org.gnome.ScreenSaver
  freedesktop-screensaver:
    interface: dbus
    bus: session
    name: org.freedesktop.ScreenSaver
  status-notifier:
    interface: dbus
    bus: session
    name: org.kde.StatusNotifierWatcher
`
	info := snaptest.MockInfo(c, yaml, nil)
	appSet, err := interfaces.NewSnapAppSet(info, nil)
	c.Assert(err, IsNil)
	spec := apparmor.NewSpecification(appSet)
	for _, slotName := range []string{"notifications", "gnome-screensaver", "freedesktop-screensaver", "status-notifier"} {
		c.Assert(spec.AddPermanentSlot(s.iface, info.Slots[slotName]), IsNil)
	}
	snippet := spec.SnippetForTag("snap.session.provider")

	profile := `#include <tunables/global>
@{SNAP_NAME}="session"
@{SNAP_INSTANCE_NAME}="session"
@{SNAP_INSTANCE_DESKTOP}="session"
@{SNAP_COMMAND_NAME}="provider"
@{SNAP_REVISION}="1"
@{PROFILE_DBUS}="snap_2esession_2eprovider"
@{INSTALL_DIR}="/{,var/lib/snapd/}snap"
profile "snap.session.provider" flags=(attach_disconnected,mediate_deleted) {
` + snippet + `
}
`
	cmd := exec.Command(parser, "-QKS")
	cmd.Stdin = strings.NewReader(profile)
	out, err := cmd.CombinedOutput()
	c.Assert(err, IsNil, Commentf("apparmor_parser failed: %s", out))
}

func (s *DbusInterfaceSuite) TestPermanentSlotDBusSession(c *C) {
	dbusSpec := dbus.NewSpecification(s.sessionSlot.AppSet())
	err := dbusSpec.AddPermanentSlot(s.iface, s.sessionSlotInfo)
	c.Assert(err, IsNil)
	c.Assert(dbusSpec.SecurityTags(), HasLen, 0)
}

func (s *DbusInterfaceSuite) TestPermanentSlotDBusSystem(c *C) {
	dbusSpec := dbus.NewSpecification(s.systemSlot.AppSet())
	err := dbusSpec.AddPermanentSlot(s.iface, s.systemSlotInfo)
	c.Assert(err, IsNil)
	c.Assert(dbusSpec.SecurityTags(), DeepEquals, []string{"snap.test-dbus.test-system-provider"})
	snippet := dbusSpec.SnippetForTag("snap.test-dbus.test-system-provider")
	c.Check(snippet, testutil.Contains, "<policy user=\"root\">\n    <allow own=\"org.test-system-slot\"/>")
	c.Check(snippet, testutil.Contains, "<policy context=\"default\">\n    <allow send_destination=\"org.test-system-slot\"/>")
}

func (s *DbusInterfaceSuite) TestPermanentSlotSecCompSystem(c *C) {
	seccompSpec := seccomp.NewSpecification(s.systemSlot.AppSet())
	err := seccompSpec.AddPermanentSlot(s.iface, s.systemSlotInfo)
	c.Assert(err, IsNil)
	c.Assert(seccompSpec.SecurityTags(), DeepEquals, []string{"snap.test-dbus.test-system-provider"})
	snippet := seccompSpec.SnippetForTag("snap.test-dbus.test-system-provider")
	c.Check(snippet, testutil.Contains, "listen\naccept\naccept4\n")
}

func (s *DbusInterfaceSuite) TestPermanentSlotSecCompSession(c *C) {
	seccompSpec := seccomp.NewSpecification(s.sessionSlot.AppSet())
	err := seccompSpec.AddPermanentSlot(s.iface, s.sessionSlotInfo)
	c.Assert(err, IsNil)
	c.Assert(seccompSpec.SecurityTags(), DeepEquals, []string{"snap.test-dbus.test-session-provider"})
	snippet := seccompSpec.SnippetForTag("snap.test-dbus.test-session-provider")
	c.Check(snippet, testutil.Contains, "listen\naccept\naccept4\n")
}

func (s *DbusInterfaceSuite) TestConnectedSlotAppArmorSession(c *C) {
	apparmorSpec := apparmor.NewSpecification(s.connectedSessionSlot.AppSet())
	err := apparmorSpec.AddConnectedSlot(s.iface, s.connectedSessionPlug, s.connectedSessionSlot)
	c.Assert(err, IsNil)
	c.Assert(apparmorSpec.SecurityTags(), DeepEquals, []string{"snap.test-dbus.test-session-consumer", "snap.test-dbus.test-session-provider", "snap.test-dbus.test-system-consumer", "snap.test-dbus.test-system-provider"})
	snippet := apparmorSpec.SnippetForTag("snap.test-dbus.test-session-provider")

	// verify introspectable rule
	c.Check(snippet, testutil.Contains, "dbus (receive)\n    bus=session\n    interface=org.freedesktop.DBus.Introspectable\n    member=Introspect\n    peer=(label=\"snap.test-dbus.*\"),\n")

	// verify bind rule not present
	c.Check(snippet, Not(testutil.Contains), "dbus (bind)")

	// verify individual path in rules
	c.Check(snippet, testutil.Contains, "path=\"/org/test-session-connected{,/**}\"\n")

	// verify interface in rule
	c.Check(snippet, testutil.Contains, "interface=\"org.test-session-connected{,.*}\"\n")

	// session-bus slots carry the unconfined-peer receive rules
	// (session-bus only). Confined peers keep the two-sided check:
	// the generic connected-slot snippet must NOT admit them
	// interface-wide — interfaces that need a confined-client surface
	// carry their own scoped receive rule (the accessibility-provider
	// slot's GetAddress rule is that case)
	c.Check(snippet, testutil.Contains, "dbus (receive)\n    bus=session\n    interface=org.freedesktop.DBus.Introspectable\n    member=Introspect\n    peer=(label=unconfined),\n")
	c.Check(snippet, testutil.Contains, "dbus (receive)\n    bus=session\n    interface=\"org.test-session-connected{,.*}\"\n    peer=(label=unconfined),\n")
	c.Check(snippet, testutil.Contains, "dbus (receive)\n    bus=session\n    path=\"/org/test-session-connected{,/**}\"\n    peer=(label=unconfined),\n")
	// no confined-peer receive of any shape on the generic slot snippet
	// (receive-only, interface-scoped, or path-scoped)
	c.Check(snippet, Not(testutil.Contains), "peer=(label=snap.*),")
	c.Check(snippet, Not(testutil.Contains), `peer=(label="{snap.*,unconfined}"),`)
	c.Check(snippet, Not(testutil.Contains), "name=org.test-session-connected\n    peer=")
	c.Check(snippet, Not(testutil.Contains), `peer=(label="{snap.*}"),`)
	c.Check(snippet, Not(testutil.Contains), "dbus (receive, send)\n    bus=session\n    interface=\"org.test-session-connected{,.*}\"\n    peer=(label=snap.*),")
	// unconfined peers are receive-only, same as the classic
	// permanent-slot block
	c.Check(snippet, Not(testutil.Contains), "dbus (receive, send)\n    bus=session\n    interface=\"org.test-session-connected{,.*}\"\n    peer=(label=unconfined),\n")
}

func (s *DbusInterfaceSuite) TestConnectedSlotAppArmorSystem(c *C) {
	apparmorSpec := apparmor.NewSpecification(s.connectedSessionPlug.AppSet())
	err := apparmorSpec.AddConnectedSlot(s.iface, s.connectedSystemPlug, s.connectedSystemSlot)
	c.Assert(err, IsNil)
	c.Assert(apparmorSpec.SecurityTags(), DeepEquals, []string{"snap.test-dbus.test-session-consumer", "snap.test-dbus.test-session-provider", "snap.test-dbus.test-system-consumer", "snap.test-dbus.test-system-provider"})
	snippet := apparmorSpec.SnippetForTag("snap.test-dbus.test-session-provider")

	// verify introspectable rule
	c.Check(snippet, testutil.Contains, "dbus (receive)\n    bus=system\n    interface=org.freedesktop.DBus.Introspectable\n    member=Introspect\n    peer=(label=\"snap.test-dbus.*\"),\n")

	// verify bind rule not present
	c.Check(snippet, Not(testutil.Contains), "dbus (bind)")

	// verify individual path in rules
	c.Check(snippet, testutil.Contains, "path=\"/org/test-system-connected{,/**}\"\n")

	// verify interface in rule
	c.Check(snippet, testutil.Contains, "interface=\"org.test-system-connected{,.*}\"\n")

	// NEGATIVE: the unconfined-peer receive block is
	// session-bus only; a system-bus slot must not grant
	// unconfined (or arbitrary-snap) peers access (an unconfined peer
	// can be any non-root local process, an SSH session included, and
	// the dbus base declaration does not constrain slot names beyond
	// the service itself)
	c.Check(snippet, Not(testutil.Contains), "peer=(label=unconfined),")
	c.Check(snippet, Not(testutil.Contains), "peer=(label=snap.*),")
}

func (s *DbusInterfaceSuite) TestConnectedPlugAppArmorSession(c *C) {
	apparmorSpec := apparmor.NewSpecification(s.connectedSessionPlug.AppSet())
	err := apparmorSpec.AddConnectedPlug(s.iface, s.connectedSessionPlug, s.connectedSessionSlot)
	c.Assert(err, IsNil)
	c.Assert(apparmorSpec.SecurityTags(), DeepEquals, []string{"snap.test-dbus.test-session-consumer", "snap.test-dbus.test-session-provider", "snap.test-dbus.test-system-consumer", "snap.test-dbus.test-system-provider"})
	snippet := apparmorSpec.SnippetForTag("snap.test-dbus.test-session-consumer")

	// verify introspectable rule
	c.Check(string(snippet), testutil.Contains, "dbus (send)\n    bus=session\n    interface=org.freedesktop.DBus.Introspectable\n    member=Introspect\n    peer=(label=\"snap.test-dbus.*\"),\n")

	// verify bind rule not present
	c.Check(string(snippet), Not(testutil.Contains), "dbus (bind)")

	// verify well-known connection in rule
	c.Check(string(snippet), testutil.Contains, "peer=(name=org.test-session-connected, label=")

	// verify interface in rule

	// verify individual path in rules
	c.Check(string(snippet), testutil.Contains, "path=\"/org/test-session-connected{,/**}\"\n")

	// verify interface in rule
	c.Check(string(snippet), testutil.Contains, "interface=\"org.test-session-connected{,.*}\"\n")
}

func (s *DbusInterfaceSuite) TestConnectedPlugAppArmorSystem(c *C) {
	apparmorSpec := apparmor.NewSpecification(s.connectedSystemPlug.AppSet())
	err := apparmorSpec.AddConnectedPlug(s.iface, s.connectedSystemPlug, s.connectedSystemSlot)
	c.Assert(err, IsNil)
	c.Assert(apparmorSpec.SecurityTags(), DeepEquals, []string{"snap.test-dbus.test-session-consumer", "snap.test-dbus.test-session-provider", "snap.test-dbus.test-system-consumer", "snap.test-dbus.test-system-provider"})
	snippet := apparmorSpec.SnippetForTag("snap.test-dbus.test-session-consumer")

	// verify introspectable rule
	c.Check(string(snippet), testutil.Contains, "dbus (send)\n    bus=system\n    interface=org.freedesktop.DBus.Introspectable\n    member=Introspect\n    peer=(label=\"snap.test-dbus.*\"),\n")

	// verify bind rule not present
	c.Check(string(snippet), Not(testutil.Contains), "dbus (bind)")

	// verify well-known connection in rule
	c.Check(string(snippet), testutil.Contains, "peer=(name=org.test-system-connected, label=")

	// verify individual path in rules
	c.Check(string(snippet), testutil.Contains, "path=\"/org/test-system-connected{,/**}\"\n")

	// verify interface in rule
	c.Check(string(snippet), testutil.Contains, "interface=\"org.test-system-connected{,.*}\"\n")
}

func (s *DbusInterfaceSuite) TestConnectionFirst(c *C) {
	const plugYaml = `name: plugger
version: 1.0
plugs:
 this:
  interface: dbus
  bus: session
  name: org.slotter.session
apps:
 app:
  command: foo
`
	const slotYaml = `name: slotter
version: 1.0
slots:
 this:
  interface: dbus
  bus: session
  name: org.slotter.session
 that:
  interface: dbus
  bus: system
  name: org.slotter.other-session
`

	matchingPlug, _ := MockConnectedPlug(c, plugYaml, nil, "this")

	matchingSlot, _ := MockConnectedSlot(c, slotYaml, nil, "this")
	slotInfo := matchingSlot.Snap()
	nonmatchingSlot := interfaces.NewConnectedSlot(slotInfo.Slots["that"], matchingSlot.AppSet(), nil, nil)

	apparmorSpec := apparmor.NewSpecification(matchingPlug.AppSet())
	err := apparmorSpec.AddConnectedPlug(s.iface, matchingPlug, matchingSlot)
	c.Assert(err, IsNil)
	c.Assert(apparmorSpec.SecurityTags(), DeepEquals, []string{"snap.plugger.app"})
	snippet := apparmorSpec.SnippetForTag("snap.plugger.app")

	c.Check(snippet, testutil.Contains, "org.slotter.session")
	c.Check(snippet, testutil.Contains, "bus=session")
	c.Check(snippet, Not(testutil.Contains), "org.slotter.other-session")
	c.Check(snippet, Not(testutil.Contains), "bus=system")

	apparmorSpec = apparmor.NewSpecification(matchingPlug.AppSet())
	err = apparmorSpec.AddConnectedPlug(s.iface, matchingPlug, nonmatchingSlot)
	c.Assert(err, IsNil)
	c.Assert(apparmorSpec.SecurityTags(), HasLen, 0)
}

func (s *DbusInterfaceSuite) TestConnectionSecond(c *C) {
	const plugYaml = `name: plugger
version: 1.0
plugs:
 that:
  interface: dbus
  bus: system
  name: org.slotter.other-session
apps:
 app:
  command: foo
`
	const slotYaml = `name: slotter
version: 1.0
slots:
 this:
  interface: dbus
  bus: session
  name: org.slotter.session
 that:
  interface: dbus
  bus: system
  name: org.slotter.other-session
`

	matchingPlug, _ := MockConnectedPlug(c, plugYaml, nil, "that")

	matchingSlot, _ := MockConnectedSlot(c, slotYaml, nil, "that")
	slotInfo := matchingSlot.Snap()
	nonmatchingSlot := interfaces.NewConnectedSlot(slotInfo.Slots["this"], matchingSlot.AppSet(), nil, nil)

	apparmorSpec := apparmor.NewSpecification(matchingPlug.AppSet())
	err := apparmorSpec.AddConnectedPlug(s.iface, matchingPlug, matchingSlot)
	c.Assert(err, IsNil)
	c.Assert(apparmorSpec.SecurityTags(), DeepEquals, []string{"snap.plugger.app"})
	snippet := apparmorSpec.SnippetForTag("snap.plugger.app")

	c.Check(snippet, testutil.Contains, "org.slotter.other-session")
	c.Check(snippet, testutil.Contains, "bus=system")
	c.Check(snippet, Not(testutil.Contains), "org.slotter.session")
	c.Check(snippet, Not(testutil.Contains), "bus=session")

	apparmorSpec = apparmor.NewSpecification(matchingPlug.AppSet())
	err = apparmorSpec.AddConnectedPlug(s.iface, matchingPlug, nonmatchingSlot)
	c.Assert(err, IsNil)
	c.Assert(apparmorSpec.SecurityTags(), HasLen, 0)
}

func (s *DbusInterfaceSuite) TestConnectionBoth(c *C) {
	const plugYaml = `name: plugger
version: 1.0
plugs:
 that:
  interface: dbus
  bus: system
  name: org.slotter.other-session
 this:
  interface: dbus
  bus: session
  name: org.slotter.session
apps:
 app:
  command: foo
`
	const slotYaml = `name: slotter
version: 1.0
slots:
 this:
  interface: dbus
  bus: session
  name: org.slotter.session
 that:
  interface: dbus
  bus: system
  name: org.slotter.other-session
`

	matchingPlug1, _ := MockConnectedPlug(c, plugYaml, nil, "this")
	plugInfo := snaptest.MockInfo(c, plugYaml, nil)
	matchingPlug2 := interfaces.NewConnectedPlug(plugInfo.Plugs["that"], matchingPlug1.AppSet(), nil, nil)

	matchingSlot1, _ := MockConnectedSlot(c, slotYaml, nil, "this")
	slotInfo := snaptest.MockInfo(c, slotYaml, nil)
	matchingSlot2 := interfaces.NewConnectedSlot(slotInfo.Slots["that"], matchingSlot1.AppSet(), nil, nil)

	apparmorSpec := apparmor.NewSpecification(matchingPlug1.AppSet())
	err := apparmorSpec.AddConnectedPlug(s.iface, matchingPlug1, matchingSlot1)
	c.Assert(err, IsNil)
	c.Assert(apparmorSpec.SecurityTags(), DeepEquals, []string{"snap.plugger.app"})
	snippet := apparmorSpec.SnippetForTag("snap.plugger.app")
	c.Check(snippet, testutil.Contains, "org.slotter.session")
	c.Check(snippet, testutil.Contains, "bus=session")

	apparmorSpec = apparmor.NewSpecification(matchingPlug2.AppSet())
	err = apparmorSpec.AddConnectedPlug(s.iface, matchingPlug2, matchingSlot2)
	c.Assert(err, IsNil)
	c.Assert(apparmorSpec.SecurityTags(), DeepEquals, []string{"snap.plugger.app"})
	snippet = apparmorSpec.SnippetForTag("snap.plugger.app")
	c.Check(snippet, testutil.Contains, "org.slotter.other-session")
	c.Check(snippet, testutil.Contains, "bus=system")
}

func (s *DbusInterfaceSuite) TestConnectionMismatchBus(c *C) {
	const plugYaml = `name: plugger
version: 1.0
plugs:
 this:
  interface: dbus
  bus: session
  name: org.slotter.session
`
	const slotYaml = `name: slotter
version: 1.0
slots:
 this:
  interface: dbus
  bus: system
  name: org.slotter.session
`

	slot, _ := MockConnectedSlot(c, slotYaml, nil, "this")
	plug, _ := MockConnectedPlug(c, plugYaml, nil, "this")

	apparmorSpec := apparmor.NewSpecification(plug.AppSet())
	err := apparmorSpec.AddConnectedPlug(s.iface, plug, slot)
	c.Assert(err, IsNil)
	c.Assert(apparmorSpec.SecurityTags(), HasLen, 0)
}

func (s *DbusInterfaceSuite) TestConnectionMismatchName(c *C) {
	const plugYaml = `name: plugger
version: 1.0
plugs:
 this:
  interface: dbus
  bus: session
  name: org.slotter.session
`
	const slotYaml = `name: slotter
version: 1.0
slots:
 this:
  interface: dbus
  bus: session
  name: org.slotter.nomatch
`

	slot, _ := MockConnectedSlot(c, slotYaml, nil, "this")
	plug, _ := MockConnectedPlug(c, plugYaml, nil, "this")

	apparmorSpec := apparmor.NewSpecification(plug.AppSet())
	err := apparmorSpec.AddConnectedPlug(s.iface, plug, slot)
	c.Assert(err, IsNil)
	c.Assert(apparmorSpec.SecurityTags(), HasLen, 0)
}

func (s *DbusInterfaceSuite) TestInterfaces(c *C) {
	c.Check(builtin.Interfaces(), testutil.DeepContains, s.iface)
}

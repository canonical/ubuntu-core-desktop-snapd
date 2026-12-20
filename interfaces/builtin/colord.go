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

package builtin

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/snapcore/snapd/interfaces"
	"github.com/snapcore/snapd/interfaces/apparmor"
	"github.com/snapcore/snapd/interfaces/udev"
	"github.com/snapcore/snapd/osutil"
	"github.com/snapcore/snapd/snap"
)

// The colord interface supports running colord
// (org.freedesktop.ColorManager) as a strictly-confined provider snap:
// the slot side is the daemon recipe (peer-less D-Bus receive rules for
// the color management API, polkit authorization, the state and profile
// paths, caller seat/cmdline lookups and the udev rules supplied by the
// slot's udev-file attribute), the plug side is the client recipe for
// colord consumers (the session shell, gsd-color, colord-session,
// gnome-control-center and colormgr) plus read access to the shared ICC
// profiles.
//
// The daemon runs as root under snap confinement (snapd's dbus
// activation entries hardcode User=root; the stock Ubuntu package ran
// it as the colord user). All privileged operations are authorized via
// polkit either way.
const colordSummary = `allows operating as or interacting with the colord color management service`

const colordBaseDeclarationSlots = `
  colord:
    allow-installation:
      slot-snap-type:
        - app
        - core
    deny-auto-connection:
      slot-snap-type:
        - app
    deny-connection:
      slot-snap-type:
        - app
`

// The daemon (slot-side) recipe. Clients include confined snap apps
// and unconfined session/host tools, so the API receive rules must not
// constrain the peer label (the daemon's D-Bus policy allows anyone and
// enforces authorization with polkit).
const colordPermanentSlotAppArmor = `
# Description: Allow operating as the colord color management daemon.

#include <abstractions/dbus-strict>

# Allow binding and owning the service's connection name
dbus (bind)
    bus=system
    name="org.freedesktop.ColorManager",
dbus (send)
    bus=system
    path=/org/freedesktop/DBus
    interface=org.freedesktop.DBus
    member="{Request,Release}Name"
    peer=(name=org.freedesktop.DBus, label=unconfined),

# The daemon identifies callers (uid/pid) to authorize privileged
# operations via polkit and to record device ownership
dbus (send)
    bus=system
    path=/org/freedesktop/DBus
    interface=org.freedesktop.DBus
    member="GetConnectionUnix{ProcessID,User}"
    peer=(label=unconfined),
dbus (send)
    bus=system
    path=/org/freedesktop/DBus
    interface=org.freedesktop.DBus
    member="GetConnectionCredentials"
    peer=(label=unconfined),

# Polkit authorization for privileged operations. The snap also carries
# the polkit plug for its action XML; these rules keep the daemon's
# check calls self-contained.
dbus (send)
    bus=system
    path=/org/freedesktop/PolicyKit1/Authority
    interface=org.freedesktop.PolicyKit1.Authority
    member="{,Cancel}CheckAuthorization"
    peer=(label=unconfined),
dbus (send)
    bus=system
    path=/org/freedesktop/PolicyKit1/Authority
    interface=org.freedesktop.DBus.Properties
    peer=(label=unconfined),
dbus (send)
    bus=system
    path=/org/freedesktop/PolicyKit1/Authority
    interface=org.freedesktop.DBus.Introspectable
    member=Introspect
    peer=(label=unconfined),
dbus (receive)
    bus=system
    path=/org/freedesktop/PolicyKit1/Authority
    interface=org.freedesktop.PolicyKit1.Authority
    member=Changed
    peer=(label=unconfined),

# Receive API calls from any peer. The clients are confined snap apps
# (the session shell, settings daemon, control center, colormgr) and
# unconfined tools, so these rules must not constrain the peer label.
dbus (receive)
    bus=system
    path=/org/freedesktop/ColorManager{,/**}
    interface=org.freedesktop.ColorManager*,
dbus (receive)
    bus=system
    path=/org/freedesktop/ColorManager{,/**}
    interface=org.freedesktop.DBus.Properties,
dbus (receive)
    bus=system
    path=/org/freedesktop/ColorManager{,/**}
    interface=org.freedesktop.DBus.Introspectable
    member=Introspect,
dbus (receive)
    bus=system
    path=/org/freedesktop/ColorManager{,/**}
    interface=org.freedesktop.DBus.Peer
    member=Ping,

# Replies and emitted signals (Changed, DeviceAdded, DeviceRemoved,
# DeviceChanged, ProfileAdded, ProfileRemoved, ProfileChanged,
# SensorAdded, SensorRemoved, PropertiesChanged) go to peers of any
# label, including confined snap clients
dbus (send)
    bus=system
    path=/org/freedesktop/ColorManager{,/**},
dbus (send)
    bus=system
    path=/org/freedesktop/ColorManager{,/**}
    interface=org.freedesktop.DBus*,

# Seat and owner metadata: libsystemd reads the caller's cgroup and the
# systemd session/seat files; the daemon also records the caller cmdline.
@{PROC}/[0-9]*/cgroup r,
@{PROC}/[0-9]*/cmdline r,
/run/systemd/sessions/ r,
/run/systemd/sessions/*[0-9] rk,
/run/systemd/seats/ r,
/run/systemd/seats/* r,

# State and profile storage: the snap layouts bind
# $SNAP_COMMON/var/lib/colord here, colord-data at /usr/share/color/icc
# and /usr/share/colord, and $SNAP_DATA/etc/colord at /etc/colord.
/var/lib/colord/ r,
/var/lib/colord/** rwkl,
/usr/share/color/icc/ r,
/usr/share/color/icc/** r,
/usr/share/colord/ r,
/usr/share/colord/** r,
/etc/colord/ r,
/etc/colord/** r,

# Clients pass user ICC profiles to the daemon by file descriptor;
# AppArmor checks the file path on receive (file_receive). Allow the
# canonical per-user ICC directories (real home and snap data) and
# user-selected .icc files in non-hidden home directories.
/home/*/snap/*/common/.local/share/icc/ r,
/home/*/snap/*/common/.local/share/icc/** r,
/home/*/.local/share/icc/ r,
/home/*/.local/share/icc/** r,
/home/*/[^s.]*.icc r,
/home/*/{Desktop,Documents,Downloads,Pictures}/*.icc r,
/home/*/{Desktop,Documents,Downloads,Pictures}/**/*.icc r,

# Plugins and sensors are dlopen'd from the compiled-in LIBDIR paths
# (layout-bound to the snap's copies).
/usr/lib/**/colord-plugins/ r,
/usr/lib/**/colord-plugins/*.so mr,
/usr/lib/**/colord-sensors/ r,
/usr/lib/**/colord-sensors/*.so mr,
`

const colordConnectedSlotAppArmor = `
# Allow connected clients to interact with the colord service.

dbus (receive, send)
    bus=system
    path=/org/freedesktop/ColorManager{,/**}
    interface=org.freedesktop.ColorManager*
    peer=(label=###PLUG_SECURITY_TAGS###),

dbus (receive, send)
    bus=system
    path=/org/freedesktop/ColorManager{,/**}
    interface=org.freedesktop.DBus.Properties
    peer=(label=###PLUG_SECURITY_TAGS###),

# Allow clients to introspect the service
dbus (receive)
    bus=system
    path=/org/freedesktop/ColorManager{,/**}
    interface=org.freedesktop.DBus.Introspectable
    member=Introspect
    peer=(label=###PLUG_SECURITY_TAGS###),
`

const colordConnectedPlugAppArmor = `
# Description: Allow using the colord color management service. This
# gives access to device and profile management (subject to polkit
# authorization on the service side) and read access to shared ICC
# profiles.

#include <abstractions/dbus-strict>

dbus (send)
    bus=system
    path=/org/freedesktop/ColorManager{,/**}
    interface=org.freedesktop.DBus.Peer
    member=Ping
    peer=(label=###SLOT_SECURITY_TAGS###),

dbus (send)
    bus=system
    path=/org/freedesktop/ColorManager{,/**}
    interface=org.freedesktop.DBus.Introspectable
    member=Introspect
    peer=(label=###SLOT_SECURITY_TAGS###),

dbus (receive, send)
    bus=system
    path=/org/freedesktop/ColorManager{,/**}
    interface=org.freedesktop.DBus.Properties
    peer=(label=###SLOT_SECURITY_TAGS###),
# do not use peer=(label=unconfined) here since this is DBus activated
dbus (send)
    bus=system
    path=/org/freedesktop/ColorManager{,/**}
    interface=org.freedesktop.DBus.Properties
    member="Get{,All}",

# Manager, Device, Profile and Sensor API calls
dbus (send)
    bus=system
    path=/org/freedesktop/ColorManager{,/**}
    interface=org.freedesktop.ColorManager*
    peer=(label=###SLOT_SECURITY_TAGS###),

# Signals emitted by the daemon (Changed, DeviceAdded/Removed/Changed,
# ProfileAdded/Removed/Changed, SensorAdded/Removed)
dbus (receive)
    bus=system
    path=/org/freedesktop/ColorManager{,/**}
    interface=org.freedesktop.ColorManager*
    peer=(label=###SLOT_SECURITY_TAGS###),
dbus (receive)
    bus=system
    path=/org/freedesktop/ColorManager{,/**}
    interface=org.freedesktop.DBus.Properties
    member=PropertiesChanged
    peer=(label=###SLOT_SECURITY_TAGS###),

# Shared ICC profiles at the canonical paths: the session binds the
# provider's content slot at /var/lib/colord/icc and the content snap's
# colord-data at /usr/share/color/icc.
/usr/share/color/icc/ r,
/usr/share/color/icc/** r,
/var/lib/colord/icc/ r,
/var/lib/colord/icc/** r,
`

type colordInterface struct {
	commonInterface
}

func (iface *colordInterface) AppArmorPermanentSlot(spec *apparmor.Specification, slot *snap.SlotInfo) error {
	if !implicitSystemPermanentSlot(slot) {
		spec.AddSnippet(colordPermanentSlotAppArmor)
	}
	return nil
}

func (iface *colordInterface) AppArmorConnectedSlot(spec *apparmor.Specification, plug *interfaces.ConnectedPlug, slot *interfaces.ConnectedSlot) error {
	if !implicitSystemConnectedSlot(slot) {
		old := "###PLUG_SECURITY_TAGS###"
		new := plug.LabelExpression()
		snippet := strings.Replace(colordConnectedSlotAppArmor, old, new, -1)
		spec.AddSnippet(snippet)
	}
	return nil
}

func (iface *colordInterface) AppArmorConnectedPlug(spec *apparmor.Specification, plug *interfaces.ConnectedPlug, slot *interfaces.ConnectedSlot) error {
	old := "###SLOT_SECURITY_TAGS###"
	var new string
	if implicitSystemConnectedSlot(slot) {
		new = "unconfined"
	} else {
		new = slot.LabelExpression()
	}
	snippet := strings.Replace(colordConnectedPlugAppArmor, old, new, -1)
	spec.AddSnippet(snippet)
	return nil
}

// UDevPermanentSlot installs the colord udev rules supplied by the
// provider snap's udev-file slot attribute (the sensor and camera
// rules that set COLORD_SENSOR_* / COLORD_DEVICE udev properties).
func (iface *colordInterface) UDevPermanentSlot(spec *udev.Specification, slot *snap.SlotInfo) error {
	if !implicitSystemPermanentSlot(slot) {
		var udevFile string
		slot.Attr("udev-file", &udevFile)
		if udevFile != "" {
			mountDir := slot.Snap.MountDir()
			resolvedPath, err := osutil.ResolvePathNoEscape(mountDir, udevFile)
			if err != nil {
				return fmt.Errorf("cannot resolve udev-file: %v", err)
			}
			data, err := os.ReadFile(filepath.Join(mountDir, resolvedPath))
			if err != nil {
				return fmt.Errorf("cannot open udev-file: %v", err)
			}
			spec.AddSnippet(string(data))
		}
	}
	return nil
}

func (iface *colordInterface) AutoConnect(*snap.PlugInfo, *snap.SlotInfo) bool {
	// allow what declarations allowed
	return true
}

func init() {
	registerIface(&colordInterface{commonInterface: commonInterface{
		name:                 "colord",
		summary:              colordSummary,
		implicitOnCore:       false,
		implicitOnClassic:    true,
		baseDeclarationSlots: colordBaseDeclarationSlots,
	}})
}

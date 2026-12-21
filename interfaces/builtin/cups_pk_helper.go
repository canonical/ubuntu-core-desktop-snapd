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
	"github.com/snapcore/snapd/interfaces/apparmor"
	"github.com/snapcore/snapd/snap"
)

// The cups-pk-helper interface supports running the cups-pk-helper
// mechanism (org.opensuse.CupsPkHelper.Mechanism) as a strictly-confined
// provider snap: the slot side is the daemon recipe for the system-bus
// service. Clients do not plug this interface; they reach the helper
// through the cups-control interface, whose connected-plug policy allows
// calls to the helper's well-known name on the system bus. The daemon
// authorizes every operation via polkit (provided by the snap's polkit
// plug) and reaches cupsd through its cups-control plug.
const cupsPkHelperSummary = `allows operating as the cups-pk-helper printing administration service`

const cupsPkHelperBaseDeclarationSlots = `
  cups-pk-helper:
    allow-installation:
      slot-snap-type:
        - app
    deny-connection:
      on-classic: false
    deny-auto-connection: true
`

// The daemon (slot-side) recipe. The helper exports its interface on
// the root object path and clients can be confined snap apps or
// unconfined tools, so the API receive rules must not constrain the peer
// label (the daemon enforces authorization with polkit).
const cupsPkHelperPermanentSlotAppArmor = `
# Description: Allow operating as the cups-pk-helper printing
# administration daemon. This gives privileged access to CUPS
# administration operations, subject to polkit authorization.

#include <abstractions/dbus-strict>

# Allow binding and owning the service's connection name
dbus (bind)
    bus=system
    name="org.opensuse.CupsPkHelper.Mechanism",
dbus (send)
    bus=system
    path=/org/freedesktop/DBus
    interface=org.freedesktop.DBus
    member="{Request,Release}Name"
    peer=(name=org.freedesktop.DBus, label=unconfined),

# The daemon identifies callers (uid/user) to authorize and perform
# operations
dbus (send)
    bus=system
    path=/org/freedesktop/DBus
    interface=org.freedesktop.DBus
    member="GetConnectionUnix{ProcessID,User}"
    peer=(name=org.freedesktop.DBus, label=unconfined),

# The daemon creates a GDBusProxy for the bus daemon to call
# GetConnectionUnixUser; loading its properties issues Properties.GetAll.
dbus (send)
    bus=system
    path=/org/freedesktop/DBus
    interface=org.freedesktop.DBus.Properties
    member=GetAll
    peer=(name=org.freedesktop.DBus, label=unconfined),

# The daemon watches the polkit authority so cached authorization
# decisions are dropped when it changes
dbus (receive)
    bus=system
    path=/org/freedesktop/PolicyKit1/Authority
    interface=org.freedesktop.PolicyKit1.Authority
    member=Changed
    peer=(label=unconfined),

# Receive API calls from any peer. The clients are confined snap apps
# (the session shell and control-center) and unconfined tools, so these
# rules must not constrain the peer label. The helper authorizes every
# operation via polkit.
dbus (receive)
    bus=system
    path=/
    interface=org.opensuse.CupsPkHelper.Mechanism,
dbus (receive)
    bus=system
    path=/
    interface=org.freedesktop.DBus.Properties,
dbus (receive)
    bus=system
    path=/
    interface=org.freedesktop.DBus.Introspectable
    member=Introspect,
dbus (receive)
    bus=system
    path=/
    interface=org.freedesktop.DBus.Peer
    member=Ping,

# Replies and emitted signals go to peers of any label, including
# confined snap clients
dbus (send)
    bus=system
    path=/,
dbus (send)
    bus=system
    path=/
    interface=org.freedesktop.DBus*,
`

type cupsPkHelperInterface struct {
	commonInterface
}

func (iface *cupsPkHelperInterface) AppArmorPermanentSlot(spec *apparmor.Specification, slot *snap.SlotInfo) error {
	if !implicitSystemPermanentSlot(slot) {
		spec.AddSnippet(cupsPkHelperPermanentSlotAppArmor)
	}
	return nil
}

func (iface *cupsPkHelperInterface) AutoConnect(*snap.PlugInfo, *snap.SlotInfo) bool {
	// allow what declarations allowed
	return true
}

func init() {
	registerIface(&cupsPkHelperInterface{commonInterface: commonInterface{
		name:                 "cups-pk-helper",
		summary:              cupsPkHelperSummary,
		baseDeclarationSlots: cupsPkHelperBaseDeclarationSlots,
	}})
}

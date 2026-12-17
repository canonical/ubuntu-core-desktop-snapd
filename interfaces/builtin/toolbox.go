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
	"strings"

	"github.com/snapcore/snapd/interfaces"
	"github.com/snapcore/snapd/interfaces/apparmor"
	"github.com/snapcore/snapd/interfaces/seccomp"
	"github.com/snapcore/snapd/snap"
)

// The toolbox interface connects a strictly-confined terminal snap (the
// plug) to the toolbox daemon snap (the slot). toolboxd binds
// $XDG_RUNTIME_DIR/toolbox.sock, visible in the slot snap's private
// runtime directory as /run/user/<uid>/snap.<slot-instance>/toolbox.sock.
// The client snap cannot use its own $XDG_RUNTIME_DIR or /snap/bin, so the
// plug grants access to the slot snap's socket and permission to execute
// its static toolbox-shell client directly.
//
// The plug has no base-declaration installation rule so third-party terminal
// snaps can plug it. deny-auto-connection on the slot requires manual or
// gadget-declared connections.
const toolboxSummary = `allows connecting to the toolbox daemon and running its shell client`

const toolboxBaseDeclarationSlots = `
  toolbox:
    allow-installation:
      slot-snap-type:
        - app
    deny-auto-connection: true
`

const toolboxConnectedPlugAppArmor = `
# Description: Allow connecting to the toolbox daemon and running its
# shell client.

# toolboxd listens in the slot snap's private XDG_RUNTIME_DIR, which
# differs from the client snap's own $XDG_RUNTIME_DIR.
owner /run/user/[0-9]*/snap.###SLOT_INSTANCE_NAME###/toolbox.sock rw,

# Execute the slot snap's static toolbox-shell client. The client derives
# the socket path from its executable path. AppArmor resolves the current
# symlink to the revision directory, so match the revision component.
/snap/###SLOT_INSTANCE_NAME###/*/bin/toolbox-shell rix,

# Confine the stream socket peer to the slot snap as defense in depth;
# socket file access above is the primary mediation.
unix (connect, send, receive) type=stream peer=(label=###SLOT_SECURITY_TAGS###),
`

const toolboxConnectedSlotAppArmor = `
# Allow connected terminal snaps to talk to the toolbox daemon.
unix (accept, send, receive) type=stream peer=(label=###PLUG_SECURITY_TAGS###),
`

// toolboxPermanentSlotAppArmor is the policy for the app bound to the
// toolbox slot (snap.distrobox.toolboxd). That daemon runs the filtered
// D-Bus proxy for isolated container clients. The host session bus and
// the allowlisted session services must be reachable only from the slot
// app; rootless-container, and the other apps in the distrobox snap
// (distrobox, seed-import), keep no host bus policy.
const toolboxPermanentSlotAppArmor = `
# Description: Allow the toolbox daemon to run a filtered D-Bus proxy for
# isolated container clients.

# The proxy connects to the user's session bus. The default template
# owns the snap's private XDG_RUNTIME_DIR, which holds the proxy socket
# directory bind-mounted into containers.
owner /run/user/[0-9]*/bus rw,

# D-Bus daemon methods needed by xdg-dbus-proxy and filtered clients,
# including opt-in name ownership (dbus.proxy.own) filtered by the proxy.
dbus (send)
    bus=session
    path={/,/org/freedesktop/DBus}
    interface=org.freedesktop.DBus
    member={Hello,AddMatch,RemoveMatch,GetNameOwner,NameHasOwner,ListNames,ListActivatableNames,StartServiceByName,GetConnectionUnixProcessID,GetConnectionUnixUser,GetConnectionCredentials,GetId,RequestName,ReleaseName,ListQueuedOwners}
    peer=(name=org.freedesktop.DBus, label=unconfined),

# Opt-in dbus.proxy.own names are configured per profile at runtime, so
# the toolbox slot app needs session-bus name bind permission without a
# fixed name list. Only the trusted toolboxd parent gets this rule;
# xdg-dbus-proxy still filters allowed own names, the container child
# has no dbus rules, and the system bus remains unbound.
dbus (bind)
    bus=session,

dbus (receive)
    bus=session
    path=/org/freedesktop/DBus
    interface=org.freedesktop.DBus
    member={NameOwnerChanged,NameAcquired,NameLost}
    peer=(name=org.freedesktop.DBus, label=unconfined),

# Allowlisted session UX services the filtered proxy may forward to,
# scoped to the verified confined session service labels.

# Notifications: gnome-shell-notifications, or gnome-shell itself in
# greeter/wizard sessions.
dbus (send, receive)
    bus=session
    path=/org/freedesktop/Notifications
    interface=org.freedesktop.Notifications
    peer=(label="{snap.ubuntu-desktop-session.gnome-shell-notifications,snap.ubuntu-desktop-session.gnome-shell}"),
dbus (send, receive)
    bus=session
    path=/org/freedesktop/Notifications
    interface=org.freedesktop.DBus.Properties
    peer=(label="{snap.ubuntu-desktop-session.gnome-shell-notifications,snap.ubuntu-desktop-session.gnome-shell}"),
dbus (send, receive)
    bus=session
    path=/org/freedesktop/Notifications
    interface=org.freedesktop.DBus.Introspectable
    member=Introspect
    peer=(label="{snap.ubuntu-desktop-session.gnome-shell-notifications,snap.ubuntu-desktop-session.gnome-shell}"),

# ScreenSaver: the freedesktop proxy (gsd-screensaver-proxy) and the
# GNOME screen saver service (gnome-shell-screensaver or shell fallback).
dbus (send, receive)
    bus=session
    path={/org/freedesktop/ScreenSaver,/ScreenSaver}
    interface=org.freedesktop.ScreenSaver
    peer=(label=snap.ubuntu-desktop-session.gsd-screensaver-proxy),
dbus (send, receive)
    bus=session
    path={/org/freedesktop/ScreenSaver,/ScreenSaver}
    interface=org.freedesktop.DBus.Properties
    peer=(label=snap.ubuntu-desktop-session.gsd-screensaver-proxy),
dbus (send, receive)
    bus=session
    path={/org/freedesktop/ScreenSaver,/ScreenSaver}
    interface=org.freedesktop.DBus.Introspectable
    member=Introspect
    peer=(label=snap.ubuntu-desktop-session.gsd-screensaver-proxy),
dbus (send, receive)
    bus=session
    path={/org/gnome/ScreenSaver,/ScreenSaver}
    interface=org.gnome.ScreenSaver
    peer=(label="{snap.ubuntu-desktop-session.gnome-shell-screensaver,snap.ubuntu-desktop-session.gnome-shell}"),
dbus (send, receive)
    bus=session
    path={/org/gnome/ScreenSaver,/ScreenSaver}
    interface=org.freedesktop.DBus.Properties
    peer=(label="{snap.ubuntu-desktop-session.gnome-shell-screensaver,snap.ubuntu-desktop-session.gnome-shell}"),
dbus (send, receive)
    bus=session
    path={/org/gnome/ScreenSaver,/ScreenSaver}
    interface=org.freedesktop.DBus.Introspectable
    member=Introspect
    peer=(label="{snap.ubuntu-desktop-session.gnome-shell-screensaver,snap.ubuntu-desktop-session.gnome-shell}"),

# StatusNotifierWatcher registration (Ubuntu AppIndicators extension in
# the shell).
dbus (send)
    bus=session
    path=/StatusNotifierWatcher
    interface=org.kde.StatusNotifierWatcher
    member=RegisterStatusNotifierItem
    peer=(label=snap.ubuntu-desktop-session.gnome-shell),
dbus (receive)
    bus=session
    path=/StatusNotifierWatcher
    interface=org.kde.StatusNotifierWatcher
    peer=(label=snap.ubuntu-desktop-session.gnome-shell),
dbus (send, receive)
    bus=session
    path=/StatusNotifierWatcher
    interface=org.freedesktop.DBus.Properties
    peer=(label=snap.ubuntu-desktop-session.gnome-shell),
dbus (send, receive)
    bus=session
    path=/StatusNotifierWatcher
    interface=org.freedesktop.DBus.Introspectable
    member=Introspect
    peer=(label=snap.ubuntu-desktop-session.gnome-shell),

# MPRIS: only the standard player object and only unconfined players.
dbus (send, receive)
    bus=session
    path=/org/mpris/MediaPlayer2
    interface="org.mpris.MediaPlayer2{,.*}"
    peer=(label=unconfined),
dbus (send, receive)
    bus=session
    path=/org/mpris/MediaPlayer2
    interface=org.freedesktop.DBus.Properties
    peer=(label=unconfined),
dbus (send, receive)
    bus=session
    path=/org/mpris/MediaPlayer2
    interface=org.freedesktop.DBus.Introspectable
    member=Introspect
    peer=(label=unconfined),

# Accept shell action/property queries for container app action objects
# exposed through the proxy (app menu/status integration).
dbus (receive, send)
    bus=session
    interface=org.gtk.Actions
    member=DescribeAll
    peer=(label=snap.ubuntu-desktop-session.gnome-shell),
dbus (receive, send)
    bus=session
    interface=org.freedesktop.DBus.Properties
    member={Get,GetAll}
    peer=(label=snap.ubuntu-desktop-session.gnome-shell),

# Accept filtered D-Bus proxy clients from this snap's container child
# profiles (snap.<instance>.<app>//container).
unix (accept, send, receive) type=stream peer=(label=snap.@SNAP_INSTANCE_NAME.*//container),
`

// toolboxd binds a Unix domain socket with listen/accept. The default
// seccomp template omits those calls, so the slot interface provides them
// itself instead of requiring the slot snap to also plug network-bind (the
// wayland slot precedent).
//
// The default AppArmor template already grants owner access to
// /run/user/[0-9]*/snap.@SNAP_INSTANCE_NAME/**, which includes
// toolbox.sock and the proxy socket directory.
const toolboxPermanentSlotSecComp = `
# toolboxd binds and accepts connections on its Unix domain socket
bind
listen
accept
accept4
`

type toolboxInterface struct {
	commonInterface
}

func (iface *toolboxInterface) AppArmorConnectedPlug(spec *apparmor.Specification, plug *interfaces.ConnectedPlug, slot *interfaces.ConnectedSlot) error {
	snippet := toolboxConnectedPlugAppArmor
	snippet = strings.Replace(snippet, "###SLOT_INSTANCE_NAME###", slot.Snap().InstanceName(), -1)
	snippet = strings.Replace(snippet, "###SLOT_SECURITY_TAGS###", slot.LabelExpression(), -1)
	spec.AddSnippet(snippet)
	return nil
}

func (iface *toolboxInterface) AppArmorConnectedSlot(spec *apparmor.Specification, plug *interfaces.ConnectedPlug, slot *interfaces.ConnectedSlot) error {
	snippet := strings.Replace(toolboxConnectedSlotAppArmor, "###PLUG_SECURITY_TAGS###", plug.LabelExpression(), -1)
	spec.AddSnippet(snippet)
	return nil
}

func (iface *toolboxInterface) AppArmorPermanentSlot(spec *apparmor.Specification, slot *snap.SlotInfo) error {
	spec.AddSnippet(toolboxPermanentSlotAppArmor)
	return nil
}

func (iface *toolboxInterface) SecCompPermanentSlot(spec *seccomp.Specification, slot *snap.SlotInfo) error {
	spec.AddSnippet(toolboxPermanentSlotSecComp)
	return nil
}

func init() {
	registerIface(&toolboxInterface{commonInterface: commonInterface{
		name:                 "toolbox",
		summary:              toolboxSummary,
		baseDeclarationSlots: toolboxBaseDeclarationSlots,
	}})
}

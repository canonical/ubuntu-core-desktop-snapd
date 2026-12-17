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

// toolboxd binds a Unix domain socket with listen/accept. The default
// seccomp template omits those calls, so the slot interface provides them
// itself instead of requiring the slot snap to also plug network-bind (the
// wayland slot precedent).
//
// No permanent slot AppArmor rule is needed: the default template already
// grants owner access to /run/user/[0-9]*/snap.@SNAP_INSTANCE_NAME/**,
// which includes toolbox.sock.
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

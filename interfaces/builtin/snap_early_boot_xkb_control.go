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

const snapEarlyBootXKBControlSummary = `allows triggering the early boot XKB kernel command line sync through snapd`

const snapEarlyBootXKBControlBaseDeclarationSlots = `
  snap-early-boot-xkb-control:
    allow-installation:
      slot-snap-type:
        - core
    deny-auto-connection: true
`

// The first-boot wizard backend (provd) asks snapd to store the current
// system XKB configuration in the snapd.xkb and snapd.xkb.full kernel
// command line arguments and waits for the update-gadget-cmdline change
// that applies them to the run-mode boot configuration. snapd reseals the
// TPM policy for the new command line as part of that change, so the
// fragment must not be written to the bootloader by anyone else.
//
// The interface adds no AppArmor rules: the common template already allows
// every snap app to talk to /run/snapd-snap.socket, and the endpoint is
// gated by this interface on the snapd side.
func init() {
	registerIface(&commonInterface{
		name:                 "snap-early-boot-xkb-control",
		summary:              snapEarlyBootXKBControlSummary,
		implicitOnCore:       true,
		implicitOnClassic:    true,
		baseDeclarationSlots: snapEarlyBootXKBControlBaseDeclarationSlots,
	})
}

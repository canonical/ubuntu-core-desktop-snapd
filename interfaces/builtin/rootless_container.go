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
	"github.com/snapcore/snapd/interfaces"
	"github.com/snapcore/snapd/interfaces/apparmor"
	"github.com/snapcore/snapd/interfaces/seccomp"
)

const rootlessContainerSummary = `allows running rootless containers in user namespaces`

// Rootless container runtime policy is super-privileged: it grants mount,
// ptrace, cgroup, and file-mode capabilities that must not be available to
// ordinary userns consumers such as browsers or bwrap.
const rootlessContainerBaseDeclarationPlugs = `
  rootless-container:
    allow-installation: false
    deny-auto-connection: true
`

const rootlessContainerBaseDeclarationSlots = `
  rootless-container:
    allow-installation:
      slot-snap-type:
        - core
    deny-auto-connection: true
`

// rootlessContainerConnectedPlugAppArmor is the parent app profile policy
// verified in the C1 rootless Podman spike. It intentionally carries only the
// narrowly tested mount/cgroup rules (no generic mount, umount, pivot_root or
// D-Bus rules). The nested child profile is entered by the container runtime
// via change_profile and is named snap.<instance>.<app>//container.
//
// The uidmap rules shared with the userns interface are inserted directly
// here so rootless-container does not require also plugging userns.
const rootlessContainerConnectedPlugAppArmor = `
# Description: allow rootless container runtimes to create and manage
# user namespaces, mounts, cgroups and a nested container profile.

userns,

# keep-id containers map container root to the host subordinate uid, so
# crun and mapped-uid processes can have a different fsuid than the owner
# of the proc and cgroup files they access. Use path-scoped non-owner
# rules; kernel DAC and proc/userns checks still apply.
@{PROC}/[0-9]*/{uid_map,gid_map,setgroups} rw,
@{PROC}/@{pid}/task/@{tid}/mountinfo r,
/proc/sys/user/max_user_namespaces r,
/proc/sys/kernel/unprivileged_userns_clone r,
/proc/sys/fs/binfmt_misc/{,status} r,
capability sys_admin,
capability setuid,
capability setgid,
capability dac_override,
capability sys_ptrace,
capability sys_nice,
capability net_admin,
capability chown,
capability fowner,
capability fsetid,
capability setpcap,
# setfcap is needed by crun to write keep-id uid_map mappings; kill lets
# crun clean up userns children across mapped uids (capability rules cannot
# be peer-scoped).
capability setfcap,
capability kill,
@{PROC}/@{pid}/mounts r,
@{PROC}/@{pid}/cgroup r,
@{PROC}/@{pid}/oom_score_adj w,
@{PROC}/@{pid}/task/@{tid}/attr/apparmor/current r,
@{PROC}/@{pid}/task/@{tid}/attr/apparmor/exec w,
` + userNSConnectedPlugUidmapAppArmor + `
# rootless podman re-execs /usr/bin/podman to set up the user namespace
/usr/bin/podman ixr,
# Podman/crun PTY exec opens the pts multiplexer from the runtime app
# profile, before entering the container child profile.
/dev/pts/ptmx rw,
ptrace (trace,read) peer=snap.@{SNAP_INSTANCE_NAME}.*//container,
signal peer=snap.@{SNAP_INSTANCE_NAME}.*//container,
mount fstype=overlay,tmpfs,proc,sysfs,devpts,mqueue,cgroup2 -> @{HOME}/snap/@{SNAP_INSTANCE_NAME}/**,
mount options in (rw,rbind,rprivate,rslave,private,rshared,remount,bind,move,runbindable,nosuid,nodev,noexec,ro,relatime,strictatime) -> @{HOME}/snap/@{SNAP_INSTANCE_NAME}/**,
mount options in (rw,rbind,rprivate,rslave,private,rshared,remount,bind,move,runbindable,nosuid,nodev,noexec,ro,relatime,strictatime) -> /run/user/[0-9]*/snap.@{SNAP_INSTANCE_NAME}/**,
mount fstype=tmpfs options=(ro,nosuid,nodev,noexec) -> /tmp/,
mount options=(rw,runbindable) -> /,
mount options=(rw,rprivate) -> /,
mount options=(rw,rslave) -> /,
umount @{HOME}/snap/@{SNAP_INSTANCE_NAME}/**,
umount /run/user/[0-9]*/snap.@{SNAP_INSTANCE_NAME}/**,
umount /,
pivot_root @{HOME}/snap/@{SNAP_INSTANCE_NAME}/**,
pivot_root /tmp/,
/dev/net/tun rw,
@{PROC}/sys/net/ipv4/tcp_syn_retries r,
@{PROC}/sys/net/ipv4/tcp_syn_linear_timeouts r,
@{PROC}/sys/net/ipv4/tcp_rto_max_ms r,
/sys/kernel/cgroup/delegate r,
/sys/fs/cgroup/ r,
/sys/fs/cgroup/cgroup.controllers r,
/sys/fs/cgroup/user.slice/ r,
/sys/fs/cgroup/user.slice/cgroup.controllers r,
/sys/fs/cgroup/user.slice/user-[0-9]*.slice/ r,
/sys/fs/cgroup/user.slice/user-[0-9]*.slice/cgroup.controllers r,
/sys/fs/cgroup/user.slice/user-[0-9]*.slice/user@[0-9]*.service/ r,
/sys/fs/cgroup/user.slice/user-[0-9]*.slice/user@[0-9]*.service/cgroup.controllers r,
owner /sys/fs/cgroup/user.slice/user-[0-9]*.slice/user@[0-9]*.service/app.slice/ r,
owner /sys/fs/cgroup/**/snap.@{SNAP_INSTANCE_NAME}.*/cgroup.controllers r,
owner /sys/fs/cgroup/user.slice/user-[0-9]*.slice/user@[0-9]*.service/app.slice/cgroup.controllers r,
/sys/fs/cgroup/user.slice/user-[0-9]*.slice/user@[0-9]*.service/app.slice/[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]/{,**} rw,
@{HOME}/snap/@{SNAP_INSTANCE_NAME}/** rwkl,
/run/user/[0-9]*/snap.@{SNAP_INSTANCE_NAME}/** rwkl,
/user-data/*/snap/@{SNAP_INSTANCE_NAME}/** rwkl,
change_profile -> snap.@{SNAP_INSTANCE_NAME}.*//container,
  profile container flags=(attach_disconnected,mediate_deleted) {
    #include <abstractions/base>
    file,
    network,
    capability,
    umount,
    # distrobox-init sets up devpts, /dev/ptmx, rshared / and dynamic
    # /run/host bind mounts. Scoped rules cannot cover the dynamic targets;
    # the child runs in a rootless userns and already has broad
    # file/network/capability/umount, with mount confined to its mount ns.
    mount,
    # Nested user-namespace creation is intentionally not granted in the
    # child profile; browser sandboxing in containers stays an explicit
    # policy decision.
    signal (receive) peer=snap.@{SNAP_INSTANCE_NAME}.*,
    ptrace (trace,read) peer=snap.@{SNAP_INSTANCE_NAME}.*,
    ptrace (trace,read) peer=snap.@{SNAP_INSTANCE_NAME}.*//container,
    deny @{PROC}/* w,
    deny @{PROC}/{[^1-9],[^1-9][^0-9],[^1-9s][^0-9y][^0-9s],[^1-9][^0-9][^0-9][^0-9]*}/** w,
    deny @{PROC}/sys/[^k]** w,
    deny @{PROC}/sys/kernel/{?,??,[^s][^h][^m]**} w,
    deny @{PROC}/sysrq-trigger rwklx,
    deny @{PROC}/kcore rwklx,
    deny /sys/[^f]*/** wklx,
    deny /sys/f[^s]*/** wklx,
    deny /sys/fs/[^c]*/** wklx,
    deny /sys/fs/c[^g]*/** wklx,
    deny /sys/fs/cg[^r]*/** wklx,
    deny /sys/firmware/** rwklx,
    deny /sys/kernel/security/** rwklx,
    # The container uses only the filtered proxy socket; never allow
    # direct access to the host session or system bus sockets, even when
    # the host runtime directory or host root is bind-mounted. Keep this
    # profile free of message-bus rules.
    deny /run/user/[0-9]*/bus rwklx,
    deny /var/run/user/[0-9]*/bus rwklx,
    deny /run/host/run/user/[0-9]*/bus rwklx,
    deny /run/host/var/run/user/[0-9]*/bus rwklx,
    deny /run/dbus/system_bus_socket rwklx,
    deny /var/run/dbus/system_bus_socket rwklx,
    deny /run/host/run/dbus/system_bus_socket rwklx,
    deny /run/host/var/run/dbus/system_bus_socket rwklx,
    # Explicit allow for the filtered proxy socket bind-mounted into the
    # container as /run/user/<uid>/toolbox-dbus/bus. The socket is served
    # by the same snap's toolbox daemon; the host bus paths above remain
    # denied.
    /run/user/[0-9]*/toolbox-dbus/bus rw,
    unix (connect, send, receive) type=stream peer=(label=snap.@SNAP_INSTANCE_NAME.*),
  }
`

// rootlessContainerConnectedPlugSeccomp contains the syscall policy verified
// in C1. The SetOmitFileModeDenies call also suppresses the default template
// deny rules for setuid/setgid chmod/open/openat/openat2 so image and package
// extraction works inside the rootless user namespace; the creat and mknod
// setuid/setgid denies remain in the template.
const rootlessContainerConnectedPlugSeccomp = `
# allow the use of clone and unshare to use new user namespaces
clone
unshare

# rootless container runtime additions
sched_setaffinity - 0 -
openat2
ptrace
mount
umount2
pivot_root
setns
setgroups
setgroups32
fchown
fchown32
fchownat
lchown
lchown32
chown
chown32
mknod
mknodat
sethostname
setdomainname
pidfd_send_signal
socket AF_NETLINK - NETLINK_AUDIT
`

type rootlessContainerInterface struct {
	commonInterface
}

func (iface *rootlessContainerInterface) AppArmorConnectedPlug(spec *apparmor.Specification, plug *interfaces.ConnectedPlug, slot *interfaces.ConnectedSlot) error {
	supported, err := userNSAppArmorSupported()
	if err != nil {
		return err
	}
	if supported {
		spec.AddSnippet(rootlessContainerConnectedPlugAppArmor)
	}
	return nil
}

func (iface *rootlessContainerInterface) SecCompConnectedPlug(spec *seccomp.Specification, plug *interfaces.ConnectedPlug, slot *interfaces.ConnectedSlot) error {
	spec.AddSnippet(rootlessContainerConnectedPlugSeccomp)
	spec.SetOmitFileModeDenies()
	return nil
}

func init() {
	registerIface(&rootlessContainerInterface{commonInterface: commonInterface{
		name:                 "rootless-container",
		summary:              rootlessContainerSummary,
		implicitOnCore:       true,
		implicitOnClassic:    true,
		baseDeclarationPlugs: rootlessContainerBaseDeclarationPlugs,
		baseDeclarationSlots: rootlessContainerBaseDeclarationSlots,
	}})
}

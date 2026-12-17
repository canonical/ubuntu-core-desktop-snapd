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
	"github.com/snapcore/snapd/interfaces/udev"
	apparmor_sandbox "github.com/snapcore/snapd/sandbox/apparmor"
	"github.com/snapcore/snapd/snap"
	"github.com/snapcore/snapd/testutil"
)

const rootlessContainerConsumerYaml = `name: consumer
version: 0

apps:
  app:
    command: foo
    plugs: [rootless-container]
  other:
    command: bar
`

const rootlessContainerCoreYaml = `name: core
version: 0
type: os
slots:
  rootless-container:
`

type RootlessContainerInterfaceSuite struct {
	iface interfaces.Interface

	slotInfo *snap.SlotInfo
	slot     *interfaces.ConnectedSlot
	plugInfo *snap.PlugInfo
	plug     *interfaces.ConnectedPlug
}

var _ = Suite(&RootlessContainerInterfaceSuite{
	iface: builtin.MustInterface("rootless-container"),
})

func (s *RootlessContainerInterfaceSuite) SetUpTest(c *C) {
	s.plug, s.plugInfo = MockConnectedPlug(c, rootlessContainerConsumerYaml, nil, "rootless-container")
	s.slot, s.slotInfo = MockConnectedSlot(c, rootlessContainerCoreYaml, nil, "rootless-container")
}

func (s *RootlessContainerInterfaceSuite) TestName(c *C) {
	c.Assert(s.iface.Name(), Equals, "rootless-container")
}

func (s *RootlessContainerInterfaceSuite) TestSanitizePlug(c *C) {
	c.Assert(interfaces.BeforePreparePlug(s.iface, s.plugInfo), IsNil)
}

func (s *RootlessContainerInterfaceSuite) TestSanitizeSlot(c *C) {
	c.Assert(interfaces.BeforePrepareSlot(s.iface, s.slotInfo), IsNil)
}

func (s *RootlessContainerInterfaceSuite) TestInterfaces(c *C) {
	c.Check(builtin.Interfaces(), testutil.DeepContains, s.iface)
}

func (s *RootlessContainerInterfaceSuite) TestStaticInfo(c *C) {
	si := interfaces.StaticInfoOf(s.iface)
	c.Check(si.ImplicitOnCore, Equals, true)
	c.Check(si.ImplicitOnClassic, Equals, true)
	c.Check(si.Summary, Equals, `allows running rootless containers in user namespaces`)
	c.Check(si.BaseDeclarationPlugs, testutil.Contains, "allow-installation: false")
	c.Check(si.BaseDeclarationPlugs, testutil.Contains, "deny-auto-connection: true")
	c.Check(si.BaseDeclarationSlots, testutil.Contains, "slot-snap-type:")
	c.Check(si.BaseDeclarationSlots, testutil.Contains, "- core")
	c.Check(si.BaseDeclarationSlots, testutil.Contains, "deny-auto-connection: true")
}

func (s *RootlessContainerInterfaceSuite) TestAutoConnect(c *C) {
	// The base declaration's deny-auto-connection blocks auto-connection;
	// the interface itself does not veto the pair.
	c.Assert(s.iface.AutoConnect(s.plugInfo, s.slotInfo), Equals, true)
}

func (s *RootlessContainerInterfaceSuite) TestAppArmorSpec(c *C) {
	appSet, err := interfaces.NewSnapAppSet(s.plug.Snap(), nil)
	c.Assert(err, IsNil)
	spec := apparmor.NewSpecification(appSet)
	restore := apparmor_sandbox.MockFeatures(nil, nil, []string{"userns"}, nil)
	defer restore()
	c.Assert(spec.AddConnectedPlug(s.iface, s.plug, s.slot), IsNil)
	// Only the app that plugs the interface gets policy.
	c.Assert(spec.SecurityTags(), DeepEquals, []string{"snap.consumer.app"})
	snippet := spec.SnippetForTag("snap.consumer.app")

	for _, line := range []string{
		// Shared userns capability and uidmap exposure rules.
		"userns,\n",
		"/etc/subuid r,\n",
		"/etc/subgid r,\n",
		"/var/lib/extrausers/subuid r,\n",
		"/var/lib/extrausers/subgid r,\n",
		"/etc/login.defs r,\n",
		"/var/lib/snapd/hostfs/usr/bin/newuidmap ixr,\n",
		"/var/lib/snapd/hostfs/usr/bin/newgidmap ixr,\n",
		// Podman rootless re-exec and crun PTY exec.
		"/usr/bin/podman ixr,\n",
		"/dev/pts/ptmx rw,\n",
		// Parent profile namespaces/identity (non-owner for keep-id).
		"@{PROC}/[0-9]*/{uid_map,gid_map,setgroups} rw,\n",
		"@{PROC}/@{pid}/task/@{tid}/mountinfo r,\n",
		"/proc/sys/user/max_user_namespaces r,\n",
		"/proc/sys/kernel/unprivileged_userns_clone r,\n",
		"/proc/sys/fs/binfmt_misc/{,status} r,\n",
		// Parent capabilities.
		"capability sys_admin,\n",
		"capability setuid,\n",
		"capability setgid,\n",
		"capability dac_override,\n",
		"capability sys_ptrace,\n",
		"capability sys_nice,\n",
		"capability net_admin,\n",
		"capability chown,\n",
		"capability fowner,\n",
		"capability fsetid,\n",
		"capability setpcap,\n",
		"capability setfcap,\n",
		"capability kill,\n",
		// Parent proc and apparmor attrs (non-owner for keep-id).
		"@{PROC}/@{pid}/mounts r,\n",
		"@{PROC}/@{pid}/cgroup r,\n",
		"@{PROC}/@{pid}/oom_score_adj w,\n",
		"@{PROC}/@{pid}/task/@{tid}/attr/apparmor/current r,\n",
		"@{PROC}/@{pid}/task/@{tid}/attr/apparmor/exec w,\n",
		// Parent peer rules and targeted mount/umount/pivot_root rules.
		"ptrace (trace,read) peer=snap.@{SNAP_INSTANCE_NAME}.*//container,\n",
		"signal peer=snap.@{SNAP_INSTANCE_NAME}.*//container,\n",
		"mount fstype=overlay,tmpfs,proc,sysfs,devpts,mqueue,cgroup2 -> @{HOME}/snap/@{SNAP_INSTANCE_NAME}/**,\n",
		"mount options in (rw,rbind,rprivate,rslave,private,rshared,remount,bind,move,runbindable,nosuid,nodev,noexec,ro,relatime,strictatime) -> @{HOME}/snap/@{SNAP_INSTANCE_NAME}/**,\n",
		"mount options in (rw,rbind,rprivate,rslave,private,rshared,remount,bind,move,runbindable,nosuid,nodev,noexec,ro,relatime,strictatime) -> /run/user/[0-9]*/snap.@{SNAP_INSTANCE_NAME}/**,\n",
		"mount fstype=tmpfs options=(ro,nosuid,nodev,noexec) -> /tmp/,\n",
		"mount options=(rw,runbindable) -> /,\n",
		"mount options=(rw,rprivate) -> /,\n",
		"mount options=(rw,rslave) -> /,\n",
		"umount @{HOME}/snap/@{SNAP_INSTANCE_NAME}/**,\n",
		"umount /run/user/[0-9]*/snap.@{SNAP_INSTANCE_NAME}/**,\n",
		"umount /,\n",
		"pivot_root @{HOME}/snap/@{SNAP_INSTANCE_NAME}/**,\n",
		"pivot_root /tmp/,\n",
		"/dev/net/tun rw,\n",
		"@{PROC}/sys/net/ipv4/tcp_syn_retries r,\n",
		"@{PROC}/sys/net/ipv4/tcp_syn_linear_timeouts r,\n",
		"@{PROC}/sys/net/ipv4/tcp_rto_max_ms r,\n",
		// Cgroupfs controller discovery and single container cgroup.
		"/sys/kernel/cgroup/delegate r,\n",
		"/sys/fs/cgroup/ r,\n",
		"/sys/fs/cgroup/cgroup.controllers r,\n",
		"/sys/fs/cgroup/user.slice/ r,\n",
		"/sys/fs/cgroup/user.slice/cgroup.controllers r,\n",
		"/sys/fs/cgroup/user.slice/user-[0-9]*.slice/ r,\n",
		"/sys/fs/cgroup/user.slice/user-[0-9]*.slice/cgroup.controllers r,\n",
		"/sys/fs/cgroup/user.slice/user-[0-9]*.slice/user@[0-9]*.service/ r,\n",
		"/sys/fs/cgroup/user.slice/user-[0-9]*.slice/user@[0-9]*.service/cgroup.controllers r,\n",
		"owner /sys/fs/cgroup/user.slice/user-[0-9]*.slice/user@[0-9]*.service/app.slice/ r,\n",
		"owner /sys/fs/cgroup/**/snap.@{SNAP_INSTANCE_NAME}.*/cgroup.controllers r,\n",
		"owner /sys/fs/cgroup/user.slice/user-[0-9]*.slice/user@[0-9]*.service/app.slice/cgroup.controllers r,\n",
		`/sys/fs/cgroup/user.slice/user-[0-9]*.slice/user@[0-9]*.service/app.slice/[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]/{,**} rw,`,
		// Storage and runtime write rules.
		"@{HOME}/snap/@{SNAP_INSTANCE_NAME}/** rwkl,\n",
		"/run/user/[0-9]*/snap.@{SNAP_INSTANCE_NAME}/** rwkl,\n",
		"/user-data/*/snap/@{SNAP_INSTANCE_NAME}/** rwkl,\n",
		// Entry into the nested child profile.
		"change_profile -> snap.@{SNAP_INSTANCE_NAME}.*//container,\n",
		"  profile container flags=(attach_disconnected,mediate_deleted) {\n",
		"    #include <abstractions/base>\n",
		"    file,\n",
		"    network,\n",
		"    capability,\n",
		"    umount,\n",
		"    mount,\n",
		"    signal (receive) peer=snap.@{SNAP_INSTANCE_NAME}.*,\n",
		"    ptrace (trace,read) peer=snap.@{SNAP_INSTANCE_NAME}.*,\n",
		"    ptrace (trace,read) peer=snap.@{SNAP_INSTANCE_NAME}.*//container,\n",
		"    deny @{PROC}/* w,\n",
		"    deny @{PROC}/{[^1-9],[^1-9][^0-9],[^1-9s][^0-9y][^0-9s],[^1-9][^0-9][^0-9][^0-9]*}/** w,\n",
		"    deny @{PROC}/sys/[^k]** w,\n",
		"    deny @{PROC}/sys/kernel/{?,??,[^s][^h][^m]**} w,\n",
		"    deny @{PROC}/sysrq-trigger rwklx,\n",
		"    deny @{PROC}/kcore rwklx,\n",
		"    deny /sys/[^f]*/** wklx,\n",
		"    deny /sys/f[^s]*/** wklx,\n",
		"    deny /sys/fs/[^c]*/** wklx,\n",
		"    deny /sys/fs/c[^g]*/** wklx,\n",
		"    deny /sys/fs/cg[^r]*/** wklx,\n",
		"    deny /sys/firmware/** rwklx,\n",
		"    deny /sys/kernel/security/** rwklx,\n",
		// Defense-in-depth denies for direct host session/system bus
		// sockets and their /run/host mirrors inside containers.
		"    deny /run/user/[0-9]*/bus rwklx,\n",
		"    deny /var/run/user/[0-9]*/bus rwklx,\n",
		"    deny /run/host/run/user/[0-9]*/bus rwklx,\n",
		"    deny /run/host/var/run/user/[0-9]*/bus rwklx,\n",
		"    deny /run/dbus/system_bus_socket rwklx,\n",
		"    deny /var/run/dbus/system_bus_socket rwklx,\n",
		"    deny /run/host/run/dbus/system_bus_socket rwklx,\n",
		"    deny /run/host/var/run/dbus/system_bus_socket rwklx,\n",
		// Explicit allowance for the bind-mounted filtered proxy socket.
		"    /run/user/[0-9]*/toolbox-dbus/bus rw,\n",
		"    unix (connect, send, receive) type=stream peer=(label=snap.@SNAP_INSTANCE_NAME.*),\n",
	} {
		c.Assert(snippet, testutil.Contains, line, Commentf("missing rule: %q", line))
	}

	// No dbus rules anywhere and no broad generic mount/umount/pivot_root
	// rules in the parent profile.
	for _, line := range strings.Split(snippet, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "dbus") || strings.HasPrefix(trimmed, "deny dbus") {
			c.Fatalf("unexpected dbus rule: %s", line)
		}
	}
	parent := snippet[:strings.Index(snippet, "profile container")]
	for _, generic := range []string{"\nmount,\n", "\numount,\n", "\npivot_root,\n"} {
		c.Assert(parent, Not(testutil.Contains), generic)
	}
	c.Assert(parent, testutil.Contains, "/dev/pts/ptmx rw,\n")
	// The child profile inherits file access for /dev/pts/ptmx from its
	// broad file rule, but nested user namespaces stay explicitly absent.
	child := snippet[strings.Index(snippet, "profile container"):]
	for _, line := range strings.Split(child, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "userns") {
			c.Fatalf("unexpected child userns rule: %s", line)
		}
	}
	// C1 owner rules on mapped-uid runtime proc access were replaced by
	// path-scoped non-owner rules; the container cgroup path likewise.
	c.Assert(parent, Not(testutil.Contains), "owner @{PROC}/")
	c.Assert(parent, Not(testutil.Contains), "owner /sys/fs/cgroup/user.slice/user-[0-9]*.slice/user@[0-9]*.service/app.slice/[0-9a-f]")
	// FUSE policy was reverted; no /dev/fuse or FUSE mount rules remain.
	for _, removed := range []string{"/dev/fuse", "fuse.fuse-overlayfs", "fstype=fuse"} {
		c.Assert(parent, Not(testutil.Contains), removed)
	}
}

func (s *RootlessContainerInterfaceSuite) TestAppArmorSpecNoUserNSFeature(c *C) {
	appSet, err := interfaces.NewSnapAppSet(s.plug.Snap(), nil)
	c.Assert(err, IsNil)
	spec := apparmor.NewSpecification(appSet)
	restore := apparmor_sandbox.MockFeatures(nil, nil, nil, nil)
	defer restore()
	c.Assert(spec.AddConnectedPlug(s.iface, s.plug, s.slot), IsNil)
	// Without parser support for userns mediation the container profile
	// cannot be used, so no AppArmor rules are added (like userns).
	c.Assert(spec.SnippetForTag("snap.consumer.app"), Equals, "")
}

func (s *RootlessContainerInterfaceSuite) TestAppArmorParseChildProfile(c *C) {
	parser, err := exec.LookPath("apparmor_parser")
	if err != nil {
		c.Skip("apparmor_parser not available")
	}

	appSet, err := interfaces.NewSnapAppSet(s.plug.Snap(), nil)
	c.Assert(err, IsNil)
	spec := apparmor.NewSpecification(appSet)
	restore := apparmor_sandbox.MockFeatures(nil, nil, []string{"userns"}, nil)
	defer restore()
	c.Assert(spec.AddConnectedPlug(s.iface, s.plug, s.slot), IsNil)
	snippet := spec.SnippetForTag("snap.consumer.app")

	// Assemble a profile the way snapd does for an app, including the
	// template variables used by the snippet.
	profile := `#include <tunables/global>
# This is a snap name without the instance key
@{SNAP_NAME}="consumer"
# This is a snap name with instance key
@{SNAP_INSTANCE_NAME}="consumer_work"
@{SNAP_INSTANCE_DESKTOP}="consumer+work"
@{SNAP_COMMAND_NAME}="shell"
@{SNAP_REVISION}="1"
@{PROFILE_DBUS}="snap_2econsumer_5fwork_2eshell"
@{INSTALL_DIR}="/{,var/lib/snapd/}snap"
profile "snap.consumer_work.shell" flags=(attach_disconnected,mediate_deleted) {
` + snippet + `
}
`
	// Full parse/compile must succeed.
	cmd := exec.Command(parser, "-QKS")
	cmd.Stdin = strings.NewReader(profile)
	out, err := cmd.CombinedOutput()
	c.Assert(err, IsNil, Commentf("apparmor_parser failed: %s", out))

	// Verify the nested child profile is attached to the app profile name.
	cmd = exec.Command(parser, "-QN")
	cmd.Stdin = strings.NewReader(profile)
	out, err = cmd.CombinedOutput()
	c.Assert(err, IsNil, Commentf("apparmor_parser -N failed: %s", out))
	names := strings.Fields(string(out))
	c.Assert(names, testutil.DeepContains, "snap.consumer_work.shell")
	c.Assert(names, testutil.DeepContains, "snap.consumer_work.shell//container")
}

func (s *RootlessContainerInterfaceSuite) TestAppArmorParseCrossAppProfiles(c *C) {
	parser, err := exec.LookPath("apparmor_parser")
	if err != nil {
		c.Skip("apparmor_parser not available")
	}

	appSet, err := interfaces.NewSnapAppSet(s.plug.Snap(), nil)
	c.Assert(err, IsNil)
	spec := apparmor.NewSpecification(appSet)
	restore := apparmor_sandbox.MockFeatures(nil, nil, []string{"userns"}, nil)
	defer restore()
	c.Assert(spec.AddConnectedPlug(s.iface, s.plug, s.slot), IsNil)
	snippet := spec.SnippetForTag("snap.consumer.app")

	profileHeader := `#include <tunables/global>
@{SNAP_NAME}="consumer"
@{SNAP_INSTANCE_NAME}="consumer"
@{SNAP_INSTANCE_DESKTOP}="consumer"
@{SNAP_COMMAND_NAME}="app"
@{SNAP_REVISION}="1"
@{PROFILE_DBUS}="snap_2econsumer_2eapp"
@{INSTALL_DIR}="/{,var/lib/snapd/}snap"
`
	profile := profileHeader + `
profile "snap.consumer.distrobox" flags=(attach_disconnected,mediate_deleted) {
` + snippet + `
}
profile "snap.consumer.toolboxd" flags=(attach_disconnected,mediate_deleted) {
` + snippet + `
}
`
	cmd := exec.Command(parser, "-QKS")
	cmd.Stdin = strings.NewReader(profile)
	out, err := cmd.CombinedOutput()
	c.Assert(err, IsNil, Commentf("apparmor_parser failed: %s", out))

	cmd = exec.Command(parser, "-QN")
	cmd.Stdin = strings.NewReader(profile)
	out, err = cmd.CombinedOutput()
	c.Assert(err, IsNil, Commentf("apparmor_parser -N failed: %s", out))
	names := strings.Fields(string(out))
	c.Assert(names, testutil.DeepContains, "snap.consumer.distrobox//container")
	c.Assert(names, testutil.DeepContains, "snap.consumer.toolboxd//container")
}

func (s *RootlessContainerInterfaceSuite) TestUDevSpec(c *C) {
	appSet, err := interfaces.NewSnapAppSet(s.plug.Snap(), nil)
	c.Assert(err, IsNil)
	spec := udev.NewSpecification(appSet)
	c.Assert(spec.AddConnectedPlug(s.iface, s.plug, s.slot), IsNil)
	// FUSE policy was reverted; rootless-container must not tag /dev/fuse.
	c.Assert(spec.Snippets(), HasLen, 0)
}

func (s *RootlessContainerInterfaceSuite) TestSeccompSpec(c *C) {
	appSet, err := interfaces.NewSnapAppSet(s.plug.Snap(), nil)
	c.Assert(err, IsNil)
	spec := seccomp.NewSpecification(appSet)
	c.Assert(spec.AddConnectedPlug(s.iface, s.plug, s.slot), IsNil)
	c.Assert(spec.SecurityTags(), DeepEquals, []string{"snap.consumer.app"})
	snippet := spec.SnippetForTag("snap.consumer.app")

	// Only the connected plug's app has the template relaxation.
	c.Check(spec.OmitFileModeDeniesForTag("snap.consumer.app"), Equals, true)
	c.Check(spec.OmitFileModeDeniesForTag("snap.consumer.other"), Equals, false)

	for _, line := range []string{
		"\nclone\n",
		"\nunshare\n",
		"\nsched_setaffinity - 0 -\n",
		"\nopenat2\n",
		"\nptrace\n",
		"\nmount\n",
		"\numount2\n",
		"\npivot_root\n",
		"\nsetns\n",
		"\nsetgroups\n",
		"\nsetgroups32\n",
		"\nfchown\n",
		"\nfchown32\n",
		"\nfchownat\n",
		"\nlchown\n",
		"\nlchown32\n",
		"\nchown\n",
		"\nchown32\n",
		"\nmknod\n",
		"\nmknodat\n",
		"\nsethostname\n",
		"\nsetdomainname\n",
		"\npidfd_send_signal\n",
		"\nsocket AF_NETLINK - NETLINK_AUDIT\n",
	} {
		c.Assert(snippet, testutil.Contains, line)
	}
	// The interface adds cross-profile ptrace/mount/umount/pivot_root/... rules, but not the old generic template denies here.
	c.Assert(snippet, Not(testutil.Contains), "~openat2")
	c.Assert(snippet, Not(testutil.Contains), "~chmod")
}

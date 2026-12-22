"""The one place a microVM is booted and spoken to.

These pin the decisions that were made twice and drifted. Each assertion here
corresponds to a defect that reached a machine with KVM: they are regressions,
not hygiene.
"""

from __future__ import annotations

from nazelo.microvm_channel import (
    GUEST_AGENT_PORT,
    GUEST_CID,
    MicroVMSpec,
    build_vm_config,
)


def _spec(tmp_path, **kw) -> MicroVMSpec:
    return MicroVMSpec(
        kernel_path=str(tmp_path / "vmlinux"),
        rootfs_path=str(tmp_path / "rootfs.ext4"),
        tmpdir=str(tmp_path),
        guest_command=["echo", "hello"],
        **kw,
    )


def test_the_vsock_device_is_in_the_config_not_added_afterwards(tmp_path):
    """`--config-file` boots the VM as it reads it.

    Firecracker refuses device configuration once the guest is running, so a
    vsock added by a later API call is always too late — it answered 400, the
    guest socket never appeared, and the command channel could not exist.
    """
    cfg = build_vm_config(_spec(tmp_path), agent_token="t" * 64, vsock_uds="/tmp/v.sock")
    assert cfg["vsock"] == {"guest_cid": GUEST_CID, "uds_path": "/tmp/v.sock"}


def test_the_kernel_is_told_where_its_root_is(tmp_path):
    """Without root=, the kernel panics and panic=1 reboots it, endlessly."""
    cfg = build_vm_config(_spec(tmp_path), agent_token="t" * 64, vsock_uds="/v")
    assert "root=/dev/vda" in cfg["boot-source"]["boot_args"]


def test_the_agent_token_is_provisioned(tmp_path):
    """The agent reads it at boot and refuses every request without one."""
    cfg = build_vm_config(_spec(tmp_path), agent_token="a" * 64, vsock_uds="/v")
    assert f"nazelo_agent_token={'a' * 64}" in cfg["boot-source"]["boot_args"]


def test_a_topology_adds_its_own_arguments_without_losing_the_rest(tmp_path):
    """The OT bridge has no DHCP server, so it sets the address on the cmdline."""
    cfg = build_vm_config(
        _spec(tmp_path, extra_boot_args="ip=192.168.100.2::192.168.100.1:255.255.255.0::eth0:off"),
        agent_token="t" * 64, vsock_uds="/v",
    )
    args = cfg["boot-source"]["boot_args"]
    assert "ip=192.168.100.2" in args
    assert "root=/dev/vda" in args and "nazelo_agent_token=" in args


def test_a_vm_with_no_network_declares_no_interfaces(tmp_path):
    cfg = build_vm_config(_spec(tmp_path), agent_token="t" * 64, vsock_uds="/v")
    assert "network-interfaces" not in cfg


def test_the_tap_is_declared_when_the_caller_has_one(tmp_path):
    cfg = build_vm_config(
        _spec(
            tmp_path,
            network_interfaces=(
                {"iface_id": "eth0", "host_dev_name": "tap-ot-abcd1234"},
            ),
        ),
        agent_token="t" * 64, vsock_uds="/v",
    )
    assert cfg["network-interfaces"][0]["host_dev_name"] == "tap-ot-abcd1234"


def test_the_command_stays_off_the_kernel_cmdline(tmp_path):
    """The command travels over vsock, and only there.

    The kernel splits its cmdline on whitespace and does not honour quotes, so
    a command of any length became separate init variables and the guest
    panicked with "Too many boot init vars" before reaching userspace. It also
    published the workload's command in the guest's own /proc/cmdline. Nothing
    in the guest ever read it.
    """
    spec = _spec(tmp_path)
    cfg = build_vm_config(spec, agent_token="t" * 64, vsock_uds="/v")
    boot_args = cfg["boot-source"]["boot_args"]
    for word in spec.guest_command:
        assert word not in boot_args, (
            f"{word!r} from the guest command reached the kernel cmdline: "
            f"{boot_args!r}"
        )


def test_the_agent_port_is_one_number_both_sides_read(tmp_path):
    """The guest binds it; the host names it in CONNECT. Two literals would drift."""
    assert GUEST_AGENT_PORT == 1024

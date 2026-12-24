# Real-boot verification: ram-wipe pivot + emerg-shutdown under remount-secure

Two real-boot checks that unit/stub tests cannot cover (they need an actual
shutdown observed from OUTSIDE the guest on the serial console):

1. ram-wipe's dracut exitrd pivot actually RUNS at shutdown while
   security-misc's `remount-secure` has `/run` noexec (level 3).
2. emerg-shutdown forcibly powers off on boot-drive removal.

## Why this is a documented procedure, not an auto-run dist-ai e2e suite

- dist-ai `*-tests-e2e` suites run INSIDE an already-booted target; they do not
  boot an image and watch its shutdown serial from the host.
- The ram-wipe check needs a ram-wipe-bearing image AND host-side serial capture
  across a shutdown. The CI boot-test lane builds `kicksecure-ci-tiny-do-not-use`,
  which does not carry ram-wipe, so an auto-run lane would only SKIP.
- So the repeatable artifact is this procedure plus the committed
  `kvm-ctl-local device-del` primitive. A CI-integrated auto-run lane (a
  ram-wipe-bearing boot-test image + a shutdown-serial check in
  `dm-smbios-reader-image-test`) is a follow-up.

## Setup (OVH KVM, installed Kicksecure-LXQt raw)

- qcow2 overlay over the pristine raw: `qemu-img create -f qcow2 -b <raw> -F raw overlay.qcow2`.
- `virt-customize -a overlay.qcow2`:
  - upload serial-console-enable's `/etc/default/grub.d/30_serial_console.cfg`
    and symlink `serial-getty@ttyS0.service` into `getty.target.wants`
    (serial login + `console=ttyS0`, preserving all kernel hardening -- do NOT
    hand-build a direct-kernel cmdline, which drops hardening and falsifies the test);
  - a test polkit rule allowing `org.freedesktop.login1.power-off` (user-sysmaint-split
    denies poweroff auth to the `user` session otherwise);
  - for the ram-wipe fix leg, upload the `remount-secure` under test to `/usr/bin`;
  - `update-grub`.
- Boot via `virt-install --import --console pty,target_type=serial,log.file=<abs log>`.

## Check 1: ram-wipe pivot (bus=sata is fine)

- Boot, confirm `/run` is `noexec` and `/run/initramfs` is its OWN exec mount with
  `.need_shutdown` present (the fix) -- `findmnt -no OPTIONS /run` (output MUST contain
  `noexec`) and `findmnt -no OPTIONS /run/initramfs` (output must NOT contain `noexec`;
  findmnt prints `noexec` only when the flag is set, never a literal `exec`). One target
  per call: findmnt's two-arg form is `<source> <target>`, so a single
  `findmnt ... /run /run/initramfs` matches nothing and exits 1 regardless of the layout.
- `kvm-exec-local <dom> --role user --cmd 'systemctl poweroff'`.
- Scan the shutdown serial for: `wipe-ram.sh: RAM wipe pass completed, OK.`
  - PRESENT  => the exitrd pivot ran (correct: bind+remount-exec `/run/initramfs`).
  - ABSENT   => broken: stock noexec `/run` (exec of the pivot blocked), OR a fresh
    tmpfs over `/run/initramfs` (hides `.need_shutdown`, restore skipped).
- The marker reaches `/dev/console`=ttyS0 regardless of `quiet loglevel=0`
  (wipe-ram.sh `force_echo` also writes stderr), so no loglevel change is needed.

## Check 2: emerg-shutdown on boot-drive removal (bus=virtio REQUIRED)

- Import the disk with `bus=virtio` (UUID fstab boots fine): SATA/AHCI does NOT
  support qemu hot-unplug (`device_del` -> "Bus 'sata0.0' does not support hotplugging").
- Boot, confirm `systemctl is-active emerg-shutdown.service` is `active`. The boot-disk
  FRONTEND device alias is `virtio-disk0` -- libvirt's alias for the first virtio-blk disk;
  read it from `virsh dumpxml <dom>` (`<disk>...<alias name='virtio-disk0'/>`). Do NOT take it
  from QMP `query-block`, whose `qdev` reports the `.../virtio-backend` CHILD node (on the
  non-hotpluggable `virtio-bus`): passing THAT to `device_del` raises "Bus 'virtio-bus' does not
  support hotplugging". `device_del` must target the frontend PCI alias.
- `kvm-ctl-local <dom> device-del virtio-disk0` (QMP `device_del` on the frontend alias -- the
  diskful analogue of the live-ISO cdrom eject; the live-ISO path needs no primitive). It
  REQUESTS an async unplug (QEMU returns on accept, then completes it and emits `DEVICE_DELETED`).
- Expect the domain to power off within a few seconds (emerg-shutdown's fast forcible
  poweroff; a crash/hang would NOT cleanly reach `reboot: Power down`).

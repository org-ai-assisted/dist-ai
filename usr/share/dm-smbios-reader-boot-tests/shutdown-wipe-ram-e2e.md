# Real-shutdown tests: ram-wipe and emerg-shutdown

A shutdown can only be observed from outside the guest.

## ram-wipe: automated

- CI, every installed (non-ISO) boot-test leg: `dm-smbios-reader-image-test` powers the guest
  off and requires ram-wipe's two success messages on the serial console. This catches a
  shutdown initramfs that never runs, for example because `/run/initramfs` is noexec.
- The messages do not prove that RAM is clean. `ram-wipe-residue-test` measures it: it plants
  markers, shuts down, dumps all guest RAM and searches it, also for the LUKS volume key and
  passphrase. Needs KVM and a LUKS install with the SMBIOS reader enabled, so it runs on the
  server and not in CI:

      ram-wipe-residue-test --disk vm.qcow2 --passphrase-file pf --log-dir logs

  - The disk is not modified.
  - Enable the reader once with `virt-customize`: `50_dm-smbios-reader.cfg` into
    `/etc/default/grub.d/` (root, 0644), then `update-grub`.
- Other checks inside such an installed system: `installed-vm-exec`.
- A VM says nothing about how long physical RAM keeps its content without power.

## emerg-shutdown on boot-drive removal: manual, bus=virtio REQUIRED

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

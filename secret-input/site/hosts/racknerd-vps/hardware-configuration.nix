{
  lib,
  modulesPath,
  ...
}: {
  imports = [(modulesPath + "/profiles/qemu-guest.nix")];
  nixpkgs.hostPlatform = lib.mkDefault "x86_64-linux";
  boot.initrd.availableKernelModules = ["ata_piix" "virtio_pci" "virtio_blk" "virtio_scsi" "sd_mod"];
  boot.kernelParams = ["console=ttyS0,115200n8" "net.ifnames=0"];
  boot.loader.grub = {
    enable = true;
    device = "/dev/vda";
    configurationLimit = 3;
  };
  fileSystems."/" = {
    device = "/dev/disk/by-uuid/00000000-0000-4000-8000-000000000001";
    fsType = "ext4";
  };
  swapDevices = [{device = "/dev/disk/by-uuid/00000000-0000-4000-8000-000000000002";}];
}

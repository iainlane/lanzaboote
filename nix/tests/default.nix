{ pkgs, extraBaseModules }:

let
  runTest =
    module:
    pkgs.testers.runNixOSTest {
      imports = [ module ];
      globalTimeout = 5 * 60;
      extraBaseModules = {
        imports = builtins.attrValues extraBaseModules;
      };
    };
in
{
  basic = runTest ./lanzaboote/basic.nix;
  initrd-secrets = runTest ./lanzaboote/initrd-secrets.nix;
  initrd-secrets-update = runTest ./lanzaboote/initrd-secrets-update.nix;
  hash-mismatch-initrd = runTest ./lanzaboote/hash-mismatch-initrd.nix;
  hash-mismatch-initrd-sb = runTest ./lanzaboote/hash-mismatch-initrd-sb.nix;
  hash-mismatch-kernel = runTest ./lanzaboote/hash-mismatch-kernel.nix;
  hash-mismatch-kernel-sb = runTest ./lanzaboote/hash-mismatch-kernel-sb.nix;
  specialisation = runTest ./lanzaboote/specialisation.nix;
  systemd-boot-loader-config = runTest ./lanzaboote/systemd-boot-loader-config.nix;
  cmdline-addons = runTest ./lanzaboote/cmdline-addons.nix;
  confext = runTest ./lanzaboote/confext.nix;
  export-efivars = runTest ./lanzaboote/export-efivars.nix;
  export-efivars-tpm = runTest ./lanzaboote/export-efivars-tpm.nix;
  stub-sysext-compat = runTest ./lanzaboote/stub-sysext-compat.nix;
  extra-efi-partitions = runTest ./lanzaboote/extra-efi-partitions.nix;
  auto-generate-enroll = runTest ./lanzaboote/auto-generate-enroll.nix;
  boot-counting = runTest ./lanzaboote/boot-counting.nix;
  measured-boot = runTest ./lanzaboote/measured-boot.nix;
  auto-reboot = runTest ./lanzaboote/auto-reboot.nix;
  protected-system = runTest ./lanzaboote/protected-system.nix;

  luks-tpm2 = runTest ./lanzaboote/luks-tpm2.nix;
  luks-tpm2-combined = runTest ./lanzaboote/luks-tpm2-combined.nix;
  luks-tpm2-boot-counting = runTest ./lanzaboote/luks-tpm2-boot-counting.nix;
  luks-tpm2-autoenroll = runTest ./lanzaboote/luks-tpm2-autoenroll.nix;
  luks-tpm2-initrd = runTest ./lanzaboote/luks-tpm2-initrd.nix;
  pcr-signing = runTest ./lanzaboote/pcr-signing.nix;
  pcrlock = runTest ./lanzaboote/pcrlock.nix;
  pcrlock-rollforward = runTest ./lanzaboote/pcrlock-rollforward.nix;

  systemd-pcrlock = runTest ./lanzaboote/systemd-pcrlock.nix;
  systemd-measure = runTest ./lanzaboote/systemd-measure.nix;
  systemd-measured-uki = runTest ./lanzaboote/systemd-measured-uki.nix;
}

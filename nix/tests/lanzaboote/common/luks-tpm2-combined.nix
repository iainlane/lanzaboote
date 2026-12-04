{ luksUuid }:
{ config, pkgs, ... }:
{
  imports = [ ./lanzaboote.nix ];

  lanzabooteTest = {
    pcrSigningKeyFixture = true;
    persistentRoot = true;
  };

  # The install hook run inside the VM must embed the same PCR 11
  # signatures as the image build did, or the stubs it installs at
  # switch time could never be unsealed. The private key is linked
  # into place at runtime because the module option cannot point into
  # the Nix store.
  boot.lanzaboote.pcrSigning = {
    enable = true;
    privateKeyFile = "/var/lib/lanzaboote-pcr-signing/pcr-private-key.pem";
    publicKeyFile = "${../../fixtures/pcr-signing/pcr-public-key.pem}";
  };
  systemd.tmpfiles.settings."10-pcr-signing"."/var/lib/lanzaboote-pcr-signing".L = {
    argument = "${../../fixtures/pcr-signing}";
  };

  virtualisation.tpm.enable = true;

  systemd.pcrlock.enable = true;
  boot.lanzaboote.configurationLimit = 4;

  system.extraDependencies = [ config.boot.loader.external.installHook ];

  virtualisation.emptyDiskImages = [ 64 ];

  boot.initrd.luks.devices.test-crypt = {
    device = "/dev/disk/by-uuid/${luksUuid}";
    # The volume only exists once the test has formatted it, so the
    # device timeout bounds how long the boots before that wait for it.
    crypttabExtraOpts = [
      "tpm2-device=auto"
      "headless=true"
      "nofail"
      "x-systemd.device-timeout=10s"
    ];
  };

  # `nofail` keeps a failed unlock from blocking the boot (the volume
  # does not even exist until the test formats it), but it also drops
  # the generated Before=cryptsetup.target ordering, so the initrd can
  # start shutting down while the unlock attempt is still inside its
  # TPM2 policy session. The `leave-initrd` PCR 11 extend then aborts
  # the session with TPM2_RC_PCR_CHANGED, and switch-root kills the
  # retry. Restore the ordering alone: the initrd waits for the attempt
  # to finish, while a failure still cannot fail the boot.
  boot.initrd.systemd.services."systemd-cryptsetup@test\\x2dcrypt" = {
    overrideStrategy = "asDropin";
    before = [ "cryptsetup.target" ];
  };

  environment.systemPackages = [
    pkgs.cryptsetup
    pkgs.tpm2-tools
  ];
}

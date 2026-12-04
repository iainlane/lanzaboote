{ lib, ... }:

let
  luksUuid = "12345678-1234-1234-1234-123456789abc";
  pcrs = [
    0
    2
    3
    7
    13
    15
  ];
  fixture = {
    imports = [ (import ./common/luks-tpm2-combined.nix { inherit luksUuid; }) ];
    boot.lanzaboote.pcrlockPcrs = pcrs;
  };
in
{
  name = "lanzaboote-luks-tpm2-boot-counting";
  globalTimeout = lib.mkForce 600;

  nodes = {
    machine =
      { nodes, ... }:
      {
        imports = [ fixture ];
        system.extraDependencies = [ nodes.candidate.system.build.toplevel ];
      };

    candidate = {
      imports = [ fixture ];

      boot = {
        kernelParams = [ "lanzaboote.test-boot-counting" ];
        lanzaboote.bootCounting.initialTries = 2;
      };

      systemd.services.fail-boot-assessment = {
        script = "exit 1";
        requiredBy = [ "boot-complete.target" ];
        before = [ "boot-complete.target" ];
        serviceConfig.Type = "oneshot";
      };
    };
  };

  testScript =
    { nodes, ... }:
    let
      inherit (nodes) machine candidate;
      installHook = candidate.boot.loader.external.installHook;
    in
    (import ./common/image-helper.nix { inherit machine; })
    + ''
      import json

      policy_service = "systemd-pcrlock-make-policy.service"
      good_system = "${machine.system.build.toplevel}"
      failed_system = "${candidate.system.build.toplevel}"

      def booted_system():
          return machine.succeed("readlink -f /run/booted-system").strip()

      def luks_tokens():
          return json.loads(machine.succeed("cryptsetup luksDump --dump-json-metadata /dev/vdb"))["tokens"]

      def policy():
          state = json.loads(machine.succeed("cat /var/lib/systemd/pcrlock.json"))
          return {
              "nvHandle": state["nvHandle"],
              "pcrs": sorted({entry["pcr"] for entry in state["pcrValues"]}),
          }

      machine.start()
      machine.wait_for_unit("multi-user.target")
      machine.wait_for_unit(policy_service)

      with subtest("Enrol a combined pcrlock and signed PCR 11 token"):
          machine.succeed("printf testpassphrase > /tmp/luks-key && chmod 600 /tmp/luks-key")
          machine.succeed("cryptsetup luksFormat --batch-mode --uuid=${luksUuid} /dev/vdb /tmp/luks-key")
          machine.succeed(
              "systemd-cryptenroll --unlock-key-file=/tmp/luks-key"
              " --tpm2-device=auto --tpm2-pcrlock=/var/lib/systemd/pcrlock.json"
              " --tpm2-public-key=/run/systemd/tpm2-pcr-public-key.pem"
              " --tpm2-public-key-pcrs=11 /dev/vdb && rm /tmp/luks-key"
          )

      # Refresh the prediction after enrolment in case it changed firmware measurements.
      machine.reboot()
      machine.wait_for_unit(policy_service)
      machine.reboot()

      with subtest("Generation one unlocks with the enrolled TPM token"):
          machine.wait_for_unit("multi-user.target")
          machine.wait_for_unit(policy_service)
          t.assertEqual(booted_system(), good_system)
          machine.succeed("test -b /dev/mapper/test-crypt")
          original_tokens = luks_tokens()
          original_policy = policy()
          t.assertEqual(original_policy["pcrs"], ${builtins.toJSON pcrs})

      with subtest("Install generation two with two boot attempts"):
          machine.succeed("ln -s ${candidate.system.build.toplevel} /nix/var/nix/profiles/system-2-link")
          machine.succeed("ln -sfn system-2-link /nix/var/nix/profiles/system")
          machine.succeed("${installHook}")
          machine.succeed("ls /boot/EFI/Linux/nixos-generation-2-*+2.efi")

      for attempt in (1, 2):
          with subtest(f"Generation two fails boot assessment on attempt {attempt}"):
              machine.reboot()
              machine.wait_for_unit("multi-user.target")
              machine.wait_until_succeeds("systemctl is-failed fail-boot-assessment.service")
              t.assertEqual(booted_system(), failed_system)
              machine.succeed("test -b /dev/mapper/test-crypt")
              machine.succeed(f"ls /boot/EFI/Linux/nixos-generation-2-*+{2 - attempt}-{attempt}.efi")

      with subtest("The fallback generation unlocks with the existing TPM token"):
          machine.reboot()
          machine.wait_for_unit("multi-user.target")
          machine.wait_for_unit(policy_service)
          t.assertEqual(booted_system(), good_system)
          machine.succeed("test -b /dev/mapper/test-crypt")
          t.assertEqual(luks_tokens(), original_tokens)
          t.assertEqual(policy(), original_policy)
    '';
}

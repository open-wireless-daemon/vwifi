{ owdSrc ? ../../owd, ellSrc ? ../../ell, series ? "7.3" }:
let
  ci = owdSrc + "/.github/nix";
  pkgs = import (builtins.fetchTarball
    (builtins.fromJSON (builtins.readFile (ci + "/nixpkgs.json")))) {
    config = {};
    overlays = [];
  };
  inherit (pkgs) lib;
  inherit (import ci { inherit owdSrc ellSrc series; }) kernels owd;
  inherit (kernels) kernel;
  # Older clients install the same SAE keys without lifetime attributes.
  pmksaTiming = lib.hasInfix "ReauthThreshold" (builtins.readFile (owdSrc + "/src/pmksa.c"));
  pmksaPython = pkgs.python312.withPackages (p: [ p.pyroute2 ]);
  module = pkgs.stdenv.mkDerivation {
    name = "vwifi-${kernel.version}";
    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [ ../Makefile ../vwifi.c ../sae/protocol.h ];
    };
    nativeBuildInputs = kernel.moduleBuildDependencies;
    dontPatchELF = true;
    hardeningDisable = [ "all" ];
    makeFlags = [ "KDIR=${kernel.dev}/lib/modules/${kernel.modDirVersion}/build" ];
    buildFlags = [ "kmod" ];
    installPhase = ''
      install -Dm644 vwifi.ko "$out/vwifi.ko"
    '';
  };
  peers = import (ci + "/peers.nix") {
    inherit pkgs;
    hostapdConfig = builtins.path { path = "${owdSrc}/doc/hostapd.config"; };
  };
  firmware = pkgs.stdenv.mkDerivation {
    name = "vwifi-sae";
    src = lib.fileset.toSource {
      root = ../sae;
      fileset = lib.fileset.unions [
        ../sae/Makefile ../sae/firmware.c ../sae/protocol.h
      ];
    };
    buildInputs = [ pkgs.openssl ];
    makeFlags = [ "HOSTAP=${peers.src}" ];
    installPhase = ''
      install -Dm755 vwifi-sae "$out/bin/vwifi-sae"
    '';
  };
  # With --argstr owdSrc the source is a string. Copy each fixture into
  # the store so /etc links in the VM never point into the host checkout.
  fixture = path: builtins.path { path = "${owdSrc}/autotests/${path}"; };
  run = reconnect: pkgs.testers.runNixOSTest {
    name = "vwifi-owd-${series}" + lib.optionalString reconnect "-reconnect";
    globalTimeout = if reconnect then 900 else 360;
    nodes.machine = {
      boot.kernelPackages = pkgs.linuxPackagesFor kernel;
      environment.etc."vwifi.ko".source = "${module}/vwifi.ko";
      environment.etc."p2p.conf".source = fixture "testP2P/rad1-p2p.conf";
      environment.etc."eap/certs".source = fixture "misc/certs";
      environment.etc."eap/users".source = fixture "misc/secrets/eap-user.text";
      boot.kernelModules = [
        "af_alg" "algif_hash" "algif_skcipher" "algif_aead" "pkcs8_key_parser"
      ];
      hardware.firmware = [ pkgs.wireless-regdb ];
      # Keep the serial console from blocking journal writers during the loop.
      services.journald.settings.Journal = lib.mkIf reconnect {
        MaxLevelConsole = lib.mkForce "warning";
        RateLimitIntervalSec = 0;
      };
      networking.useDHCP = false;
      networking.firewall.enable = false;
      virtualisation = {
        cores = 2;
        memorySize = 1024;
        qemu.networkingOptions = lib.mkForce [ "-nic none" ];
        vlans = lib.mkForce [];
      };
      environment.systemPackages = [ owd peers firmware pkgs.iw pkgs.dnsmasq ];
      environment.etc."pmksa".source = pkgs.writeShellScript "pmksa" ''
        exec ${pmksaPython}/bin/python3 ${./pmksa_cmd.py} "$@"
      '';
      environment.etc."p2p-python".source = pkgs.writeShellScript "p2p-python" ''
        export PYTHONPATH=${pkgs.python312Packages.dbus-python}/${pkgs.python312.sitePackages}
        exec ${pkgs.python312}/bin/python3 "$@"
      '';
      services.dbus.packages = [ owd ];
      systemd.services.owd = {
        serviceConfig = {
          ExecStart = "${owd}/libexec/iwd -d -i vw1";
          StateDirectory = "iwd";
        };
      };
      systemd.services.owd-managed.serviceConfig = {
        ExecStart = "${owd}/libexec/iwd -d";
        StateDirectory = "iwd";
      };
      systemd.services.owd-adhoc.serviceConfig = {
        ExecStart = "${owd}/libexec/iwd -d -i vw0,vw1";
        StateDirectory = "iwd";
      };
      system.stateVersion = "26.05";
    };
    testScript = if reconnect then builtins.readFile ./reconnect.py else ''
      pmksa_timing = ${if pmksaTiming then "True" else "False"}
    '' +
      lib.concatMapStringsSep "\n" builtins.readFile [
        ./owd.py
        ./namespaces.py
        ./adhoc.py
        ./pkt_loss.py
        ./psk.py
        ./eap.py
        ./ft.py
        ./owe.py
        ./pmksa.py
        ./sae.py
        ./sae_offload.py
        ./inject_scan.py
        ./reassoc.py
        ./interfaces.py
        ./obss.py
        ./p2p.py
        ./mgmt.py
        ./frequency.py
        ./home_rx.py
        ./inject.py
        ./delay.py
        ./status_delay.py
        ./dpp.py
        ./scans.py
        ./measurement.py
        ./ap.py
        ./dhcp.py
      ] + ''
        # systemctl stop can succeed even when the daemon crashes on exit.
        machine.fail("journalctl -b -u owd -u owd-adhoc -u owd-managed | grep -E 'Aborting .signal|Failed with result'")
      '';
  };
  test = run false;
in {
  reconnect = run true;
  inherit module owd firmware;
  inherit test;
  inherit (test) driver;
}
